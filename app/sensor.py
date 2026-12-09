import ipaddress
import json
from io import BytesIO
import math
from pathlib import Path
import re
import secrets
from threading import Lock
from zipfile import ZIP_DEFLATED, ZipFile

from flask import Blueprint, abort, current_app, g, jsonify, request, send_file, session
from sqlalchemy import delete, select
from sqlalchemy.dialects.sqlite import insert

from .accounts import digest
from .models import Account, PairingTicket, Run, WebSession, active_settings, utc_now
from .monitor import Monitor
from .settings import DEFAULTS
from .socket_snapshot import DIRECTIONS, MAX_SOCKETS, STATES

sensor_api = Blueprint("sensor", __name__, url_prefix="/api/collector")
MAX_SAMPLE_BYTES = 512 * 1024
PAIRING_SECONDS = 180
PAIRING_CODE = re.compile(r"[A-Za-z0-9_-]{43}")
ROOT = Path(__file__).resolve().parents[1]


def integer(value, low, high):
    if type(value) is not int or not low <= value <= high:
        raise ValueError("Invalid connection number.")
    return value


def address(value):
    if not isinstance(value, str) or len(value) > 64 or "%" in value:
        raise ValueError("Invalid connection address.")
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        raise ValueError("Invalid connection address.") from None


def short_text(value):
    if value is None:
        return None
    if not isinstance(value, str) or len(value) > 128 or not value.isprintable():
        raise ValueError("Invalid process information.")
    return value


def sample_data(data):
    if not isinstance(data, dict) or set(data) != {"connections", "truncated"}:
        raise ValueError("Expected a connection sample.")
    samples = data["connections"]
    if not isinstance(samples, list) or len(samples) > MAX_SOCKETS or type(data["truncated"]) is not bool:
        raise ValueError("Invalid sample size or truncation flag.")
    rows, processes = [], {}
    for sample in samples:
        if not isinstance(sample, dict):
            raise ValueError("Invalid connection row.")
        remote = sample.get("remote_ip")
        remote_port = sample.get("remote_port")
        if (remote is None) != (remote_port is None):
            raise ValueError("Incomplete remote endpoint.")
        pid = sample.get("pid")
        if pid is not None:
            pid = integer(pid, 0, 2**32 - 1)
        protocol, state, direction = (sample.get(key) for key in ("protocol", "state", "direction"))
        if (not all(isinstance(item, str) for item in (protocol, state, direction))
                or protocol not in {"TCP", "UDP"} or state not in STATES or direction not in DIRECTIONS):
            raise ValueError("Invalid connection protocol, state or direction.")
        started = sample.get("process_started")
        if started is not None and (type(started) not in {int, float} or not 0 <= started <= 2**32
                                    or not math.isfinite(started)):
            raise ValueError("Invalid process start time.")
        name = short_text(sample.get("process"))
        rows.append({"local_ip": address(sample.get("local_ip")), "local_port": integer(sample.get("local_port"), 0, 65535),
                     "remote_ip": address(remote) if remote is not None else None,
                     "remote_port": integer(remote_port, 0, 65535) if remote_port is not None else None,
                     "state": state, "protocol": protocol, "pid": pid, "process": name,
                     "process_started": started, "direction": direction})
        if pid is not None:
            process = processes.setdefault(pid, {"pid": pid, "name": name, "started": started,
                                                  "connections": 0, "status": None, "executable": None})
            process["connections"] += 1
    return rows, processes


class Uploads:
    def __init__(self):
        self.entries = {}
        self.lock = Lock()

    def store(self, account_id, data):
        rows, processes = sample_data(data)
        app = current_app
        with self.lock:
            if account_id not in self.entries:
                sessions, intel = app.extensions["tenant_stores"].get(account_id)
                self.entries[account_id] = Monitor(sessions, intel, app.logger), Lock()
            monitor, lock = self.entries[account_id]
        if not lock.acquire(blocking=False):
            abort(429, "A sample is already being processed.")
        try:
            now = utc_now()
            with monitor.sessions.begin() as db:
                run = db.scalar(select(Run).order_by(Run.id.desc()).limit(1))
                if run and run.heartbeat is not None and now - run.heartbeat < 60:
                    abort(429, "Send at most one sample every 60 seconds.")
                if run is None:
                    run = Run(started=now, status="starting")
                    db.add(run)
                    db.flush()
                run_id = run.id
                config = active_settings(db, DEFAULTS)
            config["auto_reputation"] = False
            dns_status = "collector sent socket observations only"
            monitor.store(run_id, config, rows, processes, (dns_status, []),
                          snapshot_limit=300, truncated=data["truncated"])
            return {"accepted": len(rows), "truncated": data["truncated"]}
        finally:
            lock.release()


@sensor_api.post("/token")
def rotate_token():
    if not current_app.config["HOSTED"]:
        abort(404)
    token = secrets.token_urlsafe(32)
    with current_app.extensions["sessions"].begin() as db:
        account = db.get(Account, g.account.id)
        account.agent_digest = digest(token)
    return jsonify(token=token)


@sensor_api.delete("/token")
def revoke_token():
    if not current_app.config["HOSTED"]:
        abort(404)
    with current_app.extensions["sessions"].begin() as db:
        db.get(Account, g.account.id).agent_digest = None
        db.execute(delete(PairingTicket).where(PairingTicket.account_id == g.account.id))
    return "", 204


@sensor_api.get("/windows")
def windows_collector():
    if not current_app.config["HOSTED"]:
        abort(404)
    bundle = BytesIO()
    with ZipFile(bundle, "w", ZIP_DEFLATED) as archive:
        for name in ("Install Collector.cmd", "install.py", "desktop.py", "transport.py", "requirements.txt", "Read me.txt"):
            archive.write(ROOT / "collector_client" / name, name)
        archive.write(ROOT / "app" / "socket_snapshot.py", "socket_snapshot.py")
        archive.writestr("service.json", json.dumps({"origin": "https://" + current_app.config["PUBLIC_HOST"]}))
    bundle.seek(0)
    return send_file(bundle, mimetype="application/zip", as_attachment=True,
                     download_name="Network-Guardian-Windows-Collector.zip")


@sensor_api.post("/pairing")
def start_pairing():
    app = current_app
    if not app.config["HOSTED"]:
        abort(404)
    if not app.extensions["limits"].allow([(("pairing", g.account.id), 8, 60)]):
        abort(429)
    code = secrets.token_urlsafe(32)
    values = {"account_id": g.account.id, "session_digest": digest(session["sid"]),
              "digest": digest(code), "expires": utc_now() + PAIRING_SECONDS}
    with app.extensions["sessions"].begin() as db:
        statement = insert(PairingTicket).values(**values)
        db.execute(statement.on_conflict_do_update(
            index_elements=[PairingTicket.account_id], set_=values))
    return jsonify(code=code, origin="https://" + app.config["PUBLIC_HOST"], expires_in=PAIRING_SECONDS)


def received_pairing():
    app = current_app
    if not app.config["HOSTED"]:
        abort(404)
    if not app.extensions["limits"].allow([
        (("pairing-ip", request.remote_addr), 12, 60), ("pairing-global", 120, 60),
    ]):
        abort(429)
    request.max_content_length = 1024
    data = request.get_json()
    code = data.get("code") if isinstance(data, dict) and set(data) == {"code"} else None
    if not isinstance(code, str) or not PAIRING_CODE.fullmatch(code):
        abort(400, "Invalid pairing request.")
    now = utc_now()
    return (PairingTicket.digest == digest(code), PairingTicket.expires > now,
            PairingTicket.session_digest.in_(select(WebSession.digest).where(WebSession.expires > now)))


@sensor_api.post("/pairing/inspect")
def inspect_pairing():
    criteria = received_pairing()
    with current_app.extensions["sessions"]() as db:
        email = db.scalar(select(Account.email).join(PairingTicket).where(*criteria))
        if email is None:
            abort(401, "This connection request has expired or was already used.")
        return jsonify(email=email)


@sensor_api.post("/pairing/redeem")
def redeem_pairing():
    criteria = received_pairing()
    token = secrets.token_urlsafe(32)
    with current_app.extensions["sessions"].begin() as db:
        account_id = db.scalar(delete(PairingTicket).where(*criteria).returning(PairingTicket.account_id))
        if account_id is None:
            abort(401, "This connection request has expired or was already used.")
        db.get(Account, account_id).agent_digest = digest(token)
    return jsonify(token=token)


@sensor_api.post("/sample")
def ingest():
    if not current_app.config["HOSTED"]:
        abort(404)
    app = current_app
    limits = app.extensions["limits"]
    if not limits.allow([(("collector-ip", request.remote_addr), 24, 60), ("collector-global", 120, 60)]):
        abort(429)
    kind, _, token = request.headers.get("Authorization", "").partition(" ")
    if kind != "Bearer" or len(token) != 43:
        abort(401)
    with app.extensions["sessions"]() as db:
        account_id = db.scalar(select(Account.id).where(Account.agent_digest == digest(token)))
    if not account_id:
        abort(401)
    if not limits.allow([(("collector-account", account_id), 3, 60)]):
        abort(429)
    request.max_content_length = MAX_SAMPLE_BYTES
    return jsonify(app.extensions["uploads"].store(account_id, request.get_json())), 201
