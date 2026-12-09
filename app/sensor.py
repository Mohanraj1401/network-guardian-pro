import ipaddress
import math
import secrets
from threading import Lock

from flask import Blueprint, abort, current_app, g, jsonify, request
from sqlalchemy import select

from .accounts import digest
from .models import Account, Run, active_settings, utc_now
from .monitor import Monitor
from .settings import DEFAULTS

sensor_api = Blueprint("sensor", __name__, url_prefix="/api/collector")
MAX_SOCKETS = 1000
MAX_SAMPLE_BYTES = 512 * 1024
STATES = {"ESTABLISHED", "SYN_SENT", "SYN_RECV", "FIN_WAIT1", "FIN_WAIT2", "TIME_WAIT",
          "CLOSE", "CLOSE_WAIT", "LAST_ACK", "LISTEN", "CLOSING", "NONE", "DELETE_TCB",
          "IDLE", "BOUND"}
DIRECTIONS = {"unknown", "inbound inferred", "outbound inferred"}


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
    return "", 204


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
