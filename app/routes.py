from collections import Counter
import csv
from datetime import datetime, timezone
from io import StringIO
import socket

from flask import Blueprint, Response, abort, current_app, g, jsonify, render_template, request
from sqlalchemy import func, select

from .detection import dns_signals
from .dns_lookup import public_lookup
from .models import (Alert, AlertEvent, Connection, DNS, Process, Run, Snapshot,
                     active_settings, save_setting, trim_history, utc_now)
from .monitor import emit
from .settings import DEFAULTS, LEVELS, domain_name, validate_settings

api = Blueprint("api", __name__, url_prefix="/api")
STATUSES = ("open", "investigated", "resolved")


def sessions():
    return g.telemetry


def lookup_service():
    return g.intelligence


def payload():
    data = request.get_json()
    if not isinstance(data, dict):
        raise ValueError("A JSON object is required.")
    return data


def alert_data(alert):
    return {"id": alert.id, "timestamp": alert.timestamp, "last_seen": alert.last_seen,
            "occurrences": alert.occurrences, "severity": alert.severity, "status": alert.status,
            "rule": alert.rule, **alert.details}


def page_size(default=100):
    value = request.args.get("limit", str(default))
    if not value.isascii() or not value.isdecimal() or len(value) > 4 or not 1 <= int(value) <= 1000:
        raise ValueError("limit must be between 1 and 1000.")
    return int(value)


def monitor_state(db):
    run = db.scalar(select(Run).order_by(Run.id.desc()).limit(1))
    if run is None:
        return {"status": "not started", "heartbeat": None}
    status = run.status
    interval = 65 if current_app.config["HOSTED"] else active_settings(db, DEFAULTS)["interval"]
    if status in {"running", "starting", "degraded"} and (
        run.heartbeat is None or utc_now() - run.heartbeat > interval * 3 + 30
    ):
        status = "stale"
    return {"status": status, "heartbeat": run.heartbeat}


@api.get("/status")
def status():
    with sessions()() as db:
        return jsonify(monitor_state(db))


@api.get("/overview")
def overview():
    with sessions()() as db:
        snapshots = list(db.scalars(select(Snapshot).order_by(Snapshot.id.desc()).limit(60)))
        latest = snapshots[0] if snapshots else None
        counts = dict(db.execute(select(Alert.severity, func.count()).group_by(Alert.severity)).all())
        recent = list(db.scalars(select(Alert).order_by(Alert.last_seen.desc(), Alert.id.desc()).limit(8)))
        return jsonify(**monitor_state(db),
                       sampled=latest.timestamp if latest else None, counters=latest.counters if latest else {},
                       alerts=sum(counts.values()), critical=counts.get("CRITICAL", 0),
                       activity=[{"timestamp": item.timestamp, "connections": item.counters["connections"],
                                  "new_sockets": item.counters["new_sockets"]} for item in reversed(snapshots)],
                       recent=[alert_data(alert) for alert in recent])


@api.get("/connections")
@api.get("/processes")
def sockets():
    table = Connection if request.path.endswith("/connections") else Process
    query = select(table)
    in_history = request.args.get("history") == "1"
    pid = request.args.get("pid")
    q = request.args.get("q", "").strip()
    if len(q) > 128:
        raise ValueError("Search is limited to 128 characters.")
    if pid is not None:
        if not pid.isascii() or not pid.isdecimal() or len(pid) > 10:
            raise ValueError("Invalid PID.")
        query = query.where(table.pid == int(pid))
    if not in_history:
        query = query.where(table.snapshot_id == select(func.max(Snapshot.id)).scalar_subquery())
    if q:
        from sqlalchemy import String, cast
        query = query.where(cast(table.details, String).icontains(q, autoescape=True))
    with sessions()() as db:
        rows = db.execute(query.join(Snapshot, table.snapshot_id == Snapshot.id)
                          .with_only_columns(table.details, Snapshot.timestamp)
                          .order_by(table.id.desc()).limit(page_size()))
        return jsonify(items=[item | {"timestamp": stamp} for item, stamp in rows])


@api.get("/alerts")
def list_alerts():
    query = select(Alert)
    for key, values in (("severity", LEVELS), ("status", STATUSES)):
        value = request.args.get(key)
        if value:
            if value not in values:
                raise ValueError(f"Invalid {key}.")
            query = query.where(getattr(Alert, key) == value)
    search = request.args.get("q", "").strip()
    if len(search) > 128:
        raise ValueError("Search is limited to 128 characters.")
    if search:
        from sqlalchemy import String, cast
        query = query.where(cast(Alert.details, String).icontains(search, autoescape=True)
                            | Alert.rule.icontains(search, autoescape=True))
    with sessions()() as db:
        alerts = db.scalars(query.order_by(Alert.last_seen.desc(), Alert.id.desc()).limit(page_size()))
        return jsonify(items=[alert_data(alert) for alert in alerts])


@api.route("/alerts/<int:alert_id>", methods=["GET", "PATCH"])
def alert_detail(alert_id):
    with sessions().begin() as db:
        alert = db.get(Alert, alert_id)
        if alert is None:
            abort(404)
        if request.method == "PATCH":
            data = payload()
            status, note = data.get("status", alert.status), data.get("note", "")
            if (data.keys() - {"status", "note"} or status not in STATUSES
                    or not isinstance(note, str) or len(note) > 2000):
                raise ValueError("Provide a valid status and a note up to 2000 characters.")
            if status == alert.status and not note.strip():
                raise ValueError("Change the status or add a note.")
            alert.status = status
            db.add(AlertEvent(alert_id=alert.id, timestamp=utc_now(),
                              actor=g.account.name, status=status, note=note.strip()))
            if current_app.config["HOSTED"]:
                db.flush()
                trim_history(db, AlertEvent, 10000)
        events = db.scalars(select(AlertEvent).where(AlertEvent.alert_id == alert.id)
                            .order_by(AlertEvent.id.desc()).limit(500))
        return jsonify(alert_data(alert) | {"history": [
            {"timestamp": event.timestamp, "actor": event.actor, "status": event.status, "note": event.note}
            for event in events
        ]})


@api.post("/reputation")
def reputation():
    return jsonify(lookup_service().lookup(payload().get("ip")))


@api.get("/dns")
def dns():
    with sessions()() as db:
        items = db.scalars(select(DNS).order_by(DNS.id.desc()).limit(page_size()))
        latest = db.scalar(select(Snapshot).order_by(Snapshot.id.desc()).limit(1))
        return jsonify(windows_status=latest.counters.get("dns_status") if latest else None,
                       items=[{"timestamp": row.timestamp, "source": row.source,
                               "subject": row.subject, **row.details} for row in items])


@api.post("/dns/resolve")
def resolve():
    name = domain_name(payload().get("domain"))
    if current_app.config["HOSTED"]:
        addresses = public_lookup(name)
        return record_dns(name, "public DNS lookup", {
            "addresses": addresses, "result": "resolved" if addresses else "no public address found",
        })
    try:
        addresses = sorted({record[4][0] for record in socket.getaddrinfo(name + ".", None)})
        result = {"addresses": addresses, "result": "resolved"}
    except OSError:
        result = {"addresses": [], "result": "resolution unavailable"}
    return record_dns(name, "manual resolution", result)


@api.post("/dns/observe")
def observe():
    name = domain_name(payload().get("domain"))
    return record_dns(name, "submitted resolver telemetry", {})


def record_dns(name, source, details):
    now = utc_now()
    with sessions().begin() as db:
        settings = active_settings(db, DEFAULTS)
        db.add(DNS(timestamp=now, source=source, subject=name, details=details))
        count = db.scalar(select(func.count()).select_from(DNS)
                          .where(DNS.subject == name, DNS.source == source, DNS.timestamp >= now - 60))
        for signal in dns_signals(name, count, settings["domain_allowlist"]):
            emit(db, {"domain": name, "source": source}, signal, settings, now)
        if current_app.config["HOSTED"]:
            trim_history(db, DNS, 5000)
            trim_history(db, Alert, 3000)
    return jsonify({"timestamp": now, "subject": name, "source": source, **details})


@api.get("/anomaly")
def anomaly():
    with sessions()() as db:
        items = db.scalars(select(Snapshot).order_by(Snapshot.id.desc()).limit(page_size(30)))
        return jsonify(items=[{"timestamp": item.timestamp, **item.anomaly} for item in items])


@api.route("/settings", methods=["GET", "PATCH"])
def settings():
    with sessions().begin() as db:
        data = active_settings(db, DEFAULTS)
        if request.method == "PATCH":
            changes = payload()
            if current_app.config["HOSTED"] and changes.keys() & {"interval", "windows_dns", "auto_reputation"}:
                raise ValueError("Those settings are available in local monitoring mode.")
            data = validate_settings(changes, data)
            save_setting(db, "monitor", data)
        return jsonify(settings=data, reputation_configured=bool(lookup_service().key))


def csv_value(value):
    if isinstance(value, str) and (value.lstrip().startswith(("=", "+", "-", "@"))
                                  or value.startswith(("\t", "\r", "\n"))):
        return "'" + value
    return value


@api.get("/reports/<period>.<extension>")
def report(period, extension):
    days = {"daily": 1, "weekly": 7}.get(period)
    kind = request.args.get("kind", "alerts")
    if not days or extension not in {"json", "csv", "html"} or kind not in {"alerts", "connections"}:
        abort(404)
    end = utc_now()
    cutoff = end - days * 86400
    with sessions()() as db:
        count = dict(db.execute(select(Alert.severity, func.count())
                                .where(Alert.last_seen.between(cutoff, end)).group_by(Alert.severity)).all())
        if kind == "alerts":
            alerts = db.scalars(select(Alert).where(Alert.last_seen.between(cutoff, end))
                                .order_by(Alert.last_seen.desc(), Alert.id.desc()).limit(10001))
            records = [alert_data(alert) for alert in alerts]
        else:
            records = list(db.scalars(select(Connection.details).join(Snapshot)
                                      .where(Snapshot.timestamp.between(cutoff, end))
                                      .order_by(Connection.id.desc()).limit(10001)))
    fields = (["timestamp", "last_seen", "severity", "status", "rule", "occurrences", "score",
               "local_ip", "remote_ip", "remote_port", "local_port", "pid", "process",
               "domain", "reason", "action"] if kind == "alerts" else
              ["timestamp", "first_seen", "protocol", "local_ip", "local_port", "remote_ip",
               "remote_port", "direction", "state", "pid", "process", "high_risk"])
    truncated = len(records) > 10000
    records = records[:10000]
    metadata = {"period": period, "kind": kind, "start": cutoff, "end": end,
                "truncated": truncated, "alert_summary": dict(Counter(count))}
    if extension == "json":
        response = jsonify(metadata | {"records": records})
    elif extension == "csv":
        output = StringIO()
        writer = csv.writer(output)
        writer.writerow(["report_start_utc", "report_end_utc", "truncated", *fields])
        for row in records:
            writer.writerow([cutoff, end, truncated, *(csv_value(row.get(field)) for field in fields)])
        response = Response(output.getvalue(), mimetype="text/csv")
    else:
        response = Response(render_template("report.html", metadata=metadata, fields=fields,
                                            records=records,
                                            generated=datetime.fromtimestamp(end, timezone.utc).isoformat()),
                            mimetype="text/html")
    response.headers["Content-Disposition"] = f'attachment; filename="guardian-{period}-{kind}.{extension}"'
    response.headers["X-Report-Truncated"] = str(truncated).lower()
    return response
