from collections import Counter
from hashlib import sha256
import ipaddress
import json
import socket
from threading import Event, Thread

import psutil
from sqlalchemy import delete, func, select, update
from sqlalchemy.dialects.sqlite import insert

from .detection import Signal, anomaly_model, detect, dns_signals, features
from .dns_windows import SOURCE as WINDOWS_DNS, collect_dns
from .models import (Alert, Connection, DNS, Process, Reputation, Run, Snapshot,
                     active_settings, trim_history, utc_now)
from .settings import DEFAULTS, LEVELS


def collect():
    sockets = psutil.net_connections(kind="inet")
    listeners = {(s.laddr.ip, s.laddr.port) for s in sockets if s.status == psutil.CONN_LISTEN}
    processes = {}
    rows = []
    for conn in sockets:
        if not conn.laddr:
            continue
        pid = conn.pid
        if pid is not None and pid not in processes:
            details = {"pid": pid, "name": None, "executable": None, "status": None,
                       "started": None, "connections": 0}
            try:
                process = psutil.Process(pid)
                details.update(process.as_dict(attrs=["name", "status"], ad_value=None))
                details["started"] = process.create_time()
                details["executable"] = process.exe()
            except (psutil.Error, OSError):
                pass
            processes[pid] = details
        if pid in processes:
            processes[pid]["connections"] += 1
        ip, port = conn.laddr
        remote_ip, remote_port = conn.raddr if conn.raddr else (None, None)
        protocol = "TCP" if conn.type == socket.SOCK_STREAM else "UDP"
        direction = "unknown"
        if protocol == "TCP" and remote_ip:
            # Match an observed wildcard listener.
            wildcard = "::" if ":" in ip else "0.0.0.0"  # nosec B104
            if (ip, port) in listeners or (wildcard, port) in listeners:
                direction = "inbound inferred"
            elif conn.status == "SYN_SENT" or port >= 49152 > remote_port:
                direction = "outbound inferred"
        process = processes.get(pid, {})
        rows.append({"local_ip": ip, "local_port": port, "remote_ip": remote_ip,
                     "remote_port": remote_port, "state": conn.status, "protocol": protocol,
                     "pid": pid, "process": process.get("name"), "process_started": process.get("started"),
                     "direction": direction})
    return rows, processes


def identity(row):
    return tuple(row.get(key) for key in ("protocol", "local_ip", "local_port", "remote_ip",
                                          "remote_port", "pid", "process_started"))


def emit(db, row, signal, settings, now):
    severity = signal.severity(settings)
    if LEVELS.index(severity) < LEVELS.index(settings["minimum_severity"]):
        return severity
    fingerprint = sha256(json.dumps([signal.rule, row.get("local_ip"), row.get("remote_ip"),
                                      row.get("remote_port") or row.get("local_port"),
                                      row.get("pid"), row.get("process_started"), row.get("domain")]).encode()).hexdigest()
    details = row | {"score": signal.score, "reason": signal.reason, "action": signal.action}
    statement = insert(Alert).values(fingerprint=fingerprint, timestamp=now, last_seen=now,
                                     occurrences=1, status="open", severity=severity,
                                     rule=signal.rule, details=details)
    db.execute(statement.on_conflict_do_update(index_elements=[Alert.fingerprint], set_={
        "last_seen": now, "occurrences": Alert.occurrences + 1, "severity": severity,
        "details": details,
    }))
    return severity


class Monitor:
    def __init__(self, sessions, intelligence, logger):
        self.sessions = sessions
        self.intelligence = intelligence
        self.logger = logger
        self.stop_event = Event()
        self.thread = Thread(target=self.run, name="network-monitor", daemon=True)
        self.attempts = {}
        self.first_seen = {}
        self.last_cleanup = 0
        self.last_poll_failed = False

    def poll(self, run_id, settings):
        rows, processes = collect()
        self.store(run_id, settings, rows, processes, collect_dns(settings["windows_dns"]))

    def store(self, run_id, settings, rows, processes, dns, snapshot_limit=None, truncated=False):
        now = utc_now()
        previous = self.first_seen
        seen = {identity(row): previous.get(identity(row), now) for row in rows}
        attempts = {key: stamp for key, stamp in self.attempts.items() if stamp >= now - 300}
        for row in rows:
            key = identity(row)
            row["first_seen"] = seen[key]
            row["timestamp"] = now
            if row["state"] == "SYN_SENT" and key not in attempts:
                attempts[key] = now
        attempt_counts = Counter((key[5], key[3], key[4]) for key in attempts)
        vector = features(rows, len(seen.keys() - previous.keys()))
        remote_ips = Counter(row["remote_ip"] for row in rows if row["remote_ip"])
        with self.sessions() as db:
            baseline = list(db.scalars(select(Snapshot.features).order_by(Snapshot.id.desc()).limit(160)))
            cached = {item.ip: item.details["score"] for item in db.scalars(
                select(Reputation).where(Reputation.checked >= now - 86400))}
        if settings["auto_reputation"]:
            for ip in remote_ips:
                if ip not in cached and ipaddress.ip_address(ip.split("%")[0]).is_global and "%" not in ip:
                    try:
                        result = self.intelligence.lookup(ip)
                        if "score" in result:
                            cached[ip] = result["score"]
                        break
                    except ValueError:
                        continue
        dns_status, dns_events = dns
        try:
            anomaly = anomaly_model(baseline, vector, settings["ml_enabled"])
        except (OSError, RuntimeError, ValueError, MemoryError) as exc:
            self.logger.warning("Anomaly model unavailable (%s)", type(exc).__name__)
            anomaly = {"status": "model unavailable"}
        with self.sessions.begin() as db:
            high_risk = {identity(row) for row, signal in detect(rows, settings, cached, attempt_counts)
                         if emit(db, row, signal, settings, now) in ("HIGH", "CRITICAL")}
            if anomaly["status"] == "anomaly":
                evidence = ", ".join(f"{d['feature']} {d['observed']} versus median {d['baseline_median']}"
                                     for d in anomaly["largest_deviations"])
                emit(db, {}, Signal("isolation_forest", 45, f"Socket snapshot departed from its baseline. {evidence}.",
                                    "Compare the activity with scheduled workloads and recent changes."),
                     settings, now)
            for event in reversed(dns_events):
                statement = insert(DNS).values(**event).on_conflict_do_nothing(index_elements=[DNS.reference])
                if db.execute(statement).rowcount and event["timestamp"] >= now - 60:
                    count = db.scalar(select(func.count()).select_from(DNS)
                                      .where(DNS.subject == event["subject"], DNS.source == WINDOWS_DNS,
                                             DNS.timestamp >= now - 60))
                    for signal in dns_signals(event["subject"], count, settings["domain_allowlist"]):
                        emit(db, {"domain": event["subject"], "source": WINDOWS_DNS}, signal, settings, now)
            counters = {"dns_status": dns_status, "connections": len(rows), "processes": len(processes), "high_risk": len(high_risk),
                        "protocols": dict(Counter(row["protocol"] for row in rows)),
                        "peers": remote_ips.most_common(10), "new_sockets": vector[1], "truncated": truncated}
            snapshot = Snapshot(run_id=run_id, timestamp=now, counters=counters, features=vector, anomaly=anomaly)
            db.add(snapshot)
            db.flush()
            db.add_all(Process(snapshot_id=snapshot.id, pid=pid, details=data) for pid, data in processes.items())
            for row in rows:
                row["high_risk"] = identity(row) in high_risk
                db.add(Connection(snapshot_id=snapshot.id, pid=row["pid"], remote_ip=row["remote_ip"], details=row))
                if row["remote_port"] == 53 and (identity(row) not in previous or self.last_poll_failed):
                    db.add(DNS(timestamp=now, source="inferred socket", subject=row["remote_ip"],
                               details={"protocol": row["protocol"], "pid": row["pid"]}))
            db.execute(update(Run).where(Run.id == run_id).values(heartbeat=now, status="running"))
            if snapshot_limit:
                trim_history(db, Snapshot, snapshot_limit)
                trim_history(db, Alert, 3000)
                trim_history(db, DNS, 5000)
            if now - self.last_cleanup >= 3600:
                cutoff = now - settings["retention_days"] * 86400
                db.execute(delete(Snapshot).where(Snapshot.timestamp < cutoff))
                db.execute(delete(DNS).where(DNS.timestamp < cutoff))
                db.execute(delete(Reputation).where(Reputation.checked < cutoff))
                db.execute(delete(Run).where(Run.started < cutoff, Run.ended < cutoff,
                                             Run.id.not_in(select(Snapshot.run_id))))
                self.last_cleanup = now
        self.first_seen, self.attempts = seen, attempts

    def run(self):
        now = utc_now()
        with self.sessions.begin() as db:
            db.execute(update(Run).where(Run.ended.is_(None)).values(ended=now, status="interrupted"))
            run = Run(started=now, heartbeat=now, status="starting")
            db.add(run)
            db.flush()
            run_id = run.id
        try:
            while not self.stop_event.is_set():
                interval = DEFAULTS["interval"]
                try:
                    with self.sessions() as db:
                        settings = active_settings(db, DEFAULTS)
                    interval = settings["interval"]
                    self.poll(run_id, settings)
                    self.last_poll_failed = False
                except Exception as exc:
                    self.last_poll_failed = True
                    self.logger.error("Monitoring poll failed (%s)", type(exc).__name__)
                    with self.sessions.begin() as db:
                        db.execute(update(Run).where(Run.id == run_id)
                                   .values(heartbeat=utc_now(), status="degraded"))
                self.stop_event.wait(interval)
        finally:
            with self.sessions.begin() as db:
                db.execute(update(Run).where(Run.id == run_id).values(ended=utc_now(), status="stopped"))
