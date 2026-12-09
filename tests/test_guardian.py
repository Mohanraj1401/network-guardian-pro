from collections import namedtuple
import re
import socket
from types import SimpleNamespace
from unittest.mock import Mock

import psutil
import pytest
from sqlalchemy import inspect, select

from app import create_app
from app.detection import Signal, anomaly_model, detect, dns_signals
from app.dns_windows import SOURCE, parse_events
from app.intelligence import Intelligence
from app.models import Alert, DNS, Run, Snapshot, utc_now
from app.monitor import Monitor, collect, emit
from app.settings import DEFAULTS, validate_settings


@pytest.fixture
def app(tmp_path):
    return create_app({"TESTING": True, "SECRET_KEY": "a" * 48, "ABUSEIPDB_API_KEY": None,
                       "DATABASE": str(tmp_path / "test.sqlite3")})


def csrf_token(client, path):
    return re.search(rb'name="csrf" value="([^"]+)', client.get(path).data)[1].decode()


@pytest.fixture
def analyst(app):
    client = app.test_client()
    email, password = "analyst@example.test", "test-password"
    assert client.post("/register", data={"name": "Test Analyst", "email": email, "password": password,
                       "confirm_password": password, "csrf": csrf_token(client, "/register")}).status_code == 302
    assert client.post("/login", data={"email": email, "password": password,
                       "csrf": csrf_token(client, "/login")}).status_code == 302
    with client.session_transaction() as session:
        return client, {"X-CSRF-Token": session["csrf"]}


def test_startup_and_schema(app):
    sessions = app.extensions["sessions"]
    assert set(inspect(sessions.kw["bind"]).get_table_names()) == {
        "alerts", "alert_events", "connections", "dns_events", "monitoring_sessions",
        "processes", "reputation_cache", "settings", "snapshots", "accounts", "web_sessions",
        "collector_pairing_tickets",
    }
    with sessions() as db:
        assert db.scalar(select(Alert)) is None


def test_auth_and_csrf(app, analyst):
    anonymous = app.test_client()
    assert anonymous.get("/").location.endswith("/login")
    assert anonymous.get("/api/overview").status_code == 401
    assert anonymous.post("/login", data={"email": "analyst@example.test"}).status_code == 403
    client, headers = analyst
    assert client.get("/").status_code == 200
    assert client.patch("/api/settings", json={"interval": 3}).status_code == 403
    assert client.patch("/api/settings", headers=headers, json={"interval": 3}).json["settings"]["interval"] == 3
    assert client.patch("/api/settings", headers=headers, json={"interval": False}).status_code == 400
    assert client.post("/logout", headers=headers).status_code == 302
    assert client.get("/api/overview").status_code == 401


def test_register_then_sign_in(app):
    client = app.test_client()
    assert client.get("/").location.endswith("/register")
    assert client.get("/login").location.endswith("/register")
    assert client.get("/api/overview").status_code == 401
    fields = {"name": "First Analyst", "email": " First@Example.Test ", "password": "test-password",
              "confirm_password": "wrong"}
    assert client.post("/register", data=fields).status_code == 403
    fields["csrf"] = csrf_token(client, "/register")
    assert client.post("/register", data=fields).status_code == 400
    fields["confirm_password"] = fields["password"]
    assert client.post("/register", data=fields).location.endswith("/login?registered=1")
    assert client.get("/api/overview").status_code == 401
    assert client.get("/register").location.endswith("/login")
    csrf = csrf_token(client, "/login")
    for email, password in (("wrong@example.test", "test-password"), ("first@example.test", "wrong")):
        assert client.post("/login", data={"email": email, "password": password, "csrf": csrf}).status_code == 401
    assert client.get("/").location.endswith("/login")
    assert client.post("/login", data={"email": "FIRST@example.test", "password": "test-password",
                       "csrf": csrf}).location == "/"
    assert client.get("/api/overview").status_code == 200


def fake_sockets(monkeypatch):
    address = namedtuple("address", "ip port")
    fixtures = [
        SimpleNamespace(laddr=address("127.0.0.1", 50312), raddr=address("203.0.113.12", 23),
                        status="SYN_SENT", type=socket.SOCK_STREAM, pid=42),
        SimpleNamespace(laddr=address("::", 4444), raddr=(), status="LISTEN",
                        type=socket.SOCK_STREAM, pid=42),
        SimpleNamespace(laddr=address("::1", 53), raddr=(), status="NONE",
                        type=socket.SOCK_DGRAM, pid=None),
    ]
    monkeypatch.setattr(psutil, "net_connections", lambda kind: fixtures)
    process = Mock()
    process.as_dict.return_value = {"name": "test-process", "status": "sleeping"}
    process.create_time.return_value = 100
    process.exe.side_effect = psutil.AccessDenied(42)
    monkeypatch.setattr(psutil, "Process", lambda pid: process)


def test_socket_collector_handles_missing_addresses_and_permission(monkeypatch):
    fake_sockets(monkeypatch)
    rows, processes = collect()
    assert rows[0]["direction"] == "outbound inferred"
    assert rows[1]["remote_ip"] is None
    assert rows[2]["protocol"] == "UDP"
    assert rows[2]["pid"] is None
    assert processes[42]["executable"] is None
    assert processes[42]["connections"] == 2


def test_detection_scores_and_allowlist(monkeypatch):
    fake_sockets(monkeypatch)
    rows, _ = collect()
    config = validate_settings({"ip_blocklist": ["203.0.113.0/24"]}, DEFAULTS)
    evidence = {signal.rule: signal.severity(config) for _, signal in
                detect(rows, config, {"203.0.113.12": 92}, {(42, "203.0.113.12", 23): 3})}
    assert evidence == {"blocklist_match": "CRITICAL", "ip_reputation": "HIGH",
                        "watched_remote_port": "MEDIUM", "unusual_outbound_port": "LOW",
                        "repeated_syn_observations": "MEDIUM", "unexpected_listener": "LOW"}
    config = validate_settings({"ip_allowlist": ["203.0.113.12"]}, config)
    assert [signal.rule for _, signal in detect(rows, config, {}, {})] == ["unexpected_listener"]
    for invalid in [{"thresholds": [40, 40, 60]}, {"ip_allowlist": ["banana"]},
                    {"suspicious_ports": [65536]}, {"domain_allowlist": ["spaces here"]}]:
        with pytest.raises(ValueError):
            validate_settings(invalid, DEFAULTS)


def test_reputation_cache_and_rate_limit(app, monkeypatch):
    service = Intelligence(app.extensions["sessions"], "mock-key")
    get = Mock()
    get.return_value.status_code = 200
    get.return_value.json.return_value = {"data": {
        "abuseConfidenceScore": 81, "totalReports": 4, "lastReportedAt": None,
    }}
    monkeypatch.setattr("app.intelligence.requests.get", get)
    assert service.lookup("8.8.8.8")["score"] == 81
    assert service.lookup("8.8.8.8")["status"] == "cached"
    assert get.call_count == 1
    assert get.call_args.kwargs["allow_redirects"] is False
    get.return_value.status_code = 429
    get.return_value.headers = {"Retry-After": "180"}
    assert service.lookup("1.1.1.1")["status"] == "backoff"
    assert service.lookup("1.0.0.1")["status"] == "backoff"
    assert get.call_count == 2
    with pytest.raises(ValueError):
        service.lookup("127.0.0.1")


def test_poll_dashboard_alert_lifecycle_and_reports(app, analyst, monkeypatch):
    client, headers = analyst
    fake_sockets(monkeypatch)
    database = app.extensions["sessions"]
    assert client.get("/api/overview").json["status"] == "not started"
    with database.begin() as db:
        run = Run(started=0, heartbeat=0, status="starting")
        db.add(run)
        db.flush()
        run_id = run.id
    monitor = Monitor(database, app.extensions["intelligence"], app.logger)
    monitor.poll(run_id, DEFAULTS)
    monitor.poll(run_id, DEFAULTS)
    data = client.get("/api/overview").json
    assert data["status"] == "running"
    assert client.get("/api/status").json["heartbeat"] == data["heartbeat"]
    assert data["counters"]["connections"] == 3
    assert data["counters"]["processes"] == 1
    assert data["activity"][-1]["new_sockets"] == 0
    assert len(client.get("/api/connections?pid=42&history=1").json["items"]) == 4
    assert len(client.get("/api/processes?q=test-process").json["items"]) == 1
    alert = client.get("/api/alerts?severity=MEDIUM&q=watched").json["items"][0]
    assert alert["occurrences"] == 2
    path = f"/api/alerts/{alert['id']}"
    for status in ("investigated", "resolved"):
        response = client.patch(path, headers=headers, json={"status": status, "note": "Reviewed evidence"})
        assert response.json["status"] == status
    assert len(client.get(path).json["history"]) == 2
    for kind in ("alerts", "connections"):
        for extension in ("json", "csv", "html"):
            response = client.get(f"/api/reports/weekly.{extension}?kind={kind}")
            assert response.status_code == 200
            assert b"test-process" in response.data
            assert "attachment" in response.headers["Content-Disposition"]
    assert client.get("/api/connections?pid=not-a-pid").status_code == 400
    assert client.get("/api/connections?limit=0").status_code == 400
    with database() as db:
        assert db.scalar(select(Snapshot)) is not None


def test_dns_sources_and_anomaly_model(analyst, monkeypatch):
    client, headers = analyst
    monkeypatch.setattr(socket, "getaddrinfo", lambda *args: [(0, 0, 0, "", ("192.0.2.1", 0))])
    response = client.post("/api/dns/resolve", headers=headers, json={"domain": "Example.COM."})
    assert response.json["source"] == "manual resolution"
    assert response.json["subject"] == "example.com"
    for _ in range(5):
        client.post("/api/dns/observe", headers=headers, json={"domain": "example.com"})
    assert client.get("/api/alerts?q=dns_repetition").json["items"][0]["source"] == "submitted resolver telemetry"
    assert not list(dns_signals("x.example.com", 6, ["example.com"]))
    assert anomaly_model([], [], True)["status"] == "collecting baseline"
    history = [[10 + i % 7, 1, 2, 0.2, 3, 443] for i in range(60)]
    data = anomaly_model(history, [999, 70, 230, 0.8, 102, 8000], True)
    assert "decision_score" in data
    assert len(data["largest_deviations"]) == 3


def test_exports_escape_untrusted_alert_details(app, analyst):
    client, _ = analyst
    with app.extensions["sessions"].begin() as db:
        emit(db, {"process": "=10+10"}, Signal("demo", 60, "<script>alert(1)</script>", "Review"),
             DEFAULTS, utc_now())
    assert b"'=10+10" in client.get("/api/reports/daily.csv").data
    html = client.get("/api/reports/daily.html").data
    assert b"&lt;script&gt;" in html
    assert b"<script>" not in html


def test_windows_dns_parser_and_deduplication(app, analyst, monkeypatch):
    client, _ = analyst
    events = parse_events("""<Events>
      <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
        <System><TimeCreated SystemTime="2026-12-09T11:00:00.0000000Z"/>
          <EventRecordID>123</EventRecordID></System>
        <EventData><Data Name="QueryName">Example.TEST.</Data><Data Name="QueryType">1</Data>
          <Data Name="QueryStatus">0</Data><Data Name="QueryResults">192.0.2.1</Data></EventData>
      </Event>
    </Events>""")
    assert len(events) == 1
    assert events[0]["subject"] == "example.test"
    events[0]["timestamp"] = utc_now()
    monkeypatch.setattr("app.monitor.collect_dns", lambda _: ("available", events))
    monkeypatch.setattr("app.monitor.collect", lambda: ([], {}))
    database = app.extensions["sessions"]
    with database.begin() as db:
        run = Run(started=utc_now(), status="starting")
        db.add(run)
        db.flush()
        run_id = run.id
    monitor = Monitor(database, app.extensions["intelligence"], app.logger)
    monitor.poll(run_id, DEFAULTS)
    monitor.poll(run_id, DEFAULTS)
    with database() as db:
        assert len(list(db.scalars(select(DNS)))) == 1
    response = client.get("/api/dns").json
    assert response["windows_status"] == "available"
    assert response["items"][0]["source"] == SOURCE
