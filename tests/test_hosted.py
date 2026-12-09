from io import BytesIO

import pytest
from sqlalchemy import select, update

from app import create_app
from app.models import Account, Setting, WebSession, database, utc_now
from werkzeug.security import generate_password_hash


ORIGIN = "https://guardian.example.test"
INVITE = "only-a-test-registration-code"
PASSWORD = "test-password-long"
SOCKET = {
    "local_ip": "127.0.0.1", "local_port": 50321, "remote_ip": "192.0.2.20",
    "remote_port": 23, "state": "ESTABLISHED", "protocol": "TCP",
    "direction": "outbound inferred", "pid": 120, "process": "Example program",
}


@pytest.fixture
def hosted(tmp_path):
    return create_app({"TESTING": True, "HOSTED": True, "SECRET_KEY": "s" * 48,
                       "DATABASE": str(tmp_path / "app.sqlite3"), "INVITE_CODE": INVITE,
                       "PUBLIC_HOST": "guardian.example.test", "ABUSEIPDB_API_KEY": None})


def csrf(client, url):
    client.get(url, base_url=ORIGIN)
    with client.session_transaction(base_url=ORIGIN) as session:
        return session["csrf"]


def register(client, email, name="Test Analyst", invite=INVITE):
    token = csrf(client, "/register")
    return client.post("/register", base_url=ORIGIN, data={"csrf": token, "email": email, "name": name,
                       "password": PASSWORD, "confirm_password": PASSWORD, "invite": invite})


def login(client, email, password=PASSWORD):
    token = csrf(client, "/login")
    return client.post("/login", base_url=ORIGIN, data={"csrf": token, "email": email, "password": password})


def header(client):
    with client.session_transaction(base_url=ORIGIN) as session:
        return {"X-CSRF-Token": session["csrf"]}


def test_registration_password_hash_headers_and_session_revocation(hosted):
    client = hosted.test_client()
    email = "new@example.test"
    assert client.get("/healthz", base_url=ORIGIN).json == {"status": "ok"}
    assert client.get("/api/overview", base_url=ORIGIN).status_code == 401
    assert register(client, email, invite="wrong").status_code == 400
    assert register(client, email, name="<b>Analyst</b>").status_code == 302
    assert register(client, email).status_code == 302
    with hosted.extensions["sessions"]() as db:
        accounts = list(db.scalars(select(Account)))
        assert len(accounts) == 1
        assert accounts[0].password_hash.startswith("$argon2id$")
    assert login(client, email, "mistyped").status_code == 401
    assert login(client, "another@example.test").status_code == 401
    response = login(client, email)
    assert response.status_code == 302
    cookie = response.headers["Set-Cookie"]
    assert all(flag in cookie for flag in ("__Host-ng_session=", "HttpOnly", "Secure", "SameSite=Strict"))
    assert "max-age=31536000" in response.headers["Strict-Transport-Security"]
    assert "frame-ancestors 'none'" in response.headers["Content-Security-Policy"]
    assert response.headers["X-Frame-Options"] == "DENY"
    page = client.get("/", base_url=ORIGIN)
    assert b"&lt;b&gt;Analyst&lt;/b&gt;" in page.data
    assert b"<b>Analyst</b>" not in page.data
    copied = client.get_cookie("__Host-ng_session", domain="guardian.example.test").value
    assert client.post("/logout", base_url=ORIGIN, headers=header(client)).status_code == 302
    client.set_cookie("__Host-ng_session", copied, domain="guardian.example.test", secure=True)
    assert client.get("/api/profile", base_url=ORIGIN).status_code == 401


def test_tenant_isolation_and_collector_credentials(hosted):
    first, second, agent = [hosted.test_client() for _ in range(3)]
    for client, email in ((first, "first@example.test"), (second, "second@example.test")):
        assert register(client, email).status_code == 302
        assert login(client, email).status_code == 302
    token = first.post("/api/collector/token", base_url=ORIGIN, headers=header(first), json={}).json["token"]
    authorization = {"Authorization": "Bearer " + token}
    sample = {"connections": [SOCKET], "truncated": False}
    assert first.post("/api/collector/sample", base_url=ORIGIN, json=sample).status_code == 401
    assert agent.get("/api/overview", base_url=ORIGIN, headers=authorization).status_code == 401
    invalid = sample | {"connections": [SOCKET | {"local_port": True}]}
    assert agent.post("/api/collector/sample", base_url=ORIGIN, json=invalid, headers=authorization).status_code == 400
    assert agent.post("/api/collector/sample", base_url=ORIGIN, json=sample, headers=authorization).status_code == 201
    assert agent.post("/api/collector/sample", base_url=ORIGIN, json=sample, headers=authorization).status_code == 429
    assert first.get("/api/overview", base_url=ORIGIN).json["counters"]["connections"] == 1
    assert second.get("/api/overview", base_url=ORIGIN).json["sampled"] is None
    alert = first.get("/api/alerts", base_url=ORIGIN).json["items"][0]
    alert_url = f"/api/alerts/{alert['id']}"
    assert second.get(alert_url, base_url=ORIGIN).status_code == 404
    assert second.patch(alert_url, base_url=ORIGIN, headers=header(second), json={"status": "resolved"}).status_code == 404
    assert second.get("/api/reports/daily.json", base_url=ORIGIN).json["records"] == []
    assert first.patch("/api/settings", base_url=ORIGIN, headers=header(first), json={"frequency": 42}).status_code == 200
    assert second.get("/api/settings", base_url=ORIGIN).json["settings"]["frequency"] != 42
    assert first.delete("/api/collector/token", base_url=ORIGIN, headers=header(first)).status_code == 204
    assert agent.post("/api/collector/sample", base_url=ORIGIN, json=sample, headers=authorization).status_code == 401


def test_limits_errors_and_input_handling(hosted):
    client = hosted.test_client()
    assert register(client, "person@example.test").status_code == 302
    assert login(client, "person@example.test").status_code == 302
    assert client.get("/api/alerts?q=one&q=two", base_url=ORIGIN).status_code == 400
    assert client.patch("/api/settings", base_url=ORIGIN, headers=header(client),
                        data='{"interval":3,"interval":4}', content_type="application/json").status_code == 400
    assert client.get("/api/alerts?q=O%27Brien%25_", base_url=ORIGIN).json["items"] == []
    assert client.patch("/api/settings", base_url=ORIGIN, json={"interval": 3}).status_code == 403
    assert client.patch("/api/settings", base_url=ORIGIN, headers=header(client),
                        data={"file": (BytesIO(b"example"), "file.txt")}).status_code == 415
    assert client.patch("/api/settings", base_url=ORIGIN, headers=header(client),
                        json={"large": "x" * 66000}).status_code == 413
    assert client.get("/api/missing", base_url=ORIGIN).status_code == 404
    assert client.get("/instance/guardian.sqlite3", base_url=ORIGIN).status_code == 404
    assert client.get("/healthz", base_url="https://wrong.example.test").status_code == 400
    for _ in range(7):
        assert login(hosted.test_client(), "unknown@example.test", "wrong").status_code == 401
    assert login(hosted.test_client(), "unknown@example.test", "wrong").status_code == 429


def test_local_scrypt_account_migrates_and_rehashes(tmp_path):
    path = tmp_path / "local.sqlite3"
    old = database(path)
    with old.begin() as db:
        db.add(Setting(key="local_account", value={"email": "old@example.test",
                       "password_hash": generate_password_hash(PASSWORD)}))
    local = create_app({"TESTING": True, "SECRET_KEY": "s" * 48, "DATABASE": str(path)})
    client = local.test_client()
    client.get("/login")
    with client.session_transaction() as state:
        token = state["csrf"]
    assert client.post("/login", data={"email": "old@example.test", "password": PASSWORD,
                       "csrf": token}).status_code == 302
    with local.extensions["sessions"]() as db:
        assert db.scalar(select(Account.password_hash)).startswith("$argon2id$")
        assert db.get(Setting, "local_account") is None
        assert db.scalar(select(WebSession.expires)) > 0


def test_session_expires_on_server(hosted):
    client = hosted.test_client()
    assert register(client, "expires@example.test").status_code == 302
    assert login(client, "expires@example.test").status_code == 302
    with hosted.extensions["sessions"].begin() as db:
        db.execute(update(WebSession).values(expires=utc_now() - 1))
    assert client.get("/api/overview", base_url=ORIGIN).status_code == 401
