import os
from pathlib import Path
import re
import secrets
import shlex
import socket
import subprocess
import sys
import tempfile
import time

import requests
import yaml

with socket.socket() as reserved:
    reserved.bind(("127.0.0.1", 0))
    port = reserved.getsockname()[1]

def token(page):
    return re.search(r'name="csrf" value="([^"]+)', page.text).group(1)

with tempfile.TemporaryDirectory() as tmp:
    cert, key = Path(tmp) / "cert.pem", Path(tmp) / "key.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-keyout", key, "-out", cert, "-days", "1", "-subj", "/CN=localhost",
                    "-addext", "subjectAltName=DNS:localhost"], check=True, capture_output=True)
    password = secrets.token_urlsafe(32)
    env = os.environ | {"NG_HOSTED": "1", "NG_DATABASE": tmp + "/guardian.sqlite3",
                        "NG_PUBLIC_HOST": "localhost", "NG_SECRET_KEY": secrets.token_urlsafe(48)}
    env.pop("NG_INVITE_CODE", None)
    blueprint = yaml.safe_load(Path("render.yaml").read_text(encoding="utf-8"))
    service = next(item for item in blueprint["services"] if item["name"] == "guardianpro")
    command = shlex.split(service["startCommand"].replace("$PORT", str(port)))
    if command[0] != "gunicorn":
        raise AssertionError("Render must launch Gunicorn.")
    command[0] = str(Path(sys.executable).with_name(command[0]))
    subprocess.run([*command, "--check-config"], env=env, check=True, timeout=20)
    bind = command.index("--bind") + 1
    if command[bind] != f"0.0.0.0:{port}":
        raise AssertionError("Render must listen on all interfaces using its assigned PORT.")
    command[bind] = f"127.0.0.1:{port}"
    server = subprocess.Popen([*command, "--graceful-timeout", "5",
                               "--certfile", cert, "--keyfile", key], env=env)
    try:
        origin = f"https://localhost:{port}"
        with requests.Session() as browser:
            browser.verify = str(cert)
            for _ in range(40):
                try:
                    health = browser.get(origin + service["healthCheckPath"], timeout=1)
                    if health.ok:
                        break
                except requests.ConnectionError:
                    time.sleep(.2)
            else:
                raise AssertionError("Gunicorn health check did not respond.")
            assert health.json() == {"status": "ok"}
            assert health.headers["Strict-Transport-Security"] == "max-age=31536000"
            assert browser.get(origin + "/api/overview", timeout=5).status_code == 401
            form = browser.get(origin + "/register", timeout=5)
            email = "smoke@example.test"
            registration = browser.post(origin + "/register", timeout=5, allow_redirects=False,
                                        data={"csrf": token(form), "email": email, "name": "Smoke Analyst",
                                              "password": password, "confirm_password": password})
            assert registration.status_code == 302
            form = browser.get(origin + "/login", timeout=5)
            sign_in = browser.post(origin + "/login", timeout=5, allow_redirects=False,
                                   data={"csrf": token(form), "email": email, "password": password})
            assert sign_in.status_code == 302
            page = browser.get(origin, timeout=5)
            assert page.ok and "Smoke Analyst" in page.text
            profile = browser.get(origin + "/api/profile", timeout=5)
            assert profile.ok and profile.json()["email"] == email
            csrf = re.search(r'name="csrf-token" content="([^"]+)', page.text).group(1)
            pairing = browser.post(origin + "/api/collector/pairing", timeout=5, json={},
                                   headers={"X-CSRF-Token": csrf}).json()
            redemption = requests.post(origin + "/api/collector/pairing/redeem", timeout=5,
                                       json={"code": pairing["code"]}, verify=str(cert))
            assert redemption.ok
            credential = redemption.json()["token"]
            agent_env = env | {"NG_COLLECTOR_TOKEN": credential, "REQUESTS_CA_BUNDLE": str(cert)}
            subprocess.run([sys.executable, "scripts/collector.py", origin, "--once"], env=agent_env,
                           timeout=35, check=True)
            overview = browser.get(origin + "/api/overview", timeout=5).json()
            assert overview["sampled"] and overview["status"] == "running"
            assert overview["counters"]["connections"] > 0
            print("Gunicorn HTTPS, registration, login, health and real collector ingestion passed.")
    finally:
        server.terminate()
        try:
            server.wait(timeout=15)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait(timeout=5)
            raise
