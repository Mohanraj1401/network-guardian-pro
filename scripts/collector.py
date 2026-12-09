"""Send local socket observations to an authorized Network Guardian PRO deployment."""
import argparse
import os
from pathlib import Path
import sys
import time
from urllib.parse import urlsplit

import requests

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.monitor import collect
from app.sensor import DIRECTIONS, MAX_SOCKETS, STATES


def public_origin(value):
    url = urlsplit(value)
    if (url.scheme != "https" or not url.hostname or url.username or url.password
            or url.path not in ("", "/") or url.query or url.fragment):
        raise argparse.ArgumentTypeError("Provide an HTTPS origin without credentials or a path.")
    return value.rstrip("/")


def send(client, origin, token):
    sockets, _ = collect()
    for row in sockets:
        if row["state"] not in STATES:
            row["state"] = "NONE"
        if row["direction"] not in DIRECTIONS:
            row["direction"] = "unknown"
        for key in ("local_ip", "remote_ip"):
            if row[key]:
                row[key] = row[key].split("%")[0]
        if row["process"]:
            row["process"] = "".join(letter for letter in row["process"] if letter.isprintable())[:128] or None
    response = client.post(origin + "/api/collector/sample",
                           headers={"Authorization": "Bearer " + token},
                           json={"connections": sockets[:MAX_SOCKETS], "truncated": len(sockets) > MAX_SOCKETS},
                           timeout=(5, 30), allow_redirects=False)
    status = response.status_code
    if status == 201:
        print(f"Sent {min(len(sockets), MAX_SOCKETS)} sockets.", flush=True)
    elif status in {401, 403}:
        raise SystemExit("The collector token was rejected. Check it in your profile.")
    else:
        print(f"Sample was not accepted (HTTP {status}).", file=sys.stderr, flush=True)
    return status


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("origin", type=public_origin)
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()
    token = os.getenv("NG_COLLECTOR_TOKEN")
    if not token or len(token) != 43:
        parser.error("Set NG_COLLECTOR_TOKEN to the token generated on your profile page.")
    with requests.Session() as client:
        while True:
            try:
                status = send(client, args.origin, token)
            except (requests.RequestException, OSError) as exc:
                print(f"Could not send a sample ({type(exc).__name__}).", file=sys.stderr, flush=True)
                status = 0
            if args.once:
                return 0 if status == 201 else 1
            time.sleep(65)


if __name__ == "__main__":
    raise SystemExit(main())
