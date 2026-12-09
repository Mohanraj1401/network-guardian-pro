"""Send local socket observations to an authorized Network Guardian PRO deployment."""
import argparse
import os
from pathlib import Path
import sys
import time
from urllib.parse import urlsplit

import requests

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from collector_client.transport import send_sample


def public_origin(value):
    url = urlsplit(value)
    if (url.scheme != "https" or not url.hostname or url.username or url.password
            or url.path not in ("", "/") or url.query or url.fragment):
        raise argparse.ArgumentTypeError("Provide an HTTPS origin without credentials or a path.")
    return value.rstrip("/")


def send(client, origin, token):
    status, count = send_sample(client, origin, token)
    if status == 201:
        print(f"Sent {count} sockets.", flush=True)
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
        parser.error("Set NG_COLLECTOR_TOKEN to a collector credential.")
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
