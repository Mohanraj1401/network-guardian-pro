import os
from pathlib import Path
import sys

from dotenv import load_dotenv
from waitress import create_server

from app import create_app
from app.monitor import Monitor


def main():
    load_dotenv(Path(__file__).with_name(".env"))
    try:
        port = int(os.getenv("NG_PORT", "8081"))
        if not 1 <= port <= 65535:
            raise ValueError("NG_PORT must be between 1 and 65535.")
        app = create_app()
        if app.config["HOSTED"]:
            raise RuntimeError("Start hosted mode through the production WSGI entry point.")
        server = create_server(app, host="127.0.0.1", port=port, threads=6, expose_tracebacks=False)
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"Startup failed: {exc}", file=sys.stderr)
        return 1
    monitor = Monitor(app.extensions["sessions"], app.extensions["intelligence"], app.logger)
    monitor.thread.start()
    try:
        print(f"Network Guardian PRO listening on http://127.0.0.1:{port}", flush=True)
        server.run()
    finally:
        monitor.stop_event.set()
        monitor.thread.join(timeout=15)
        server.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
