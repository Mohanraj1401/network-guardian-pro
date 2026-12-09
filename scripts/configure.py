from os import O_CREAT, O_EXCL, O_WRONLY, fdopen, open as open_file
from pathlib import Path
import secrets

def main():
    path = Path(__file__).resolve().parents[1] / ".env"
    if path.exists():
        raise SystemExit(".env already exists. Edit it directly to change settings.")
    with fdopen(open_file(path, O_WRONLY | O_CREAT | O_EXCL, 0o600), "w", encoding="utf-8") as file:
        file.write(f"NG_SECRET_KEY={secrets.token_urlsafe(48)}\nNG_PORT=8081\n")
    print("Created .env. Start the server and register your local account.")


if __name__ == "__main__":
    main()
