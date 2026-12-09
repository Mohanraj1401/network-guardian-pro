"""Copy the account database and each tenant database with SQLite's online backup API."""
import argparse
from contextlib import closing
from pathlib import Path
import re
import sqlite3


def copy_database(source, target):
    with closing(sqlite3.connect(source.as_uri() + "?mode=ro", uri=True)) as live:
        with closing(sqlite3.connect(target)) as copied:
            live.backup(copied)
            if copied.execute("PRAGMA quick_check").fetchone() != ("ok",):
                raise RuntimeError("Backup integrity check failed.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("database", type=Path)
    parser.add_argument("destination", type=Path, help="New directory for backup files")
    args = parser.parse_args()
    source, destination = args.database.resolve(), args.destination.resolve()
    if not source.is_file():
        parser.error("Database file was not found.")
    destination.mkdir(mode=0o700, parents=True, exist_ok=False)
    copy_database(source, destination / source.name)
    tenants = source.parent / "accounts"
    if tenants.is_dir():
        destination_accounts = destination / "accounts"
        destination_accounts.mkdir(mode=0o700)
        for account in sorted(tenants.iterdir()):
            if account.is_file() and re.fullmatch(r"[0-9a-f]{32}\.sqlite3", account.name):
                copy_database(account, destination_accounts / account.name)
    print("SQLite backup completed and integrity checks passed.")


if __name__ == "__main__":
    main()
