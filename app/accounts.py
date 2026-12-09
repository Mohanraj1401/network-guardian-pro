from collections import OrderedDict
from hashlib import sha256
from pathlib import Path
import secrets
from threading import Lock
from time import monotonic

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from argon2.low_level import Type
from sqlalchemy import select
from werkzeug.security import check_password_hash

from .intelligence import Intelligence
from .models import Account, Setting, database

PASSWORDS = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2, type=Type.ID)


def digest(token):
    return sha256(token.encode()).hexdigest()


def verify(hash_value, password):
    if hash_value.startswith("scrypt:"):
        return check_password_hash(hash_value, password)
    try:
        return PASSWORDS.verify(hash_value, password)
    except (InvalidHashError, VerificationError):
        return False


def migrate_local_account(sessions):
    with sessions.begin() as db:
        record = db.get(Setting, "local_account")
        if record:
            existing = db.scalar(select(Account).where(Account.email == record.value["email"]))
            if not existing:
                db.add(Account(id=secrets.token_hex(16), email=record.value["email"],
                               name="Local analyst", password_hash=record.value["password_hash"]))
            db.delete(record)


class Limits:
    """Bounded fixed windows for a single production worker."""

    def __init__(self):
        self.entries = {}
        self.lock = Lock()

    def allow(self, rules):
        now = monotonic()
        with self.lock:
            if len(self.entries) >= 4096:
                self.entries = {key: value for key, value in self.entries.items() if value[0] > now}
                if len(self.entries) >= 4096:
                    return False
            applied = []
            for key, maximum, window in rules:
                until, count = self.entries.get(key, (0, 0))
                if until <= now:
                    until, count = now + window, 0
                if count >= maximum:
                    return False
                applied.append((key, (until, count + 1)))
            self.entries.update(applied)
            return True


class TenantStores:
    def __init__(self, path, key):
        self.path = Path(path)
        self.path.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.key = key
        self.entries = OrderedDict()
        self.lock = Lock()

    def get(self, account_id):
        with self.lock:
            if account_id not in self.entries:
                sessions = database(self.path / (account_id + ".sqlite3"))
                self.entries[account_id] = (sessions, Intelligence(sessions, self.key))
                if len(self.entries) > 32:
                    _, (expired, _) = self.entries.popitem(last=False)
                    expired.kw["bind"].dispose()
            self.entries.move_to_end(account_id)
            return self.entries[account_id]
