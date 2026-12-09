from datetime import datetime, timezone

from sqlalchemy import JSON, ForeignKey, Index, delete, event, select
from sqlalchemy.dialects.sqlite import insert
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker
from sqlalchemy import URL, create_engine


def utc_now():
    return int(datetime.now(timezone.utc).timestamp())


class Base(DeclarativeBase):
    pass


class Run(Base):
    __tablename__ = "monitoring_sessions"
    id: Mapped[int] = mapped_column(primary_key=True)
    started: Mapped[int]
    ended: Mapped[int | None]
    heartbeat: Mapped[int | None]
    status: Mapped[str]


class Snapshot(Base):
    __tablename__ = "snapshots"
    id: Mapped[int] = mapped_column(primary_key=True)
    run_id: Mapped[int] = mapped_column(ForeignKey("monitoring_sessions.id"))
    timestamp: Mapped[int] = mapped_column(index=True)
    counters: Mapped[dict] = mapped_column(JSON)
    features: Mapped[list] = mapped_column(JSON)
    anomaly: Mapped[dict] = mapped_column(JSON)


class Process(Base):
    __tablename__ = "processes"
    id: Mapped[int] = mapped_column(primary_key=True)
    snapshot_id: Mapped[int] = mapped_column(ForeignKey("snapshots.id", ondelete="CASCADE"), index=True)
    pid: Mapped[int] = mapped_column(index=True)
    details: Mapped[dict] = mapped_column(JSON)


class Connection(Base):
    __tablename__ = "connections"
    __table_args__ = (Index("ix_connections_pid_snapshot", "pid", "snapshot_id"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    snapshot_id: Mapped[int] = mapped_column(ForeignKey("snapshots.id", ondelete="CASCADE"), index=True)
    pid: Mapped[int | None]
    remote_ip: Mapped[str | None]
    details: Mapped[dict] = mapped_column(JSON)


class Alert(Base):
    __tablename__ = "alerts"
    id: Mapped[int] = mapped_column(primary_key=True)
    fingerprint: Mapped[str] = mapped_column(unique=True)
    timestamp: Mapped[int] = mapped_column(index=True)
    last_seen: Mapped[int]
    occurrences: Mapped[int] = mapped_column(default=1)
    severity: Mapped[str] = mapped_column(index=True)
    status: Mapped[str] = mapped_column(index=True, default="open")
    rule: Mapped[str]
    details: Mapped[dict] = mapped_column(JSON)


class AlertEvent(Base):
    __tablename__ = "alert_events"
    id: Mapped[int] = mapped_column(primary_key=True)
    alert_id: Mapped[int] = mapped_column(ForeignKey("alerts.id", ondelete="CASCADE"), index=True)
    timestamp: Mapped[int]
    actor: Mapped[str]
    status: Mapped[str]
    note: Mapped[str]


class Reputation(Base):
    __tablename__ = "reputation_cache"
    ip: Mapped[str] = mapped_column(primary_key=True)
    checked: Mapped[int] = mapped_column(index=True)
    details: Mapped[dict] = mapped_column(JSON)


class DNS(Base):
    __tablename__ = "dns_events"
    id: Mapped[int] = mapped_column(primary_key=True)
    timestamp: Mapped[int] = mapped_column(index=True)
    source: Mapped[str]
    subject: Mapped[str]
    reference: Mapped[str | None] = mapped_column(unique=True)
    details: Mapped[dict] = mapped_column(JSON)


class Setting(Base):
    __tablename__ = "settings"
    key: Mapped[str] = mapped_column(primary_key=True)
    value: Mapped[dict] = mapped_column(JSON)


class Account(Base):
    __tablename__ = "accounts"
    id: Mapped[str] = mapped_column(primary_key=True)
    email: Mapped[str] = mapped_column(unique=True)
    name: Mapped[str]
    password_hash: Mapped[str]
    agent_digest: Mapped[str | None] = mapped_column(unique=True)


class WebSession(Base):
    __tablename__ = "web_sessions"
    digest: Mapped[str] = mapped_column(primary_key=True)
    account_id: Mapped[str] = mapped_column(ForeignKey("accounts.id", ondelete="CASCADE"), index=True)
    expires: Mapped[int] = mapped_column(index=True)


class PairingTicket(Base):
    __tablename__ = "collector_pairing_tickets"
    account_id: Mapped[str] = mapped_column(ForeignKey("accounts.id", ondelete="CASCADE"), primary_key=True)
    session_digest: Mapped[str] = mapped_column(ForeignKey("web_sessions.digest", ondelete="CASCADE"), index=True)
    digest: Mapped[str] = mapped_column(unique=True)
    expires: Mapped[int]


def database(path):
    engine = create_engine(URL.create("sqlite", database=str(path)), connect_args={"timeout": 10}, hide_parameters=True)

    @event.listens_for(engine, "connect")
    def sqlite_options(connection, _record):
        connection.execute("PRAGMA foreign_keys=ON")

    with engine.connect() as connection:
        connection.exec_driver_sql("PRAGMA journal_mode=WAL")
        version = connection.exec_driver_sql("PRAGMA user_version").scalar_one()
        if version not in (0, 1, 2, 3):
            raise RuntimeError("Unsupported SQLite schema version")
        if version < 3:
            Base.metadata.create_all(connection)
            connection.exec_driver_sql("PRAGMA user_version=3")
            connection.commit()
    return sessionmaker(engine, expire_on_commit=False)


def save_setting(db, key, value):
    statement = insert(Setting).values(key=key, value=value)
    db.execute(statement.on_conflict_do_update(index_elements=[Setting.key], set_={"value": value}))


def active_settings(db, defaults):
    stored = db.scalar(select(Setting.value).where(Setting.key == "monitor"))
    return defaults | (stored or {})


def trim_history(db, model, limit):
    newest_deleted = db.scalar(select(model.id).order_by(model.id.desc()).offset(limit).limit(1))
    if newest_deleted is not None:
        db.execute(delete(model).where(model.id <= newest_deleted))
