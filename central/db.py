"""Persistent inventory, samples, identities and audit trail."""
import os
from contextlib import contextmanager
from time import time

from sqlalchemy import (JSON, Boolean, Column, Float, ForeignKey, Index, Integer,
                        String, UniqueConstraint, create_engine, event)
from sqlalchemy.orm import declarative_base, sessionmaker

Base = declarative_base()
url = os.environ.get("HST_DATABASE_URL", "sqlite:///./hst.db")
engine = create_engine(url, pool_pre_ping=True, hide_parameters=True, connect_args={"timeout": 30, "check_same_thread": False} if url.startswith("sqlite") else {})
if engine.dialect.name == "sqlite":
    @event.listens_for(engine, "connect")
    def sqlite_settings(conn, _):
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA journal_mode=WAL")
Session = sessionmaker(engine, expire_on_commit=False)


def now():
    return int(time())


@contextmanager
def transaction():
    with Session.begin() as db:
        yield db


class Operator(Base):
    __tablename__ = "operators"
    id = Column(Integer, primary_key=True)
    username = Column(String(80), unique=True, nullable=False)
    password = Column(String, nullable=False)
    factor = Column(String, nullable=False)
    last_step = Column(Integer, nullable=False, default=-1)
    role = Column(String(24), nullable=False)
    scopes = Column(JSON, nullable=False)
    disabled = Column(Boolean, default=False, nullable=False)


class BrowserSession(Base):
    __tablename__ = "browser_sessions"
    token = Column(String(64), primary_key=True)
    operator_id = Column(ForeignKey("operators.id"), nullable=False)
    expires = Column(Integer, nullable=False, index=True)


class Server(Base):
    __tablename__ = "servers"
    id = Column(Integer, primary_key=True)
    name = Column(String(120), unique=True, nullable=False)
    token = Column(String(64), unique=True)
    enrollment = Column(String(64), unique=True)
    enrollment_expiry = Column(Integer)
    last_seen = Column(Integer)
    observed = Column(Integer)
    snapshot = Column(JSON, nullable=False, default=dict)


class Account(Base):
    __tablename__ = "accounts"
    __table_args__ = (UniqueConstraint("server_id", "username"),)
    id = Column(Integer, primary_key=True)
    server_id = Column(ForeignKey("servers.id"), nullable=False, index=True)
    username = Column(String(128), nullable=False, index=True)
    search_text = Column(String, nullable=False, default="")
    active = Column(Boolean, nullable=False, default=True)
    observed = Column(Integer, nullable=False)
    snapshot = Column(JSON, nullable=False, default=dict)


class Sample(Base):
    __tablename__ = "samples"
    __table_args__ = (Index("ix_sample_scope_time", "server_id", "account_id", "observed"),)
    id = Column(Integer, primary_key=True)
    server_id = Column(ForeignKey("servers.id"), nullable=False)
    account_id = Column(ForeignKey("accounts.id"))
    observed = Column(Integer, nullable=False, index=True)
    metrics = Column(JSON, nullable=False)


class Receipt(Base):
    __tablename__ = "receipts"
    server_id = Column(ForeignKey("servers.id"), primary_key=True)
    batch_id = Column(String(128), primary_key=True)
    created = Column(Integer, nullable=False, index=True)


class LogEvent(Base):
    __tablename__ = "events"
    __table_args__ = (Index("ix_event_scope_time", "server_id", "account_id", "observed"),)
    id = Column(Integer, primary_key=True)
    server_id = Column(ForeignKey("servers.id"), nullable=False)
    account_id = Column(ForeignKey("accounts.id"))
    observed = Column(Integer, nullable=False, index=True)
    data = Column(JSON, nullable=False)


class Alert(Base):
    __tablename__ = "alerts"
    id = Column(Integer, primary_key=True)
    server_id = Column(ForeignKey("servers.id"), nullable=False, index=True)
    account_id = Column(ForeignKey("accounts.id"), index=True)
    kind = Column(String(80), nullable=False)
    status = Column(String(16), nullable=False, default="open", index=True)
    severity = Column(String(16), nullable=False)
    message = Column(String, nullable=False)
    opened = Column(Integer, nullable=False)
    last_seen = Column(Integer, nullable=False)


class Threshold(Base):
    __tablename__ = "thresholds"
    server_id = Column(ForeignKey("servers.id"), primary_key=True)
    metric = Column(String, primary_key=True)
    warning = Column(Float, nullable=False)
    critical = Column(Float, nullable=False)


class Operation(Base):
    __tablename__ = "operations"
    __table_args__ = (UniqueConstraint("operator_id","request_key"),)
    id = Column(Integer, primary_key=True)
    operator_id = Column(ForeignKey("operators.id"), nullable=False)
    server_id = Column(ForeignKey("servers.id"), nullable=False, index=True)
    account_id = Column(ForeignKey("accounts.id"), nullable=False)
    request_key = Column(String(128), nullable=False)
    params = Column(JSON, nullable=False, default=dict)
    account_uid = Column(Integer)
    kind = Column(String(64), nullable=False)
    status = Column(String(16), nullable=False, index=True)
    created = Column(Integer, nullable=False)
    updated = Column(Integer, nullable=False)
    result = Column(JSON, nullable=False, default=dict)


class Note(Base):
    __tablename__ = "notes"
    id = Column(Integer, primary_key=True)
    account_id = Column(ForeignKey("accounts.id"), index=True, nullable=False)
    author = Column(String(80), nullable=False)
    created = Column(Integer, nullable=False)
    text = Column(String(4000), nullable=False)


class Audit(Base):
    __tablename__ = "audit_events"
    id = Column(Integer, primary_key=True)
    actor = Column(String(128), nullable=False)
    action = Column(String(80), nullable=False)
    target = Column(String(160), nullable=False)
    server_id = Column(ForeignKey("servers.id"), index=True)
    created = Column(Integer, nullable=False, index=True)

