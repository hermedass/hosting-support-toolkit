import secrets
from datetime import datetime, timezone

from fastapi import Depends, HTTPException, Request
from sqlalchemy import select, update

from .db import Account, Audit, BrowserSession, Operator, Server, Session, now
from .security import ROLES, digest, otp_step


def iso(seconds):
    if seconds is None:
        return None
    return datetime.fromtimestamp(seconds, timezone.utc).isoformat()


def connection():
    with Session() as db:
        yield db


def csrf_for(token):
    return digest("csrf:" + token)


def current(request: Request, db=Depends(connection)):
    raw = request.cookies.get("hst_session", "")
    session = db.get(BrowserSession, digest(raw)) if raw else None
    operator = db.get(Operator, session.operator_id) if session and session.expires > now() else None
    if not operator or operator.disabled:
        raise HTTPException(401, "Session expired")
    if request.method not in {"GET", "HEAD"}:
        supplied = request.headers.get("x-csrf-token", "")
        if not secrets.compare_digest(supplied.encode(), csrf_for(raw).encode()):
            raise HTTPException(403, "Invalid CSRF token")
    return operator


def role_at_least(user, minimum):
    if ROLES.index(user.role) < ROLES.index(minimum):
        raise HTTPException(403, "Insufficient permission")


def scoped(query, user, column):
    if user.role != "super_admin":
        query = query.where(column.in_(user.scopes))
    return query


def scoped_row(db, cls, record_id, user):
    column = Server.id if cls is Server else cls.server_id
    row = db.scalar(scoped(select(cls).where(cls.id == record_id), user, column))
    if row is None:
        raise HTTPException(404, "Record not found")
    return row


def agent(request: Request, db=Depends(connection)):
    kind, _, token = request.headers.get("authorization", "").partition(" ")
    if kind.lower() != "bearer" or not 16 <= len(token) <= 256:
        raise HTTPException(401, "Invalid agent credential")
    server = db.scalar(select(Server).where(Server.token == digest(token)).with_for_update())
    if not server:
        raise HTTPException(401, "Invalid agent credential")
    return server


def consume_factor(db, user, code):
    if not code:
        raise HTTPException(401, "Current authenticator code required")
    step = otp_step(user.factor, code)
    updated = db.execute(update(Operator).where(Operator.id == user.id,
                         Operator.last_step < step).values(last_step=step))
    if updated.rowcount != 1:
        raise HTTPException(401, "Invalid or previously used authenticator code")


def audit(db, actor, action, target, server_id=None):
    db.add(Audit(actor=actor, action=action, target=str(target), server_id=server_id, created=now()))

