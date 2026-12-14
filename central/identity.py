import secrets
from collections import OrderedDict, deque
from threading import Lock
from time import monotonic

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from sqlalchemy import select, update, delete
from sqlalchemy.exc import IntegrityError

from .access import (audit, connection, consume_factor, csrf_for, current, role_at_least,
                     scoped_row)
from .contracts import OperatorAccess, Enroll, Login, NewOperator, NewServer
from .db import BrowserSession, Operator, Server, now
from .security import digest, encrypt_factor, hash_password, new_factor, verify_password

router = APIRouter()
attempts = OrderedDict()
limiter_lock = Lock()
dummy = hash_password(secrets.token_urlsafe(24))


def limit_logins(request):
    addr = request.client.host if request.client else "local"
    instant = monotonic()
    with limiter_lock:
        recent = attempts.setdefault(addr, deque())
        attempts.move_to_end(addr)
        while recent and recent[0] < instant - 60:
            recent.popleft()
        if len(recent) >= 12:
            raise HTTPException(429, "Login rate exceeded", headers={"Retry-After":"60"})
        recent.append(instant)
        if len(attempts) > 4096:
            attempts.popitem(last=False)


def profile(user, token):
    return {"id": user.id, "username": user.username, "role": user.role,
            "server_ids": user.scopes, "csrf": csrf_for(token)}


@router.post("/sessions")
def login(data: Login, request: Request, response: Response, db=Depends(connection)):
    limit_logins(request)
    user = db.scalar(select(Operator).where(Operator.username == data.username))
    valid = verify_password(data.password, user.password if user else dummy)
    try:
        if not valid or not user or user.disabled:
            raise HTTPException(401, "Invalid credentials")
        consume_factor(db, user, data.otp)
    except HTTPException:
        audit(db, "anonymous", "login_failed", data.username)
        db.commit()
        raise HTTPException(401, "Invalid credentials")
    raw = secrets.token_urlsafe(32)
    db.add(BrowserSession(token=digest(raw), operator_id=user.id, expires=now()+8*3600))
    audit(db, user.username, "login", "session")
    db.commit()
    response.set_cookie("hst_session", raw, max_age=8*3600, secure=True, httponly=True, samesite="strict")
    return profile(user, raw)


@router.get("/me")
def me(request: Request, user=Depends(current)):
    return profile(user, request.cookies["hst_session"])


@router.delete("/sessions")
def logout(request: Request, response: Response, user=Depends(current), db=Depends(connection)):
    db.delete(db.get(BrowserSession, digest(request.cookies["hst_session"])))
    audit(db, user.username, "logout", "session")
    db.commit()
    response.delete_cookie("hst_session", secure=True, httponly=True, samesite="strict")
    return {"status":"ok"}


@router.get("/operators")
def operators(user=Depends(current), db=Depends(connection)):
    role_at_least(user,"super_admin")
    return [{"id":x.id, "username":x.username, "role":x.role, "server_ids":x.scopes,"disabled":x.disabled}
            for x in db.scalars(select(Operator).order_by(Operator.id))]


@router.post("/operators", status_code=201)
def add_operator(data: NewOperator, user=Depends(current), db=Depends(connection)):
    role_at_least(user,"super_admin")
    scopes = sorted(set(data.server_ids))
    if len(list(db.scalars(select(Server.id).where(Server.id.in_(scopes))))) != len(scopes):
        raise HTTPException(422,"Unknown server")
    factor = new_factor()
    item = Operator(username=data.username, password=hash_password(data.password),
                    factor=encrypt_factor(factor), scopes=scopes, role=data.role)
    db.add(item)
    audit(db, user.username, "operator_created", data.username)
    try:
        db.commit()
    except IntegrityError:
        raise HTTPException(409,"Username already in use")
    return {"id":item.id, "totp_secret":factor}


def issue_enrollment(db, server, user):
    token = secrets.token_urlsafe(32)
    server.enrollment, server.enrollment_expiry = digest(token), now()+900
    db.add(server)
    try:
        db.flush()
    except IntegrityError:
        raise HTTPException(409,"Server name already in use")
    audit(db, user.username, "enrollment_issued", server.name, server.id)
    db.commit()
    return {"id":server.id,"name":server.name,"enrollment_token":token,"expires_in":900}


@router.post("/servers", status_code=201)
def add_server(data: NewServer, user=Depends(current), db=Depends(connection)):
    role_at_least(user,"super_admin")
    return issue_enrollment(db, Server(name=data.name.strip()), user)


@router.post("/servers/{server_id}/enrollment")
def reissue(server_id: int, user=Depends(current), db=Depends(connection)):
    role_at_least(user,"super_admin")
    return issue_enrollment(db, scoped_row(db, Server, server_id, user), user)


@router.delete("/servers/{server_id}/credential")
def revoke(server_id: int, user=Depends(current), db=Depends(connection)):
    role_at_least(user,"super_admin")
    server = scoped_row(db, Server, server_id, user)
    server.token = server.enrollment = None
    audit(db, user.username, "agent_revoked", server.name, server.id)
    db.commit()
    return {"status":"revoked"}


@router.post("/agent/enroll")
def enroll(data: Enroll, db=Depends(connection)):
    hashed = digest(data.token)
    server_id = db.scalar(select(Server.id).where(Server.enrollment == hashed))
    if server_id is None:
        raise HTTPException(401,"Invalid enrollment")
    token = secrets.token_urlsafe(48)
    change = db.execute(update(Server).where(Server.id==server_id, Server.enrollment==hashed,
                        Server.enrollment_expiry>=now()).values(enrollment=None, token=digest(token)))
    if change.rowcount != 1:
        raise HTTPException(401,"Expired enrollment")
    audit(db, "agent", "enrolled", server_id, server_id)
    db.commit()
    return {"server_id":server_id, "agent_token":token}


@router.put("/operators/{operator_id}/access")
def change_access(operator_id:int, data:OperatorAccess, user=Depends(current), db=Depends(connection)):
    role_at_least(user,"super_admin")
    if operator_id == user.id:
        raise HTTPException(409,"Cannot change your own access")
    operator = db.get(Operator,operator_id)
    if operator is None:
        raise HTTPException(404,"Unknown operator")
    scopes = sorted(set(data.server_ids))
    if len(list(db.scalars(select(Server.id).where(Server.id.in_(scopes))))) != len(scopes):
        raise HTTPException(422,"Unknown server")
    operator.role, operator.scopes, operator.disabled = data.role, scopes, data.disabled
    db.execute(delete(BrowserSession).where(BrowserSession.operator_id==operator_id))
    audit(db,user.username,"operator_access_changed",operator.username)
    db.commit()
    return {"status":"updated"}
