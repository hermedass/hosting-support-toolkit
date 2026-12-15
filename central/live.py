"""Short-lived, account-scoped subscriptions for interactive RAM monitoring."""
from datetime import datetime
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import Field
from sqlalchemy import JSON, Column, ForeignKey, Integer, delete, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert

from .access import agent, connection, current, iso, scoped_row
from .contracts import Input
from .db import Account, Base, Session, now

router = APIRouter()
INTERVAL = 15
LEASE = 45
WINDOW = 900
PAGE = 200


class LiveWatch(Base):
    __tablename__ = "account_live_watches"
    account_id = Column(ForeignKey("accounts.id"), primary_key=True)
    expires = Column(Integer, nullable=False, index=True)
    points = Column(JSON, nullable=False)


def ensure_schema():
    with Session() as db:
        LiveWatch.__table__.create(db.get_bind(), checkfirst=True)


def prune(db, timestamp):
    db.execute(delete(LiveWatch).where(LiveWatch.expires < timestamp - WINDOW))


class Reading(Input):
    account_id: int = Field(gt=0)
    uid: int = Field(gt=0)
    cpu_percent: Optional[float] = Field(None,ge=0,allow_inf_nan=False)
    http_requests: Optional[int] = Field(None,strict=True,ge=0)
    http_5xx: Optional[int] = Field(None,strict=True,ge=0)
    memory_bytes: Optional[int] = Field(None, strict=True, ge=0, le=2**63-1)
    process_count: Optional[int] = Field(None, strict=True, ge=0)
    lve_memory_bytes: Optional[int] = Field(None, strict=True, ge=0, le=2**63-1)


class LiveBatch(Input):
    observed_at: datetime
    readings: list[Reading] = Field(max_length=PAGE)


def account_uid(account):
    uid = account.snapshot.get("uid")
    return uid if type(uid) is int and uid > 0 else None


@router.get("/accounts/{account_id}/live")
def live_window(account_id:int, user=Depends(current), db=Depends(connection)):
    account = scoped_row(db, Account, account_id, user)
    stamp = now()
    uid = account_uid(account)
    if account.active and uid:
        insert = pg_insert if db.get_bind().dialect.name == "postgresql" else sqlite_insert
        statement = insert(LiveWatch).values(account_id=account.id, expires=stamp+LEASE, points=[])
        db.execute(statement.on_conflict_do_update(index_elements=["account_id"], set_={"expires":stamp+LEASE}))
        db.commit()
    watch = db.get(LiveWatch, account.id)
    samples = [{"observed_at":iso(p["t"]), "metrics":p["metrics"]} for p in (watch.points if watch else [])
               if p["t"] >= stamp-WINDOW and p["uid"] == uid]
    return {"samples":samples, "interval_seconds":INTERVAL, "expires_after_seconds":LEASE,
            "active":account.active, "uid_available":uid is not None}


@router.get("/agent/live-targets")
def live_targets(after:int=Query(0, ge=0), server=Depends(agent), db=Depends(connection)):
    query = select(Account).join(LiveWatch, Account.id == LiveWatch.account_id).where(
        Account.server_id == server.id, Account.active.is_(True),
        LiveWatch.expires > now(), Account.id > after).order_by(Account.id).limit(PAGE)
    rows = list(db.scalars(query))
    return {"targets":[{"account_id":a.id, "username":a.username, "uid":account_uid(a)}
                       for a in rows if account_uid(a)], "after":rows[-1].id if len(rows)==PAGE else None}


@router.post("/agent/live-samples")
def live_samples(data:LiveBatch, server=Depends(agent), db=Depends(connection)):
    stamp = now()
    if data.observed_at.tzinfo is None:
        raise HTTPException(422, "Timezone required")
    observed = int(data.observed_at.timestamp())
    if not stamp-WINDOW <= observed <= stamp+30:
        raise HTTPException(422, "Outside live window")
    readings = {r.account_id:r for r in data.readings}
    query = select(Account, LiveWatch).join(LiveWatch, Account.id == LiveWatch.account_id).where(
        Account.server_id == server.id, Account.active.is_(True),
        LiveWatch.expires > stamp, Account.id.in_(readings)).order_by(Account.id).with_for_update()
    accepted = 0
    for account, watch in db.execute(query):
        reading = readings[account.id]
        if account_uid(account) != reading.uid:
            continue
        values = reading.model_dump(exclude={"account_id","uid"}, exclude_none=True)
        if not values:
            continue
        points = {p["t"]:p for p in watch.points if p["t"] >= stamp-WINDOW and p["uid"] == reading.uid}
        points[observed] = {"t":observed, "uid":reading.uid, "metrics":values}
        watch.points = sorted(points.values(), key=lambda p:p["t"])[-(WINDOW//INTERVAL + 1):]
        accepted += 1
    db.commit()
    return {"accepted":accepted}
