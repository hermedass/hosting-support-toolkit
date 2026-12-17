import re

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from .access import (agent, audit, connection, consume_factor, current, iso,
                     role_at_least, scoped, scoped_row)
from .contracts import NewOperation, OperationResult
from .db import Account, LogEvent, Operation, Server, now

router = APIRouter()


def view(row):
    return {"id":row.id,"kind":row.kind,"server_id":row.server_id,"account_id":row.account_id,
            "created_at":iso(row.created),"updated_at":iso(row.updated),"status":row.status,
            "params":row.params,"result":row.result}


def repeated(row,data):
    if (row.account_id,row.kind,row.params)!=(data.account_id,data.kind,data.params):
        raise HTTPException(409,"Key already used for a different operation")
    return view(row)


@router.post("/operations",status_code=202)
def submit(data:NewOperation,user=Depends(current),db=Depends(connection)):
    role_at_least(user,"senior" if data.kind=="diagnostics" else "server_admin")
    account = scoped_row(db,Account,data.account_id,user)
    if not data.confirmation:
        raise HTTPException(422,"Explicit confirmation required")
    if data.kind=="restore_preview":
        name = data.params.get("backup_id","")
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}",name):
            raise HTTPException(422,"Invalid backup identifier")
    elif data.params:
        raise HTTPException(422,"Unexpected parameters")
    prior = select(Operation).where(Operation.operator_id==user.id,Operation.request_key==data.idempotency_key)
    row = db.scalar(prior)
    if row:
        return repeated(row,data)
    if not account.active or account.observed<now()-180:
        raise HTTPException(409,"Fresh account observation required")
    if data.kind!="diagnostics":
        consume_factor(db,user,data.otp)
        if not account.snapshot.get("uid"):
            raise HTTPException(409,"Verified account UID required")
    row = Operation(operator_id=user.id,account_id=account.id,server_id=account.server_id,
                    account_uid=account.snapshot.get("uid"),request_key=data.idempotency_key,
                    params=data.params,kind=data.kind,created=now(),updated=now(),status="pending")
    db.add(row)
    try:
        db.flush()
        audit(db,user.username,"operation_requested",row.id,row.server_id)
        db.commit()
    except IntegrityError:
        db.rollback()
        prior_row = db.scalar(prior)
        if prior_row:
            return repeated(prior_row,data)
        raise
    return view(row)


@router.post("/accounts/{account_id}/backup-catalog", status_code=202)
def refresh_catalog(account_id:int,user=Depends(current),db=Depends(connection)):
    import uuid
    account = scoped_row(db,Account,account_id,user)
    db.refresh(account, with_for_update=True)
    if not account.active or not account.snapshot.get("uid") or account.observed < now()-180:
        raise HTTPException(409,"دادهٔ تازه از حساب در دسترس نیست.")
    recent = db.scalar(select(Operation).where(Operation.account_id==account.id,
        Operation.kind=="backup_catalog",Operation.status.in_(["pending","running"]),
        Operation.created>=now()-60).order_by(Operation.id.desc()).limit(1))
    if recent:
        return view(recent)
    row = Operation(operator_id=user.id,account_id=account.id,server_id=account.server_id,
                    account_uid=account.snapshot["uid"],request_key=str(uuid.uuid4()),
                    params={},kind="backup_catalog",created=now(),updated=now(),status="pending")
    db.add(row)
    db.flush()
    audit(db,user.username,"backup_catalog_requested",row.id,row.server_id)
    db.commit()
    return view(row)


@router.get("/operations")
def operations(server_id:int=None,limit:int=Query(100,ge=1,le=500),offset:int=Query(0,ge=0),user=Depends(current),db=Depends(connection)):
    query = scoped(select(Operation),user,Operation.server_id)
    if server_id is not None:
        query = query.where(Operation.server_id==server_id)
    query = query.order_by(Operation.id.desc()).limit(limit).offset(offset)
    return [view(row) for row in db.scalars(query)]


@router.post("/accounts/{account_id}/inspect",status_code=202)
def inspect_now(account_id:int,event_id:int=None,user=Depends(current),db=Depends(connection)):
    import uuid
    account = scoped_row(db,Account,account_id,user)
    db.refresh(account,with_for_update=True)
    uid = account.snapshot.get("uid")
    if not account.active or not uid:
        raise HTTPException(409,"شناسهٔ فعال این حساب در دسترس نیست.")
    params = {}
    if event_id is not None:
        event = db.get(LogEvent,event_id)
        if not event or (event.account_id,event.server_id)!=(account.id,account.server_id):
            raise HTTPException(404,"رویداد این حساب پیدا نشد.")
        params = dict(event_id=event.id,domain=event.data.get("domain"),kind=event.data.get("kind"),stamp=event.observed)
        params.update({k:event.data[k] for k in ("transaction_id","method","request_path","response_bytes","code") if event.data.get(k)})
    pending = select(Operation).where(Operation.account_id==account.id,Operation.kind=="account_inspect",
        Operation.status.in_(("pending","running")),Operation.created>=now()-45)
    for row in db.scalars(pending):
        if row.params==params and row.account_uid==uid:
            return view(row)
    job = Operation(operator_id=user.id,account_id=account.id,server_id=account.server_id,account_uid=uid,
        request_key=str(uuid.uuid4()),params=params,kind="account_inspect",status="pending",created=now(),updated=now())
    db.add(job)
    db.flush()
    audit(db,user.username,"account_inspection_requested",job.id,account.server_id)
    db.commit()
    return view(job)


@router.get("/operations/{op_id}")
def operation(op_id:int,user=Depends(current),db=Depends(connection)):
    return view(scoped_row(db,Operation,op_id,user))


@router.get("/agent/operations")
def claim(catalog:bool=False,server=Depends(agent),db=Depends(connection)):
    return claim_kind("backup_catalog" if catalog else None,server,db)


@router.get("/agent/inspections")
def claim_inspection(server=Depends(agent),db=Depends(connection)):
    return claim_kind("account_inspect",server,db)


def claim_kind(kind,server,db):
    jobs = []
    query = select(Operation,Account).join(Account).where(Operation.server_id==server.id,
            Operation.kind==kind if kind else Operation.kind.not_in(("backup_catalog","account_inspect")),
            Operation.status=="pending").order_by(Operation.id).limit(1 if kind else 4).with_for_update()
    for row, account in db.execute(query):
        if (not account.active or row.created<now()-(45 if kind=="account_inspect" else 900) or
                (kind!="account_inspect" and account.observed<now()-180) or account.snapshot.get("uid")!=row.account_uid):
            row.status,row.result = "failed",{"reason":"Account identity changed or request expired"}
        else:
            row.status = "running"
            jobs.append({"id":row.id,"kind":row.kind,"username":account.username,
                         "uid":row.account_uid,"params":row.params})
        row.updated=now()
        audit(db,"agent",f"operation_{row.status}",row.id,server.id)
    db.commit()
    return jobs


@router.post("/agent/operations/{op_id}")
def finish(op_id:int,data:OperationResult,server=Depends(agent),db=Depends(connection)):
    row = db.scalar(select(Operation).where(Operation.id==op_id,Operation.server_id==server.id).with_for_update())
    if not row:
        raise HTTPException(404,"Unknown operation")
    if row.status==data.status and row.result==data.result:
        return {"status":row.status}
    if row.status!="running":
        raise HTTPException(409,"Operation is not running")
    row.result,row.status,row.updated = data.result,data.status,now()
    audit(db,"agent","operation_"+row.status,row.id,server.id)
    db.commit()
    return {"status":row.status}

