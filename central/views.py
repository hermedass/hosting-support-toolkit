from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, or_, select

from .access import audit, connection, current, iso, role_at_least, scoped, scoped_row
from .contracts import NoteText, ThresholdValues
from .analysis import correlate, diagnose_event, event_view
from .db import Account, Alert, Audit, LogEvent, Note, Sample, Server, Threshold, now
from .ingest import DEFAULT_RULES, rules_for

router = APIRouter()


def server_view(row):
    return {**row.snapshot,"id":row.id,"name":row.name,"last_seen":iso(row.last_seen),
            "online":bool(row.token and row.last_seen and row.last_seen >= now()-180),
            "observed_at":iso(row.observed)}


def account_view(row, server, full=False):
    details = row.snapshot if full else {k:row.snapshot.get(k) for k in
               ("domain","domains","panel","status","package","ip","uid")}
    return {**details,"id":row.id,"server_id":row.server_id,"server_name":server.name,
            "username":row.snapshot.get("username",row.username),"observed_at":iso(row.observed),"active":row.active,
            "stale":not row.active or row.observed < now()-180}


def alert_view(row):
    return {"id":row.id,"server_id":row.server_id,"account_id":row.account_id,"kind":row.kind,
            "severity":row.severity,"message":row.message,"status":row.status,
            "opened_at":iso(row.opened),"last_seen":iso(row.last_seen)}


@router.get("/servers")
def servers(user=Depends(current),db=Depends(connection)):
    query = scoped(select(Server).order_by(Server.name),user,Server.id)
    return [server_view(s) for s in db.scalars(query)]


@router.get("/overview")
def overview(server_id:int=None,user=Depends(current),db=Depends(connection)):
    if server_id is not None:
        scoped_row(db,Server,server_id,user)
    def count(model, column, *conditions):
        query = select(func.count()).select_from(model).where(*conditions)
        if server_id is not None:
            query = query.where(column==server_id)
        return db.scalar(scoped(query,user,column))
    return {"servers":count(Server,Server.id),
            "online":count(Server,Server.id,Server.token.is_not(None),Server.last_seen>=now()-180),
            "accounts":count(Account,Account.server_id, Account.active.is_(True)),
            "alerts":count(Alert,Alert.server_id, Alert.status!="resolved"),
            "critical":count(Alert,Alert.server_id,Alert.status!="resolved",Alert.severity=="critical")}


@router.get("/accounts")
def accounts(q: str=Query("",max_length=256),server_id:int=None,limit:int=Query(100,ge=1,le=500),
             offset:int=Query(0,ge=0),user=Depends(current),db=Depends(connection)):
    query = scoped(select(Account,Server).join(Server).where(Account.active.is_(True)),user,Account.server_id)
    if server_id is not None:
        query = query.where(Account.server_id==server_id)
    if q.strip():
        query = query.where(Account.search_text.contains(q.strip().lower(),autoescape=True))
    return [account_view(a,s) for a,s in db.execute(query.order_by(Account.username,Account.id).limit(limit).offset(offset))]


def events(db, account_id, limit=100, *, text="", hours=None, severity=None, offset=0, errors_only=False):
    query = select(LogEvent).where(LogEvent.account_id == account_id)
    if hours is not None:
        query = query.where(LogEvent.observed >= now() - hours * 3600)
    if severity:
        query = query.where(LogEvent.data["severity"].as_string() == severity)
    if errors_only:
        kind = LogEvent.data["kind"].as_string()
        query = query.where(or_(LogEvent.data["severity"].as_string().in_(("warning","critical","error")),
                                kind.startswith("http_4", autoescape=True),
                                kind.startswith("http_5", autoescape=True)))
    if text.strip():
        term = text.strip().translate(str.maketrans("۰۱۲۳۴۵۶۷۸۹٠١٢٣٤٥٦٧٨٩", "01234567890123456789"))
        fields = ("kind", "code", "message", "domain", "source", "severity","method","rule_id","transaction_id","log_file")
        query = query.where(or_(*(LogEvent.data[key].as_string().icontains(term, autoescape=True)
                                  for key in fields)))
    query = query.order_by(LogEvent.observed.desc(), LogEvent.id.desc()).offset(offset).limit(limit)
    return [event_view(row) for row in db.scalars(query)]


def details(account_id,user,db):
    a = scoped_row(db,Account,account_id,user)
    return {**account_view(a,db.get(Server,a.server_id),True),"events":events(db,a.id)}


@router.get("/accounts/{account_id}")
def account(account_id:int,user=Depends(current),db=Depends(connection)):
    return details(account_id,user,db)


def samples(db, sid, aid, hours):
    query = select(Sample).where(Sample.server_id==sid,Sample.account_id==aid,Sample.observed>=now()-hours*3600)
    # Downsample larger windows across their full duration using the newest real sample in each bucket.
    width = max(1,hours*3600//720)
    bins = {}
    for row in db.scalars(query.order_by(Sample.observed,Sample.id).execution_options(yield_per=500)):
        bins[row.observed//width] = {"observed_at":iso(row.observed),"metrics":row.metrics}
    return list(bins.values())


@router.get("/accounts/{account_id}/history")
def history(account_id:int,hours:int=Query(24,ge=1,le=168),user=Depends(current),db=Depends(connection)):
    a = scoped_row(db,Account,account_id,user)
    return samples(db,a.server_id,a.id,hours)


@router.get("/servers/{server_id}/history")
def server_history(server_id:int,hours:int=Query(24,ge=1,le=168),user=Depends(current),db=Depends(connection)):
    scoped_row(db,Server,server_id,user)
    return samples(db,server_id,None,hours)


@router.get("/accounts/{account_id}/logs")
def account_logs(account_id:int, limit:int=Query(100,ge=1,le=500), offset:int=Query(0,ge=0),
                 q:str=Query("",max_length=256), hours:int | None=Query(None,ge=1,le=720),
                 severity:Literal["critical","warning","info"] | None=None, errors_only:bool=False,
                 user=Depends(current),db=Depends(connection)):
    scoped_row(db,Account,account_id,user)
    return events(db, account_id, limit, text=q, hours=hours, severity=severity, offset=offset,
                  errors_only=errors_only)


@router.get("/accounts/{account_id}/logs/{event_id}/diagnosis")
def account_event_diagnosis(account_id:int, event_id:int, user=Depends(current),db=Depends(connection)):
    account = scoped_row(db, Account, account_id, user)
    event = db.scalar(select(LogEvent).where(LogEvent.id == event_id, LogEvent.account_id == account.id,
                                             LogEvent.server_id == account.server_id))
    if event is None:
        raise HTTPException(404, "Event not found for this account")
    return diagnose_event(db, event)


@router.get("/alerts")
def alerts(status:str=None,server_id:int=None,limit:int=Query(100,ge=1,le=500),offset:int=Query(0,ge=0),
           user=Depends(current),db=Depends(connection)):
    query = scoped(select(Alert),user,Alert.server_id)
    if server_id is not None:
        query = query.where(Alert.server_id==server_id)
    query = query.where(Alert.status==status) if status else query.where(Alert.status!="resolved")
    return [alert_view(a) for a in db.scalars(query.order_by(Alert.last_seen.desc(),Alert.id.desc()).limit(limit).offset(offset))]


@router.post("/alerts/{alert_id}/ack")
def ack(alert_id:int,user=Depends(current),db=Depends(connection)):
    role_at_least(user,"senior")
    row = scoped_row(db,Alert,alert_id,user)
    if row.status=="resolved":
        raise HTTPException(409,"Alert already resolved")
    row.status = "acknowledged"
    audit(db,user.username,"alert_acknowledged",row.id,row.server_id)
    db.commit()
    return alert_view(row)


@router.get("/servers/{server_id}/thresholds")
def thresholds(server_id:int,user=Depends(current),db=Depends(connection)):
    scoped_row(db,Server,server_id,user)
    return {key:{"warning":v[0],"critical":v[1]} for key,v in rules_for(db,server_id).items()}


@router.put("/servers/{server_id}/thresholds/{metric}")
def configure(server_id:int,metric:str,data:ThresholdValues,user=Depends(current),db=Depends(connection)):
    role_at_least(user,"server_admin")
    scoped_row(db,Server,server_id,user)
    if metric not in DEFAULT_RULES or data.critical<=data.warning:
        raise HTTPException(422,"Invalid metric or threshold order")
    db.merge(Threshold(server_id=server_id,metric=metric,**data.model_dump()))
    audit(db,user.username,"threshold_changed",metric,server_id)
    db.commit()
    return data


@router.get("/accounts/{account_id}/notes")
def notes(account_id:int,user=Depends(current),db=Depends(connection)):
    scoped_row(db,Account,account_id,user)
    query = select(Note).where(Note.account_id==account_id).order_by(Note.id.desc()).limit(200)
    return [{"id":x.id,"text":x.text,"author":x.author,"created_at":iso(x.created)} for x in db.scalars(query)]


@router.post("/accounts/{account_id}/notes",status_code=201)
def add_note(account_id:int,data:NoteText,user=Depends(current),db=Depends(connection)):
    a = scoped_row(db,Account,account_id,user)
    row = Note(account_id=a.id,text=data.text,author=user.username,created=now())
    db.add(row)
    audit(db,user.username,"note_added",a.id,a.server_id)
    db.commit()
    return {"id":row.id}


@router.get("/audit")
def audit_log(server_id:int=None,limit:int=Query(100,ge=1,le=500),offset:int=Query(0,ge=0),user=Depends(current),db=Depends(connection)):
    role_at_least(user,"server_admin")
    query = scoped(select(Audit),user,Audit.server_id)
    if server_id is not None:
        query = query.where(Audit.server_id==server_id)
    query = query.order_by(Audit.id.desc()).limit(limit).offset(offset)
    return [{"id":x.id,"actor":x.actor,"action":x.action,"target":x.target,"server_id":x.server_id,
             "created_at":iso(x.created)} for x in db.scalars(query)]


@router.get("/control-center")
def control_center(server_id:int=None, hours:int=Query(24,ge=1,le=168), user=Depends(current), db=Depends(connection)):
    """Statistics across only the servers visible to this operator."""
    if server_id is not None:
        scoped_row(db, Server, server_id, user)

    def within(query, column):
        query = scoped(query, user, column)
        return query.where(column == server_id) if server_id is not None else query

    rankings = {}
    for key in ("cpu_percent", "memory_bytes", "read_bytes_per_second", "process_count"):
        metric = Account.snapshot["metrics"][key].as_float()
        query = select(Account.id, Account.username, metric.label("value")).where(
            Account.active.is_(True), Account.observed >= now()-180, metric.is_not(None))
        rankings[key] = [dict(r) for r in db.execute(within(query, Account.server_id)
                          .order_by(metric.desc(), Account.id).limit(5)).mappings()]
    since = now()-hours*3600
    count = Sample.metrics["http_requests"].as_integer()
    classes = ["http_2xx","http_3xx","http_4xx","http_5xx"]
    bucket = Sample.observed // max(60, hours*3600//48)
    query = select(bucket.label("bucket"), func.sum(count).label("requests"),
                   *(func.sum(Sample.metrics[k].as_integer()).label(k) for k in classes)).where(
                   Sample.account_id.is_not(None), Sample.observed>=since, count.is_not(None))
    traffic = [dict(r) for r in db.execute(within(query,Sample.server_id).group_by("bucket").order_by("bucket")).mappings()]
    total = func.sum(count)
    query = select(Account.id, Account.username, Account.snapshot["domain"].as_string().label("domain"),
                   total.label("value")).join(Sample, Sample.account_id==Account.id).where(
                   Sample.observed>=since, count.is_not(None), Account.active.is_(True))
    top = db.execute(within(query, Account.server_id).group_by(Account.id,Account.username).order_by(total.desc()).limit(5)).mappings()
    return {"rankings":rankings,"traffic":traffic,"top_domains":[dict(r) for r in top],
            "bucket_seconds":max(60,hours*3600//48),"time":iso(now())}


@router.get("/events")
def recent_events(server_id:int=None,limit:int=Query(50,ge=1,le=200),offset:int=Query(0,ge=0),
                  user=Depends(current),db=Depends(connection)):
    query = scoped(select(LogEvent),user,LogEvent.server_id)
    if server_id is not None:
        query = query.where(LogEvent.server_id==server_id)
    return [{**e.data,"id":e.id,"server_id":e.server_id,"account_id":e.account_id,"observed_at":iso(e.observed)}
            for e in db.scalars(query.order_by(LogEvent.observed.desc(),LogEvent.id.desc()).offset(offset).limit(limit))]
