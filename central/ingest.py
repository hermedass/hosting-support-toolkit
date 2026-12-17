from datetime import datetime
import math

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select, update

from .access import agent, connection, iso
from .contracts import Batch
from .db import Account, Alert, LogEvent, Receipt, Sample, Threshold, now


router = APIRouter()
DEFAULT_RULES = {"cpu_percent": (85, 95), "disk_percent": (85, 95), "memory_percent": (85, 95)}


def rules_for(db, server_id):
    values = DEFAULT_RULES.copy()
    for rule in db.scalars(select(Threshold).where(Threshold.server_id==server_id)):
        values[rule.metric] = (rule.warning, rule.critical)
    return values


def align_alerts(db, existing, rules, metrics, sid, aid, stamp):
    for metric, (warning, critical) in rules.items():
        value = metrics.get(metric)
        if isinstance(value, dict):
            value = value.get("value")
        if type(value) not in (int,float) or not math.isfinite(value):
            continue
        row = existing.get((aid,metric))
        if value < warning:
            if row:
                row.status = "resolved"
                row.last_seen = stamp
            continue
        level = "critical" if value >= critical else "warning"
        if not row:
            row = Alert(server_id=sid, account_id=aid, kind=metric, opened=stamp, status="open")
            db.add(row)
        elif row.severity != level:
            row.status = "open"
        row.last_seen, row.severity = stamp, level
        row.message = f"{metric} = {value:.1f}% (limit {critical if level=='critical' else warning:g}%)"


def save_event(db, sid, aid, event, observed):
    stamp = observed
    try:
        when = datetime.fromisoformat(str(event.get("observed_at","")).replace("Z","+00:00"))
        if when.tzinfo:
            stamp = min(observed, int(when.timestamp()))
    except (ValueError, OverflowError, OSError):
        pass
    fields = {k:str(event[k])[:2048] for k in ("kind","source","severity","message","code","domain","first_seen",
              "log_file","method","request_path","response_bytes","transaction_id","rule_id","warning_rules","phase") if event.get(k) is not None}
    if type(event.get("count")) is int:
        fields["count"] = max(1,min(100000000,event["count"]))
    db.add(LogEvent(server_id=sid, account_id=aid, observed=stamp, data=fields))


def retire(record, open_alerts, observed):
    # Release the unique panel login while preserving the original identity on reports.
    record.snapshot = {**record.snapshot,"username":record.username}
    record.username = f"~retired-{record.id}"
    record.active = False
    for (aid,_), alert in open_alerts.items():
        if aid == record.id:
            alert.status, alert.last_seen = "resolved", observed


@router.post("/agent/batches")
def receive(data: Batch, server=Depends(agent), db=Depends(connection)):
    received = now()
    if data.observed_at.tzinfo is None:
        raise HTTPException(422,"Timezone required")
    observed = int(data.observed_at.timestamp())
    if not received-7*86400 <= observed <= received+120:
        raise HTTPException(422,"Sample timestamp outside retention or clock tolerance")
    sid = server.id
    if db.get(Receipt,(sid,data.batch_id)):
        return {"status":"duplicate"}
    names = {account.username for account in data.accounts}
    if len(names) != len(data.accounts):
        raise HTTPException(422,"Duplicate username in snapshot")
    old = {a.username:a for a in db.scalars(select(Account).where(Account.server_id==sid,Account.active.is_(True)))}
    current_ids = {}
    open_alerts = {(a.account_id,a.kind):a for a in db.scalars(select(Alert).where(
        Alert.server_id==sid, Alert.status!="resolved"))}
    rules = rules_for(db,sid)
    latest = server.observed is None or observed >= server.observed
    server.last_seen = received
    if latest:
        server.snapshot = dict(hostname=data.hostname, metrics=data.metrics,
                               capabilities=data.capabilities, services=data.services)
        server.observed = observed
        align_alerts(db,open_alerts,rules,data.metrics,sid,None,observed)
    db.add_all([Receipt(server_id=sid,batch_id=data.batch_id,created=received),
                Sample(server_id=sid,observed=observed,metrics=data.metrics)])
    for item in data.accounts:
        record = old.get(item.username)
        uid = getattr(item,"uid",None)
        if record and record.snapshot.get("uid") and uid and record.snapshot["uid"] != uid:
            if not latest:
                continue
            retire(record,open_alerts,observed)
            db.flush()
            record = None
        if not record:
            if not latest:
                continue
            record = Account(server_id=sid, username=item.username, observed=observed, active=True)
            db.add(record)
            db.flush()
            old[item.username] = record
        current_ids[item.username] = record.id
        if observed >= record.observed:
            record.snapshot = item.model_dump(exclude={"username","events"})
            record.observed = observed
            record.search_text = " ".join(str(x or "") for x in
                [item.username,item.domain,*item.domains,record.snapshot.get("ip"),
                 record.snapshot.get("service_id"),record.id]).lower()
            if latest:
                record.active = True
                align_alerts(db,open_alerts,rules,item.metrics,sid,record.id,observed)
        db.add(Sample(server_id=sid,account_id=record.id,observed=observed,metrics=item.metrics))
        for event in item.events:
            save_event(db,sid,record.id,event,observed)
    if latest and data.inventory_complete:
        for missing in old.keys()-names:
            retire(old[missing],open_alerts,observed)
    for event in data.events:
        username = event.get("username")
        if username and (not isinstance(username,str) or username not in current_ids):
            continue
        save_event(db,sid,current_ids.get(username),event,observed)
    db.commit()
    return {"status":"accepted","observed_at":iso(observed),"accounts":len(names)}

