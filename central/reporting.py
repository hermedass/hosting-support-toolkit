"""Time-scoped reports, customer-safe rendering and measurements for triage."""
import csv
from html import escape
from io import StringIO
import json
from typing import Literal

from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy import select

from .access import connection, current, iso, scoped_row
from .analysis import correlate
from .db import Account, Alert, LogEvent, Note, Operation, Sample, Server, now
from .ingest import rules_for

router = APIRouter()


def recent(db,model,aid,column,start,limit):
    return db.scalars(select(model).where(model.account_id==aid,column>=start)
                      .order_by(column.desc(),model.id.desc()).limit(limit))


def timeline_rows(db, aid, start, limit=200):
    items = []
    for row in recent(db,LogEvent,aid,LogEvent.observed,start,limit):
        items.append({"id":row.id,"type":"event","observed_at":iso(row.observed),
                      "summary":row.data.get("message"),"severity":row.data.get("severity"),
                      "count":row.data.get("count",1)})
    for row in recent(db,Alert,aid,Alert.last_seen,start,limit):
        items.append({"id":row.id,"type":"alert","observed_at":iso(row.last_seen),
                      "summary":row.message,"status":row.status})
    for row in recent(db,Operation,aid,Operation.updated,start,limit):
        items.append({"id":row.id,"type":"operation","observed_at":iso(row.updated),
                      "summary":row.kind,"status":row.status})
    for row in recent(db,Note,aid,Note.created,start,limit):
        items.append({"id":row.id,"type":"note","observed_at":iso(row.created),
                      "summary":row.text,"author":row.author})
    return sorted(items,key=lambda row:row["observed_at"],reverse=True)[:limit]


@router.get("/accounts/{account_id}/timeline")
def timeline(account_id:int,hours:int=Query(24,ge=1,le=168),user=Depends(current),db=Depends(connection)):
    account=scoped_row(db,Account,account_id,user)
    return timeline_rows(db,account.id,now()-hours*3600)


def health(account, alerts):
    if not account.active or account.observed<now()-180 or not account.snapshot.get("metrics"):
        return "unknown"
    if any(row.severity=="critical" for row in alerts):
        return "critical"
    return "warning" if alerts else "normal"


def metric_summary(db, aid, start, rules):
    totals={}
    query=select(Sample).where(Sample.account_id==aid,Sample.observed>=start).order_by(Sample.observed)
    for row in db.scalars(query.execution_options(yield_per=200)):
        for name,value in row.metrics.items():
            if type(value) not in (int,float):
                continue
            entry=totals.setdefault(name,{"samples":0,"total":0,"peak":value,"threshold_samples":0})
            entry["samples"]+=1
            entry["total"]+=value
            if value>=entry["peak"]:
                entry.update(peak=value,peak_at=iso(row.observed))
            if name in rules and value>=rules[name][0]:
                entry["threshold_samples"]+=1
    for entry in totals.values():
        entry["mean"]=round(entry.pop("total")/entry["samples"],3)
    return totals


def build_report(db,account,hours,audience):
    end=now()
    start=end-hours*3600
    alerts=list(db.scalars(select(Alert).where(Alert.account_id==account.id,Alert.status!="resolved")))
    state=health(account,alerts)
    out={"generated_at":iso(end),"observed_at":iso(account.observed),"window_start":iso(start),
         "window_end":iso(end),"domain":account.snapshot.get("domain"),"health":state}
    customer_text={"unknown":"برای ارزیابی وضعیت فعلی، به نمونهٔ تازه نیاز داریم.",
                   "critical":"مصرف منابع سرویس از آستانهٔ بحرانی عبور کرده است.",
                   "warning":"مصرف منابع سرویس بالاتر از آستانهٔ هشدار است.",
                   "normal":"در آخرین نمونهٔ سرویس هشدار فعال مصرف منابع ثبت نشده است."}
    out["summary"]=customer_text[state]
    if audience=="support":
        return out
    server=db.get(Server,account.server_id)
    out.update(account={"id":account.id,"username":account.snapshot.get("username",account.username),
                        "domain":out["domain"],"server":server.name},stale=state=="unknown",
               metrics=account.snapshot.get("metrics",{}),services=account.snapshot.get("services",{}),
               metric_summary=metric_summary(db,account.id,start,rules_for(db,server.id)),
               findings=[{"id":r.id,"kind":r.kind,"message":r.message,"severity":r.severity,
                          "opened_at":iso(r.opened),"last_seen":iso(r.last_seen)} for r in alerts],
               events=[{**r.data,"id":r.id,"observed_at":iso(r.observed)} for r in recent(db,LogEvent,account.id,LogEvent.observed,start,100)],
               correlations=correlate(db,account,hours),
               timeline=timeline_rows(db,account.id,start,50))
    return out


def entries(value, path=""):
    if isinstance(value,dict):
        for key,item in value.items():
            yield from entries(item,f"{path}.{key}" if path else key)
    elif isinstance(value,list):
        for idx,item in enumerate(value):
            yield from entries(item,f"{path}[{idx}]")
    elif value is not None:
        yield (path,str(value))


def spreadsheet_text(value):
    return "'"+value if value.lstrip().startswith(("=","+","-","@","\t","\r")) or value.startswith(("\t","\r","\n")) else value


@router.get("/accounts/{account_id}/report")
def report(account_id:int,hours:int=Query(24,ge=1,le=168),audience:Literal["technical","support"]="technical",
           format:Literal["json","html","csv"]="json",user=Depends(current),db=Depends(connection)):
    account=scoped_row(db,Account,account_id,user)
    data=build_report(db,account,hours,audience)
    if format=="json":
        return data
    if format=="csv":
        output=StringIO(newline="")
        writer=csv.writer(output)
        writer.writerow(["field","value"])
        writer.writerows((spreadsheet_text(k),spreadsheet_text(v)) for k,v in entries(data))
        return Response("\ufeff"+output.getvalue(),media_type="text/csv",headers={
            "Content-Disposition":f'attachment; filename="hst-{account_id}-{audience}.csv"'})
    table="".join(f"<tr><th scope='row'>{escape(k)}</th><td dir='auto'>{escape(v)}</td></tr>" for k,v in entries(data))
    html=("<!doctype html><html lang='fa' dir='rtl'><meta charset='utf-8'><title>گزارش سرویس</title>"
          "<style>body{font:16px system-ui;margin:2em;line-height:1.6}table{border-collapse:collapse;width:100%}"
          "td,th{padding:.35em;border-bottom:1px solid #bbb;text-align:start}th{direction:ltr}tr{break-inside:avoid}</style>"
          "<h1>گزارش وضعیت سرویس</h1><p>"+escape(data["summary"])+"</p><table>"+table+"</table></html>")
    return Response(html,media_type="text/html",headers={"Content-Security-Policy":"default-src 'none'; style-src 'unsafe-inline'"})

