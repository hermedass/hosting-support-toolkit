"""Time-localized evidence for support reports. No customer data leaves the hub."""
from sqlalchemy import select
from .access import iso
from .db import LogEvent, Sample, now


def correlate(db, account, hours=24):
    query = select(LogEvent).where(LogEvent.account_id == account.id, LogEvent.observed >= now()-hours*3600,
            LogEvent.observed <= now()+120).order_by(LogEvent.observed.desc(),LogEvent.id.desc()).limit(250)
    errors = [event for event in db.scalars(query) if event.data.get("severity")=="critical"]
    if not errors:
        return []
    samples = list(db.scalars(select(Sample).where(Sample.account_id==account.id,Sample.server_id==account.server_id,
                   Sample.observed >= min(e.observed for e in errors)-600).order_by(Sample.observed)))
    findings = []
    for event in errors[:20]:
        near = [(abs(s.observed-event.observed),idx,s) for idx,s in enumerate(samples) if abs(s.observed-event.observed)<=180]
        evidence = []
        if near:
            _, idx, sample = min(near, key=lambda x:x[0])
            for metric in ("cpu_percent","php_processes","memory_bytes","entry_processes","http_5xx"):
                value = sample.metrics.get(metric)
                if type(value) not in (float,int):
                    continue
                fact = {"metric":metric,"value":value,"observed_at":iso(sample.observed)}
                if idx and samples[idx-1].observed>=sample.observed-600:
                    before = samples[idx-1].metrics.get(metric)
                    if type(before) in (float,int):
                        fact.update(previous=before,previous_at=iso(samples[idx-1].observed))
                evidence.append(fact)
        findings.append({"kind":event.data.get("kind"),"event_id":event.id,"observed_at":iso(event.observed),
                         "message":event.data.get("message"),"occurrences":event.data.get("count",1),
                         "source":event.data.get("source"),"nearby_measurements":evidence})
    return findings

