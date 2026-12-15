"""On-demand RAM collection independent of the full inventory cycle."""
from datetime import datetime, timezone
import logging
import os
from pathlib import Path
import time

from . import adapters, lve, metrics
from .transport import Hub


def web_interval(root, targets, previous):
    """Count complete new access records only for verified domains of watched users."""
    from .logreader import HTTP
    names={t["username"]:t for t in targets}
    owners={}
    for rel in ("etc/userdomains","etc/virtual/domainowners"):
        for line in adapters.lines(root/rel,16*1024*1024):
            host,sep,name=line.partition(":")
            host=adapters.domain(host.strip())
            if sep and host:
                owners.setdefault(host,set()).add(name.strip())
    base=root/"etc/apache2/logs/domlogs"
    if not base.is_dir():
        base=root/"usr/local/apache/domlogs"
    state,totals,incomplete={}, {},set()
    for host,users in owners.items():
        if len(users)!=1 or (name:=next(iter(users))) not in names:
            continue
        t=names[name]
        aid=t["account_id"]
        paths=[base/host,base/(host+"-ssl_log")]
        if (root/"usr/local/directadmin/data/users"/name/"user.conf").is_file():
            paths=[next((p for p in (root/"var/log/nginx/domains"/(host+".log"),root/"var/log/httpd/domains"/(host+".log")) if p.is_file()),paths[0])]
        for p in paths:
            try:
                with adapters.regular(p) as f:
                    info=os.fstat(f.fileno())
                    key=(aid,t["uid"],info.st_dev,info.st_ino)
                    if key in state:
                        continue
                    offset=previous.get(key)
                    state[key]=info.st_size
                    if offset is None or not 0<=info.st_size-offset<=2*1024*1024:
                        incomplete.add(aid)
                        continue
                    f.seek(offset)
                    data=f.read(info.st_size-offset)
            except FileNotFoundError:
                continue
            except OSError:
                incomplete.add(aid)
                continue
            end=data.rfind(b"\n")+1
            state[key]=offset+end
            count=totals.setdefault(aid,{"http_requests":0,"http_5xx":0})
            for line in data[:end].splitlines():
                match=HTTP.match(line)
                if match:
                    count["http_requests"]+=1
                    count["http_5xx"]+=int(match[2].startswith(b"5"))
    incomplete.update(k[0] for k in previous.keys()-state.keys())
    return {aid:v for aid,v in totals.items() if aid not in incomplete},state


def cpu_interval(root, targets, prior, elapsed):
    by_uid={t["uid"]:t["account_id"] for t in targets}
    deltas,seen,measured,state={},set(),set(),{}
    for path in (root/"proc").iterdir():
        if not path.name.isdecimal():
            continue
        uid=metrics.counters(path/"status").get("Uid")
        if uid not in by_uid:
            continue
        stat=metrics.parse_stat(metrics.read_text(path/"stat"))
        if not stat or metrics.counters(path/"status").get("Uid")!=uid:
            continue
        aid=by_uid[uid]
        key=(aid,uid,int(path.name),stat[3])
        seen.add(aid)
        state[key]=stat[2]
        if key in prior:
            measured.add(aid)
            deltas[aid]=deltas.get(aid,0)+max(0,stat[2]-prior[key])
    ticks=os.sysconf("SC_CLK_TCK")
    return {aid:round(100*deltas.get(aid,0)/(ticks*elapsed),2)
            for aid in by_uid.values() if elapsed and (aid in measured or aid not in seen)},state


def sample(targets, root=Path("/")):
    uids = adapters.local_uids(root)
    rows = {t["username"]: dict(uid=t["uid"], account_id=t["account_id"],
                                metrics={"memory_bytes":0, "process_count":0})
            for t in targets if t.get("uid") and uids.get(t["username"]) == t["uid"]}
    if not rows:
        return []
    by_uid = {r["uid"]:r["metrics"] for r in rows.values()}
    for path in (root / "proc").iterdir():
        if path.name.isdecimal():
            status = metrics.counters(path / "status")
            values = by_uid.get(status.get("Uid"))
            if values is not None:
                values["process_count"] += 1
                values["memory_bytes"] += status.get("VmRSS", 0) * 1024
    lve.collect(root / "proc/lve/list", rows)
    current = adapters.local_uids(root)
    return [dict(account_id=r["account_id"], uid=r["uid"],
                 **{k:v for k,v in r["metrics"].items() if k in ("memory_bytes","process_count","lve_memory_bytes")})
            for name,r in rows.items() if current.get(name)==r["uid"]]


def worker(config):
    hub = Hub(config["url"], config.get("ca"), config["agent_token"])
    prior_cpu,prior_web={},{}
    last=0
    while True:
        started = time.monotonic()
        try:
            targets = []
            after = 0
            while True:
                page = hub.request("/live-targets?after="+str(after))
                targets.extend(page["targets"])
                if page["after"] is None or page["after"] <= after:
                    break
                after = page["after"]
            if targets:
                observed = datetime.now(timezone.utc).isoformat()
                readings = sample(targets)
                verified={(r["account_id"],r["uid"]) for r in readings}
                selected=[t for t in targets if (t["account_id"],t["uid"]) in verified]
                elapsed=started-last if last and started-last<=35 else None
                cpu,prior_cpu=cpu_interval(Path("/"),selected,prior_cpu if elapsed else {},elapsed)
                web,prior_web=web_interval(Path("/"),selected,prior_web if elapsed else {})
                last=started
                for r in readings:
                    aid=r["account_id"]
                    if aid in cpu:
                        r["cpu_percent"]=cpu[aid]
                    r.update(web.get(aid,{}))
                for i in range(0,len(readings),200):
                    hub.request("/live-samples", dict(observed_at=observed, readings=readings[i:i+200]))
            else:
                prior_cpu,prior_web,last={},{},0
        except Exception as exc:
            logging.warning("Live RAM collection: %s", type(exc).__name__)
        time.sleep(max(1, 15-(time.monotonic()-started)))
