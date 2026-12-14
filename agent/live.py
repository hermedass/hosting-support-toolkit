"""On-demand RAM collection independent of the full inventory cycle."""
from datetime import datetime, timezone
import logging
from pathlib import Path
import time

from . import adapters, lve, metrics
from .transport import Hub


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
                for i in range(0,len(readings),200):
                    hub.request("/live-samples", dict(observed_at=observed, readings=readings[i:i+200]))
        except Exception as exc:
            logging.warning("Live RAM collection: %s", type(exc).__name__)
        time.sleep(max(1, 15-(time.monotonic()-started)))
