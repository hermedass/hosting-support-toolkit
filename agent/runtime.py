"""Run with python3 -m agent.runtime; see README-fa.md."""
import argparse
import datetime as dt
import getpass
import hashlib
import json
import logging
import os
import re
import socket
import sys
import tempfile
import threading
import time
import uuid
from pathlib import Path
from urllib.error import HTTPError, URLError

from . import adapters, live, logreader, lve, mail, metrics
from .transport import Hub, Store, encode

STATE = Path("/var/lib/hst-agent")
CONFIG = Path("/etc/hst-agent/config.json")


def atomic_config(config):
    CONFIG.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=CONFIG.parent, delete=False, mode="w") as f:
        json.dump(config, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name, CONFIG)


def account_home(row):
    import pwd
    entry = pwd.getpwnam(row["username"])
    if not row.get("uid") or entry.pw_uid != row["uid"] or not os.path.isabs(entry.pw_dir):
        raise ValueError("Account identity unavailable")
    return entry.pw_dir


def split_batches(base, rows, events, complete):
    # Bound both count and bytes below the API request limit. Inventory deletion
    # requires a single complete snapshot; paged samples never imply deletions.
    by_name = {}
    for event in events:
        by_name.setdefault(event["username"], []).append(event)
    batches = []
    accounts, group_events = [], []
    size = len(encode(base))
    def add_group():
        batch = dict(base, accounts=accounts, events=group_events, batch_id=str(uuid.uuid4()),
                     inventory_complete=False)
        batches.append(batch)
    for row in rows:
        row_events = by_name.get(row["username"], [])[:1500]
        row_size = len(encode(row)) + len(encode(row_events)) + 2
        if accounts and (size + row_size > 5 * 1024 * 1024 or len(accounts) >= 5000
                         or len(group_events) + len(row_events) > 1800):
            add_group()
            accounts, group_events = [], []
            size = len(encode(base))
        accounts.append(row)
        group_events.extend(row_events)
        size += row_size
    add_group()
    if len(batches) == 1:
        batches[0]["inventory_complete"] = complete
    return [encode(batch) for batch in batches]


from .catalog import Catalog


class Sampler:
    def __init__(self, root=Path("/")):
        self.root = root
        self.catalog = Catalog()
        self.last_cpu = None
        self.last_processes = {}
        self.last_time = None
        self.ticks = os.sysconf("SC_CLK_TCK")
        self.page_size = os.sysconf("SC_PAGE_SIZE")
        if root == Path("/"):
            from .sitechecks import SiteChecks
            self.sitechecks = SiteChecks()

    def snapshot(self, config, log_state):
        now = time.monotonic()
        observed = dt.datetime.now(dt.timezone.utc).isoformat()
        root = self.root
        rows, panels = adapters.discover(root, config.get("linux_accounts", []))
        host, self.last_cpu = metrics.host_metrics(root, self.last_cpu)
        elapsed = now - self.last_time if self.last_time is not None else None
        self.last_processes = metrics.process_metrics(root, rows, self.last_processes, elapsed,
                                                     self.ticks, self.page_size)
        self.last_time = now
        supported_lve = lve.collect(root / "proc/lve/list", rows)
        backups = adapters.backup_metadata(root, set(rows))
        if root == Path('/'):
            self.catalog.update(rows, account_home)
        home_backups = os.getenv("HST_HOME_BACKUPS") == "1"
        for name, row in rows.items():
            cron = adapters.cron_summary(root, name)
            if cron is not None:
                row["services"]["cron_jobs"] = cron
            if name in backups:
                row["services"]["latest_panel_backup"] = backups[name]
            if home_backups:
                from .homebackup import inventory
                try:
                    row["services"]["backups"] = inventory(name, account_home(row))
                except (KeyError, ValueError, OSError):
                    pass
        events, checkpoints = logreader.inspect(root, rows, log_state, observed)
        exim = mail.collect(root, rows, log_state, checkpoints)
        for name, row in rows.items():
            fingerprint = hashlib.sha256(encode([row.get(k) for k in (
                "uid", "panel", "domain", "domains", "ip", "status", "package")])).hexdigest()
            key = "account-metadata:" + name
            if log_state.get(key) and log_state[key] != fingerprint:
                events.append(dict(username=name, kind="account_changed", severity="info",
                                   source="panel", observed_at=observed,
                                   message="Panel account identity or settings changed"))
            checkpoints[key] = fingerprint
        services = metrics.service_states()
        if root == Path("/"):
            events.extend(self.sitechecks.update(rows, log_state, checkpoints, config, observed))
        base = dict(observed_at=observed, hostname=socket.gethostname()[:200], metrics=host,
                    services=services, capabilities={"panels": panels, "procfs": True,
                    "lve": supported_lve, "home_backups": home_backups, "exim_log": exim})
        # A local permission failure must never mark customer accounts as gone.
        # Full snapshots require positive, readable identity evidence for every row.
        complete = bool(rows and (panels or config.get("linux_accounts")) and all(
            row["uid"] is not None for row in rows.values()) and not any(
                "denied" in p for p in panels))
        return split_batches(base, rows.values(), events, complete), checkpoints


def dispatch(job, config):
    kind = job.get("kind")
    if kind not in {"diagnostics", "backup_home", "restore_preview", "backup_catalog", "account_inspect"}:
        raise ValueError("Unsupported operation")
    rows, _ = adapters.discover(Path("/"), config.get("linux_accounts", []))
    row = rows.get(job.get("username"))
    if row is None or type(job.get("uid")) is not int or row["uid"] != job["uid"]:
        raise ValueError("Account identity changed or unavailable")
    home = account_home(row)
    if kind=="account_inspect":
        from .inspection import inspect_account
        return inspect_account(row, rows, home, job["params"])
    if kind == "backup_catalog":
        if row.get("panel") != "cPanel":
            raise ValueError("cPanel account required")
        Catalog().update({row["username"]: row}, account_home)
        return row["services"]
    if kind == "diagnostics":
        metrics.process_metrics(Path("/"), {row["username"]: row}, {}, None,
                                os.sysconf("SC_CLK_TCK"), os.sysconf("SC_PAGE_SIZE"))
        return dict(username=row["username"], metrics=row["metrics"], processes=row["processes"],
                    services=metrics.service_states())
    if os.getenv("HST_HOME_BACKUPS") != "1":
        raise ValueError("Home backup operations are disabled")
    from .homebackup import execute
    return execute(kind, row["username"], home, job.get("params", {}))


def operations_once(store, hub, config):
    db = store.db
    for job_id, reply in db.execute("SELECT id,reply FROM jobs WHERE delivered IS NULL").fetchall():
        if reply is None:
            reply = encode({"status": "failed", "result": {"message": "Agent interrupted; inspect local state"}})
        try:
            hub.request("/operations/" + job_id, reply)
        except HTTPError as exc:
            if exc.code not in (404, 409):
                raise
            logging.warning("Server already closed or removed operation %s (HTTP %s)", job_id, exc.code)
        with db:
            db.execute("UPDATE jobs SET delivered=? WHERE id=?", (int(time.time()), job_id))
    jobs = hub.request("/operations")
    for job in jobs:
        job_id = str(job["id"])
        if not re.fullmatch(r"[a-zA-Z0-9-]{1,80}", job_id):
            raise ValueError("Invalid job ID")
        with db:
            new = db.execute("INSERT OR IGNORE INTO jobs(id) VALUES(?)", (job_id,)).rowcount
        if not new:
            continue
        try:
            result = {"status": "success", "result": dispatch(job, config)}
        except Exception as exc:
            # Paths and returned command output can contain private information.
            logging.error("Job %s failed (%s)", job_id, type(exc).__name__)
            result = {"status": "failed", "result": {"message": "Unable to complete operation",
                                                    "error": type(exc).__name__}}
        with db:
            db.execute("UPDATE jobs SET reply=? WHERE id=?", (encode(result), job_id))
        hub.request("/operations/" + job_id, result)
        with db:
            db.execute("UPDATE jobs SET delivered=? WHERE id=?", (int(time.time()), job_id))
    with db:
        db.execute("DELETE FROM jobs WHERE delivered<?", (int(time.time()) - 30 * 86400,))


def catalog_worker(config, route="/operations?catalog=true", expected="backup_catalog"):
    hub = Hub(config["url"], config.get("ca"), config["agent_token"])
    delay = 2
    while True:
        try:
            for job in hub.request(route):
                if job.get("kind") != expected:
                    raise ValueError("Unexpected job kind")
                try:
                    reply = {"status":"success","result":dispatch(job,config)}
                except Exception as exc:
                    reply = {"status":"failed","result":{"error":type(exc).__name__}}
                hub.request("/operations/" + str(int(job["id"])), reply)
            delay = 2
        except Exception as exc:
            logging.warning("%s polling: %s", expected, safe_error(exc))
            delay = min(delay * 2, 60)
        time.sleep(delay)


def worker(config):
    hub = Hub(config["url"], config.get("ca"), config["agent_token"])
    store = Store(STATE / "spool.db")
    while True:
        try:
            operations_once(store, hub, config)
        except Exception as exc:
            logging.warning("Operation polling: %s", safe_error(exc))
        time.sleep(20)


def safe_error(exc):
    return "HTTP " + str(exc.code) if isinstance(exc, HTTPError) else type(exc).__name__


def run(config):
    STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    store = Store(STATE / "spool.db")
    # Prevent replay of buffered tenant data into a different enrollment.
    identity = hashlib.sha256(encode([config["url"], config["server_id"], config["agent_token"]])).hexdigest()
    with store.db:
        found = store.db.execute("SELECT v FROM state WHERE k='identity'").fetchone()
        if found and found[0] != identity:
            raise SystemExit("Spool belongs to a previous enrollment. Archive spool.db before restarting.")
        store.db.execute("INSERT OR REPLACE INTO state VALUES ('identity',?)", (identity,))
    hub = Hub(config["url"], config.get("ca"), config["agent_token"])
    sampler = Sampler()
    threading.Thread(target=catalog_worker,args=(config,"/inspections","account_inspect"),daemon=True).start()
    threading.Thread(target=live.worker, args=(config,), daemon=True).start()
    threading.Thread(target=catalog_worker,args=(config,),daemon=True).start()
    threading.Thread(target=worker, args=(config,), daemon=True).start()
    interval = max(10, min(3600, int(config.get("interval", 60))))
    retry = 0
    send_after = 0
    while True:
        next_cycle = time.monotonic() + interval
        try:
            batches, checkpoints = sampler.snapshot(config, store.checkpoints())
            store.stage(batches, checkpoints)
        except (OSError, ValueError) as exc:
            logging.error("Sampling failed: %s", safe_error(exc))
        if time.monotonic() >= send_after:
            try:
                store.flush(hub)
                retry = 0
            except (OSError, ValueError, URLError) as exc:
                retry = min(300, max(interval, retry * 2))
                send_after = time.monotonic() + retry
                logging.warning("Telemetry delivery postponed: %s", safe_error(exc))
        time.sleep(max(1, next_cycle - time.monotonic()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--enroll", metavar="HTTPS_ORIGIN")
    parser.add_argument("--ca", help="Path to trusted CA PEM")
    args = parser.parse_args()
    os.umask(0o077)
    logging.basicConfig(format="%(levelname)s %(message)s", level=logging.INFO)
    if args.enroll:
        if CONFIG.exists():
            parser.error("Already enrolled. Remove the old configuration explicitly to re-enroll.")
        ca = str(Path(args.ca).resolve(strict=True)) if args.ca else None
        hub = Hub(args.enroll, ca)
        token = getpass.getpass("Enrollment token: ")
        if not token:
            parser.error("Missing enrollment token")
        result = hub.request("/enroll", {"token": token})
        atomic_config(dict(url=args.enroll, ca=ca, server_id=result["server_id"],
                           agent_token=result["agent_token"], linux_accounts=[], interval=60))
        return
    run(json.loads(CONFIG.read_text()))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, URLError) as error:
        sys.exit("Agent error: " + safe_error(error))
