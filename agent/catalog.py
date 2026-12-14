"""Read-only cPanel home archives and JetBackup 5 catalog."""
import datetime
import json
import os
import re
import stat
import subprocess
import time
from pathlib import Path

CLI = "/usr/bin/jetbackup5api"


def home_archives(home, user, uid):
    pattern = re.compile(r"backup-\d{1,2}\.\d{1,2}\.\d{4}_\d{1,2}-\d{2}-\d{2}_" + re.escape(user) + r"\.tar\.gz")
    rows = []
    with os.scandir(home) as entries:
        for entry in entries:
            if not pattern.fullmatch(entry.name):
                continue
            info = entry.stat(follow_symlinks=False)
            if stat.S_ISREG(info.st_mode) and info.st_uid in (0, uid):
                rows.append(dict(name=entry.name, size_bytes=info.st_size,
                                 modified=datetime.datetime.fromtimestamp(info.st_mtime, datetime.timezone.utc).isoformat()))
    return sorted(rows, key=lambda x: x["modified"], reverse=True)[:100]


def query(function, params, key):
    result = subprocess.run([CLI, "-F", function, "-O", "json", "-D", params],
                            check=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=4)
    data = json.loads(result.stdout)
    if str(data.get("success")).lower() not in ("1", "true"):
        raise ValueError("JetBackup unavailable")
    items = data["data"][key]
    return list(items.values()) if isinstance(items, dict) else items


def jet_catalog(user):
    accounts = query("listAccounts", "find[username]=" + user + "&find[active]=1", "accounts")
    ids = [r["_id"] for r in accounts if r.get("username") == user]
    if not ids:
        return []
    if len(ids) != 1 or not re.fullmatch("[a-fA-F0-9]{24}", ids[0]):
        raise ValueError("Ambiguous account")
    backups = query("listBackups", "type=1&contains=511&account_id=" + ids[0], "backups")
    return [dict(created_at=b.get("created"), size_bytes=b.get("size"), destination=b.get("destination_name"))
            for b in backups if b.get("account_id") == ids[0]][:100]


class Catalog:
    def __init__(self):
        self.cache = {}

    def update(self, accounts, get_home):
        rows = {(r["username"], r["uid"]):r for r in accounts.values() if r.get("panel") == "cPanel" and r.get("uid")}
        self.cache = {k:v for k,v in self.cache.items() if k in rows}
        now = time.monotonic()
        for key in sorted(rows, key=lambda k:self.cache.get(k, (0,))[0])[:2]:
            if key in self.cache and now-self.cache[key][0] < 300:
                continue
            data = {}
            try:
                data["cpanel_archives"] = home_archives(get_home(rows[key]), *key)
            except (OSError, KeyError, ValueError):
                data["cpanel_archives"] = "خواندن پوشهٔ حساب ممکن نشد"
            try:
                data["jet_catalog"] = jet_catalog(key[0]) if Path(CLI).is_file() else "ابزار JetBackup 5 روی میزبان پیدا نشد"
            except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError):
                data["jet_catalog"] = "خواندن فهرست JetBackup موفق نبود"
            self.cache[key] = (now, data)
        for key, (_, data) in self.cache.items():
            rows[key]["services"].update(data)
