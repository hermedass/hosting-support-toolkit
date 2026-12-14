"""Inventory and metadata from server-owned panel configuration."""
import collections
import ipaddress
import json
import os
import re
import stat
from pathlib import Path

ACCOUNT = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,31}\Z")
DOMAIN = re.compile(r"(?=.{1,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")


def regular(path):
    """No final symlink, devices, FIFOs or write access. Parent is admin-selected."""
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise OSError("Expected regular file")
    return os.fdopen(fd, "rb")


def lines(path, limit=131072):
    try:
        with regular(path) as f:
            data = f.read(limit + 1)
        if len(data) <= limit:
            return data.decode("utf-8", "replace").splitlines()
    except OSError:
        pass
    return []


def fields(path, allowed):
    output = {}
    for line in lines(path):
        key, sep, value = line.partition("=")
        if sep and key in allowed:
            output[key] = value.strip()[:255]
    return output


def domain(value):
    name = value.rstrip(".").lower()
    return name if DOMAIN.fullmatch(name) else ""


def inventory_row(username, primary, domains, address, package, status, panel):
    try:
        address = str(ipaddress.ip_address(address))
    except ValueError:
        address = ""
    primary = domain(primary)
    names = {domain(name) for name in domains}
    names.discard("")
    if primary:
        names.add(primary)
    return dict(username=username, domain=primary, domains=sorted(names)[:5000], ip=address,
                package=package, status=status, panel=panel, metrics={}, services={},
                processes=[])


class CPanel:
    name = "cPanel"

    def __init__(self, root):
        self.base = root / "var/cpanel/users"
        self.domains = root / "etc/userdomains"
        self.databases = root / "var/cpanel/databases"

    def accounts(self):
        names = collections.defaultdict(list)
        for line in lines(self.domains, 16 * 1024 * 1024):
            name, _, username = line.partition(":")
            if domain(name.strip()):
                names[username.strip()].append(name.strip())
        for path in sorted(self.base.iterdir()):
            if path.is_symlink() or not path.is_file() or not ACCOUNT.fullmatch(path.name):
                continue
            conf = fields(path, {"DNS", "IP", "PLAN", "SUSPENDED"})
            if not conf.get("DNS"):
                continue
            row = inventory_row(path.name, conf["DNS"], names[path.name], conf.get("IP", ""),
                                conf.get("PLAN", ""), "suspended" if conf.get("SUSPENDED") == "1"
                                else "active", self.name)
            try:
                mapping = json.loads("\n".join(lines(self.databases / (path.name + ".json"), 2097152)))
                if isinstance(mapping, dict):
                    for engine in ("MYSQL", "PGSQL"):
                        db = mapping.get(engine)
                        if isinstance(db, dict) and db.get("owner") == path.name and isinstance(db.get("dbs"), dict):
                            names_list = sorted(n for n in db["dbs"] if len(n) <= 128 and n.isprintable())
                            row["services"].setdefault("databases", {})[engine.lower()] = {
                                "count": len(names_list), "names": names_list[:100]}
            except (ValueError, RecursionError):
                pass
            yield row


class DirectAdmin:
    name = "DirectAdmin"

    def __init__(self, root):
        self.base = root / "usr/local/directadmin/data/users"

    def accounts(self):
        for path in sorted(self.base.iterdir()):
            if path.is_symlink() or not path.is_dir() or not ACCOUNT.fullmatch(path.name):
                continue
            conf = fields(path / "user.conf", {"domain", "ip", "package", "suspended", "quota", "bandwidth"})
            if not conf:
                continue
            names = lines(path / "domains.list")
            row = inventory_row(path.name, conf.get("domain", ""), names, conf.get("ip", ""),
                                conf.get("package", ""), "suspended" if conf.get("suspended") == "yes"
                                else "active", self.name)
            usage = fields(path / "user.usage", {"quota", "bandwidth", "mysql", "nemails", "inode"})
            for key, target in [("quota","disk_used_mb"), ("bandwidth","bandwidth_used_mb"),
                                ("mysql","database_count"), ("nemails","mailbox_count"), ("inode","inode_used")]:
                if re.fullmatch(r"[0-9]{1,15}(?:\.[0-9]{1,12})?", usage.get(key, "")):
                    row["metrics"][target] = float(usage[key])
            if conf.get("quota","").isdecimal() and int(conf["quota"]) and "disk_used_mb" in row["metrics"]:
                row["metrics"]["disk_limit_mb"] = int(conf["quota"])
                row["metrics"]["disk_percent"] = round(100 * row["metrics"]["disk_used_mb"] / int(conf["quota"]), 2)
            yield row


def discover(root=Path("/"), linux_accounts=()):
    rows = {}
    panels = []
    for adapter in (CPanel(root), DirectAdmin(root)):
        if adapter.base.is_dir():
            try:
                for row in adapter.accounts():
                    rows.setdefault(row["username"], row)
                panels.append(adapter.name)
            except PermissionError:
                panels.append(adapter.name + " (permission denied)")
    for name in linux_accounts:
        if ACCOUNT.fullmatch(name):
            rows.setdefault(name, inventory_row(name, "", [], "", "", "unknown", "Linux"))
    # Numeric UID alone cannot isolate aliases. Count every passwd entry, including
    # non-hosting aliases. Mirrors and NSS users outside /etc/passwd stay unknown.
    passwd = local_uids(root)
    for row in rows.values():
        row["uid"] = passwd.get(row["username"])
    return rows, panels


def local_uids(root):
    passwd = {}
    counts = collections.Counter()
    for line in lines(root / "etc/passwd", 16 * 1024 * 1024):
        parts = line.split(":")
        if len(parts) >= 7 and parts[2].isdigit():
            uid = int(parts[2])
            passwd[parts[0]] = uid
            counts[uid] += 1
    return {name: uid for name, uid in passwd.items() if uid and counts[uid] == 1}


def cron_summary(root, name):
    """Only share timing expressions, never cron commands or environment."""
    if not ACCOUNT.fullmatch(name):
        return None
    path = root / "var/spool/cron" / name
    try:
        with regular(path) as f:
            data = f.read(65537)
        if len(data) > 65536:
            return None
    except FileNotFoundError:
        return {"count": 0, "schedules": []} if path.parent.is_dir() else None
    except OSError:
        return None
    schedules = []
    for line in data.decode("utf-8", "replace").splitlines():
        words = line.strip().split()
        if not words or words[0].startswith("#"):
            continue
        if words[0] in {"@hourly", "@daily", "@weekly", "@monthly", "@reboot", "@yearly", "@annually", "@midnight"}:
            schedules.append(words[0])
        elif len(words) >= 6 and all(re.fullmatch(r"[0-9*/,\-A-Za-z]+", x) for x in words[:5]):
            schedules.append(" ".join(words[:5])[:80])
    return {"count": len(schedules), "schedules": schedules[:40]}


def backup_metadata(root, usernames):
    """Inspect filenames and stat only, in dated cPanel backup directories."""
    base = root / "backup"
    if not base.is_dir():
        return {}
    result = {}
    try:
        for folder in sorted(base.iterdir(), reverse=True):
            if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", folder.name) or folder.is_symlink():
                continue
            accounts = folder / "accounts"
            if accounts.is_symlink() or not accounts.is_dir():
                continue
            for file in accounts.iterdir():
                name = file.name.removesuffix(".tar.gz")
                if name in usernames and name not in result and file.name == name + ".tar.gz":
                    info = file.lstat()
                    if stat.S_ISREG(info.st_mode):
                        result[name] = {"date": folder.name, "bytes": info.st_size,
                                        "format": "cpanel-tar.gz", "verification": "unknown"}
    except OSError:
        pass
    return result
