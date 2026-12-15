"""Tail panel-owned, per-domain logs. Emit classifications and counts only."""
import collections
import datetime as dt
import os
import re
from .adapters import regular
from .inspection import error_time

HTTP = re.compile(rb'^[^\r\n]*?\[([^\]]+)\]\s+"[^"\r\n]*"\s+([1-5]\d\d)\s+')
PHP_SIGNALS = [
    (b"ah01630:", "apache_access_rule", "warning", "AH01630: client denied by server configuration"),
    (b"ah01797:", "apache_access_rule", "warning", "AH01797: client denied by server configuration"),
    (b"ah01276:", "directory_index", "warning", "AH01276: Cannot serve directory"),
    (b"modsecurity: access denied", "waf_denied", "warning", "ModSecurity: Access denied"),
    (b"ah01079:", "backend_connect", "critical", "AH01079: failed to make connection to backend"),
    (b"allowed memory size", "php_memory", "critical", "PHP memory limit exhausted"),
    (b"maximum execution time", "php_timeout", "warning", "PHP execution time limit exceeded"),
    (b"php fatal error", "php_fatal", "critical", "PHP fatal error"),
    (b"php warning", "php_warning", "warning", "PHP warning"),
    (b"request exceeded the limit", "web_limit", "warning", "Web server request limit exceeded"),
    (b"too many connections", "db_connections", "critical", "Database connection limit reached"),
    (b"upstream timed out", "upstream_timeout", "warning", "Upstream timed out"),
]


def tail(path, checkpoint):
    with regular(path) as f:
        info = os.fstat(f.fileno())
        identity = [info.st_dev, info.st_ino]
        if checkpoint is None:
            return [], identity + [info.st_size]
        old_id = checkpoint[:2]
        offset = checkpoint[2] if old_id == identity and checkpoint[2] <= info.st_size else 0
        f.seek(offset)
        chunk = f.read(65536)
        end = chunk.rfind(b"\n") + 1
        if not end and len(chunk) == 65536:
            # Drop oversized malformed lines to allow subsequent progress.
            return [], identity + [offset + len(chunk)]
        return chunk[:end].splitlines(), identity + [offset + end]


def inspect(root, accounts, previous, observed_at):
    events = []
    checkpoints = {}
    owners = collections.defaultdict(set)
    for name, row in accounts.items():
        for host in row["domains"]:
            owners[host].add(name)
    for host, names in owners.items():
        if len(names) != 1:
            continue
        name = next(iter(names))
        row = accounts[name]
        if row["panel"] == "cPanel":
            base = root / "etc/apache2/logs/domlogs"
            if not base.is_dir():
                base = root / "usr/local/apache/domlogs"
            candidates = [(base / host, "access"), (base / (host + "-ssl_log"), "access"),
                          (base / (host + "-error_log"), "error")]
        elif row["panel"] == "DirectAdmin":
            bases = [root / "var/log/httpd/domains", root / "var/log/nginx/domains"]
            candidates = [(b / (host + ".error.log"), "error") for b in bases]
            # In proxy mode the front and back servers may count the same request.
            # Select one access source.
            access = next((b / (host + ".log") for b in reversed(bases) if (b / (host + ".log")).is_file()), None)
            if access:
                candidates.append((access, "access"))
        else:
            candidates = []
        if host == row.get("domain"):
            candidates.append((root / "var/log/hst-php" / (name + ".log"), "error"))
        for path, source in candidates:
            key = name + ":" + str(path)
            try:
                lines, checkpoints[key] = tail(path, previous.get(key))
            except OSError:
                continue
            row["services"]["access_log" if source == "access" else "error_log"] = "readable"
            if key not in previous:
                continue
            grouped = {}
            classes = {2:0,3:0,4:0}
            request_count = failures = 0
            for line in lines:
                timestamp = observed_at
                if source == "access":
                    match = HTTP.match(line)
                    if not match:
                        continue
                    status = int(match[2])
                    request_count += 1
                    failures += int(status >= 500)
                    if status//100 in classes:
                        classes[status//100] += 1
                    if status < 400:
                        continue
                    try:
                        timestamp = dt.datetime.strptime(match[1].decode("ascii"), "%d/%b/%Y:%H:%M:%S %z").astimezone(dt.timezone.utc).isoformat()
                    except (UnicodeError, ValueError):
                        pass
                    kind = "http_" + str(status)
                    severity = "critical" if status >= 500 else "warning"
                    message = "HTTP " + str(status)
                else:
                    lower = line.lower()
                    signal = next((s for s in PHP_SIGNALS if s[0] in lower), None)
                    if not signal:
                        continue
                    _, kind, severity, message = signal
                    parsed = error_time(line)
                    if parsed is not None:
                        timestamp = dt.datetime.fromtimestamp(parsed,dt.timezone.utc).isoformat()
                if kind not in grouped:
                    grouped[kind] = dict(username=name, domain=host, source=source, kind=kind,
                                         severity=severity, message=message, observed_at=timestamp,
                                         first_seen=timestamp, count=0)
                grouped[kind]["count"] += 1
                grouped[kind]["observed_at"] = timestamp
            events.extend(grouped.values())
            if source == "access":
                m = row["metrics"]
                for code, hits in classes.items():
                    key = f"http_{code}xx"
                    m[key] = m.get(key, 0) + hits
                m["http_requests"] = m.get("http_requests", 0) + request_count
                m["http_5xx"] = m.get("http_5xx", 0) + failures
    return events, checkpoints
