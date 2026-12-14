"""Optional local virtual-host timings and bounded file integrity observations."""
import hashlib
import http.client
import os
import pwd
import socket
import ssl
import stat
import time
from pathlib import Path

from .adapters import domain


def probe(name):
    """Use the verified panel hostname for SNI/Host and loopback for transport."""
    started = time.monotonic()
    result = {"source": "local_https_head"}
    try:
        with socket.create_connection(("127.0.0.1", 443), timeout=2) as raw:
            context = ssl.create_default_context()
            with context.wrap_socket(raw, server_hostname=name) as sock:
                result["certificate_valid"] = True
                result["certificate_expires"] = sock.getpeercert().get("notAfter")
                sock.sendall(("HEAD / HTTP/1.1\r\nHost: " + name +
                              "\r\nConnection: close\r\nUser-Agent: HST-SiteCheck/1\r\n\r\n").encode("ascii"))
                # Only read the status line and do not follow redirects or consume response content.
                with sock.makefile("rb") as stream:
                    line = stream.readline(2049).split()
                if len(line) < 2 or not line[0].startswith(b"HTTP/") or not line[1].isdigit():
                    raise ValueError("Invalid response")
                result["status_code"] = int(line[1])
                result["response_ms"] = round((time.monotonic() - started) * 1000)
    except ssl.SSLCertVerificationError:
        result.update(certificate_valid=False, error="certificate_verification_failed")
    except (OSError, ValueError, http.client.HTTPException) as exc:
        result["error"] = type(exc).__name__
    return result


def fingerprints(row):
    uid = row.get("uid")
    if not uid:
        return None
    entry = pwd.getpwnam(row["username"])
    if entry.pw_uid != uid or uid < 1000:
        return None
    root = Path(entry.pw_dir)
    parts = ["public_html"]
    if row["panel"] == "DirectAdmin":
        name = domain(row.get("domain", ""))
        if not name:
            return None
        parts = ["domains", name, "public_html"]
    directory = os.open(root, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in parts:
            child = os.open(part, os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
            os.close(directory)
            directory = child
        values = {}
        for filename in ["index.php", "index.html", ".htaccess"]:
            try:
                fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
            except FileNotFoundError:
                values[filename] = {"state": "absent"}
                continue
            with os.fdopen(fd, "rb") as f:
                st = os.fstat(fd)
                if st.st_uid != uid or not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size > 1024**2:
                    values[filename] = {"state": "unavailable"}
                    continue
                data = f.read(1024**2 + 1)
                if len(data) != st.st_size or os.fstat(fd).st_mtime_ns != st.st_mtime_ns:
                    values[filename] = {"state": "unavailable"}
                    continue
                values[filename] = {"state": "observed", "sha256": hashlib.sha256(data).hexdigest(),
                                    "mode": oct(stat.S_IMODE(st.st_mode))}
        return values
    finally:
        os.close(directory)


class SiteChecks:
    def update(self, rows, previous, checkpoints, config, observed):
        enabled = [key for key in ("site_probe", "file_integrity") if config.get(key) is True]
        events = []
        for feature in enabled:
            names = sorted(rows)
            key = "sitecheck:" + feature
            state = previous.get(key, {})
            # Re-observe the oldest account first to bound each collection cycle.
            candidates = [name for name in names if feature != "site_probe" or domain(rows[name].get("domain", ""))]
            def identity(name):
                return [rows[name].get("uid"), rows[name].get("domain"), rows[name].get("panel")]
            current = {name: state[name] for name in candidates if name in state and
                       state[name].get("identity") == identity(name)}
            due = sorted(candidates, key=lambda n: current.get(n, {}).get("epoch", 0))
            for name in due[:1 if feature == "site_probe" else 8]:
                prior = current.get(name, {})
                if time.time() - prior.get("epoch", 0) < 300:
                    continue
                try:
                    data = probe(rows[name]["domain"]) if feature == "site_probe" else fingerprints(rows[name])
                except (KeyError, OSError, ValueError):
                    data = None
                if feature == "file_integrity" and data and prior.get("data"):
                    for path, digest in data.items():
                        before = prior["data"].get(path)
                        if before and digest != before and "unavailable" not in (digest["state"], before["state"]):
                            events.append({"kind": "file_changed", "username": name, "severity": "warning",
                                           "source": "public_html", "observed_at": observed,
                                           "message": "File content, presence or mode changed: " + path})
                current[name] = {"data": data, "identity": identity(name), "observed_at": observed, "epoch": int(time.time())}
            section = "performance" if feature == "site_probe" else "integrity"
            for name, result in current.items():
                if result["data"] is not None:
                    rows[name]["services"][section] = dict(result["data"], observed_at=result["observed_at"])
            checkpoints[key] = current
        return events

