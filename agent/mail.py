"""Aggregate authenticated Exim submissions without forwarding addresses/content."""
import collections
import re
from .logreader import tail

AUTH = re.compile(rb"\bA=(?:dovecot_(?:login|plain)|login|plain):[^@\s]+@([a-z0-9.-]+)(?:\s|$)", re.I)


def collect(root, rows, offsets, checkpoints):
    owners = collections.defaultdict(set)
    for name,row in rows.items():
        for domain in row["domains"]:
            owners[domain].add(name)
    for rel in ("var/log/exim_mainlog", "var/log/exim/mainlog"):
        path = root / rel
        key = "exim:" + rel
        try:
            records, checkpoints[key] = tail(path, offsets.get(key))
        except OSError:
            continue
        if key not in offsets:
            return True
        for line in records:
            # Exim puts untrusted subject text after transport/authentication fields.
            # Keep only the authentication segment following the trusted protocol.
            fields = line.partition(b" T=")[0]
            accepted = re.match(rb"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?: [+-]\d{4})? [\w-]+ <= \S+ ", fields)
            if not accepted:
                continue
            auth = AUTH.search(fields, accepted.end())
            if auth:
                domain = auth[1].decode("ascii").lower()
                if len(owners[domain]) == 1:
                    row = rows[next(iter(owners[domain]))]
                    m = row["metrics"]
                    m["authenticated_mail_submissions"] = m.get("authenticated_mail_submissions", 0) + 1
        return True
    return False
