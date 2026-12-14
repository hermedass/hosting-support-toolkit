"""Verified HTTPS and bounded, transactional SQLite outbox."""
import json
import logging
import sqlite3
import ssl
import time
import urllib.parse
import urllib.request


def encode(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Hub:
    def __init__(self, base_url, ca_file=None, token=None):
        target = urllib.parse.urlsplit(base_url)
        if (target.scheme != "https" or not target.hostname or target.username or target.password
                or target.path not in ("", "/") or target.query or target.fragment):
            raise ValueError("A plain HTTPS origin is required")
        self.base = base_url.rstrip("/") + "/api/v1/agent"
        context = ssl.create_default_context(cafile=ca_file)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(),
                                                   urllib.request.HTTPSHandler(context=context))
        self.token = token

    def request(self, route, payload=None):
        headers = {"Accept": "application/json"}
        data = payload if isinstance(payload, bytes) else (encode(payload) if payload is not None else None)
        if data is not None:
            headers["Content-Type"] = "application/json"
        if self.token:
            headers["Authorization"] = "Bearer " + self.token
        req = urllib.request.Request(self.base + route, data=data, headers=headers)
        with self.opener.open(req, timeout=20) as response:
            body = response.read(1024 * 1024 + 1)
        if len(body) > 1024 * 1024:
            raise ValueError("Oversize API response")
        return json.loads(body) if body else {}


class Store:
    def __init__(self, path):
        self.db = sqlite3.connect(path, timeout=10)
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS queue(seq INTEGER PRIMARY KEY, created INTEGER NOT NULL,
                body BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS state(k TEXT PRIMARY KEY, v TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS jobs(id TEXT PRIMARY KEY, reply BLOB, delivered INTEGER);
        """)

    def checkpoints(self):
        row = self.db.execute("SELECT v FROM state WHERE k='logs'").fetchone()
        return json.loads(row[0]) if row else {}

    def stage(self, batches, checkpoints, max_bytes=64 * 1024 * 1024):
        timestamp = int(time.time())
        with self.db:
            self.db.executemany("INSERT INTO queue(created,body) VALUES(?,?)",
                                ((timestamp, body) for body in batches))
            self.db.execute("INSERT OR REPLACE INTO state VALUES('logs',?)", (json.dumps(checkpoints),))
            old = self.db.execute("DELETE FROM queue WHERE created<?", (timestamp - 86400,)).rowcount
            size = self.db.execute("SELECT coalesce(sum(length(body)),0) FROM queue").fetchone()[0]
            while size > max_bytes:
                seq, length = self.db.execute("SELECT seq,length(body) FROM queue ORDER BY seq LIMIT 1").fetchone()
                self.db.execute("DELETE FROM queue WHERE seq=?", (seq,))
                size -= length
                old += 1
            if old:
                logging.warning("Outbox retention removed %s batch(es)", old)

    def flush(self, hub):
        for seq, payload in self.db.execute("SELECT seq,body FROM queue ORDER BY seq LIMIT 32").fetchall():
            hub.request("/batches", payload)
            with self.db:
                self.db.execute("DELETE FROM queue WHERE seq=?", (seq,))
