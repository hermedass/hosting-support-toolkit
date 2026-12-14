import base64
import hmac
import json
import secrets
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from http.cookies import SimpleCookie
from shutil import disk_usage

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from settings import check_free, hostname, port_number, validate

class Wizard:
    def __init__(self, token):
        self.token = token
        self.session = secrets.token_urlsafe(32)
        self.totp = base64.b32encode(secrets.token_bytes(20)).decode()
        self.expiry = time.monotonic() + 900
        self.lock = threading.Lock()
        self.state = {"phase":"ready", "steps":[]}

    def apply(self, form):
        try:
            print(json.dumps(form), flush=True)
            for line in sys.stdin:
                event = json.loads(line)
                with self.lock:
                    if "progress" in event:
                        self.state["steps"].append(event["progress"])
                    elif "error" in event:
                        self.state.update(phase="error", error=event["error"])
                        return
                    elif "url" in event:
                        self.state.update(phase="done", url=event["url"])
                        self.expiry = time.monotonic() + 60
                        return
        finally:
            with self.lock:
                if self.state["phase"] == "running":
                    self.state.update(phase="error", error="ارتباط با پردازش نصب قطع شد.")

class Handler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(8)

    def log_message(self, *_):
        pass

    def send(self, code, body, mime="application/json", cookie=False):
        if not isinstance(body, bytes):
            body = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        if cookie:
            self.send_header("Set-Cookie", f"hst_setup={self.server.wizard.session}; Path=/; HttpOnly; SameSite=Strict; Max-Age=7200")
        self.end_headers()
        self.wfile.write(body)

    def trusted(self, post=False):
        host = self.headers.get("Host","")
        port = self.server.server_port
        if host not in (f"127.0.0.1:{port}",f"localhost:{port}"):
            return False
        return not post or self.headers.get("Origin") == "http://" + host

    def authorized(self):
        jar = SimpleCookie(self.headers.get("Cookie",""))
        token = jar.get("hst_setup")
        wiz = self.server.wizard
        return token and not wiz.token and time.monotonic() < wiz.expiry and hmac.compare_digest(token.value, wiz.session)

    def do_GET(self):
        if not self.trusted():
            return self.send(403,{})
        if self.path in ("/","/wizard.js"):
            path, mime = ("wizard.html","text/html; charset=utf-8") if self.path == "/" else ("wizard.js","application/javascript")
            return self.send(200,(HERE / path).read_bytes(),mime)
        if not self.authorized():
            return self.send(401,{})
        wiz = self.server.wizard
        if self.path == "/info":
            return self.send(200, {"totp":wiz.totp,"host":socket.getfqdn(),"free_gib":round(disk_usage("/").free / (1024**3),1)})
        if self.path == "/status":
            with wiz.lock:
                return self.send(200,wiz.state)
        return self.send(404,{})

    def do_POST(self):
        if not self.trusted(True) or self.headers.get("Content-Type") != "application/json":
            return self.send(403,{})
        try:
            length = int(self.headers.get("Content-Length","0"))
            if not 0 < length <= 160000:
                return self.send(413,{})
            data = json.loads(self.rfile.read(length))
            if not isinstance(data, dict):
                return self.send(400,{})
            wiz = self.server.wizard
            if self.path == "/auth":
                with wiz.lock:
                    if not wiz.token or time.monotonic() > wiz.expiry or not secrets.compare_digest(wiz.token, str(data.get("token",""))):
                        return self.send(403,{"error":"کد نصب معتبر نیست یا منقضی شده است."})
                    wiz.token = ""
                    wiz.expiry = time.monotonic()+7200
                return self.send(200,{},cookie=True)
            if not self.authorized():
                return self.send(401,{})
            if self.path == "/network":
                hostname(data["hostname"])
                check_free(port_number(data["port"]))
                return self.send(200,{})
            if self.path == "/apply":
                data["totp_secret"] = wiz.totp
                form = validate(data)
                with wiz.lock:
                    if wiz.state["phase"] not in ("ready","error"):
                        return self.send(409, {})
                    wiz.state = {"phase":"running","steps":[]}
                threading.Thread(target=wiz.apply,args=(form,),daemon=True).start()
                return self.send(202,{})
        except (ValueError,TypeError,KeyError) as exc:
            return self.send(400,{"error":str(exc) if isinstance(exc,ValueError) else "درخواست معتبر نیست."})
        return self.send(404,{})

if __name__ == "__main__":
    wizard = Wizard(json.loads(sys.stdin.readline())["token"])
    with ThreadingHTTPServer(("127.0.0.1",int(sys.argv[1])),Handler) as server:
        server.wizard = wizard
        server.timeout = 1
        print(json.dumps({"ready":True}),flush=True)
        while time.monotonic() < wizard.expiry or wizard.state["phase"] == "running":
            server.handle_request()

