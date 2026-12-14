"""Portable tests of the HTTP wizard and privileged-input contract."""
import http.client
import json
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import time
import unittest

from settings import database_url, hostname, otp_at, validate

class WizardTest(unittest.TestCase):
    def setUp(self):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1",0))
            self.port = sock.getsockname()[1]
        self.proc = subprocess.Popen([sys.executable,"-I",str(Path(__file__).with_name("wizard.py")),str(self.port)],
                                     stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True,encoding="utf-8")
        self.addCleanup(self.close)
        self.token = secrets.token_urlsafe(27)
        self.tell({"token":self.token})
        self.assertEqual(self.read(),{"ready":True})
        self.cookie = ""

    def close(self):
        self.proc.terminate()
        self.proc.wait(timeout=5)
        self.proc.stdin.close()
        self.proc.stdout.close()

    def tell(self, message):
        self.proc.stdin.write(json.dumps(message)+"\n")
        self.proc.stdin.flush()

    def read(self):
        return json.loads(self.proc.stdout.readline())

    def request(self, path, body=None, origin=None):
        host = f"127.0.0.1:{self.port}"
        conn = http.client.HTTPConnection(host,timeout=3)
        headers = {"Host":host,"Origin":origin or f"http://{host}","Content-Type":"application/json","Cookie":self.cookie}
        conn.request("GET" if body is None else "POST",path,body=json.dumps(body) if body is not None else None,headers=headers)
        response = conn.getresponse()
        if response.getheader("Set-Cookie"):
            self.cookie=response.getheader("Set-Cookie").split(";")[0]
        data = response.read()
        conn.close()
        return response.status,data

    def test_setup_progress_and_access(self):
        self.assertEqual(self.request("/")[0],200)
        self.assertEqual(self.request("/info")[0],401)
        self.assertEqual(self.request("/auth",{"token":self.token},"https://example.com")[0],403)
        self.assertEqual(self.request("/auth",{"token":self.token})[0],200)
        self.assertEqual(self.request("/auth",{"token":self.token})[0],403)
        secret = json.loads(self.request("/info")[1])["totp"]
        data={"hostname":"test.example","port":8443,"database":"local","tls":"generate",
              "username":"admin","password":"testing-only-password","confirm":True,"otp":otp_at(secret,int(time.time())//30)}
        self.assertEqual(self.request("/apply",data)[0],202)
        self.assertEqual(self.read()["totp_secret"],secret)
        self.tell({"progress":"test"}); self.tell({"url":"https://test.example:8443"})
        for _ in range(10):
            state = json.loads(self.request("/status")[1])
            if state["phase"] == "done":
                break
            time.sleep(.05)
        self.assertEqual(state["steps"],["test"])
        self.assertEqual(state["phase"],"done")
        self.assertEqual(self.request("/apply",data)[0],409)

    def test_port_and_host_validation(self):
        for host in ("a/b","a;b", "evil\n.example","*"):
            with self.assertRaises(ValueError):
                hostname(host)
        self.assertIn("port=55438",database_url({"database":"local"}))
        self.assertIn("p%40ss",database_url(dict(database="remote",db_host="db",db_port=5432,db_name="hst",
                                                  db_user="hst",db_password="p@ss")))

if __name__ == "__main__":
    unittest.main()

