import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from agent import adapters, logreader, lve, metrics, runtime
from agent.transport import Hub, Store


class AgentTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.put("etc/passwd", "alice:x:1001:101::/home/alice:/bin/sh\nbob:x:1002:102::/home/bob:/bin/sh\n")
        self.put("var/cpanel/users/alice", "DNS=alpha.example\nIP=192.0.2.1\nPLAN=small\n")
        self.put("etc/userdomains", "alpha.example: alice\nblog.example: alice\n../../private: alice\n")
        self.put("usr/local/directadmin/data/users/bob/user.conf", "domain=beta.example\nsuspended=yes\nquota=50\n")
        self.put("usr/local/directadmin/data/users/bob/user.usage", "quota=12.5\nmysql=5\nnemails=4\n")
        self.put("usr/local/directadmin/data/users/bob/domains.list", "beta.example\n")

    def put(self, rel, data):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(data, encoding="utf-8")
        return path

    def test_inventory_and_no_sensitive_data(self):
        self.put("var/cpanel/databases/alice.json", json.dumps({
            "MYSQL":{"owner":"alice","dbs":{"store":{}},"dbusers":{"private":{}}}}))
        rows, panels = adapters.discover(self.root)
        self.assertCountEqual(panels, ["DirectAdmin","cPanel"])
        self.assertEqual(rows["alice"]["domains"], ["alpha.example","blog.example"])
        self.assertNotIn("private", json.dumps(rows["alice"]))
        self.assertEqual(rows["alice"]["services"]["databases"]["mysql"]["names"], ["store"])
        self.assertEqual(rows["bob"]["uid"], 1002)
        self.assertEqual(rows["bob"]["status"], "suspended")
        self.assertEqual(rows["bob"]["metrics"]["disk_percent"], 25)
        self.put("etc/passwd", "alice:x:1001:101::/home/alice:/bin/sh\nalias:x:1001:101::/var/alias:/bin/sh\n")
        self.assertIsNone(adapters.discover(self.root)[0]["alice"]["uid"])

    def test_proc_samples_and_pid_reuse(self):
        rows, _ = adapters.discover(self.root)
        self.put("proc/uptime", "400 350\n")
        self.put("proc/12/status", "Uid:\t1001\t1001\t1001\t1001\n")
        self.put("proc/12/io", "read_bytes: 512\nwrite_bytes: 0\n")
        def write_stat(ticks, start):
            fields = ["0"] * 22
            fields[0], fields[11], fields[19], fields[21] = "S", str(ticks), str(start), "4"
            self.put("proc/12/stat","12 (php worker) " + " ".join(fields))
        write_stat(20, 10)
        before = metrics.process_metrics(self.root,rows,{},None,100,4096)
        self.assertNotIn("cpu_percent",rows["alice"]["processes"][0])
        self.assertEqual(rows["alice"]["metrics"]["memory_bytes"],16384)
        write_stat(80, 10)
        rows, _ = adapters.discover(self.root)
        after = metrics.process_metrics(self.root,rows,before,1,100,4096)
        self.assertEqual(rows["alice"]["metrics"]["cpu_percent"],60.0)
        self.assertEqual(rows["bob"]["processes"], [])
        write_stat(90, 50)
        rows, _ = adapters.discover(self.root)
        metrics.process_metrics(self.root,rows,after,1,100,4096)
        self.assertNotIn("cpu_percent", rows["alice"]["processes"][0])

    def test_live_rss_only_for_verified_account(self):
        from agent.live import sample
        self.put("proc/31/status", "Uid: 1001 1001 1001 1001\nVmRSS: 512 kB\n")
        self.put("proc/32/status", "Uid: 1002 1002 1002 1002\nVmRSS: 2048 kB\n")
        target = dict(account_id=42, uid=1001, username="alice")
        assert sample([target],self.root)==[dict(account_id=42,uid=1001,memory_bytes=524288,process_count=1)]
        assert sample([dict(target,uid=1002)],self.root)==[]

    def test_classified_incremental_logs(self):
        rows, _ = adapters.discover(self.root)
        path = self.put("etc/apache2/logs/domlogs/alpha.example", "old data\n")
        when = "2026-01-01T10:00:00+00:00"
        events, offsets = logreader.inspect(self.root, rows, {}, when)
        self.assertEqual(events, [])
        with path.open("ab") as f:
            f.write(b'192.0.2.1 - - [01/Jan/2026:10:00:00 +0000] "GET /?token=private HTTP/1.1" 503 0\n' * 2)
        events, current = logreader.inspect(self.root, rows, offsets, when)
        self.assertEqual((events[0]["kind"], events[0]["username"], events[0]["count"]), ("http_503","alice",2))
        self.assertNotIn("private",json.dumps(events))
        self.assertEqual(logreader.inspect(self.root, rows, current, when)[0], [])
        rows["bob"]["domains"].append("alpha.example")
        self.assertEqual(logreader.inspect(self.root, rows, offsets, when)[0], [])

    def test_scoped_inspection_reads_real_log_evidence(self):
        from agent.inspection import inspect_account, error_time
        rows,_ = adapters.discover(self.root)
        self.put("proc/31/status","Uid: 1001\nVmRSS: 512 kB\n")
        prefix="[Thu Jan 01 10:00:00.001200 2026] [authz_core:error] [pid 17] [client 127.0.0.1] AH01630: client denied by server configuration: "
        self.put("etc/apache2/logs/error_log",prefix+"/home/bob/secret\n"+prefix+"/home/alice/private\n")
        payload=inspect_account(rows["alice"],rows,"/home/alice",dict(stamp=error_time(prefix.encode()),domain="alpha.example",kind="http_403"),self.root)
        records=[item for source in payload["sources"] for item in source["records"]]
        assert len(records)==1 and records[0]["excerpt"]=="Apache AH01630"
        assert records[0]["scope"]=="account" and "private" not in json.dumps(records)
        assert payload["metrics"]["memory_bytes"]==524288

    def test_waf_evidence_survives_split_collection(self):
        from agent import waf
        path=self.put(waf.RELATIVE,"existing\n")
        owners={"alpha.example":{"alice"}}
        a,b,c={},{},{}
        assert waf.collect(self.root,owners,{},a)==[]
        with path.open("ab") as f:
            f.write(b'--abc01234-A--\n[15/Dec/2026:19:41:53 +0330] tx-test-12 127.0.0.1 80 127.0.0.2 80\n'
                    b'--abc01234-B--\nPOST /?private=secret HTTP/1.1\nHost: alpha.example\nCookie: confidential\n')
        assert waf.collect(self.root,owners,a,b)==[]
        with path.open("ab") as f:
            f.write(b'--abc01234-H--\nMessage: Access denied with code 403 (phase 2). [id "12345"]\n--abc01234-Z--\n')
        event,=waf.collect(self.root,owners,b,c)
        assert (event["method"],event["rule_id"],event["transaction_id"],event["username"])==("POST","12345","tx-test-12","alice")
        assert not any(word in json.dumps([a,b,c,event]) for word in ("secret","confidential"))
        assert waf.collect(self.root,{"alpha.example":{"alice","bob"}},b,{})==[]

    def test_live_request_interval(self):
        from agent.live import web_interval
        target=dict(account_id=7,username="alice",uid=1001)
        log=self.put("etc/apache2/logs/domlogs/alpha.example","")
        counts,state=web_interval(self.root,[target],{})
        assert counts=={}
        with log.open("ab") as f:
            f.write(b'127.0.0.1 - - [15/Dec/2026:19:41:53 +0330] "GET / HTTP/1.1" 503 2\n')
        counts,state=web_interval(self.root,[target],state)
        assert counts[7]=={"http_requests":1,"http_5xx":1}
        assert web_interval(self.root,[target],state)[0][7]["http_requests"]==0

    def test_cron_backup_and_lve(self):
        self.put("var/spool/cron/alice", "PASSWORD=x\n@daily /bin/private\n*/5 * * * * /secret\n")
        self.assertEqual(adapters.cron_summary(self.root,"alice"),{"count":2,"schedules":["@daily","*/5 * * * *"]})
        self.put("backup/2026-01-01/accounts/alice.tar.gz", "1")
        self.put("backup/2026-01-03/accounts/alice.tar.gz", "123")
        result = adapters.backup_metadata(self.root, {"alice"})
        self.assertEqual(result["alice"]["bytes"],3)
        rows,_ = adapters.discover(self.root)
        file = self.put("proc/lve/list","10:LVE lEP EP MEMPHY lCPU\n0,1001 20 2 10 10000\n")
        self.assertTrue(lve.collect(file,rows))
        self.assertEqual(rows["alice"]["metrics"]["entry_process_limit"],20)
        self.assertEqual(rows["alice"]["metrics"]["lve_memory_bytes"],40960)

    def test_transport_limits_and_retry(self):
        with self.assertRaises(ValueError):
            Hub("http://server.example")
        with self.assertRaises(ValueError):
            Hub("https://user:pass@server.example")
        store = Store(self.root / "test.sqlite")
        self.addCleanup(store.db.close)
        store.stage([b'{"batch_id":1}'],{"log":[1,2,3]})
        sent = []
        class FakeHub:
            def request(self, route, payload):
                sent.append(payload)
                if len(sent) == 1:
                    raise OSError("down")
        with self.assertRaises(OSError):
            store.flush(FakeHub())
        store.flush(FakeHub())
        self.assertEqual(sent, [b'{"batch_id":1}']*2)
        self.assertEqual(store.checkpoints(), {"log":[1,2,3]})
        self.assertEqual(store.db.execute("SELECT COUNT(*) FROM queue").fetchone()[0],0)

    def test_job_binds_uid_and_rejects_reuse(self):
        rows, panels = adapters.discover(self.root)
        with patch("agent.runtime.adapters.discover",return_value=(rows,panels)):
            for uid in (500, None, "1001", True):
                with self.assertRaisesRegex(ValueError, "identity"):
                    runtime.dispatch({"username":"alice","kind":"backup_home","uid":uid},{})

    def test_email_counts_and_panel_changes(self):
        self.put("proc/uptime","0 0\n")
        log = self.put("var/log/exim_mainlog", "")
        with patch("agent.runtime.os.sysconf",side_effect=[100,4096],create=True), patch("agent.metrics.service_states",return_value={}):
            sampler = runtime.Sampler(self.root)
            _, state = sampler.snapshot({}, {})
            with log.open("a") as f:
                f.write("2026-01-01 01:02:03 q-id <= sender@alpha.example H=local P=esmtpsa A=dovecot_login:id@alpha.example S=12 T=private\n")
            self.put("var/cpanel/users/alice","DNS=alpha.example\nPLAN=larger\n")
            batch = json.loads(sampler.snapshot({},state)[0][0])
        row = next(r for r in batch["accounts"] if r["username"]=="alice")
        self.assertEqual(row["metrics"]["authenticated_mail_submissions"],1)
        self.assertEqual(batch["events"][0]["kind"],"account_changed")
        self.assertNotIn("sender@",json.dumps(batch))

    def test_end_to_end_batch(self):
        self.put("proc/stat","cpu 100 0 100 800 0 0 0 0\n")
        self.put("proc/meminfo","MemTotal: 1000 kB\nMemAvailable: 600 kB\n")
        self.put("proc/loadavg","0.1 0.2 0.3 1/100 1001\n")
        with patch("agent.runtime.os.sysconf",side_effect=[100,4096],create=True), patch("agent.metrics.service_states",return_value={"nginx":"active"}):
            sampler = runtime.Sampler(self.root)
            batches, _ = sampler.snapshot({}, {})
            self.put("proc/stat","cpu 120 0 100 880 0 0 0 0\n")
            batches, _ = sampler.snapshot({}, {})
        batch = json.loads(batches[0])
        self.assertTrue(batch["inventory_complete"])
        self.assertEqual(batch["metrics"]["cpu_percent"],20)
        self.assertEqual(batch["metrics"]["memory_percent"],40)
        self.assertEqual(len(batch["accounts"]),2)
        self.assertEqual(batch["services"],{"nginx":"active"})


if __name__ == "__main__":
    unittest.main()
