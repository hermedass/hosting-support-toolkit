"""Run with python -m pytest tests/test_central.py."""
import secrets
import os
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient


@pytest.fixture
def hub(tmp_path, monkeypatch):
    # Use a private test engine even when imported alongside other test modules.
    monkeypatch.setenv("HST_SECRET_KEY",secrets.token_urlsafe(48))
    from sqlalchemy import create_engine, text
    from central import db
    from central.bootstrap import bootstrap
    from central.app import app
    from central.identity import attempts
    from central.security import new_factor
    import central.bootstrap as setup_module
    pg_url = os.environ.get("HST_TEST_POSTGRES_URL")
    if pg_url:
        schema = "hst_test_" + secrets.token_hex(10)
        admin_engine = create_engine(pg_url)
        with admin_engine.begin() as conn:
            conn.execute(text("CREATE SCHEMA " + schema))
        engine = create_engine(pg_url,connect_args={"options":"-csearch_path="+schema})
    else:
        engine = create_engine("sqlite:///"+str(tmp_path/"hub.db"),connect_args={"check_same_thread":False})
    original = db.engine
    monkeypatch.setattr(setup_module,"engine",engine)
    db.Session.configure(bind=engine)
    factor = new_factor()
    bootstrap("admin","a-dedicated-password",factor)
    attempts.clear()
    with TestClient(app,base_url="https://testserver") as client:
        yield client,factor
    db.Session.configure(bind=original)
    engine.dispose()
    if pg_url:
        with admin_engine.begin() as conn:
            conn.execute(text("DROP SCHEMA " + schema + " CASCADE"))
        admin_engine.dispose()


def login(client, username, password, factor):
    from central.security import otp_code
    from central.db import now
    result = client.post("/api/v1/sessions",json={"username":username,"password":password,
                         "otp":otp_code(factor,now()//30)})
    assert result.status_code==200,result.text
    return {"X-CSRF-Token":result.json()["csrf"]}


def server(client, headers, name):
    created = client.post("/api/v1/servers",json={"name":name},headers=headers)
    assert created.status_code==201, created.text
    data = {"token":created.json()["enrollment_token"]}
    result = client.post("/api/v1/agent/enroll",json=data)
    assert result.status_code==200,result.text
    assert client.post("/api/v1/agent/enroll",json=data).status_code==401
    return created.json()["id"],{"Authorization":"Bearer "+result.json()["agent_token"]}


def batch(name="demo"):
    return {"batch_id":secrets.token_hex(12),"observed_at":datetime.now(timezone.utc).isoformat(),
            "hostname":"local","capabilities":{"cpanel":True},"metrics":{"disk_percent":98},
            "inventory_complete":True,
            "accounts":[{"username":name,"domain":"example.test","uid":1001,"metrics":{"cpu_percent":90},
                         "events":[{"kind":"http_503","severity":"critical","message":"HTTP 503","count":3}]}]}


def test_monitoring_lifecycle(hub):
    client,factor = hub
    api = "/api/v1"
    assert client.get(api+"/health").status_code==200
    assert client.get(api+"/accounts").status_code==401
    headers = login(client,"admin","a-dedicated-password",factor)
    assert client.post(api+"/servers",json={"name":"missing csrf"}).status_code==403
    sid,agent = server(client,headers,"first")
    payload = batch()
    payload["accounts"][0]["metrics"].update(http_requests=12, http_2xx=10, http_5xx=2)
    assert client.post(api+"/agent/batches",json=payload).status_code==401
    response = client.post(api+"/agent/batches",headers=agent,json=payload)
    assert response.status_code==200,response.text
    assert client.post(api+"/agent/batches",headers=agent,json=payload).json()["status"]=="duplicate"
    overview = client.get(api+"/overview").json()
    assert (overview["online"],overview["accounts"],overview["alerts"])==(1,1,2)
    account = client.get(api+"/accounts?q=example.test").json()[0]["id"]
    dashboard = client.get(api+"/control-center").json()
    assert dashboard["rankings"]["cpu_percent"] == [{"id":account,"username":"demo","value":90}]
    assert dashboard["traffic"][0]["requests"] == 12
    assert dashboard["traffic"][0]["http_2xx"] == 10
    assert dashboard["top_domains"][0]["domain"] == "example.test"
    assert client.get(api+"/events").json()[0]["account_id"] == account
    path = f"{api}/accounts/{account}"
    assert len(client.get(path+"/history").json())==1
    assert client.get(path+"/report").json()["correlations"][0]["occurrences"]==3
    assert client.post(path+"/notes",headers=headers,json={"text":"investigated"}).status_code==201
    assert client.get(path+"/notes").json()[0]["text"]=="investigated"
    request = client.post(path+"/backup-catalog",headers=headers)
    assert request.status_code == 202, request.text
    catalog_id = request.json()["id"]
    assert client.post(path+"/backup-catalog",headers=headers).json()["id"] == catalog_id
    assert client.get(api+"/agent/operations",headers=agent).json() == []
    job = client.get(api+"/agent/operations?catalog=true",headers=agent).json()[0]
    assert (job["id"],job["username"],job["uid"]) == (catalog_id,"demo",1001)
    catalogs = {"jet_catalog":[{"size_bytes":10}],"cpanel_archives":[]}
    assert client.post(f"{api}/agent/operations/{catalog_id}",headers=agent,
                       json={"status":"success","result":catalogs}).status_code == 200
    assert client.get(f"{api}/operations/{catalog_id}").json()["result"] == catalogs
    op = dict(kind="diagnostics",account_id=account,confirmation=True,idempotency_key="test-key-0001")
    result = client.post(api+"/operations",headers=headers,json=op)
    assert result.status_code==202, result.text
    jobid = result.json()["id"]
    assert client.post(api+"/operations",headers=headers,json=op).json()["id"]==jobid
    jobs = client.get(api+"/agent/operations",headers=agent).json()
    assert jobs[0]["username"]=="demo" and jobs[0]["uid"]==1001
    assert client.get(api+"/agent/operations",headers=agent).json()==[]
    assert client.post(f"{api}/agent/operations/{jobid}",headers=agent,json={"status":"success","result":{"ok":True}}).status_code==200
    assert client.get(f"{api}/operations/{jobid}").json()["status"]=="success"
    assert client.post(api+"/operations",headers=headers,json={**op,"kind":"backup_home","idempotency_key":"backup-0001"}).status_code==401
    assert client.post(api+"/agent/batches",headers=agent,json={**batch(),"accounts":[]}).status_code==200
    assert client.get(api+"/accounts").json()==[]
    assert client.get(path).json()["stale"]
    assert len(client.get(api+"/alerts").json())==1


def test_account_live_samples_and_diagnosis(hub):
    client, factor = hub
    api = "/api/v1"
    headers = login(client, "admin", "a-dedicated-password", factor)
    _, agent = server(client, headers, "monitored")
    _, other = server(client, headers, "other")
    data = batch()
    data["accounts"][0]["events"].append(dict(kind="php_memory", message="PHP memory limit exhausted",
                                             severity="critical", source="error"))
    assert client.post(api+"/agent/batches", json=data, headers=agent).status_code == 200
    aid = client.get(api+"/accounts").json()[0]["id"]
    path = f"{api}/accounts/{aid}"
    assert client.get(path+"/live").json()["samples"] == []
    assert client.get(api+"/agent/live-targets",headers=other).json()["targets"] == []
    target, = client.get(api+"/agent/live-targets",headers=agent).json()["targets"]
    assert (target["uid"],target["account_id"]) == (1001,aid)
    payload = dict(observed_at=data["observed_at"], readings=[dict(account_id=aid,uid=1001,memory_bytes=4096)])
    for token, count in [(other,0),(agent,1),(agent,1)]:
        assert client.post(api+"/agent/live-samples",headers=token,json=payload).json()["accepted"] == count
    payload["readings"][0]["uid"] = 2000
    assert client.post(api+"/agent/live-samples",headers=agent,json=payload).json()["accepted"] == 0
    point, = client.get(path+"/live").json()["samples"]
    assert point["metrics"]["memory_bytes"] == 4096
    event, = client.get(path+"/logs",params={"q":"۵۰۳","errors_only":True}).json()
    assert client.get(path+"/logs",params={"q":"unmatched"}).json() == []
    report = client.get(path+f"/logs/{event['id']}/diagnosis").json()
    assert report["event"]["id"] == event["id"] and report["possible_causes"]
    assert any("PHP" in e["detail"] for e in report["evidence"])
    url = path+f"/inspect?event_id={event['id']}"
    job = client.post(url,headers=headers)
    assert job.status_code == 202
    jid = job.json()["id"]
    assert client.post(url,headers=headers).json()["id"] == jid
    assert client.get(api+"/agent/inspections",headers=other).json()==[]
    assert client.get(api+"/agent/operations",headers=agent).json()==[]
    claimed, = client.get(api+"/agent/inspections",headers=agent).json()
    assert claimed["id"]==jid and claimed["params"]["kind"]=="http_503"
    result = {"observed_at":data["observed_at"],"metrics":{"memory_bytes":0},"sources":[]}
    assert client.post(f"{api}/agent/operations/{jid}",headers=agent,json={"status":"success","result":result}).status_code==200
    assert client.get(f"{api}/operations/{jid}").json()["result"]==result
    assert client.get(path+f"/logs/{event['id']}/diagnosis").json()["last_inspection"]==result
    assert client.post(api+"/agent/batches", json=batch(), headers=other).status_code == 200
    other_aid = next(a["id"] for a in client.get(api+"/accounts").json() if a["id"]!=aid)
    assert client.get(f"{api}/accounts/{other_aid}/logs/{event['id']}/diagnosis").status_code == 404
    assert client.post(f"{api}/accounts/{other_aid}/inspect?event_id={event['id']}",headers=headers).status_code==404
    other_event, = client.get(f"{api}/accounts/{other_aid}/logs").json()
    unknown = client.get(f"{api}/accounts/{other_aid}/logs/{other_event['id']}/diagnosis").json()
    assert unknown["possible_causes"] == []


def test_server_isolation_and_revoke(hub):
    client,factor = hub
    api = "/api/v1"
    headers = login(client,"admin","a-dedicated-password",factor)
    sa,a = server(client,headers,"A")
    sb,b = server(client,headers,"B")
    for cred in (a,b):
        assert client.post(api+"/agent/batches",headers=cred,json=batch()).status_code==200
    ids = {x["server_id"]:x["id"] for x in client.get(api+"/accounts").json()}
    assert len(ids)==2
    account = client.post(api+"/operators",headers=headers,json={"username":"reader","password":"reader-test-secret",
                          "server_ids":[sa],"role":"support"})
    assert account.status_code==201,account.text
    assert client.delete(f"{api}/servers/{sb}/credential",headers=headers).status_code==200
    assert client.post(api+"/agent/batches",headers=b,json=batch()).status_code==401
    assert client.delete(api+"/sessions",headers=headers).status_code==200
    reader = login(client,"reader","reader-test-secret",account.json()["totp_secret"])
    assert [x["id"] for x in client.get(api+"/accounts").json()]==[ids[sa]]
    for suffix in ("","/history","/report","/notes","/logs"):
        assert client.get(f"{api}/accounts/{ids[sb]}{suffix}").status_code==404
    assert client.get(api+"/audit").status_code==403
    assert client.post(api+"/servers",headers=reader,json={"name":"forbidden"}).status_code==403
    assert client.get(api+"/overview").json()["servers"]==1
    assert client.get(f"{api}/control-center?server_id={sb}").status_code == 404
    assert client.get(f"{api}/accounts/{ids[sb]}/live").status_code == 404
    ranking = client.get(api+"/control-center").json()["rankings"]["cpu_percent"]
    assert [row["id"] for row in ranking] == [ids[sa]]
    assert {row["server_id"] for row in client.get(api+"/events").json()} == {sa}


def test_factor_replay_and_secret_redaction(hub):
    client,factor=hub
    headers=login(client,"admin","a-dedicated-password",factor)
    from central.security import otp_code
    from central.db import now
    result=client.post("/api/v1/sessions",json=dict(username="admin",password="a-dedicated-password",otp=otp_code(factor,now()//30)))
    assert result.status_code==401
    bad=client.post("/api/v1/sessions",json=dict(username="admin",password="secret-redact-me",otp="bad"))
    assert bad.status_code==422 and "secret-redact-me" not in bad.text


def test_reports_analysis_and_reused_login(hub,monkeypatch):
    client,factor=hub
    api="/api/v1"
    headers=login(client,"admin","a-dedicated-password",factor)
    sid,agent=server(client,headers,"east")
    old=batch()
    old["accounts"][0]["services"]={"databases":{"names":["private_db"]}}
    assert client.post(api+"/agent/batches",headers=agent,json=old).status_code==200
    aid=client.get(api+"/accounts").json()[0]["id"]
    path=f"{api}/accounts/{aid}"
    assert client.post(path+"/notes",headers=headers,json={"text":"internal ticket"}).status_code==201
    report=client.get(path+"/report?audience=support").json()
    assert "private_db" not in str(report) and "internal ticket" not in str(report) and "east" not in str(report)
    assert "cpu_percent" in client.get(path+"/report").json()["metric_summary"]
    assert client.get(path+"/report?format=csv").text.startswith("\ufefffield,value")
    assert client.get(path+"/report?format=html").headers["content-type"].startswith("text/html")
    assert {e["type"] for e in client.get(path+"/timeline").json()}=={"note","event","alert"}
    monkeypatch.delenv("HST_OLLAMA_MODEL",raising=False)
    question={"question":"Check PHP", "hours":24}
    assert client.post(path+"/analysis",headers=headers,json=question).json()["source"]=="rules"
    from central import assistant
    monkeypatch.setenv("HST_OLLAMA_MODEL","test")
    def fake_answer(model,request,facts):
        assert "internal ticket" not in str(facts) and "private_db" not in str(facts)
        return "Summary"
    monkeypatch.setattr(assistant,"local_answer",fake_answer)
    assert client.post(path+"/analysis",headers=headers,json=question).json()["answer"]=="Summary"
    new=batch()
    new["accounts"][0]["uid"]=2002
    new["accounts"][0]["events"]=[]
    assert client.post(api+"/agent/batches",headers=agent,json=new).status_code==200
    new_id=client.get(api+"/accounts").json()[0]["id"]
    assert new_id!=aid and client.get(path).json()["stale"]
    assert client.get(f"{api}/accounts/{new_id}/notes").json()==[]
    assert client.get(f"{api}/accounts/{new_id}/logs").json()==[]
    assert client.get(path).json()["username"]=="demo"


def test_operations_thresholds_and_limits(hub):
    from central.db import now
    from central.security import otp_code
    client,factor=hub
    api="/api/v1"
    headers=login(client,"admin","a-dedicated-password",factor)
    sid,credentials=server(client,headers,"east")
    sid2,_=server(client,headers,"west")
    assert client.put(f"{api}/servers/{sid}/thresholds/cpu_percent",json={"warning":60,"critical":70},headers=headers).status_code==200
    assert client.post(api+"/agent/batches",headers=credentials,json=batch()).status_code==200
    assert client.get(f"{api}/overview?server_id={sid2}").json()["alerts"]==0
    assert client.get(f"{api}/overview?server_id={sid}").json()["critical"]==2
    aid=client.get(api+"/accounts").json()[0]["id"]
    op={"kind":"backup_home","idempotency_key":"backup-00000001","confirmation":True,"account_id":aid}
    assert client.post(api+"/operations",headers=headers,json=op).status_code==401
    result=client.post(api+"/operations",headers=headers,json={**op,"otp":otp_code(factor,now()//30+1)})
    assert result.status_code==202, result.text
    assert client.get(api+"/agent/operations",headers=credentials).json()[0]["uid"]==1001
    assert client.get(f"{api}/operations?server_id={sid2}").json()==[]
    assert client.post(api+"/sessions",content=b"x"*300000).status_code==413
    assert client.post(api+"/agent/batches",headers=credentials,json={**batch(),"observed_at":"2000-01-01T00:00:00Z"}).status_code==422
