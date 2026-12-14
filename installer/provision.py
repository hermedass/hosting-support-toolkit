"""Fixed deployment operations. Install state belongs exclusively to this package."""
import ipaddress
import json
import os
from pathlib import Path
import pwd
import secrets
import shutil
import socket
import subprocess
import tempfile
import time

from settings import check_free, database_url, validate

BASE = Path("/opt/hosting-support-toolkit")
CFG = Path("/etc/hosting-support-toolkit")
NGINX = Path("/etc/nginx/hst-panel")
UNITS = Path("/etc/systemd/system")
PGDATA = Path("/var/lib/pgsql/hst-panel")
PGSOCK = "/run/postgresql"
PGPORT = "55438"


class InstallError(Exception):
    pass


def run(argv, *, user=None, content=None, env=None, cwd=None, timeout=120, required=True):
    identity = {}
    if user:
        account = pwd.getpwnam(user)
        identity = dict(user=account.pw_uid, group=account.pw_gid, extra_groups=[])
    try:
        proc = subprocess.run(list(map(str,argv)), input=content, capture_output=True, encoding="utf-8",
                              errors="replace", timeout=timeout, env=env, cwd=cwd, **identity)
    except subprocess.TimeoutExpired as exc:
        raise InstallError(f"مهلت اجرای {Path(argv[0]).name} پایان یافت.") from exc
    if required and proc.returncode:
        # Arguments, stdout and stderr may contain database credentials or private keys.
        raise InstallError(f"اجرای {Path(argv[0]).name} با کد {proc.returncode} متوقف شد.")
    return proc


def save(path, text, mode=0o600):
    with tempfile.NamedTemporaryFile(mode="w",dir=path.parent,encoding="utf-8",delete=False) as temp:
        temp.write(text)
        temp.flush()
        os.fsync(temp.fileno())
        os.fchmod(temp.fileno(),mode)
    os.replace(temp.name,path)


def enable_unit(name):
    shutil.copyfile(BASE/"deploy"/name,UNITS/name)
    os.chmod(UNITS/name,0o644)
    run(["restorecon",UNITS/name])
    run(["systemctl","daemon-reload"])


def local_postgres():
    run(["dnf","install","-y","postgresql-server"], timeout=900)
    if not Path(PGSOCK).is_dir():
        run(["install","-d","-m","0755","-o","postgres","-g","postgres",PGSOCK])
    if not (PGDATA/"PG_VERSION").exists():
        run(["install","-d","-m","0700","-o","postgres","-g","postgres",PGDATA])
        run(["restorecon","-RF",PGDATA,PGSOCK])
        run(["initdb","-D",PGDATA,"--encoding=UTF8","--locale=C","--auth-local=peer","--auth-host=reject"],
            user="postgres",cwd="/")
    enable_unit("hst-pg.service")
    run(["systemctl","enable","--now","hst-pg.service"])
    args = ["-h",PGSOCK,"-p",PGPORT]
    for _ in range(30):
        if run(["pg_isready",*args],required=False).returncode == 0:
            break
        time.sleep(1)
    else:
        raise InstallError("PostgreSQL آماده نشد. journalctl -u hst-pg را بررسی کنید.")
    def sql(statement):
        return run(["psql",*args,"-XAt","-v","ON_ERROR_STOP=1","-d","postgres","-c",statement],
                   user="postgres",cwd="/").stdout.strip()
    if not sql("SELECT 1 FROM pg_roles WHERE rolname='hstpanel'"):
        sql("CREATE ROLE hstpanel LOGIN")
    if not sql("SELECT 1 FROM pg_database WHERE datname='hstpanel'"):
        sql("CREATE DATABASE hstpanel OWNER hstpanel")


def configure_tls(data):
    NGINX.mkdir(exist_ok=True,mode=0o700)
    cert = NGINX/"fullchain.pem"
    key = NGINX/"key.pem"
    if data["tls"] == "generate":
        host = data["hostname"]
        try:
            ipaddress.ip_address(host)
            kind = "IP"
        except ValueError:
            kind = "DNS"
        run(["openssl","req","-x509","-newkey","rsa:3072","-sha256","-nodes","-days","365",
             "-subj","/CN="+host,"-addext","subjectAltName="+kind+":"+host,
             "-addext","basicConstraints=critical,CA:FALSE","-keyout",key,"-out",cert])
    else:
        save(cert,data["certificate"])
        save(key,data["private_key"])
    os.chmod(key,0o600)
    os.chmod(cert,0o644)
    run(["openssl","x509","-in",cert,"-noout","-checkend","0"])
    public = run(["openssl","x509","-in",cert,"-pubkey","-noout"]).stdout
    private = run(["openssl","pkey","-in",key,"-passin","pass:","-pubout"]).stdout
    if public != private:
        raise InstallError("کلید خصوصی با گواهی هم‌خوانی ندارد.")


def port_labeled(port):
    for line in run(["semanage","port","-l"]).stdout.splitlines():
        fields = line.split(None,2)
        if fields[:2] == ["http_port_t","tcp"]:
            for span in fields[2].split(","):
                limits = [int(n) for n in span.strip().split("-")]
                if limits[0] <= port <= limits[-1]:
                    return True
    return False


def network_policy(port, undo):
    if (shutil.which("selinuxenabled") and run(["selinuxenabled"],required=False).returncode == 0):
        if not port_labeled(port):
            run(["semanage","port","-a","-t","http_port_t","-p","tcp",str(port)])
            undo.append(["semanage","port","-d","-p","tcp",str(port)])
        if not run(["getsebool","httpd_can_network_connect"]).stdout.strip().endswith(" on"):
            run(["setsebool","-P","httpd_can_network_connect","on"])
            undo.append(["setsebool","-P","httpd_can_network_connect","off"])


def firewall(port, undo):
    if not shutil.which("firewall-cmd") or run(["firewall-cmd","--state"],required=False).returncode:
        return
    zone = "--zone="+run(["firewall-cmd","--get-default-zone"]).stdout.strip()
    for flags in ([],["--permanent"]):
        base = ["firewall-cmd",zone,*flags]
        if run(base+[f"--query-port={port}/tcp"],required=False).returncode:
            run(base+[f"--add-port={port}/tcp"])
            undo.append(base+[f"--remove-port={port}/tcp"])


def install(payload, progress):
    if (CFG/"installed").exists():
        raise InstallError("نصب قبلاً پایان یافته است.")
    data = validate(payload)
    port, host = data["port"], data["hostname"]
    check_free(port)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0))
        api_port = sock.getsockname()[1]
    if api_port == port:
        raise InstallError("تداخل پورت موقت. نصب را دوباره اجرا کنید.")
    progress("بررسی پورت و آماده‌سازی گواهی")
    configure_tls(data)
    progress("بررسی اتصال و مجوز پایگاه داده")
    if data["database"] == "local":
        local_postgres()
    secret_path = CFG/"secret"
    if not secret_path.exists():
        save(secret_path,secrets.token_urlsafe(48))
    env = {"HST_SECRET_KEY":secret_path.read_text(), "HST_DATABASE_URL":database_url(data),
           "HST_API_PORT":str(api_port),"PYTHONDONTWRITEBYTECODE":"1"}
    save(CFG/"central.env","".join(k+"="+v+"\n" for k,v in env.items()))
    runtime = dict(env, PATH="/usr/bin:/bin",HOME="/var/lib/hst-panel",LANG="C.UTF-8")
    python = BASE/"venv/bin/python"
    run([python,"-c","from central.db import Base, engine; Base.metadata.create_all(engine)"],
        user="hstpanel",env=runtime,cwd=BASE)
    conf = (BASE/"deploy/nginx.conf.in").read_text().replace("@HOST@",host).replace("@PORT@",str(port)).replace("@API_PORT@",str(api_port))
    save(NGINX/"nginx.conf",conf)
    run(["restorecon","-RF",NGINX])
    enable_unit("hst-api.service")
    enable_unit("hst-web.service")
    undo = []
    url = f"https://{host}:{port}"
    try:
        progress("اعمال مجوزهای SELinux و راه‌اندازی سرویس‌ها")
        network_policy(port,undo)
        for unit in ("hst-api","hst-web"):
            undo.append(["systemctl","disable","--now",unit])
            run(["systemctl","enable","--now",unit])
        progress("آزمون HTTPS و سلامت هسته")
        command = ["curl","--noproxy","*","--silent","--fail","--max-time","3",
                   "--resolve",f"{host}:{port}:127.0.0.1"]
        if data["tls"] == "generate":
            command += ["--cacert",NGINX/"fullchain.pem"]
        for _ in range(20):
            result = run(command+[url+"/api/v1/health"],required=False)
            if result.returncode == 0:
                try:
                    if json.loads(result.stdout).get("status") == "ok":
                        break
                except (ValueError,AttributeError):
                    pass
            time.sleep(1)
        else:
            raise InstallError("آزمون سلامت HTTPS ناموفق بود. نام دامنه، زنجیرهٔ اعتماد و journalctl -u hst-api -u hst-web را بررسی کنید.")
        progress("تنظیم پورت firewalld و ساخت مدیر اولیه")
        firewall(port,undo)
        run([python,"-m","central.bootstrap"], user="hstpanel",cwd=BASE,env=runtime,
            content=json.dumps({k:data[k] for k in ("username","password","totp_secret")}))
        save(CFG/"installed",url+"\n")
    except Exception:
        for cmd in reversed(undo):
            run(cmd,required=False)
        raise
    progress("آزمون سلامت موفق بود و نصب ثبت شد.")
    return url

