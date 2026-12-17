"""Read a bounded window of administrator-selected logs for one verified account."""
import datetime as dt
import os
from pathlib import Path
import re
import stat
import time

from . import adapters, live, waf

UTC = dt.timezone.utc
WINDOW = 120
TAIL = 1024 * 1024


def line_time(line, source):
    if source in ("access","waf"):
        match = ACCESS.search(line) if source=="access" else waf.HEADER.match(line)
        if match:
            try:
                return int(dt.datetime.strptime(match[1].decode("ascii"),"%d/%b/%Y:%H:%M:%S %z").timestamp())
            except (UnicodeError,ValueError):
                pass
        return None
    return error_time(line)


def log_window(f, source, stamp, historical):
    """Seek near the requested time in chronological logs. Report the actual bytes and timestamps inspected."""
    size = os.fstat(f.fileno()).st_size
    limit = 4*TAIL
    start = max(0,size-limit)
    if historical and size>limit:
        low,high = 0,size
        while high-low>limit//2:
            mid = (low+high)//2
            f.seek(mid)
            probe = f.read(128*1024).splitlines()[1:-1]
            found = next((t for line in probe if (t:=line_time(line,source)) is not None),None)
            if found is None:
                break
            if found < stamp-WINDOW:
                low=mid
            else:
                high=mid
            start=max(0,min(size-limit,low-128*1024))
    f.seek(start)
    block=f.read(limit)
    lines=block.splitlines()
    if start:
        lines=lines[1:]
    if block and not block.endswith(b"\n"):
        lines=lines[:-1]
    coverage=dict(partial=size>len(block),bytes_scanned=len(block),from_offset=start,file_bytes=size)
    for key,sequence in (("first_timestamp",lines),("last_timestamp",reversed(lines))):
        found=next((t for line in sequence if (t:=line_time(line,source)) is not None),None)
        if found is not None:
            coverage[key]=dt.datetime.fromtimestamp(found,UTC).isoformat()
    return lines,coverage


def account_log(path, home, uid):
    """Open a single-link account-owned file without following tenant-controlled symlinks."""
    parts = path.relative_to(home).parts
    if os.open not in os.supports_dir_fd:
        raise OSError("Directory-relative open unavailable")
    directory = os.open(home, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in parts[:-1]:
            child = os.open(part, os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
            os.close(directory)
            directory = child
        fd = os.open(parts[-1],os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,dir_fd=directory)
    finally:
        os.close(directory)
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_uid!=uid or info.st_nlink!=1:
        os.close(fd)
        raise PermissionError("Unverified account log")
    return os.fdopen(fd,"rb")
ACCESS = re.compile(rb'\[([^\]]{10,48})\] "(GET|POST|HEAD|PUT|DELETE|OPTIONS|PATCH) [^"\r\n]*" ([1-5]\d\d) (\d+|-)')
RULES = (
    (b"ah01630", "Apache AH01630", "Apache درخواست را طبق تنظیمات مجوز دسترسی رد کرده است."),
    (b"ah01797", "Apache AH01797", "قانون دسترسی Apache درخواست را رد کرده است."),
    (b"ah01276", "Apache AH01276", "فایل پیش‌فرض پوشه پیدا نشده و نمایش فهرست پوشه مجاز نیست."),
    (b"directory index of", "directory index", "وب‌سرور اجازهٔ نمایش فهرست پوشه را نداده است."),
    (b"permission denied", "Permission denied", "سیستم‌عامل اجازهٔ دسترسی لازم را به سرویس نداده است."),
    (b"modsecurity: access denied", "ModSecurity: Access denied", "قانون فایروال وب دسترسی را مسدود کرده است."),
    (b"connect() failed", "connect() failed", "اتصال وب‌سرور به سرویس پشت آن برقرار نشده است."),
    (b"ah01079", "Apache AH01079", "اتصال Apache به سرویس FastCGI برقرار نشده است."),
    (b"max_children", "pm.max_children", "PHP-FPM دربارهٔ ظرفیت پردازش‌های فرزند پیام ثبت کرده است."),
    (b"upstream timed out", "upstream timed out", "سرویس پشت وب‌سرور در مهلت مقرر پاسخ نداده است."),
    (b"allowed memory size", "Allowed memory size", "اسکریپت PHP به محدودیت حافظه رسیده است."),
    (b"php fatal error", "PHP Fatal error", "اجرای PHP با خطای مرگبار متوقف شده است."),
    (b"maximum execution time", "Maximum execution time", "زمان اجرای اسکریپت PHP از سقف مجاز گذشته است."),
    (b"too many connections", "Too many connections", "تعداد اتصال‌ها به سقف سرویس رسیده است."),
)


def error_time(line):
    head = line[:56].decode("ascii","ignore")
    if head.startswith("["):
        stamp = head[1:].partition("]")[0]
        formats = ("%a %b %d %H:%M:%S.%f %Y","%a %b %d %H:%M:%S %Y","%d-%b-%Y %H:%M:%S %z")
        if stamp.endswith(" UTC"):
            stamp = stamp[:-4]+" +0000"
        elif "/" in stamp.partition(" ")[2]:
            from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
            date, _, zone = stamp.rpartition(" ")
            try:
                return int(dt.datetime.strptime(date,"%d-%b-%Y %H:%M:%S").replace(tzinfo=ZoneInfo(zone)).timestamp())
            except (ValueError,ZoneInfoNotFoundError):
                return None
    else:
        stamp, formats = head[:19], ("%Y/%m/%d %H:%M:%S",)
    for fmt in formats:
        try:
            return int(dt.datetime.strptime(stamp,fmt).timestamp())
        except ValueError:
            continue
    return None


def request_path(line):
    match=re.search(rb'\] "[A-Z]+ (/[^ "\r\n]*) HTTP/[\d.]+"',line)
    if match:
        return re.split(rb'[?#]',match[1],1)[0][:2048].decode("utf-8","replace")
    return ""


def evidence(line, source, stamp, kind, home, domain):
    domain_match = source in ("access","error")
    if source=="access":
        hit = ACCESS.search(line)
        if not hit or not hit[3].startswith((b"4",b"5")):
            return
        code = hit[3].decode()
        if kind.startswith("http_") and kind!="http_"+code:
            return
        try:
            ts = int(dt.datetime.strptime(hit[1].decode("ascii"),"%d/%b/%Y:%H:%M:%S %z").timestamp())
        except (ValueError,UnicodeError):
            return
        excerpt = hit[2].decode()+" · "+request_path(line)+" · HTTP "+code+" · "+hit[4].decode()+" B"
        detail = "پاسخ ثبت‌شده در لاگ درخواست دامنه"
    else:
        # A shared Apache log can contain customer-supplied headers or referers.
        # Attribute only server-generated denial records whose filesystem target is inside this home.
        if source=="shared":
            prefix = re.match(rb'^\[[^\]]+\] \[([\w_]+):error\] (?:\[[^\]]+\] )+',line)
            if not prefix:
                return
            message = line[prefix.end():].split(b", referer:",1)[0]
            if prefix[1] in (b"security2",b"security") and message.startswith(b"ModSecurity: Access denied"):
                host = re.search(rb' \[hostname "([a-zA-Z0-9.-]+)"\] \[uri "',message)
                if not host or host[1].decode().lower()!=domain:
                    return
                domain_match = True
            else:
                record = re.match(rb'AH(?:01630|01797): client denied by server configuration: (/[^,\r\n]+)', message)
                if not record:
                    record = re.match(rb'AH01276: Cannot serve directory (/[^:\r\n]+):',message)
                if not record or not Path(os.path.normpath(os.fsdecode(record[1]))).is_relative_to(Path(home)):
                    return
        low = line.lower().split(b", referer:",1)[0]
        rule = next((r for r in RULES if r[0] in low),None)
        if not rule:
            return
        ts = error_time(line)
        if ts is None:
            return
        _,excerpt,detail = rule
        if rule[0]==b"allowed memory size":
            size = re.search(rb'allowed memory size of (\d{1,15}) bytes exhausted',low)
            if size:
                excerpt = "Allowed memory size of "+size[1].decode()+" bytes exhausted"
        if rule[0].startswith(b"modsecurity"):
            match = re.search(rb'\[id "(\d{1,12})"\]',low)
            if match:
                excerpt += " · rule "+match[1].decode()
    if abs(ts-stamp)<=WINDOW:
        return dict(stamp=ts, observed_at=dt.datetime.fromtimestamp(ts,UTC).isoformat(),
                    excerpt=excerpt,detail=detail,scope="domain" if domain_match else "account")


def inspect_account(row, accounts, home, params, root=Path("/")):
    name = row["username"]
    target = params.get("domain") or row.get("domain")
    verified = bool(target and adapters.domain(target)==target and target in row["domains"] and
                    sum(target in a["domains"] for a in accounts.values())==1)
    stamp = int(params.get("stamp",time.time()))
    source_files = []
    if verified:
        if row["panel"]=="cPanel":
            base = root/"etc/apache2/logs/domlogs"
            if not base.is_dir():
                base = root/"usr/local/apache/domlogs"
            source_files.extend([(base/target,"access"),(base/(target+"-ssl_log"),"access"),
                                 (base/(target+"-error_log"),"error"),(root/"etc/apache2/logs/error_log","shared"),
                                 (root/waf.RELATIVE,"waf")])
        elif row["panel"]=="DirectAdmin":
            for server in ("httpd","nginx"):
                base = root/"var/log"/server/"domains"
                source_files.extend([(base/(target+".log"),"access"),(base/(target+".error.log"),"error")])
    source_files.append((root/"var/log/hst-php"/(name+".log"),"php"))
    if verified and row["panel"]=="cPanel":
        source_files.append((Path(home)/"logs"/(target+".php.error.log"),"tenant"))
        if target==row.get("domain"):
            source_files.append((Path(home)/"public_html/error_log","tenant"))
    if params.get("event_id"):
        source_files.extend((p.with_name(p.name+".1"),s) for p,s in source_files.copy()
                            if s!="tenant" and p.with_name(p.name+".1").is_file())
    logs = []
    for path,source in source_files:
        summary = dict(file=str(path),source=source,matches=0,records=[])
        try:
            with (account_log(path,home,row["uid"]) if source=="tenant" else adapters.regular(path)) as f:
                lines,coverage = log_window(f,source,stamp,bool(params.get("event_id")))
        except OSError as exc:
            summary["state"] = "missing" if isinstance(exc,FileNotFoundError) else "unreadable"
        else:
            summary["state"] = "readable"
            summary.update(coverage)
            if source=="waf":
                matches = []
                records,_ = waf.parse(lines,{})
                for r in records:
                    ts = int(dt.datetime.fromisoformat(r["observed_at"]).timestamp())
                    if params.get("transaction_id") and params["transaction_id"]!=r["transaction_id"]:
                        continue
                    if params.get("method") and r.get("method") and params["method"]!=r["method"]:
                        continue
                    if (r["domain"]!=target or abs(ts-stamp)>WINDOW or
                        (str(params.get("kind")).startswith("http_") and params["kind"]!="http_"+r["code"])):
                        continue
                    matches.append(dict(stamp=ts,observed_at=r["observed_at"],scope="domain",
                        match_type="transaction" if params.get("transaction_id") else "nearby",transaction_id=r["transaction_id"],
                        detail="ModSecurity این تراکنش را مسدود کرده است.",
                        excerpt="HTTP "+r["code"]+" · rule "+r.get("rule_id","—")+" · phase "+r["phase"]+
                                " · transaction "+r["transaction_id"]+
                                (" · warnings "+", ".join(r["warnings"]) if r.get("warnings") else "")))
            else:
                matches = [hit for line in lines if len(line)<=16384 and
                       (source!="access" or not params.get("request_path") or request_path(line)==params["request_path"]) and
                       (hit:=evidence(line,source,stamp,params.get("kind") or "",home,target))]
                if source=="access" and params.get("method"):
                    matches=[r for r in matches if r["excerpt"].startswith(params["method"]+" · ") and
                             (not params.get("response_bytes") or r["excerpt"].endswith(" · "+params["response_bytes"]+" B"))]
            summary.update(matches=len(matches),records=sorted(matches,key=lambda e:abs(e["stamp"]-stamp))[:5])
        logs.append(summary)
    readings = live.sample([dict(username=name,uid=row["uid"],account_id=1)],root)
    if not readings:
        raise ValueError("Account identity changed")
    current = {k:v for k,v in readings[0].items() if k not in ("account_id","uid")}
    return dict(observed_at=dt.datetime.now(UTC).isoformat(), metrics=current, sources=logs,
                domain=target if verified else None, window_center=dt.datetime.fromtimestamp(stamp,UTC).isoformat())
