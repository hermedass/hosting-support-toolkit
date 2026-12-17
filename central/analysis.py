"""Time-localized evidence for support reports. No customer data leaves the hub."""
from sqlalchemy import or_, select
from .access import iso
from .db import LogEvent, Operation, Sample, now


def event_view(row):
    return {**row.data, "id":row.id, "observed_at":iso(row.observed)}


def log_record(row):
    data=row.data
    fields=[data.get("method"),data.get("message"),data.get("domain")]
    for key,title in (("response_bytes","اندازهٔ پاسخ (بایت)"),("rule_id","Rule ID"),("phase","Phase"),
                      ("transaction_id","Transaction ID"),("warning_rules","قواعد هشداردهندهٔ همین تراکنش"),("log_file","فایل")):
        if data.get(key):
            fields.append(title+" "+str(data[key]))
    return " · ".join(str(v) for v in fields if v)


SIGNALS = {
    "php_pool_full":"تعداد پردازش‌های PHP-FPM به سقف pm.max_children رسیده است.",
    "backend_refused":"سرویس پشت وب‌سرور اتصال را رد کرده است.",
    "apache_access_rule":"Apache درخواست را طبق تنظیمات دسترسی رد کرده است.",
    "directory_index":"Apache فایل پیش‌فرضی پیدا نکرد و اجازهٔ فهرست‌کردن پوشه را نداشت.",
    "waf_denied":"قانون ModSecurity دسترسی را مسدود کرده است.",
    "backend_connect":"Apache نتوانسته به سرویس پشت وب‌سرور وصل شود.",
    "php_memory":"PHP به سقف حافظهٔ مجاز اسکریپت رسید.",
    "php_timeout":"اجرای اسکریپت PHP به محدودیت زمانی رسید.",
    "php_fatal":"یک خطای مرگبار اجرای PHP را متوقف کرد.",
    "upstream_timeout":"سرویس پشت وب‌سرور در مهلت مقرر پاسخ نداد.",
    "db_connections":"تعداد اتصال‌های دیتابیس به سقف مجاز رسید.",
    "web_limit":"وب‌سرور رسیدن به محدودیت درخواست را گزارش کرد.",
}


def diagnose_event(db, event):
    kind = event.data.get("kind")
    stamp = event.observed
    bounds = (stamp-120, stamp+120)
    scope = (LogEvent.account_id==event.account_id, LogEvent.server_id==event.server_id)
    denied = {"apache_access_rule","directory_index","waf_denied"}
    relevant = denied if kind=="http_403" else set(SIGNALS)-denied if kind=="http_503" else set(SIGNALS)
    related = select(LogEvent).where(*scope, LogEvent.observed.between(*bounds),
        LogEvent.data["kind"].as_string().in_(relevant), LogEvent.id!=event.id)
    if event.data.get("domain"):
        related = related.where(or_(LogEvent.data["domain"].as_string()==event.data["domain"],
            (LogEvent.data["domain"].as_string().is_(None)) & (LogEvent.data["source"].as_string()=="apache_error")))
    evidence = [dict(label=event.data.get("source") or "لاگ ثبت‌شده",
                     detail=log_record(event)+" · تعداد "+str(event.data.get("count",1)), observed_at=iso(stamp))]
    causes = []
    for row in db.scalars(related.order_by(LogEvent.observed.desc()).limit(25)):
        if row.data.get("method") and event.data.get("method") and row.data["method"]!=event.data["method"]:
            continue
        if row.data.get("code") and kind and kind.startswith("http_") and kind!="http_"+row.data["code"]:
            continue
        explanation = SIGNALS[row.data["kind"]]
        if explanation not in causes:
            causes.append(explanation)
        evidence.append(dict(label="رکورد نزدیک زمانی · "+("همین دامنه" if row.data.get("domain") else "سطح حساب"),
                             detail=log_record(row),observed_at=iso(row.observed)))
    query = select(Sample).where(Sample.account_id==event.account_id, Sample.server_id==event.server_id,
                                 Sample.observed.between(*bounds)).order_by(Sample.observed, Sample.id)
    samples = list(db.scalars(query))
    if samples:
        nearest = min(samples, key=lambda s:abs(s.observed-stamp))
        for key,title,unit,scale in (("memory_bytes","حافظهٔ پردازش‌ها","MiB",1048576),
                                    ("cpu_percent","مصرف پردازنده","٪",1),("php_processes","پردازش PHP","",1)):
            value = nearest.metrics.get(key)
            if type(value) in (int,float):
                evidence.append(dict(label=title, detail=f"{value/scale:,.2f} {unit}".strip(), observed_at=iso(nearest.observed)))
        for metric, message in (("physical_memory_faults","تعداد برخورد به سقف حافظهٔ LVE افزایش یافت."),
                                ("entry_process_faults","تعداد برخورد به سقف پردازش‌های ورودی LVE افزایش یافت.")):
            for older,newer in zip(samples,samples[1:]):
                a,b = older.metrics.get(metric),newer.metrics.get(metric)
                if kind!="http_403" and type(a) is int and type(b) is int and b>a:
                    causes.append(message)
                    evidence.append(dict(label="CloudLinux LVE",detail=f"{message} (+{b-a})", observed_at=iso(newer.observed)))
                    break
    if kind == "http_503":
        summary = "وب‌سرور برای این حساب پاسخ ۵۰۳ ثبت کرده است. سرویس هنگام این درخواست در دسترس نبود."
        if causes:
            summary += " در همان بازه ثبت شد: "+" ".join(causes)
        steps = ["در زمان ثبت‌شده، لاگ خطای دامنه و وضعیت PHP-FPM یا LSAPI را بررسی کنید.",
                 "اگر CloudLinux فعال است، تعداد برخورد به محدودیت حافظه و پردازش ورودی حساب را در همان دقیقه بررسی کنید."]
    elif kind == "http_403":
        summary = "وب‌سرور درخواست را دریافت کرد و دسترسی را با کد ۴۰۳ رد کرد."
        steps = ["در نتایج Agent به کدهای AH01630 و AH01797 برای قواعد دسترسی، AH01276 برای فهرست پوشه، یا شناسهٔ قانون ModSecurity توجه کنید."]
    else:
        summary = SIGNALS.get(kind) or str(event.data.get("message") or kind or "رویداد ثبت‌شده")
        steps = ["لاگ همان دامنه یا سرویس را در زمان رویداد بررسی کنید."]
    if kind not in SIGNALS:
        summary += (" این نشانه‌های نزدیک به رویداد می‌توانند به تشخیص علت کمک کنند."
                    if causes else " علت در رویداد ذخیره‌شده ذکر نشده است.")
    if kind in SIGNALS:
        verdict="علت ثبت‌شده در همین رکورد"
    elif causes:
        verdict="نشانهٔ هم‌زمان · ارتباط با همین درخواست قطعی نیست"
    else:
        verdict="علت این درخواست در شواهد ذخیره‌شده مشخص نیست"
    last_check = db.scalar(select(Operation).where(Operation.server_id==event.server_id,Operation.account_id==event.account_id,
        Operation.kind=="account_inspect",Operation.status=="success",Operation.params["event_id"].as_integer()==event.id)
        .order_by(Operation.updated.desc(),Operation.id.desc()).limit(1))
    return dict(event=event_view(event),summary=summary,verdict=verdict,possible_causes=causes,evidence=evidence,
                next_steps=steps,last_inspection=last_check.result if last_check else None)


def correlate(db, account, hours=24):
    query = select(LogEvent).where(LogEvent.account_id == account.id, LogEvent.observed >= now()-hours*3600,
            LogEvent.observed <= now()+120).order_by(LogEvent.observed.desc(),LogEvent.id.desc()).limit(250)
    errors = [event for event in db.scalars(query) if event.data.get("severity")=="critical"]
    if not errors:
        return []
    samples = list(db.scalars(select(Sample).where(Sample.account_id==account.id,Sample.server_id==account.server_id,
                   Sample.observed >= min(e.observed for e in errors)-600).order_by(Sample.observed)))
    findings = []
    for event in errors[:20]:
        near = [(abs(s.observed-event.observed),idx,s) for idx,s in enumerate(samples) if abs(s.observed-event.observed)<=180]
        evidence = []
        if near:
            _, idx, sample = min(near, key=lambda x:x[0])
            for metric in ("cpu_percent","php_processes","memory_bytes","entry_processes","http_5xx"):
                value = sample.metrics.get(metric)
                if type(value) not in (float,int):
                    continue
                fact = {"metric":metric,"value":value,"observed_at":iso(sample.observed)}
                if idx and samples[idx-1].observed>=sample.observed-600:
                    before = samples[idx-1].metrics.get(metric)
                    if type(before) in (float,int):
                        fact.update(previous=before,previous_at=iso(samples[idx-1].observed))
                evidence.append(fact)
        findings.append({"kind":event.data.get("kind"),"event_id":event.id,"observed_at":iso(event.observed),
                         "message":event.data.get("message"),"occurrences":event.data.get("count",1),
                         "source":event.data.get("source"),"nearby_measurements":evidence})
    return findings

