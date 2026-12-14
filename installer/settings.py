"""Validated installation inputs shared by the wizard and privileged helper."""
import base64
import hashlib
import hmac
import ipaddress
import re
import socket
import struct
import time
from urllib.parse import quote

def hostname(value):
    name = value.strip().lower()
    try:
        ipaddress.IPv4Address(name)
        return name
    except ValueError:
        pass
    if len(name) > 253 or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                                  for label in name.split(".")):
        raise ValueError("نام میزبان یا IPv4 معتبر وارد کنید.")
    return name

def port_number(value):
    port = int(value)
    if not 1024 <= port <= 65535:
        raise ValueError("پورت پنل باید بین ۱۰۲۴ و ۶۵۵۳۵ باشد.")
    return port

def check_free(port):
    try:
        with socket.socket() as sock:
            sock.bind(("0.0.0.0", port))
    except OSError as exc:
        raise ValueError("پورت در حال استفاده است. پورت دیگری انتخاب کنید.") from exc

def otp_at(secret, counter):
    key = base64.b32decode(secret)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 15
    value = int.from_bytes(digest[offset:offset+4], "big") & 0x7fffffff
    return str(value % 1000000).zfill(6)

def validate(data):
    data = dict(data)
    for name in ("hostname", "username", "password", "totp_secret", "otp"):
        if not isinstance(data.get(name), str):
            raise ValueError("فیلدهای الزامی کامل نیستند.")
    data["hostname"] = hostname(data["hostname"])
    data["port"] = port_number(data["port"])
    if not re.fullmatch(r"[a-zA-Z0-9_.-]{3,48}", data["username"]):
        raise ValueError("نام مدیر باید ۳ تا ۴۸ نویسهٔ لاتین باشد.")
    if not 12 <= len(data["password"]) <= 128:
        raise ValueError("رمز عبور باید ۱۲ تا ۱۲۸ نویسه باشد.")
    if not re.fullmatch(r"[A-Z2-7]{32}", data["totp_secret"]):
        raise ValueError("کلید احراز هویت معتبر نیست.")
    step = int(time.time()) // 30
    if not any(hmac.compare_digest(otp_at(data["totp_secret"], t), data["otp"]) for t in (step-1, step, step+1)):
        raise ValueError("کد برنامهٔ احراز هویت معتبر نیست. ساعت موبایل و سرور را بررسی کنید.")
    if data["tls"] not in ("generate", "upload") or data["database"] not in ("local","remote"):
        raise ValueError("گزینه‌های نصب معتبر نیستند.")
    if data["tls"] == "upload":
        if "-----BEGIN CERTIFICATE-----" not in data.get("certificate", "") or "PRIVATE KEY-----" not in data.get("private_key", ""):
            raise ValueError("فایل‌های گواهی و کلید با فرمت PEM لازم است.")
    if data["database"] == "remote":
        data["db_host"] = hostname(data["db_host"])
        data["db_port"] = int(data["db_port"])
        if not 1 <= data["db_port"] <= 65535 or not all(data.get(x) for x in ("db_user","db_name","db_password")):
            raise ValueError("مشخصات اتصال PostgreSQL را کامل کنید.")
        if not re.fullmatch(r"[a-zA-Z0-9_-]{1,63}", data["db_name"]):
            raise ValueError("نام پایگاه داده معتبر نیست.")
    if data.get("confirm") is not True:
        raise ValueError("تأیید اعمال تنظیمات لازم است.")
    return data

def database_url(data):
    if data["database"] == "local":
        return "postgresql+psycopg://hstpanel@/hstpanel?host=/run/postgresql&port=55438"
    return ("postgresql+psycopg://" + quote(data["db_user"], safe="") + ":" + quote(data["db_password"], safe="")
            + "@" + data["db_host"] + ":" + str(data["db_port"]) + "/" + data["db_name"]
            + "?sslmode=verify-full&sslrootcert=/etc/pki/tls/certs/ca-bundle.crt&connect_timeout=8")

