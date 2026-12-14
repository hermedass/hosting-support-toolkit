import base64
import hashlib
import hmac
import os
import secrets
import struct
import time

from cryptography.fernet import Fernet

ROLES = ("support", "senior", "server_admin", "super_admin")


def key():
    value = os.environ.get("HST_SECRET_KEY", "").encode()
    if len(value) < 32:
        raise RuntimeError("HST_SECRET_KEY must contain at least 32 bytes")
    return value


def digest(text):
    return hmac.new(key(), text.encode(), hashlib.sha256).hexdigest()


def hash_password(password):
    salt = secrets.token_bytes(16)
    hashed = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600000)
    return "pbkdf2:600000:" + salt.hex() + ":" + hashed.hex()


def verify_password(password, encoded):
    _, rounds, salt, hashed = encoded.split(":")
    proof = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), int(rounds))
    return hmac.compare_digest(proof.hex(), hashed)


def cipher():
    return Fernet(base64.urlsafe_b64encode(hashlib.sha256(b"factor/" + key()).digest()))


def new_factor():
    return base64.b32encode(secrets.token_bytes(20)).decode()


def encrypt_factor(secret):
    normalized = secret.strip().upper()
    if len(base64.b32decode(normalized)) < 16:
        raise ValueError("TOTP secret too short")
    return cipher().encrypt(normalized.encode()).decode()


def otp_code(secret, step):
    data = hmac.new(base64.b32decode(secret), struct.pack(">Q", step), hashlib.sha1).digest()
    offset = data[-1] & 15
    value = int.from_bytes(data[offset:offset+4], "big") & 0x7fffffff
    return f"{value % 1000000:06d}"


def otp_step(encrypted, code):
    secret = cipher().decrypt(encrypted.encode()).decode()
    step = int(time.time()) // 30
    for candidate in (step, step - 1, step + 1):
        if hmac.compare_digest(otp_code(secret, candidate), code):
            return candidate
    return -1

