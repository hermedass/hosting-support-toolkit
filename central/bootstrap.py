"""Create the first administrator. Input is a JSON object on stdin."""
import json
import re
import sys

from sqlalchemy import select
from .db import Base, engine, transaction, Operator, Audit, now
from .security import hash_password, encrypt_factor, key


def bootstrap(username, password, totp_secret):
    key()
    if not re.fullmatch(r"[a-zA-Z0-9_.@-]{1,80}", username) or not 12 <= len(password) <= 256:
        raise ValueError("Invalid administrator login or password length (12-256 required)")
    factor = encrypt_factor(totp_secret)
    Base.metadata.create_all(engine)
    with transaction() as db:
        if db.scalar(select(Operator.id).limit(1)) is not None:
            raise ValueError("An operator already exists")
        db.add(Operator(username=username, password=hash_password(password), factor=factor,
                        role="super_admin", scopes=[]))
        db.add(Audit(actor=username, action="setup", target="central", created=now()))


if __name__ == "__main__":
    try:
        data = json.load(sys.stdin)
        bootstrap(data["username"], data["password"], data["totp_secret"])
    except (ValueError, KeyError) as error:
        sys.exit(str(error))

