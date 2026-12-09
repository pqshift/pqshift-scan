import datetime as dt

import jwt

ALGORITHM = "RS256"


def issue(private_key_pem: str, sub: str) -> str:
    now = dt.datetime.now(dt.timezone.utc)
    claims = {"sub": sub, "iat": now, "exp": now + dt.timedelta(minutes=15)}
    return jwt.encode(claims, private_key_pem, algorithm=ALGORITHM)  # pqshift:expect python.jwt.rsa-signature


def check(public_key_pem: str, token: str) -> dict:
    return jwt.decode(token, public_key_pem, algorithms=[ALGORITHM])
