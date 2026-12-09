"""Uses a local `jwt` helper module, not PyJWT, and only HMAC."""
from . import jwt as local_jwt
import json, base64


def encode(payload, key, algorithm="RS256"):
    return base64.b64encode(json.dumps(payload).encode())


token = encode({"a": 1}, "k", algorithm="RS256")
other = local_jwt.encode({"a": 1}, "k", algorithm="RS256")
