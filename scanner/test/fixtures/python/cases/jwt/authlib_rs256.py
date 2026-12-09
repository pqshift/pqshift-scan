from authlib.jose import jwt


def make_client_assertion(key, client_id: str, token_url: str) -> bytes:
    header = {"alg": "RS256", "kid": "2026-01"}
    claims = {"iss": client_id, "sub": client_id, "aud": token_url}
    return jwt.encode({"alg": "PS256"}, claims, key)  # pqshift:expect python.jwt.rsa-signature
