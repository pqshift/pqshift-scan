from jose import jwt


def sign(claims: dict, key: dict) -> str:
    return jwt.encode(  # pqshift:expect python.jwt.ec-signature
        claims,
        key,
        algorithm="ES256",
    )
