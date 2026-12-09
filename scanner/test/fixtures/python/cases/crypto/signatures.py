from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def sign_release(key: rsa.RSAPrivateKey, artifact: bytes) -> bytes:
    return key.sign(  # pqshift:expect python.cryptography.rsa-signature
        artifact,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256(),
    )


def sign_event(key: ec.EllipticCurvePrivateKey, event: bytes) -> bytes:
    return key.sign(event, ec.ECDSA(hashes.SHA256()))  # pqshift:expect python.cryptography.ec-signature


def device_key():
    return Ed25519PrivateKey.generate()  # pqshift:expect python.cryptography.ec-signature
