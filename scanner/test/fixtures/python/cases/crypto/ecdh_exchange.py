from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def derive_session_key(peer_public_key: ec.EllipticCurvePublicKey) -> tuple[bytes, ec.EllipticCurvePublicKey]:
    ephemeral = ec.generate_private_key(ec.SECP256R1())
    shared = ephemeral.exchange(ec.ECDH(), peer_public_key)  # pqshift:expect python.cryptography.ecdh
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"session").derive(shared)
    return key, ephemeral.public_key()
