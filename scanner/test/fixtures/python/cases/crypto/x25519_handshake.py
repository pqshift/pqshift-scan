from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes


class Handshake:
    def __init__(self):
        self._priv = X25519PrivateKey.generate()  # pqshift:expect python.cryptography.ecdh
        self.public_bytes = self._priv.public_key().public_bytes_raw()

    def finish(self, peer: bytes) -> bytes:
        shared = self._priv.exchange(X25519PublicKey.from_public_bytes(peer))
        return HKDF(hashes.SHA256(), 32, None, b"hs").derive(shared)
