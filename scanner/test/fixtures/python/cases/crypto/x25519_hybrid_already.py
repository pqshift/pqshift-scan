"""Hybrid X25519 + ML-KEM-768 KEM (already migrated)."""
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def keypair():
    return X25519PrivateKey.generate(), MLKEM768PrivateKey.generate()


def decapsulate(x_priv, mlkem_priv, peer_x: bytes, mlkem_ct: bytes) -> bytes:
    ss_x = x_priv.exchange(X25519PublicKey.from_public_bytes(peer_x))
    ss_pq = mlkem_priv.decapsulate(mlkem_ct)
    return HKDF(hashes.SHA256(), 32, None, b"hybrid-v1").derive(ss_pq + ss_x)
