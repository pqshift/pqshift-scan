"""Symmetric crypto only: AES-GCM and HMAC are not quantum-vulnerable in the HNDL sense."""
import hmac
import hashlib
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.fernet import Fernet


def encrypt(key: bytes, data: bytes) -> bytes:
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, data, None)


def token(secret: bytes, msg: bytes) -> str:
    return hmac.new(secret, msg, hashlib.sha256).hexdigest()


def fernet_roundtrip(data: bytes) -> bytes:
    f = Fernet(Fernet.generate_key())
    return f.decrypt(f.encrypt(data))
