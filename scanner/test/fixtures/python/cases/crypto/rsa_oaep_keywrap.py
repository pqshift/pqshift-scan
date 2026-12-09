from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os

OAEP = asym_padding.OAEP(
    mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
    algorithm=hashes.SHA256(),
    label=None,
)


def wrap_data_key(public_pem: bytes, data_key: bytes) -> bytes:
    pub = serialization.load_pem_public_key(public_pem)
    return pub.encrypt(data_key, OAEP)  # pqshift:expect python.cryptography.rsa-encrypt


def unwrap_data_key(private_key, wrapped: bytes) -> bytes:
    return private_key.decrypt(  # pqshift:expect python.cryptography.rsa-encrypt
        wrapped,
        OAEP,
    )


def seal(public_pem: bytes, plaintext: bytes) -> tuple[bytes, bytes, bytes]:
    key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    return wrap_data_key(public_pem, key), nonce, AESGCM(key).encrypt(nonce, plaintext, None)
