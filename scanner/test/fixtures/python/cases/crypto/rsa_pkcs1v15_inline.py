from cryptography.hazmat.primitives.asymmetric.padding import PKCS1v15
from cryptography.hazmat.primitives.serialization import load_pem_private_key


def decrypt_legacy_token(pem: bytes, blob: bytes) -> bytes:
    key = load_pem_private_key(pem, password=None)
    return key.decrypt(blob, PKCS1v15())  # pqshift:expect python.cryptography.rsa-encrypt
