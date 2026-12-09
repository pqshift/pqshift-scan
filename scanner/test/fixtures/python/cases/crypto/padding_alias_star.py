import cryptography.hazmat.primitives.asymmetric.padding as p
from cryptography.hazmat.primitives import hashes


def wrap(pub, key: bytes) -> bytes:
    pad = p.OAEP(mgf=p.MGF1(hashes.SHA1()), algorithm=hashes.SHA1(), label=None)
    return pub.encrypt(key, pad)  # pqshift:expect python.cryptography.rsa-encrypt
