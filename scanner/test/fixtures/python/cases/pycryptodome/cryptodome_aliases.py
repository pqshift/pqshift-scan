from Cryptodome.Cipher import PKCS1_v1_5 as RsaCipher
from Cryptodome.Signature import PKCS1_v1_5 as RsaSigner
from Cryptodome.Hash import SHA256
from Cryptodome.PublicKey import RSA


def legacy_decrypt(key: RSA.RsaKey, blob: bytes) -> bytes:
    return RsaCipher.new(key).decrypt(blob, None)  # pqshift:expect python.pycryptodome.rsa-encrypt


def legacy_sign(key: RSA.RsaKey, msg: bytes) -> bytes:
    return RsaSigner.new(key).sign(SHA256.new(msg))  # pqshift:expect python.pycryptodome.rsa-signature
