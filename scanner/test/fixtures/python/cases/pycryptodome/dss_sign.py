from Crypto.Hash import SHA256
from Crypto.PublicKey import ECC
from Crypto.Signature import DSS


def sign(key: ECC.EccKey, msg: bytes) -> bytes:
    signer = DSS.new(key, "fips-186-3")  # pqshift:expect python.pycryptodome.ec-signature
    return signer.sign(SHA256.new(msg))
