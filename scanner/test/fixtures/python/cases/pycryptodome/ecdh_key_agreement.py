from Crypto.Hash import SHAKE128
from Crypto.Protocol.DH import key_agreement
from Crypto.PublicKey import ECC


def kdf(x):
    return SHAKE128.new(x).read(32)


def derive(static_priv: ECC.EccKey, peer_pub: ECC.EccKey) -> bytes:
    eph = ECC.generate(curve="p256")
    return key_agreement(  # pqshift:expect python.pycryptodome.ecdh
        static_priv=static_priv,
        static_pub=peer_pub,
        eph_priv=eph,
        kdf=kdf,
    )
