"""Our own envelope class; `.encrypt(` here has nothing to do with RSA."""
from dataclasses import dataclass


@dataclass
class padding:
    size: int

    def OAEP(self):
        return self.size


class Vault:
    def encrypt(self, data, pad):
        return bytes(b ^ 0x5A for b in data) + b"\0" * pad

    def exchange(self, a, b):
        return a, b


v = Vault()
blob = v.encrypt(b"secret", padding(4).OAEP())
v.exchange("ECDH()", None)
# priv.exchange(ec.ECDH(), peer)  <- old code, removed
