"""Migration notes.

Old code used ``ctx.set_ecdh_curve("prime256v1")`` and ``pub.encrypt(k, padding.OAEP(...))``.
Do NOT call ``ssl.SSLContext(ssl.PROTOCOL_TLSv1_2)`` any more; jwt.encode(c, k, algorithm="RS256") is gone too.
"""
import ssl

# ctx.set_ecdh_curve("secp384r1")
# ctx.maximum_version = ssl.TLSVersion.TLSv1_2
HELP = "call ctx.set_ecdh_curve('prime256v1') only on legacy builds"


def context():
    return ssl.create_default_context()
