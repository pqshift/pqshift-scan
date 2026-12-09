"""Translate stdlib protocol constants to pyOpenSSL methods (vendored urllib3 style)."""
import ssl

import OpenSSL.SSL

_openssl_versions = {
    ssl.PROTOCOL_TLS: OpenSSL.SSL.SSLv23_METHOD,
    ssl.PROTOCOL_TLSv1: OpenSSL.SSL.TLSv1_METHOD,
}

if hasattr(ssl, "PROTOCOL_TLSv1_2") and hasattr(OpenSSL.SSL, "TLSv1_2_METHOD"):
    _openssl_versions[ssl.PROTOCOL_TLSv1_2] = OpenSSL.SSL.TLSv1_2_METHOD

SUPPORTED = [ssl.PROTOCOL_TLSv1_2, ssl.PROTOCOL_TLS_CLIENT]


def to_openssl(protocol):
    return _openssl_versions[protocol]
