import ssl
from http.client import HTTPSConnection

LEGACY_PROTOCOL = ssl.PROTOCOL_TLSv1_2  # pqshift:expect python.ssl.max-tls12


def fetch(host: str, path: str) -> bytes:
    ctx = ssl.SSLContext(LEGACY_PROTOCOL)
    ctx.load_default_certs()
    conn = HTTPSConnection(host, context=ctx)
    conn.request("GET", path)
    return conn.getresponse().read()
