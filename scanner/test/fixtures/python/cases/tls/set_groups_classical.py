"""HTTPS client with explicit key-exchange groups (Python 3.15+)."""
import ssl

GROUPS = "X25519:secp256r1:secp384r1"


def client_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_groups(GROUPS)  # pqshift:expect python.ssl.set-groups-classical
    return ctx
