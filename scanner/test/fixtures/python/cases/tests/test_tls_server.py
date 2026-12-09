import ssl

import pytest


@pytest.fixture
def server_ctx(tmp_path):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain("tests/certs/server.pem")
    ctx.set_ecdh_curve("prime256v1")  # pqshift:expect python.ssl.set-ecdh-curve
    return ctx


def test_handshake(server_ctx):
    assert server_ctx.protocol == ssl.PROTOCOL_TLS_SERVER
