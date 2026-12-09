import socket
import ssl

CERT = "/etc/app/tls/cert.pem"
KEY = "/etc/app/tls/key.pem"


def make_server_context() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(CERT, KEY)
    ctx.options |= ssl.OP_SINGLE_ECDH_USE
    ctx.set_ecdh_curve("prime256v1")  # pqshift:expect python.ssl.set-ecdh-curve
    return ctx


def serve(port: int) -> None:
    ctx = make_server_context()
    with socket.create_server(("0.0.0.0", port)) as sock:
        with ctx.wrap_socket(sock, server_side=True) as tls:
            conn, _ = tls.accept()
            conn.sendall(b"hello")
