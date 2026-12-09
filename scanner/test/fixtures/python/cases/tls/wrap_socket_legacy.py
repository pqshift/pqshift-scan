import socket
import ssl


def connect(host, port=443):
    raw = socket.create_connection((host, port))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1_2)  # pqshift:expect python.ssl.max-tls12
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_default_certs()
    return ctx.wrap_socket(raw, server_hostname=host)
