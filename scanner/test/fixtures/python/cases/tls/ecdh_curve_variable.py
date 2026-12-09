import os
import ssl as _ssl

CURVE = os.environ.get("TLS_CURVE", "secp384r1")


class TLSSettings:
    def __init__(self, certfile, keyfile):
        self.context = _ssl.create_default_context(_ssl.Purpose.CLIENT_AUTH)
        self.context.load_cert_chain(certfile, keyfile)
        self.context.set_ecdh_curve(  # pqshift:expect python.ssl.set-ecdh-curve
            CURVE
        )
