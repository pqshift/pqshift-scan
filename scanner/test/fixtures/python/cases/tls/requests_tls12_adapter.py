import ssl

import requests
from requests.adapters import HTTPAdapter
from urllib3.poolmanager import PoolManager
from urllib3.util.ssl_ import create_urllib3_context


class Tls12Adapter(HTTPAdapter):
    """Force TLS 1.2 for a partner API that mis-negotiates 1.3."""

    def init_poolmanager(self, connections, maxsize, block=False, **kwargs):
        self.poolmanager = PoolManager(
            num_pools=connections,
            maxsize=maxsize,
            block=block,
            ssl_version=ssl.PROTOCOL_TLSv1_2,  # pqshift:expect python.ssl.max-tls12
        )


class CurveAdapter(HTTPAdapter):
    def init_poolmanager(self, *args, **kwargs):
        ctx = create_urllib3_context(ssl_maximum_version=ssl.TLSVersion.TLSv1_2)  # pqshift:expect python.ssl.max-tls12
        ctx.set_ecdh_curve("secp384r1")  # pqshift:expect python.ssl.set-ecdh-curve
        kwargs["ssl_context"] = ctx
        return super().init_poolmanager(*args, **kwargs)


session = requests.Session()
session.mount("https://partner.example.com/", Tls12Adapter())
