import ssl
import urllib.request


def legacy_opener():
    ctx = ssl.create_default_context()
    # Some upstream load balancers choke on TLS 1.3 tickets.
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2  # pqshift:expect python.ssl.max-tls12
    return urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx))
