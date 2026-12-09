import ssl


def hardened_context():
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.maximum_version = ssl.TLSVersion.MAXIMUM_SUPPORTED
    ctx.set_ciphers("ECDHE+AESGCM:ECDHE+CHACHA20:!aNULL:!MD5")
    ctx.options &= ~ssl.OP_NO_TLSv1_3
    if ctx.protocol == ssl.PROTOCOL_TLSv1_2:
        raise RuntimeError("unexpected protocol")
    return ctx
