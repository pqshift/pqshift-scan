from OpenSSL import SSL


def build_context(cert_path: str, key_path: str) -> SSL.Context:
    ctx = SSL.Context(SSL.TLS_METHOD)
    ctx.set_min_proto_version(SSL.TLS1_2_VERSION)
    ctx.use_certificate_file(cert_path)
    ctx.use_privatekey_file(key_path)
    return ctx
