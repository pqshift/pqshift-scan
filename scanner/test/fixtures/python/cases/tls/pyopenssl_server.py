from OpenSSL import SSL, crypto


def build_context(cert_path: str, key_path: str) -> SSL.Context:
    ctx = SSL.Context(SSL.TLSv1_2_METHOD)  # pqshift:expect python.ssl.max-tls12
    ctx.use_certificate_file(cert_path)
    ctx.use_privatekey_file(key_path)
    ctx.set_tmp_ecdh(crypto.get_elliptic_curve("prime256v1"))  # pqshift:expect python.pyopenssl.set-tmp-ecdh
    return ctx
