from ssl import SSLContext, PROTOCOL_TLS_CLIENT, OP_NO_TLSv1_3

context = SSLContext(PROTOCOL_TLS_CLIENT)
context.options |= OP_NO_TLSv1_3  # pqshift:expect python.ssl.max-tls12
context.load_default_certs()
