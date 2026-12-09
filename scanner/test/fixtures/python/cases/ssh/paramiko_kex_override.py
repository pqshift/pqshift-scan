import paramiko

# Compliance asked us to restrict SSH to NIST curves.
ALLOWED_KEX = [
    "ecdh-sha2-nistp256",
    "ecdh-sha2-nistp384",
    "diffie-hellman-group16-sha512",
]


def open_sftp(host: str, user: str, key_path: str) -> paramiko.SFTPClient:
    transport = paramiko.Transport((host, 22))
    opts = transport.get_security_options()
    opts.kex = ALLOWED_KEX  # pqshift:expect python.paramiko.kex-classical
    transport.connect(username=user, pkey=paramiko.Ed25519Key.from_private_key_file(key_path))
    return paramiko.SFTPClient.from_transport(transport)
