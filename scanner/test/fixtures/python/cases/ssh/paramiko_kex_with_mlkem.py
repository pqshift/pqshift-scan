import paramiko

t = paramiko.Transport(("bastion.internal", 22))
t.get_security_options().kex = (
    "mlkem768x25519-sha256",
    "curve25519-sha256@libssh.org",
    "ecdh-sha2-nistp256",
)
