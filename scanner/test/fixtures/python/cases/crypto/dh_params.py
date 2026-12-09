from cryptography.hazmat.primitives.asymmetric import dh

parameters = dh.generate_parameters(generator=2, key_size=2048)  # pqshift:expect python.cryptography.dh


def new_keypair():
    priv = parameters.generate_private_key()
    return priv, priv.public_key()
