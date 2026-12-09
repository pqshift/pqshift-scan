from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes


def encrypt_for(recipient_pem: str, payload: bytes) -> dict:
    recipient = RSA.import_key(recipient_pem)
    session_key = get_random_bytes(32)
    enc_session_key = PKCS1_OAEP.new(recipient).encrypt(session_key)  # pqshift:expect python.pycryptodome.rsa-encrypt
    cipher = AES.new(session_key, AES.MODE_GCM)
    ct, tag = cipher.encrypt_and_digest(payload)
    return {"k": enc_session_key, "n": cipher.nonce, "c": ct, "t": tag}
