"""Already migrated: hybrid group first, classical fallback kept."""
import ssl


def client_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_groups("X25519MLKEM768:X25519:secp256r1")
    return ctx
