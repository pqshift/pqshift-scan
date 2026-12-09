"""A fake TLS context for unit tests of our config loader (no ssl import)."""


class FakeContext:
    def __init__(self):
        self.calls = []
        self.maximum_version = None

    def set_ecdh_curve(self, name):
        self.calls.append(("set_ecdh_curve", name))

    def set_groups(self, groups):
        self.calls.append(("set_groups", groups))


def apply(cfg, ctx=None):
    ctx = ctx or FakeContext()
    ctx.set_ecdh_curve(cfg.get("curve", "prime256v1"))
    ctx.set_groups("secp256r1")
    return ctx
