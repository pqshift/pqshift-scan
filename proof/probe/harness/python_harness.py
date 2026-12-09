"""pqshift repo-as-client harness for Python (run under `pqprobe observe`).

Usage: python3 python_harness.py [ENTRY]

ENTRY uses the VerificationTarget format "<repo-relative path>#<symbol>":

    app/tls.py#make_context        a function with no required arguments
    app/client.py#ApiClient.ssl    a method (static, class, or on an instance made with no arguments)
    app/tls.py#CONTEXT             a module-level value
    app/tls.py                     module-level code: the module's SSLContext globals

The symbol may give an ssl.SSLContext, or an object holding one (an attribute named ssl_context,
_ssl_context, context or _context, e.g. a urllib3 PoolManager's connection kwargs). The legacy
"package.module:attr" form is still accepted. Without an entry the runtime's default context is
used, which proves the Python build's OpenSSL negotiates the hybrid group by default.

Only trust (the observer's CA) and the server name change; key exchange settings are exactly the
repo's. The observer records what was negotiated and decides pass or fail.
"""
import importlib
import inspect
import os
import socket
import ssl
import sys


def fail(msg):
    print(f"pqshift: {msg}", file=sys.stderr)
    sys.exit(1)


def module_name_for(path):
    """Turn app/pkg/tls.py into ("app.pkg.tls", sys.path root) following __init__.py files."""
    path = os.path.normpath(path)
    if path.endswith(".py"):
        path = path[:-3]
    if os.path.basename(path) == "__init__":
        path = os.path.dirname(path)
    parts = [os.path.basename(path)]
    parent = os.path.dirname(path)
    while parent and os.path.isfile(os.path.join(parent, "__init__.py")):
        parts.insert(0, os.path.basename(parent))
        parent = os.path.dirname(parent)
    return ".".join(parts), os.path.abspath(parent or ".")


def import_path(path):
    if not os.path.exists(path):
        fail(f"entry file {path} not found")
    name, root = module_name_for(path)
    for p in (root, os.getcwd(), os.path.join(os.getcwd(), "src")):
        if p not in sys.path:
            sys.path.insert(0, p)
    return importlib.import_module(name)


def as_context(obj):
    if isinstance(obj, ssl.SSLContext):
        return obj
    for attr in ("ssl_context", "_ssl_context", "context", "_context"):
        v = getattr(obj, attr, None)
        if isinstance(v, ssl.SSLContext):
            return v
    kw = getattr(obj, "connection_pool_kw", None)  # urllib3.PoolManager
    if isinstance(kw, dict) and isinstance(kw.get("ssl_context"), ssl.SSLContext):
        return kw["ssl_context"]
    return None


def resolve(module, symbol):
    parts = symbol.split(".")
    if len(parts) > 2:
        fail(f"symbol {symbol} must be func or Class.method")
    target = getattr(module, parts[0], None)
    if target is None:
        fail(f"{parts[0]} not found in {module.__name__}")
    if len(parts) == 2:
        cls, meth = target, parts[1]
        raw = inspect.getattr_static(cls, meth, None)
        if raw is None:
            fail(f"{symbol} not found")
        if isinstance(raw, (staticmethod, classmethod)):
            target = getattr(cls, meth)
        else:
            try:
                instance = cls()
            except TypeError as e:
                fail(f"cannot construct {cls.__name__}() without arguments to call {meth}: {e}")
            target = getattr(instance, meth)
    if callable(target) and not isinstance(target, ssl.SSLContext):  # a class is instantiated
        try:
            target = target()
        except TypeError as e:
            fail(f"{symbol} needs arguments; name a function with none: {e}")
    return target


def load_context(entry):
    if not entry:
        return ssl.create_default_context()
    if "#" in entry:
        path, _, symbol = entry.partition("#")
        module = import_path(path)
        if symbol:
            ctx = as_context(resolve(module, symbol))
            if ctx is None:
                fail(f"{entry} did not give an ssl.SSLContext")
            return ctx
        found = [(k, v) for k, v in vars(module).items() if isinstance(v, ssl.SSLContext)]
        if not found:
            fail(f"no module-level ssl.SSLContext in {path}; name a function with {path}#func")
        print(f"pqshift: using module-level {found[0][0]}", file=sys.stderr)
        return found[0][1]
    if ":" in entry:  # legacy package.module:attr
        mod, _, attr = entry.partition(":")
        sys.path.insert(0, os.getcwd())
        ctx = as_context(resolve(importlib.import_module(mod), attr))
        if ctx is None:
            fail(f"{entry} did not give an ssl.SSLContext")
        return ctx
    return load_context(entry + "#")  # bare path: module-level code


def main():
    ctx = load_context(sys.argv[1] if len(sys.argv) > 1 else "")
    ctx.load_verify_locations(cafile=os.environ["PQSHIFT_CA_FILE"])
    name = os.environ["PQSHIFT_SERVER_NAME"]
    for var in ("PQSHIFT_PQ_ADDR", "PQSHIFT_CLASSIC_ADDR"):
        addr = os.environ.get(var, "")
        if not addr:
            continue
        host, port = addr.rsplit(":", 1)
        try:
            with socket.create_connection((host, int(port)), timeout=10) as raw:
                with ctx.wrap_socket(raw, server_hostname=name) as tls:
                    tls.recv(16)
                    print(f"pqshift: connected to {addr} ({tls.version()})", file=sys.stderr)
        except Exception as e:  # the observer decides pass/fail; just report
            print(f"pqshift: dial {addr}: {e}", file=sys.stderr)


if __name__ == "__main__":
    main()
