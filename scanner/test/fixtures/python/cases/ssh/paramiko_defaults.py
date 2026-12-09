import paramiko


def run(host: str, cmd: str) -> str:
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.RejectPolicy())
    client.load_system_host_keys()
    client.connect(host, username="deploy", disabled_algorithms={"pubkeys": ["rsa-sha2-512"]})
    transport = client.get_transport()
    opts = transport.get_security_options()
    opts.kex = [k for k in opts.kex if "sha1" not in k]
    _, out, _ = client.exec_command(cmd)
    return out.read().decode()
