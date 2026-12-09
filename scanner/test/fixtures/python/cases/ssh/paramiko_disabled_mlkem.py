import paramiko


def run(host: str, cmd: str) -> str:
    client = paramiko.SSHClient()
    client.load_system_host_keys()
    client.connect(
        host,
        username="deploy",
        disabled_algorithms={"kex": ["mlkem768x25519-sha256"]},  # pqshift:expect python.paramiko.kex-classical
    )
    _, out, _ = client.exec_command(cmd)
    return out.read().decode()
