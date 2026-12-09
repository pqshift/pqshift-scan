# Rules

Fixability says what a fix usually takes: `recipe` is a small mechanical change (the `recipeHint` names it), `ai` needs a code change in application logic, and `manual` is reported for review only.

| Rule | Severity | Fixability | recipeHint |
|---|---|---|---|
| `go.tls.curve-preferences-classical` | high | recipe | `go.tls.add-x25519mlkem768` |
| `go.tls.max-version-below-13` | high | ai |  |
| `go.tls.godebug-mlkem-disabled` | high | ai |  |
| `go.crypto.rsa-encrypt` | high | ai |  |
| `go.crypto.ecdh` | high | ai |  |
| `go.ssh.kex-classical` | high | recipe | `ssh.kex` |
| `go.ssh.kex-fips-classical` | high | manual |  |
| `go.jwt.classical-signing` | medium | manual |  |
| `go.crypto.signature` | medium | manual |  |
| `go.crypto.rsa-signature` | medium | manual |  |
| `go.runtime.no-hybrid-pq` | high | recipe | `go.runtime.bump` |
| `python.ssl.set-ecdh-curve` | high | recipe | `python.ssl.groups` |
| `python.ssl.set-groups-classical` | high | recipe | `python.ssl.groups` |
| `python.ssl.max-tls12` | high | ai |  |
| `python.pyopenssl.set-tmp-ecdh` | high | ai |  |
| `python.cryptography.rsa-encrypt` | high | ai |  |
| `python.cryptography.ecdh` | high | ai |  |
| `python.cryptography.dh` | high | ai |  |
| `python.cryptography.rsa-signature` | medium | manual |  |
| `python.cryptography.ec-signature` | medium | manual |  |
| `python.pycryptodome.rsa-encrypt` | high | ai |  |
| `python.pycryptodome.ecdh` | high | ai |  |
| `python.pycryptodome.rsa-signature` | medium | manual |  |
| `python.pycryptodome.ec-signature` | medium | manual |  |
| `python.jwt.rsa-signature` | medium | manual |  |
| `python.jwt.ec-signature` | medium | manual |  |
| `python.paramiko.kex-classical` | high | ai |  |
| `python.paramiko.no-pq-kex` | high | manual |  |
| `python.runtime.no-hybrid-pq` | high | recipe | `python.runtime.bump` |
| `node.tls.ecdh-curve` | high | recipe | `node.tls.ecdh-curve` |
| `node.tls.max-version-blocks-hybrid` | high | manual |  |
| `node.crypto.rsa-encrypt` | high | ai |  |
| `node.crypto.ecdh` | high | ai |  |
| `node.crypto.dh` | high | ai |  |
| `node.webcrypto.ecdh` | high | ai |  |
| `node.webcrypto.rsa-oaep` | high | ai |  |
| `node.forge.rsa-encrypt` | high | ai |  |
| `node.jwt.classical-signature` | medium | manual |  |
| `node.crypto.classical-signature` | medium | manual |  |
| `node.runtime.no-hybrid-pq` | high | recipe | `node.runtime.bump` |
| `java.jsse.named-groups` | high | recipe | `java.jsse.named-groups` |
| `java.netty.groups-classical` | high | ai |  |
| `java.tls.protocols-tls12-only` | high | ai |  |
| `java.tls.ciphers-no-tls13` | high | ai |  |
| `java.crypto.rsa-encrypt` | high | ai |  |
| `java.crypto.ecies` | high | ai |  |
| `java.crypto.ecdh` | high | ai |  |
| `java.crypto.dh` | high | ai |  |
| `java.crypto.rsa-signature` | medium | manual |  |
| `java.crypto.ecdsa-signature` | medium | manual |  |
| `java.jwt.rsa-signature` | medium | manual |  |
| `java.jwt.ecdsa-signature` | medium | manual |  |
| `java.jwt.jwe-rsa` | high | manual |  |
| `java.jwt.jwe-ecdh` | high | manual |  |
| `java.runtime.no-hybrid-pq` | high | recipe | `java.runtime.bump` |
| `rust.rustls.ring-provider` | high | manual |  |
| `rust.cargo.rustls-ring-only` | high | manual |  |
| `rust.cargo.rustls-pq-not-preferred` | medium | manual |  |
| `rust.rustls.kx-groups-classical` | high | manual |  |
| `rust.rustls.old` | medium | manual |  |
| `config.docker.go-runtime-old` | high | recipe | `go.runtime.bump` |
| `config.docker.node-runtime-old` | high | recipe | `node.runtime.bump` |
| `config.docker.java-runtime-old` | high | recipe | `java.runtime.bump` |
| `config.docker.python-runtime-old` | high | recipe | `python.runtime.bump` |
| `config.docker.base-openssl-old` | high | manual |  |
| `config.ci.go-runtime-old` | high | recipe | `go.runtime.bump` |
| `config.ci.node-runtime-old` | low | recipe | `node.runtime.bump` |
| `config.ci.java-runtime-old` | low | recipe | `java.runtime.bump` |
| `config.ci.python-runtime-old` | low | recipe | `python.runtime.bump` |
| `config.ssh.kex-classical` | high | recipe | `ssh.kex` |
| `config.ssh.kex-removes-pq` | high | recipe | `ssh.kex` |
| `config.ssh.kex-prefers-classical` | high | recipe | `ssh.kex` |
| `config.nginx.ecdh-curve-classical` | high | manual |  |
| `config.tls.tls13-disabled` | high | manual |  |
| `config.caddy.curves-classical` | high | manual |  |
| `config.haproxy.curves-classical` | high | manual |  |
| `config.apache.groups-classical` | high | manual |  |
| `config.aws.elb-policy-classical` | high | recipe | `aws.elb.ssl-policy` |
| `config.aws.elb-policy-classical-manual` | high | manual |  |
| `config.aws.elb-policy-default` | high | recipe | `aws.elb.ssl-policy` |
| `config.gcp.lb-pq-deferred` | high | recipe | `gcp.lb.pq-key-exchange` |
| `config.azure.frontdoor-groups-classical` | high | recipe | `azure.frontdoor.tls-groups` |

## How detection works

- `scanner/src/engine/parsers.ts` loads tree-sitter grammars (WASM) once; detectors parse each file at most once, after a cheap keyword pre-check.
- One detector per language in `scanner/src/detectors/<lang>.ts` (+ `<lang>/` helpers): go, python, node (JS/TS), java (Java/Kotlin + Spring/Gradle/properties), and `config` (Dockerfiles, GitHub Actions, sshd/ssh config, nginx/Caddy/HAProxy/Apache).
- Imports and aliases are resolved, comments and strings are never matched, and lists that already contain a hybrid group (X25519MLKEM768, mlkem768x25519-sha256, ...) are not flagged.
- Version thresholds (verified Dec 2026, sources in code comments): Go >= 1.24; Node 22.20+/24.5+/25+ (OpenSSL 3.5); JDK 27+ or 25.0.5+ (JEP 527); Python depends on linked OpenSSL >= 3.5; OpenSSH 10.0 defaults to mlkem768x25519; Debian trixie / Alpine 3.22 / Ubuntu 25.10 / UBI 10.1 ship OpenSSL 3.5.
- Bump findings come only from real runtime pins (.nvmrc, Docker images, toolchains, .java-version, ...). Support floors (`engines: ">=12"`) and bytecode targets (`maven.compiler.release`) are recorded as ecosystem facts only. CI-runtime findings are `low` except Go, whose TLS is compiled into the binary CI builds.
