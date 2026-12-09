# pqshift-scan

Find the code and config that keeps your services on classical key exchange, and prove a fix with real handshakes.

Modern runtimes already offer hybrid post-quantum key exchange (`X25519MLKEM768` in TLS, `mlkem768x25519-sha256` in SSH). Many repos switch it off without knowing: a hard-coded curve list, a TLS 1.2 cap, an old base image, an SSH `KexAlgorithms` line. `pqshift-scan` finds those, plus RSA and ECDH key transport that needs a code change.

It reads files only. Nothing is uploaded and no network calls are made during a scan.

## Quick start

GitHub Action, results in the Security tab:

```yaml
name: pqshift
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - uses: pqshift/pqshift-scan@v0
        with:
          fail-on: none        # or high, medium, low
```

Command line (Node 22 or later):

```sh
git clone https://github.com/pqshift/pqshift-scan && cd pqshift-scan
npm ci && npm run build
node dist/main.js /path/to/repo
node dist/main.js /path/to/repo --format sarif --output pqshift.sarif
node dist/main.js /path/to/repo --format json --fail-on high
```

Example output:

```
high   server.go:14  go.tls.curve-preferences-classical
       tls.Config.CurvePreferences pins classical groups only; without tls.X25519MLKEM768 in the list the hybrid PQ key exchange is disabled.
high   go.mod:3  go.runtime.no-hybrid-pq
       go.mod targets Go 1.22 (< 1.24), so crypto/tls does not negotiate hybrid X25519MLKEM768; bump the go line to 1.24+.

2 findings in 2 files (85 ms)
toolchain: go 1.22 (go.mod)  <- too old for hybrid PQ
```

## What it checks

| Area | Examples |
|---|---|
| Go | `tls.Config` CurvePreferences, MaxVersion, `GODEBUG=tlsmlkem=0`, `crypto/rsa` encryption, `crypto/ecdh`, `x/crypto/ssh` KEX, `go` line in go.mod |
| Python | `ssl` contexts (`set_ecdh_curve`, groups, max version), `cryptography`, PyCryptodome, pyOpenSSL, paramiko, PyJWT |
| Node.js | `tls`/`https` options (`ecdhCurve`, `maxVersion`), `crypto.publicEncrypt`, `createECDH`, WebCrypto, node-forge, `jose`/`jsonwebtoken`, Node version pins |
| Java / Kotlin | `jdk.tls.namedGroups`, `SSLParameters.setNamedGroups`, Netty, `Cipher.getInstance("RSA...")`, `KeyAgreement`, Bouncy Castle, Spring Boot `server.ssl.*`, JDK toolchains |
| Rust | rustls built on the `ring` provider (no ML-KEM), ring-only Cargo features, `prefer-post-quantum` turned off, classical `kx_groups`, rustls older than 0.23.22 in Cargo.lock |
| Config | Dockerfiles and CI images with old runtimes or OpenSSL < 3.5, `sshd_config` / `ssh_config` KEX lines, nginx, Caddy, HAProxy and Apache TLS groups, AWS/GCP/Azure load balancer TLS policies |

Code is parsed with tree-sitter, so comments and strings are never matched, imports and aliases are resolved, and lists that already include a hybrid group are not flagged. Test, example and vendored code is reported as low severity.

Each finding has a severity (`high` for key exchange and key transport, which are exposed to harvest-now-decrypt-later; `medium` for signatures) and a rule id. The full rule list is in [docs/rules.md](docs/rules.md).

Accuracy is measured on a labelled corpus of 300 cases in [scanner/test/fixtures](scanner/test/fixtures) and enforced in CI: at least 90% precision and 85% recall per language. Timings on 20 popular open-source repos are in [scanner/BENCHMARKS.md](scanner/BENCHMARKS.md).

## Proving a fix

Finding a problem is half the job. The other half is showing that a change actually negotiates the hybrid group and does not lock out older clients. The proof checker in [proof/](proof/) does that with real handshakes, inside your own CI.

```sh
node dist/main.js proof render --spec spec.json --out /path/to/repo
```

This writes a GitHub Actions workflow and the probe sources into the repo (`.github/workflows/pqshift-proof.yml`, `.pqshift/`). The probe is a small Go program using only the standard library, built from source in the job. No binary is downloaded. Depending on the spec it:

- starts your server and connects with a hybrid-only client, a classical-only client, a browser-like client offering several groups, a ClientHello split across TCP segments, and OpenSSL 3.5 `s_client`;
- builds your own TLS client config through a small harness (Go, Python, Node, Java) and dials a hybrid server and a classical-only server;
- runs your `sshd_config` or `ssh_config` and checks the negotiated KEX.

It fails closed: missing output, a step that crashed, or fewer results than expected count as a failure. `proof check` turns a job log into a pass/fail report. Details are in [docs/proof.md](docs/proof.md).

## Fixing findings

Most `high` findings have a small, mechanical fix (add the hybrid group, remove a classical-only list, bump a runtime). The rule list notes which ones. If you would rather not do it by hand, [pqshift](https://pqshift.dev) opens the pull requests for you and runs this proof on each one. The scanner and proof checker stay free and open source either way.

## Development

```sh
npm ci
npm run typecheck
npm test
npm run vet:probe     # needs Go 1.25+
```

See [CONTRIBUTING.md](CONTRIBUTING.md). To report a vulnerability, see [SECURITY.md](SECURITY.md).

## License

Apache-2.0
