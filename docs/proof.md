# Proof checker

Proves, with real handshakes, that a fix negotiates hybrid post-quantum key exchange
(`X25519MLKEM768` for TLS, `mlkem768x25519-sha256` for SSH) **and** that classical-only peers still
connect. The steps run in the repo's own CI (`pqshift proof` workflow). Everything fails closed.

`pqshift-scan proof render --spec spec.json --out <repo>` writes the files below. `spec.json` is a
`VerificationSpec` (see `core/src/verification.ts`), for example:

```json
{
  "language": "go",
  "targets": [
    { "kind": "tls-server", "port": 8443, "startCommand": "go run ./cmd/server" },
    { "kind": "tls-client", "endpoint": "local", "entry": "internal/tlsconf/tlsconf.go#Client" }
  ]
}
```

## What gets written to the repo (`renderVerification(spec)`)

```
.github/workflows/pqshift-proof.yml   one docker step per probe, plus "Build pqprobe"
.pqshift/spec.json                    the VerificationSpec
.pqshift/probe/pqprobe/               Go stdlib-only probe (built in CI, never a downloaded binary)
.pqshift/probe/harness/               repo-as-client harnesses: python, node, java
.pqshift/.gitignore                   ignores bin/
```

Each proof step is `docker run <image> sh -c "$PQSHIFT_STEP"` with the repo at `/work` and `pqprobe`
on PATH. The workflow prints `PQSHIFT_EXPECT=<steps>`; `parseResult` fails the proof if fewer steps
reported than expected, so a step that crashes silently can't leave only passing lines behind.

## Probes per target

| Target | What runs | Pass means |
|---|---|---|
| `tls-client` | `pqprobe observe -- <harness>`: two local TLS servers (hybrid+classical, classical-only); the harness builds **the repo's** client config and dials both; the server side records the negotiated group. The hybrid server follows the client's group order, as OpenSSL (nginx, HAProxy, Node, Python) and Java servers do; Go's own server would pick ML-KEM whenever a share is offered and hide a client that prefers X25519 | repo client negotiates X25519MLKEM768 with a server that honours its order, and still reaches a classical-only server |
| `tls-client` endpoint | `pqprobe dial <spec endpoint> <fallbacks…>` | first reachable live endpoint negotiates the hybrid group (use `endpoint: "local"` to skip) |
| `tls-server` | `pqprobe tls-server --port P --start CMD`: start the repo's server, wait for the port, then a client matrix: hybrid-only Go client, classical-only client, a real-client offer (`pq-preferred`), a ClientHello split into 64-byte TCP segments (`split-clienthello`), OpenSSL ≥ 3.5 `s_client` cross-check | hybrid-only client completes with X25519MLKEM768; a client offering X25519MLKEM768, X25519, P-256 and P-384 with two key shares (what Chrome, Firefox, Go 1.24+ and OpenSSL 3.5 send) also gets X25519MLKEM768, so there is no silent downgrade; the split ClientHello still negotiates it; classical client still connects. `PQSHIFT_MATRIX=false` skips the two matrix checks |
| `ssh` | `pqprobe ssh --config PATH`. `*sshd*` files: run sshd with the repo's config, then `ssh -o KexAlgorithms=mlkem768x25519-sha256`. Otherwise an ssh_config: dial a reference hybrid sshd and a classical-only sshd | KEX `mlkem768x25519-sha256` negotiated; classical still works |
| `kem-roundtrip`, `build-and-test` | `pqprobe run -- sh -c CMD` | exit 0 |

### `tls-client` entry format (`target.entry`)

`"<repo-relative path>#<symbol>"`, as documented on `VerificationTarget` in core. The harness proves the TLS config that symbol produces, not the runtime defaults. A symbol
that needs arguments, or yields no TLS config, fails closed with a reason.

| Language | Symbol | Yields | Bare path (package-level code) |
|---|---|---|---|
| go | `Func`, `Type.Method` (called on `new(Type)`), or a package-level var | `*tls.Config`, `tls.Config`, `*http.Transport`, `*http.Client` (plus optional `error`) | the file's package-level vars of those types |
| python | `func`, `Class.method` (static/class method, or on `Class()`), a module global, or `Class` | `ssl.SSLContext`, or an object holding one (`ssl_context`, `context`, urllib3 pool kwargs) | the module's `SSLContext` globals |
| node | function or binding name (exported or not), `Class.method` | tls options, `SecureContext`, `https.Agent` (sync or async) | exports that look like tls options |
| java | `Class.method`, `Class.FIELD`, or `method` on the file's class (static, or via a no-arg constructor) | `SSLContext`, `SSLParameters`, `java.net.http.HttpClient` | the class's static fields of those types |
| config | no client harness: the step fails with a reason. Use `tls-server`, `ssh` or `build-and-test` | | |

How each one gets at the code:
- **Go:** exported symbols are imported from a temporary package, so the repo's own tests and `TestMain` don't run. Unexported ones get a temporary in-package `_test.go` file.
- **Node:** non-exported bindings are reached through a temporary copy of the module with one export appended. The copy sits next to the original and is deleted afterwards.
- **Java:** classes come from `$PQSHIFT_JAVA_CLASSPATH`, else `target/classes:build/classes/java/main`. If neither has them, the file is compiled from its source root.
- **Legacy forms** (`./dir:Func`, `pkg.mod:attr`, `file.mjs:export`, `com.acme.Cls#method`) are still accepted.

Without an entry, the harness proves the runtime's defaults: Go's `&tls.Config{}` under the repo's
`go.mod` (where `go 1.22` means `tlsmlkem=0`), Python's `create_default_context()`, Node defaults,
and JDK defaults. A Docker test checks that bumping `go.mod` alone passes the defaults while a named
entry that still pins classical groups fails.

Only trust (a throwaway CA) and server name are changed in the repo's config. Key exchange settings
are exactly the repo's.

## Images (`DEFAULT_IMAGES`)

go `golang:1.25`, python `python:3.13`, node `node:24`, java `eclipse-temurin:25-jdk` (JEP 527
backported in 25.0.5), config `debian:trixie-slim`, ssh `debian:trixie-slim` (installs OpenSSH 10 if
missing), and for config repos a server image picked from the start command: `nginx`, `caddy`,
`haproxy`. All have OpenSSL ≥ 3.5 or their own hybrid-capable TLS.

## Endpoints

`endpointList(spec endpoint)` = the spec's endpoint (the per-repo override), then
`PQ_ENDPOINT_FALLBACKS`. `checkPqEndpoint` / `rankEndpoints` are a health check (TLS 1.3 offering only
X25519MLKEM768) that can run on a schedule.

## Reports

`proofReport(result, { spec, repo, prNumber, commitSha })` returns `{ markdown, json }`. The markdown
is the PR comment (starts with `PROOF_COMMENT_MARKER`). The JSON (`version: 1`) is for the readiness
page: status, negotiated group, classical fallback, `interop` (real clients get PQ, split ClientHello;
present when the matrix ran), runner, run URL and per-check kind/peer.

## Tests

`npm test` runs the unit tests, plus `actionlint` on rendered workflows when it is installed
(required when `CI` is set). `npm run vet:probe` vets and builds the Go probe.
