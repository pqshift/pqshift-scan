import type { EcosystemFact } from "../../../core/src/index.ts";
import { initParsers, withTree } from "../engine/parsers.ts";
import { FindingSink, type RuleMeta } from "../engine/rule.ts";
import type { DetectContext, Detector, EcosystemReader, SourceFile } from "../types.ts";
import { analyzePython } from "./python/ast.ts";
import { entirelyBelow } from "./python/versions.ts";
import { factsFor, isManifest, PARAMIKO_PQ_KEX, PYTHON_LAST_NO_HYBRID, readManifest } from "./python/manifests.ts";

/**
 * Python detector.
 *
 * TLS notes (why some things are NOT flagged):
 *  - `SSLContext.set_ciphers(...)` only configures TLS <= 1.2 cipher suites; TLS 1.3 suites and key-exchange
 *    groups are separate OpenSSL settings, so no cipher string blocks X25519MLKEM768. Not flagged.
 *  - `minimum_version = TLSv1_2` is fine (1.3 still allowed); only a *maximum* of 1.2 (or PROTOCOL_TLSv1_2,
 *    OP_NO_TLSv1_3, pyOpenSSL TLSv1_2_METHOD) blocks hybrid, because hybrid groups only exist in TLS 1.3.
 *  - Plain `ssl.create_default_context()` is not flagged: it negotiates X25519MLKEM768 whenever the linked
 *    OpenSSL is >= 3.5 (see python/manifests.ts for the runtime research).
 *  - paramiko >= 5.1.0 negotiates mlkem768x25519-sha256 by default, so plain paramiko usage is not flagged;
 *    only code that overrides the kex list without it, and manifests pinning paramiko < 5.1.0.
 */
export const PYTHON_RULES: RuleMeta[] = [
  {
    id: "python.ssl.set-ecdh-curve",
    primitive: "tls-config", usage: "tls-server", severity: "high", fixability: "recipe", recipeHint: "python.ssl.groups",
    message: "ssl context pins a single classical ECDH curve with set_ecdh_curve(), which blocks hybrid X25519MLKEM768.",
  },
  {
    id: "python.ssl.set-groups-classical",
    primitive: "tls-config", usage: "tls-client", severity: "high", fixability: "recipe", recipeHint: "python.ssl.groups",
    message: "SSLContext.set_groups() lists only classical groups; put X25519MLKEM768 first to enable hybrid PQ key exchange.",
  },
  {
    id: "python.ssl.max-tls12",
    primitive: "tls-config", usage: "tls-client", severity: "high", fixability: "ai",
    message: "TLS is capped at 1.2 (maximum_version / PROTOCOL_TLSv1_2 / OP_NO_TLSv1_3); hybrid X25519MLKEM768 needs TLS 1.3.",
  },
  {
    id: "python.pyopenssl.set-tmp-ecdh",
    primitive: "tls-config", usage: "tls-server", severity: "high", fixability: "ai",
    message: "pyOpenSSL Context.set_tmp_ecdh() pins one classical curve, which blocks hybrid X25519MLKEM768.",
  },
  {
    id: "python.cryptography.rsa-encrypt",
    primitive: "rsa", usage: "key-wrapping", severity: "high", fixability: "ai",
    message: "RSA encryption/key transport (OAEP/PKCS1v15) is exposed to harvest-now-decrypt-later; wrap keys with a hybrid ML-KEM-768 + X25519 KEM.",
  },
  {
    id: "python.cryptography.ecdh",
    primitive: "ecdh", usage: "key-exchange", severity: "high", fixability: "ai",
    message: "Classical ECDH/X25519/X448 key agreement; combine it with ML-KEM-768 for a hybrid KEM.",
  },
  {
    id: "python.cryptography.dh",
    primitive: "dh", usage: "key-exchange", severity: "high", fixability: "ai",
    message: "Finite-field Diffie-Hellman key agreement; replace with a hybrid ML-KEM-768 + X25519 KEM.",
  },
  {
    id: "python.cryptography.rsa-signature",
    primitive: "rsa", usage: "signature", severity: "medium", fixability: "manual",
    message: "RSA signature (PSS/PKCS1v15). No retroactive risk; plan ML-DSA once your verifiers support it.",
  },
  {
    id: "python.cryptography.ec-signature",
    primitive: "ecdsa", usage: "signature", severity: "medium", fixability: "manual",
    message: "ECDSA/EdDSA signature. No retroactive risk; plan ML-DSA once your verifiers support it.",
  },
  {
    id: "python.pycryptodome.rsa-encrypt",
    primitive: "rsa", usage: "key-wrapping", severity: "high", fixability: "ai",
    message: "PyCryptodome RSA encryption (PKCS1_OAEP / PKCS1_v1_5 cipher) is exposed to harvest-now-decrypt-later; use a hybrid ML-KEM-768 KEM.",
  },
  {
    id: "python.pycryptodome.ecdh",
    primitive: "ecdh", usage: "key-exchange", severity: "high", fixability: "ai",
    message: "PyCryptodome ECDH key_agreement is classical; combine it with ML-KEM-768 for a hybrid KEM.",
  },
  {
    id: "python.pycryptodome.rsa-signature",
    primitive: "rsa", usage: "signature", severity: "medium", fixability: "manual",
    message: "PyCryptodome RSA signature (pkcs1_15/pss). No retroactive risk; plan ML-DSA once your verifiers support it.",
  },
  {
    id: "python.pycryptodome.ec-signature",
    primitive: "ecdsa", usage: "signature", severity: "medium", fixability: "manual",
    message: "PyCryptodome DSS/EdDSA signature. No retroactive risk; plan ML-DSA once your verifiers support it.",
  },
  {
    id: "python.jwt.rsa-signature",
    primitive: "rsa", usage: "signature", severity: "medium", fixability: "manual",
    message: "JWT signed with RSA (RS*/PS*). No retroactive risk; plan a PQ/hybrid JWS algorithm once your verifiers support it.",
  },
  {
    id: "python.jwt.ec-signature",
    primitive: "ecdsa", usage: "signature", severity: "medium", fixability: "manual",
    message: "JWT signed with ECDSA/EdDSA (ES*/EdDSA). No retroactive risk; plan a PQ/hybrid JWS algorithm once your verifiers support it.",
  },
  {
    id: "python.paramiko.kex-classical",
    primitive: "ssh-config", usage: "ssh", severity: "high", fixability: "ai",
    message: "paramiko key-exchange list omits mlkem768x25519-sha256 (paramiko >= 5.1.0); SSH sessions stay classical-only.",
  },
  {
    id: "python.paramiko.no-pq-kex",
    primitive: "ssh-config", usage: "dependency", severity: "high", fixability: "manual",
    message: "paramiko is pinned below 5.1.0, which has no post-quantum key exchange; upgrade to >= 5.1.0 (mlkem768x25519-sha256) with cryptography >= 48.",
  },
  {
    id: "python.runtime.no-hybrid-pq",
    primitive: "runtime", usage: "dependency", severity: "high", fixability: "recipe", recipeHint: "python.runtime.bump",
    message: "Python runtime is pinned to <= 3.8 (EOL; no builds link OpenSSL 3.5), so TLS can never negotiate hybrid X25519MLKEM768.",
  },
];

/** Cheap pre-check: skip parsing files that can't contain anything we look for. */
const KEYWORDS = /\bssl\b|cryptography|Crypto|paramiko|jwt|jose|OpenSSL|urllib3/;

const MANIFEST_GLOBS = [
  "**/requirements*.txt", "**/requirements/*.txt", "**/constraints*.txt", "**/pyproject.toml", "**/Pipfile",
  "**/setup.cfg", "**/.python-version", "**/runtime.txt",
];

export const pythonDetector: Detector = {
  id: "python",
  language: "python",
  include: ["**/*.py", ...MANIFEST_GLOBS],
  rules: PYTHON_RULES,
  async init() { await initParsers(["python"]); },
  detect(file: SourceFile, ctx: DetectContext) {
    const sink = new FindingSink(PYTHON_RULES, "python", file, ctx);
    if (isManifest(file.path)) detectManifest(file, sink);
    if (file.path.endsWith(".py") && KEYWORDS.test(file.content)) {
      const hits = withTree("python", file.content, (root) => (root ? analyzePython(root, file.content) : []));
      for (const { ruleId, ...hit } of hits) sink.add(ruleId, hit);
    }
    return sink.findings;
  },
};

function detectManifest(file: SourceFile, sink: FindingSink): void {
  for (const e of readManifest(file.path, file.content)) {
    if (e.kind === "runtime" && entirelyBelow(e.range, PYTHON_LAST_NO_HYBRID)) {
      sink.add("python.runtime.no-hybrid-pq", { startLine: e.line, snippet: e.text, metadata: { spec: e.spec } });
    } else if (e.kind === "dep" && e.name === "paramiko" && entirelyBelow(e.range, PARAMIKO_PQ_KEX)) {
      sink.add("python.paramiko.no-pq-kex", { startLine: e.line, snippet: e.text, metadata: { spec: e.spec } });
    }
  }
}

export const pythonEcosystem: EcosystemReader = {
  language: "python",
  include: ["**/setup.py", ...MANIFEST_GLOBS],
  read(file): EcosystemFact[] {
    return factsFor(file.path, readManifest(file.path, file.content));
  },
};
