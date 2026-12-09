import type { EcosystemFact } from "../../../core/src/index.ts";
import { initParsers, withTree, type Grammar } from "../engine/parsers.ts";
import { FindingSink, type RuleMeta } from "../engine/rule.ts";
import type { Detector, EcosystemReader } from "../types.ts";
import { analyze } from "./node/analyze.ts";
import { isRuntimeManifest, MIN_HYBRID_VERSION, rangeAllowsHybrid, readNodePins, supportsHybridPq, TRACKED_DEPENDENCIES } from "./node/runtime.ts";

const RULES: RuleMeta[] = [
  {
    id: "node.tls.ecdh-curve",
    primitive: "tls-config", usage: "tls-server", severity: "high", fixability: "recipe", recipeHint: "node.tls.ecdh-curve",
    message: "TLS ecdhCurve pins classical groups only; put X25519MLKEM768 first (keeping the classical fallback) so hybrid PQ key exchange can be negotiated.",
  },
  {
    // Not a recipe: raising maxVersion can break a legacy peer the cap was added for; a human decides.
    id: "node.tls.max-version-blocks-hybrid",
    primitive: "tls-config", usage: "tls-server", severity: "high", fixability: "manual",
    message: "TLS is capped at TLS 1.2, so the hybrid X25519MLKEM768 key exchange (TLS 1.3 only) can never be negotiated.",
  },
  {
    id: "node.crypto.rsa-encrypt",
    primitive: "rsa", usage: "key-wrapping", severity: "high", fixability: "ai",
    message: "RSA encryption (crypto.publicEncrypt/privateDecrypt) is exposed to harvest-now-decrypt-later; move to an ML-KEM-768 hybrid KEM.",
  },
  {
    id: "node.crypto.ecdh",
    primitive: "ecdh", usage: "key-exchange", severity: "high", fixability: "ai",
    message: "Classical ECDH/X25519 key agreement; combine it with ML-KEM-768 (crypto.encapsulate on Node >= 24.7) for a hybrid KEM.",
  },
  {
    id: "node.crypto.dh",
    primitive: "dh", usage: "key-exchange", severity: "high", fixability: "ai",
    message: "Finite-field Diffie-Hellman key agreement; replace with an X25519 + ML-KEM-768 hybrid.",
  },
  {
    id: "node.webcrypto.ecdh",
    primitive: "ecdh", usage: "key-exchange", severity: "high", fixability: "ai",
    message: "WebCrypto ECDH/X25519 key derivation is classical-only; combine it with ML-KEM-768 for a hybrid KEM.",
  },
  {
    id: "node.webcrypto.rsa-oaep",
    primitive: "rsa", usage: "key-wrapping", severity: "high", fixability: "ai",
    message: "WebCrypto RSA-OAEP encryption/key wrapping is exposed to harvest-now-decrypt-later; move to an ML-KEM-768 hybrid KEM.",
  },
  {
    id: "node.forge.rsa-encrypt",
    primitive: "rsa", usage: "key-wrapping", severity: "high", fixability: "ai",
    message: "node-forge RSA encryption is exposed to harvest-now-decrypt-later; move to an ML-KEM-768 hybrid KEM.",
  },
  {
    id: "node.jwt.classical-signature",
    primitive: "rsa", usage: "signature", severity: "medium", fixability: "manual",
    message: "JWT signed with a classical algorithm (RS*/ES*/PS*/EdDSA). No retroactive risk; plan ML-DSA once your verifiers support it.",
  },
  {
    id: "node.crypto.classical-signature",
    primitive: "rsa", usage: "signature", severity: "medium", fixability: "manual",
    message: "Classical RSA/ECDSA/EdDSA signature via node:crypto. No retroactive risk; plan ML-DSA (Node >= 24.7) once verifiers support it.",
  },
  {
    id: "node.runtime.no-hybrid-pq",
    primitive: "runtime", usage: "dependency", severity: "high", fixability: "recipe", recipeHint: "node.runtime.bump",
    message: `Pinned Node.js predates OpenSSL 3.5, so TLS cannot negotiate X25519MLKEM768; require Node >= ${MIN_HYBRID_VERSION} (22.x), >= 24.5.0 or >= 25.`,
  },
];

const SOURCE = /\.(?:[cm]?[jt]s|[jt]sx)$/;
const KEYWORDS = /ecdhCurve|ECDH_CURVE|maxVersion|MAX_VERSION|secureProtocol|publicEncrypt|privateDecrypt|ECDH|DiffieHellman|diffieHellman|deriveBits|deriveKey|RSA-OAEP|node-forge|jsonwebtoken|jose|createSign|\bsign\b/;

function grammarFor(path: string): Grammar {
  if (path.endsWith(".tsx")) return "tsx";
  if (/\.[cm]?ts$/.test(path)) return "typescript";
  return "javascript";
}

export const nodeDetector: Detector = {
  id: "node",
  language: "node",
  include: ["**/*.{js,mjs,cjs,jsx,ts,mts,cts,tsx}", "**/package.json", "**/.nvmrc", "**/.node-version", "**/.tool-versions"],
  rules: RULES,
  async init() { await initParsers(["javascript", "typescript", "tsx"]); },
  detect(file, ctx) {
    const sink = new FindingSink(RULES, "node", file, ctx);
    if (isRuntimeManifest(file.path)) {
      for (const pin of readNodePins(file.path, file.content)) {
        if (supportsHybridPq(pin.version, pin.mode) !== false) continue;
        if (pin.mode === "range" && rangeAllowsHybrid(pin.version)) continue; // a support floor, not a pin
        const snippet = file.content.split("\n")[pin.line - 1]?.trim() ?? pin.version;
        sink.add("node.runtime.no-hybrid-pq", { startLine: pin.line, snippet, metadata: { source: pin.source, version: pin.version, minimum: MIN_HYBRID_VERSION } });
      }
      return sink.findings;
    }
    if (!SOURCE.test(file.path) || file.path.endsWith(".d.ts") || !KEYWORDS.test(file.content)) return sink.findings;
    withTree(grammarFor(file.path), file.content, (root) => {
      if (!root) return;
      analyze(root, (ruleId, hit) => {
        sink.add(ruleId, hit);
        // Signature rules cover RSA and EC/EdDSA algorithms; refine the primitive per hit.
        const alg = String(hit.metadata?.alg ?? hit.metadata?.algorithm ?? "");
        if (ruleId.endsWith("classical-signature") && /^(ES|Ed)|ecdsa|ed25519|ed448/i.test(alg)) sink.findings[sink.findings.length - 1]!.primitive = "ecdsa";
      });
    });
    return sink.findings;
  },
};

export const nodeEcosystem: EcosystemReader = {
  language: "node",
  include: ["**/package.json", "**/.nvmrc", "**/.node-version", "**/.tool-versions"],
  read(file) {
    const facts: EcosystemFact[] = [];
    for (const pin of readNodePins(file.path, file.content)) {
      const s = supportsHybridPq(pin.version, pin.mode);
      facts.push({ language: "node", kind: "runtime-version", name: "node", version: pin.version, path: file.path, ...(s != null ? { supportsHybridPq: s } : {}) });
    }
    if (file.path.endsWith("package.json")) {
      let pkg: any;
      try { pkg = JSON.parse(file.content); } catch { return facts; }
      for (const dep of TRACKED_DEPENDENCIES) {
        const v = pkg?.dependencies?.[dep] ?? pkg?.devDependencies?.[dep] ?? pkg?.peerDependencies?.[dep] ?? pkg?.optionalDependencies?.[dep];
        // None of these libraries implements a hybrid PQ KEM; node-forge (the only one doing encryption) never will.
        if (typeof v === "string") facts.push({ language: "node", kind: "dependency-version", name: dep, version: v, path: file.path, ...(dep === "node-forge" ? { supportsHybridPq: false } : {}) });
      }
    }
    return facts;
  },
};
