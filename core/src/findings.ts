import { z } from "zod";

/**
 * Languages the scanner supports. Add one here first, then a detector.
 * "config" covers language-independent files: Dockerfiles, CI workflows, sshd/ssh config,
 * nginx/Caddy/HAProxy TLS settings.
 */
export const Language = z.enum(["go", "python", "node", "java", "rust", "config"]);
export type Language = z.infer<typeof Language>;

/** The quantum-vulnerable primitive (or config) a finding is about. */
export const Primitive = z.enum([
  "rsa",          // RSA encryption / key transport / signatures
  "ecdh",         // ECDH / X25519 / classical-only key agreement
  "ecdsa",        // ECDSA / EdDSA signatures
  "dh",           // finite-field Diffie-Hellman
  "tls-config",   // TLS settings that pin classical groups or block hybrid PQ
  "ssh-config",   // SSH KEX settings without mlkem768x25519 / sntrup
  "runtime",      // runtime/library too old to offer hybrid PQ (Go<1.24, OpenSSL<3.5, Node<22.?, JDK<24)
]);
export type Primitive = z.infer<typeof Primitive>;

/** How the primitive is used. Drives severity and which recipe/verifier applies. */
export const Usage = z.enum([
  "tls-client",
  "tls-server",
  "key-exchange",   // app-level key agreement
  "key-wrapping",   // RSA-OAEP / ECIES style encryption of keys or data
  "signature",      // code/doc signing, JWT, etc.
  "ssh",
  "dependency",     // a version pin/manifest entry, not code
  "unknown",
]);
export type Usage = z.infer<typeof Usage>;

/**
 * high   = confidentiality exposed to harvest-now-decrypt-later (key exchange, key wrapping, TLS)
 * medium = signatures/auth (only exploitable once a CRQC exists, no retroactive risk)
 * low    = informational (tests, examples, vendored code)
 */
export const Severity = z.enum(["high", "medium", "low"]);
export type Severity = z.infer<typeof Severity>;

/** How we expect to fix it. "recipe" = deterministic codemod, "ai" = needs a code change beyond a codemod, "manual" = report only. */
export const Fixability = z.enum(["recipe", "ai", "manual"]);
export type Fixability = z.infer<typeof Fixability>;

export const Location = z.object({
  path: z.string(),            // repo-relative, forward slashes
  startLine: z.number().int().positive(),
  endLine: z.number().int().positive(),
});
export type Location = z.infer<typeof Location>;

export const Finding = z.object({
  id: z.string(),              // findingId(ruleId, path, snippet)
  ruleId: z.string(),          // e.g. "go.tls.curve-preferences-classical"
  language: Language,
  primitive: Primitive,
  usage: Usage,
  severity: Severity,
  fixability: Fixability,
  location: Location,
  snippet: z.string(),         // the matched source, max ~20 lines
  message: z.string(),         // one sentence, human readable
  /** Optional hint for the fixer: id of the recipe that should handle this. */
  recipeHint: z.string().optional(),
  metadata: z.record(z.string(), z.unknown()).default({}),
});
export type Finding = z.infer<typeof Finding>;

/** Facts about a repo's toolchain that recipes need (what to bump, from what). */
export const EcosystemFact = z.object({
  language: Language,
  kind: z.enum(["runtime-version", "dependency-version", "build-file"]),
  name: z.string(),            // "go", "node", "java", "openssl", "cryptography", "org.bouncycastle:bcprov-jdk18on"
  version: z.string().optional(),
  path: z.string(),            // file it was read from: go.mod, package.json, pom.xml, ...
  supportsHybridPq: z.boolean().optional(),
});
export type EcosystemFact = z.infer<typeof EcosystemFact>;

export const ScanResult = z.object({
  scannerVersion: z.string(),
  repo: z.string(),            // "owner/name"
  commitSha: z.string(),
  scannedAt: z.string(),       // ISO
  findings: z.array(Finding),
  ecosystem: z.array(EcosystemFact),
  stats: z.object({
    filesScanned: z.number().int(),
    durationMs: z.number().int(),
    byLanguage: z.record(z.string(), z.number().int()),
  }),
});
export type ScanResult = z.infer<typeof ScanResult>;
