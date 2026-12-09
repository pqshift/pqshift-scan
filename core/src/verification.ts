import { z } from "zod";
import { Language } from "./findings.ts";

/**
 * The hybrid groups we require. X25519MLKEM768 is the IANA name (codepoint 0x11EC).
 * SSH: mlkem768x25519-sha256 needs OpenSSH 9.9+; sntrup761x25519-sha512@openssh.com is the hybrid that
 * OpenSSH 8.5+ already knows, used where a config must keep working on older sshd.
 */
export const PqGroup = z.enum([
  "X25519MLKEM768",
  "SecP256r1MLKEM768",
  "mlkem768x25519-sha256",
  "sntrup761x25519-sha512@openssh.com",
]);
export type PqGroup = z.infer<typeof PqGroup>;

/** Independent PQ-enabled endpoints used by default for client-side proofs. Overridable per repo. */
export const DEFAULT_PQ_ENDPOINTS = [
  "pq.cloudflareresearch.com:443",
  "test.openquantumsafe.org:6001",
] as const;

export const VerificationTarget = z.discriminatedUnion("kind", [
  /**
   * Repo code acts as a TLS client: build a probe that uses the repo's TLS config to dial a PQ endpoint.
   * `entry` names the code that builds the TLS config, as "<repo-relative path>#<symbol>", where symbol is
   * Go `Func` / `Type.Method`, Python `func` / `Class.method`, JS function name, or Java `Class.method`.
   * Just "<path>" means package-level code (e.g. a top-level var). Omitted = only the runtime's defaults are proven.
   * `endpoint: "local"` uses a local PQ peer instead of the public internet.
   */
  z.object({ kind: z.literal("tls-client"), endpoint: z.string(), entry: z.string().optional() }),
  /** Repo code acts as a TLS server: start it, then connect with an independent PQ client (openssl s_client, Go). */
  z.object({ kind: z.literal("tls-server"), startCommand: z.string(), port: z.number().int(), readyPath: z.string().optional() }),
  /** SSH config: run an independent ssh -Q / handshake against the configured server. */
  z.object({ kind: z.literal("ssh"), configPath: z.string() }),
  /** App-level KEM: run a round-trip test (encapsulate/decapsulate, and decrypt data wrapped by the old path). */
  z.object({ kind: z.literal("kem-roundtrip"), testCommand: z.string() }),
  /** Dependency/runtime bump only: build + existing tests must pass. */
  z.object({ kind: z.literal("build-and-test"), command: z.string() }),
]);
export type VerificationTarget = z.infer<typeof VerificationTarget>;

export const VerificationSpec = z.object({
  language: Language,
  requiredGroup: PqGroup.default("X25519MLKEM768"),
  targets: z.array(VerificationTarget).min(1),
  /** Also assert a classical-only peer still connects (no outage for old clients). */
  checkClassicalFallback: z.boolean().default(true),
});
export type VerificationSpec = z.infer<typeof VerificationSpec>;

export const CheckOutcome = z.object({
  name: z.string(),
  passed: z.boolean(),
  detail: z.string(),
  negotiatedGroup: z.string().optional(),
});
export type CheckOutcome = z.infer<typeof CheckOutcome>;

/** What the probe prints as the last line of its output (prefixed PQSHIFT_RESULT=), and what we store. */
export const VerificationResult = z.object({
  passed: z.boolean(),
  checks: z.array(CheckOutcome),
  logs: z.string().default(""),
  ranAt: z.string(),
  runner: z.enum(["sandbox", "github-actions"]),
  runUrl: z.string().optional(),
});
export type VerificationResult = z.infer<typeof VerificationResult>;

/** A proof tied to a merged PR. This is what the public readiness page shows. */
export const ProofRecord = z.object({
  repo: z.string(),
  prNumber: z.number().int(),
  commitSha: z.string(),
  groupId: z.string(),
  result: VerificationResult,
});
export type ProofRecord = z.infer<typeof ProofRecord>;

export const RESULT_LINE_PREFIX = "PQSHIFT_RESULT=";
