import type { VerificationResult, VerificationSpec } from "../../core/src/index.ts";

/** Hidden marker so a bot can find and update its own PR comment instead of adding new ones. */
export const PROOF_COMMENT_MARKER = "<!-- pqshift-proof -->";

export type ProofCheckKind =
  | "hybrid-pq" | "hybrid-pq-endpoint" | "classical-fallback" | "openssl-cross-check"
  | "pq-preferred" | "split-clienthello"
  | "kem-roundtrip" | "build-and-test" | "other";

type Outcome = "verified" | "failed" | "not-checked";

/**
 * The interop matrix beyond "a hybrid-only client connects": whether real clients, which offer the
 * hybrid group and classical groups together, actually get the hybrid group (no silent downgrade),
 * and whether a ClientHello split across TCP segments still works.
 */
export interface InteropSummary {
  realClients: Outcome;
  splitClientHello: Outcome;
}

export interface ProofReportCheck {
  kind: ProofCheckKind;
  /** What was probed: an endpoint, "tls-server:8443", "repo-client:./pkg:Fn", "ssh:path". */
  peer: string;
  passed: boolean;
  detail: string;
  negotiatedGroup?: string;
}

/** JSON shape for the readiness page and the proofs table. Versioned so old rows stay readable. */
export interface ProofReportJson {
  version: 1;
  status: "verified" | "failed";
  requiredGroup?: string;
  /** The hybrid group the repo's own code negotiated, when a check observed it. */
  negotiatedGroup?: string;
  classicalFallback: Outcome;
  /** Present when the proof ran the interop matrix (tls-server targets). */
  interop?: InteropSummary;
  runner: VerificationResult["runner"];
  runUrl?: string;
  ranAt: string;
  repo?: string;
  prNumber?: number;
  commitSha?: string;
  checks: ProofReportCheck[];
  summary: { total: number; passed: number };
}

export interface ProofReportContext {
  spec?: VerificationSpec;
  repo?: string;
  prNumber?: number;
  commitSha?: string;
}

const KINDS: ProofCheckKind[] = ["hybrid-pq-endpoint", "hybrid-pq", "classical-fallback", "openssl-cross-check", "pq-preferred", "split-clienthello", "kem-roundtrip", "build-and-test"];

function outcome(checks: ProofReportCheck[], kind: ProofCheckKind): Outcome {
  const of = checks.filter((c) => c.kind === kind);
  return of.length === 0 ? "not-checked" : of.every((c) => c.passed) ? "verified" : "failed";
}

/** Probe check names are "<kind>:<peer>" (see pqprobe). Unknown names are kept as "other". */
export function splitCheckName(name: string): { kind: ProofCheckKind; peer: string } {
  for (const k of KINDS) {
    if (name === k) return { kind: k, peer: "" };
    if (name.startsWith(`${k}:`)) return { kind: k, peer: name.slice(k.length + 1) };
  }
  return { kind: "other", peer: name };
}

export function proofReportJson(result: VerificationResult, ctx: ProofReportContext = {}): ProofReportJson {
  const checks: ProofReportCheck[] = result.checks.map((c) => ({
    ...splitCheckName(c.name),
    passed: c.passed,
    detail: c.detail,
    ...(c.negotiatedGroup ? { negotiatedGroup: c.negotiatedGroup } : {}),
  }));
  const required = ctx.spec?.requiredGroup;
  const interop: InteropSummary | undefined = checks.some((c) => c.kind === "pq-preferred" || c.kind === "split-clienthello")
    ? { realClients: outcome(checks, "pq-preferred"), splitClientHello: outcome(checks, "split-clienthello") }
    : undefined;
  const hybrid = checks.find((c) => c.kind === "hybrid-pq" && c.passed && c.negotiatedGroup && (!required || c.negotiatedGroup === required))
    ?? checks.find((c) => c.kind === "hybrid-pq" && c.negotiatedGroup);
  return {
    version: 1,
    status: result.passed ? "verified" : "failed",
    ...(required ? { requiredGroup: required } : {}),
    ...(hybrid?.negotiatedGroup ? { negotiatedGroup: hybrid.negotiatedGroup } : {}),
    classicalFallback: outcome(checks, "classical-fallback"),
    ...(interop ? { interop } : {}),
    runner: result.runner,
    ...(result.runUrl ? { runUrl: result.runUrl } : {}),
    ranAt: result.ranAt,
    ...(ctx.repo ? { repo: ctx.repo } : {}),
    ...(ctx.prNumber != null ? { prNumber: ctx.prNumber } : {}),
    ...(ctx.commitSha ? { commitSha: ctx.commitSha } : {}),
    checks,
    summary: { total: checks.length, passed: checks.filter((c) => c.passed).length },
  };
}

const LABEL: Record<ProofCheckKind, string> = {
  "hybrid-pq": "Hybrid PQ handshake",
  "hybrid-pq-endpoint": "Live PQ endpoint",
  "classical-fallback": "Classical fallback",
  "openssl-cross-check": "OpenSSL cross-check",
  "pq-preferred": "Real clients get PQ",
  "split-clienthello": "Split ClientHello",
  "kem-roundtrip": "KEM round-trip",
  "build-and-test": "Build and test",
  other: "Check",
};

function cell(s: string): string {
  return s.replace(/\|/g, "\\|").replace(/\r?\n/g, " ").slice(0, 300);
}

/** Markdown for the PR comment (and a readable block on the readiness page). */
export function proofReportMarkdown(result: VerificationResult, ctx: ProofReportContext = {}): string {
  const j = proofReportJson(result, ctx);
  const head = j.status === "verified"
    ? `### ✅ pqshift proof passed: hybrid post-quantum key exchange verified`
    : `### ❌ pqshift proof failed`;
  const facts = [
    j.negotiatedGroup ? `Negotiated **${j.negotiatedGroup}**` : j.requiredGroup ? `Required **${j.requiredGroup}**` : "",
    `classical fallback ${j.classicalFallback === "verified" ? "**still works**" : j.classicalFallback === "failed" ? "**broken**" : "not checked"}`,
    j.interop ? `real clients ${j.interop.realClients === "verified" ? "**get the hybrid group**" : j.interop.realClients === "failed" ? "**downgraded to classical**" : "not checked"}` : "",
    `${j.summary.passed}/${j.summary.total} checks passed`,
  ].filter(Boolean).join(" · ");
  const rows = j.checks.map((c) =>
    `| ${c.passed ? "✅" : "❌"} | ${LABEL[c.kind]} | ${cell(c.peer || "-")} | ${cell(c.negotiatedGroup ?? "-")} | ${cell(c.detail)} |`);
  const runner = j.runner === "github-actions" ? "GitHub Actions" : "pqshift sandbox";
  const foot = [
    `Runner: ${runner}${j.runUrl ? ` ([run](${j.runUrl}))` : ""}`,
    j.commitSha ? `commit \`${j.commitSha.slice(0, 7)}\`` : "",
    `${j.ranAt.replace("T", " ").replace(/\.\d+Z$|Z$/, "")} UTC`,
  ].filter(Boolean).join(" · ");
  return [
    PROOF_COMMENT_MARKER,
    head,
    "",
    facts,
    "",
    "| | Check | Peer | Negotiated | Detail |",
    "|---|---|---|---|---|",
    ...(rows.length ? rows : ["| ❌ | Check | - | - | No probe reported a result (fail closed) |"]),
    "",
    `<sub>${foot}. Re-run the \`pqshift proof\` workflow to verify again.</sub>`,
    "",
  ].join("\n");
}

export function proofReport(result: VerificationResult, ctx: ProofReportContext = {}): { markdown: string; json: ProofReportJson } {
  return { markdown: proofReportMarkdown(result, ctx), json: proofReportJson(result, ctx) };
}
