import { readFile } from "node:fs/promises";
import { join } from "node:path";
import fg from "fast-glob";
import type { EcosystemFact, Finding, ScanResult } from "../../core/src/index.ts";
import { DETECTORS, ECOSYSTEM_READERS } from "./registry.ts";
import { markProtocolImplementations } from "./engine/protocol.ts";
import type { Detector, EcosystemReader } from "./types.ts";

export const SCANNER_VERSION = "0.2.0";

const IGNORE = [
  "**/node_modules/**", "**/.git/**", "**/dist/**", "**/build/**", "**/target/**", "**/.venv/**", "**/venv/**",
  "**/*.min.js", "**/bower_components/**", "**/.next/**", "**/out/**", "**/.gradle/**", "**/site-packages/**",
];
export const NON_PROD = /(^|\/)(test|tests|testdata|testing|__tests__|__mocks__|spec|specs|examples?|samples?|demos?|vendor|third_party|fixtures?|benchmarks?|bench(?:es)?|microbench(?:marks?)?|testsuite[\w-]*|docs?|\.devcontainer|e2e|_examples?|[a-z]+Tests?|[\w-]+-tests?)\/|_test\.go$|\.test\.[jt]sx?$|\.spec\.[jt]sx?$|Tests?\.(java|kt)$|(^|\/)test_[^/]*\.py$|_test\.py$|(^|\/)conftest\.py$/;
const MAX_FILE_BYTES = 1_000_000;

export interface ScanOptions {
  root: string;               // local checkout directory
  repo: string;               // owner/name
  commitSha: string;
  detectors?: Detector[];
  ecosystemReaders?: EcosystemReader[];
}

export async function scanRepo(opts: ScanOptions): Promise<ScanResult> {
  const started = Date.now();
  const detectors = opts.detectors ?? DETECTORS;
  const readers = opts.ecosystemReaders ?? ECOSYSTEM_READERS;
  const findings: Finding[] = [];
  const ecosystem: EcosystemFact[] = [];
  const byLanguage: Record<string, number> = {};
  const seen = new Set<string>();

  await Promise.all(detectors.map((d) => d.init?.()));

  for (const d of detectors) {
    const paths = (await fg(d.include, { cwd: opts.root, ignore: IGNORE, dot: true, followSymbolicLinks: false })).sort();
    for (const path of paths) {
      const content = await readSmall(join(opts.root, path));
      if (content == null) continue;
      if (!seen.has(path)) seen.add(path);
      byLanguage[d.language] = (byLanguage[d.language] ?? 0) + 1;
      try {
        findings.push(...markProtocolImplementations(d.detect({ path, content, language: d.language }, { isNonProduction: NON_PROD.test(path) }), path, content));
      } catch (err) {
        // One unparsable file must never fail a whole scan.
        if (process.env.PQSHIFT_SCANNER_DEBUG) console.error(`[scanner] ${d.id} failed on ${path}:`, err);
      }
    }
  }
  for (const r of readers) {
    const paths = (await fg(r.include, { cwd: opts.root, ignore: IGNORE, dot: true, followSymbolicLinks: false })).sort();
    for (const path of paths) {
      const content = await readSmall(join(opts.root, path));
      if (content == null) continue;
      try { ecosystem.push(...r.read({ path, content, language: r.language })); } catch { /* skip malformed manifest */ }
    }
  }

  return {
    scannerVersion: SCANNER_VERSION,
    repo: opts.repo,
    commitSha: opts.commitSha,
    scannedAt: new Date().toISOString(),
    findings: clusterManual(dedupe(findings)),
    ecosystem: dedupeFacts(ecosystem),
    stats: { filesScanned: seen.size, durationMs: Date.now() - started, byLanguage },
  };
}

async function readSmall(p: string): Promise<string | null> {
  const buf = await readFile(p).catch(() => null);
  if (!buf || buf.length > MAX_FILE_BYTES || buf.includes(0)) return null;
  return buf.toString("utf8");
}

function dedupe(fs: Finding[]): Finding[] {
  const m = new Map<string, Finding>();
  for (const f of fs) if (!m.has(f.id)) m.set(f.id, f);
  return [...m.values()];
}

/**
 * Inventory-only (manual) findings of one rule that sit within a few lines of each other in the same
 * file are one place to look at, not N: `switch` arms mapping curve sizes to ES256/ES384/ES512, a type
 * declaration next to its value, a sign/verify pair. Keep the first (its id stays stable across scans),
 * stretch its range over the cluster and count the rest in metadata.occurrences.
 */
const CLUSTER_GAP = 3;
function clusterManual(fs: Finding[]): Finding[] {
  const out: Finding[] = [];
  const open = new Map<string, Finding>();
  const sorted = [...fs].sort((a, b) => a.location.path.localeCompare(b.location.path) || a.location.startLine - b.location.startLine);
  const keep = new Set<Finding>();
  for (const f of sorted) {
    if (f.fixability !== "manual") { keep.add(f); continue; }
    const k = `${f.location.path}\0${f.ruleId}\0${f.severity}\0${String(f.metadata.protocolImplementation ?? "")}`;
    const head = open.get(k);
    if (head && f.location.startLine - head.location.endLine <= CLUSTER_GAP) {
      head.location = { ...head.location, endLine: Math.max(head.location.endLine, f.location.endLine) };
      const members = Array.isArray(head.metadata.memberIds) ? (head.metadata.memberIds as string[]) : [head.id];
      head.metadata = { ...head.metadata, occurrences: Number(head.metadata.occurrences ?? 1) + 1, memberIds: [...members, f.id] };
      continue;
    }
    open.set(k, f);
    keep.add(f);
  }
  // Keep the detectors' original order.
  for (const f of fs) if (keep.has(f)) out.push(f);
  return out;
}

function dedupeFacts(fs: EcosystemFact[]): EcosystemFact[] {
  const m = new Map<string, EcosystemFact>();
  for (const f of fs) { const k = `${f.language}\0${f.kind}\0${f.name}\0${f.path}\0${f.version ?? ""}`; if (!m.has(k)) m.set(k, f); }
  return [...m.values()];
}
