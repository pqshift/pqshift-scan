import { readFile } from "node:fs/promises";
import { join } from "node:path";
import fg from "fast-glob";
import type { Finding } from "../../core/src/index.ts";
import { scanRepo } from "../src/index.ts";

/**
 * Labelled fixture corpus.
 *
 *   test/fixtures/<lang>/cases/**   one file = one labelled case
 *
 * Label the line where a finding should start with a comment containing
 *   pqshift:expect <ruleId> [<ruleId> ...]       (finding must cover this line)
 *   pqshift:expect-next <ruleId> [...]           (finding must cover the next line)
 * A case with no labels is a negative case: every finding in it is a false positive.
 * The whole cases dir is scanned with every detector, so cross-detector noise counts too.
 */
export interface Expectation { path: string; line: number; ruleId: string }
export interface CaseResult { path: string; positive: boolean; tp: number; fp: Finding[]; fn: Expectation[] }
export interface CorpusMetrics { cases: number; positives: number; negatives: number; tp: number; fp: number; fn: number; precision: number; recall: number; results: CaseResult[] }

const MARK = /pqshift:expect(-next)?\s+([A-Za-z0-9_.\-, ]+)/;

export function parseExpectations(path: string, content: string): Expectation[] {
  const out: Expectation[] = [];
  content.split("\n").forEach((l, i) => {
    const m = l.match(MARK);
    if (!m) return;
    const line = i + 1 + (m[1] ? 1 : 0);
    for (const ruleId of m[2]!.split(/[\s,]+/).filter((t) => /^[a-z][a-z0-9_]*(\.[a-z0-9_-]+)+$/i.test(t))) out.push({ path, line, ruleId });
  });
  return out;
}

export async function evaluateCorpus(dir: string): Promise<CorpusMetrics> {
  const files = (await fg("**/*", { cwd: dir, dot: true })).sort();
  const scan = await scanRepo({ root: dir, repo: "corpus/" + dir.split("/").slice(-2, -1)[0], commitSha: "corpus" });
  const results: CaseResult[] = [];
  for (const path of files) {
    const content = await readFile(join(dir, path), "utf8");
    const expected = parseExpectations(path, content);
    const found = scan.findings.filter((f) => f.location.path === path);
    const matched = new Set<Finding>();
    const fn: Expectation[] = [];
    let tp = 0;
    for (const e of expected) {
      const hit = found.find((f) => f.ruleId === e.ruleId && f.location.startLine <= e.line && e.line <= f.location.endLine);
      if (hit) { tp++; matched.add(hit); } else fn.push(e);
    }
    // A finding that covers an expected line for its rule is never an FP (e.g. two hits for one label).
    const fp = found.filter((f) => !matched.has(f) && !expected.some((e) => e.ruleId === f.ruleId && f.location.startLine <= e.line && e.line <= f.location.endLine));
    results.push({ path, positive: expected.length > 0, tp, fp, fn });
  }
  const tp = sum(results.map((r) => r.tp));
  const fp = sum(results.map((r) => r.fp.length));
  const fn = sum(results.map((r) => r.fn.length));
  return {
    cases: results.length,
    positives: results.filter((r) => r.positive).length,
    negatives: results.filter((r) => !r.positive).length,
    tp, fp, fn,
    precision: tp + fp === 0 ? 1 : tp / (tp + fp),
    recall: tp + fn === 0 ? 1 : tp / (tp + fn),
    results,
  };
}

export function describeMisses(m: CorpusMetrics): string {
  const lines: string[] = [];
  for (const r of m.results) {
    for (const f of r.fp) lines.push(`  FP ${r.path}:${f.location.startLine} ${f.ruleId}  ${f.snippet.split("\n")[0]}`);
    for (const e of r.fn) lines.push(`  FN ${r.path}:${e.line} ${e.ruleId}`);
  }
  return lines.join("\n");
}

const sum = (xs: number[]) => xs.reduce((a, b) => a + b, 0);
