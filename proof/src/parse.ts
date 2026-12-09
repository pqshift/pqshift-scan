import { CheckOutcome, RESULT_LINE_PREFIX, type VerificationResult } from "../../core/src/index.ts";
import { z } from "zod";

const Line = z.object({ passed: z.boolean(), checks: z.array(CheckOutcome) });

/**
 * The workflow prints `PQSHIFT_EXPECT=<n>` before the proof steps: the number of steps that must
 * each print a result line. A step that dies without output (image pull failure, OOM, runner
 * cancelled) would otherwise vanish from the log and leave only passing lines behind.
 */
export const EXPECT_LINE_PREFIX = "PQSHIFT_EXPECT=";

/** Merge every PQSHIFT_RESULT= line in a log (workflow job log or sandbox stdout) into one result. */
export function parseResult(
  log: string,
  runner: VerificationResult["runner"],
  runUrl?: string,
  opts: { expectedSteps?: number } = {},
): VerificationResult {
  const checks: CheckOutcome[] = [];
  let lines = 0;
  let expected = opts.expectedSteps ?? 0;
  for (const raw of log.split("\n")) {
    const e = raw.indexOf(EXPECT_LINE_PREFIX);
    if (e >= 0) {
      const n = Number.parseInt(raw.slice(e + EXPECT_LINE_PREFIX.length), 10);
      if (Number.isFinite(n)) expected = Math.max(expected, n);
    }
    const i = raw.indexOf(RESULT_LINE_PREFIX);
    if (i < 0) continue;
    const parsed = Line.safeParse(safeJson(raw.slice(i + RESULT_LINE_PREFIX.length).trim()));
    if (!parsed.success) continue;
    lines++;
    checks.push(...parsed.data.checks);
    // A line that says passed:false fails the proof even if its checks list looks clean.
    if (!parsed.data.passed && parsed.data.checks.every((c) => c.passed)) {
      checks.push({ name: "probe", passed: false, detail: "a probe reported failure without a failing check" });
    }
  }
  if (lines < expected) {
    checks.push({ name: "proof-steps", passed: false, detail: `expected ${expected} probe results, got ${lines} (a step ended without reporting)` });
  }
  return {
    passed: lines > 0 && checks.length > 0 && checks.every((c) => c.passed),
    checks,
    logs: log.slice(-20_000),
    ranAt: new Date().toISOString(),
    runner,
    ...(runUrl ? { runUrl } : {}),
  };
}

function safeJson(s: string): unknown {
  try { return JSON.parse(s); } catch { return null; }
}
