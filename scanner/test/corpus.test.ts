import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { describeMisses, evaluateCorpus } from "./corpus.ts";

const fixtures = fileURLToPath(new URL("./fixtures", import.meta.url));

/** Acceptance: >= 15 labelled cases per language, precision >= 90%, recall >= 85%. */
const LANGS = ["go", "python", "node", "java", "rust", "config"] as const;
const MIN_CASES = 15;

describe.each(LANGS)("labelled corpus: %s", async (lang) => {
  const dir = `${fixtures}/${lang}/cases`;
  const m = existsSync(dir) ? await evaluateCorpus(dir) : null;

  it(`has at least ${MIN_CASES} cases, with positives and negatives`, () => {
    expect(m, `missing ${dir}`).not.toBeNull();
    expect(m!.cases).toBeGreaterThanOrEqual(MIN_CASES);
    expect(m!.positives).toBeGreaterThan(0);
    expect(m!.negatives).toBeGreaterThan(0);
  });

  it("precision >= 0.90 and recall >= 0.85", () => {
    const summary = `${lang}: cases=${m!.cases} tp=${m!.tp} fp=${m!.fp} fn=${m!.fn} precision=${m!.precision.toFixed(3)} recall=${m!.recall.toFixed(3)}`;
    console.log(summary);
    expect(m!.precision, summary + "\n" + describeMisses(m!)).toBeGreaterThanOrEqual(0.9);
    expect(m!.recall, summary + "\n" + describeMisses(m!)).toBeGreaterThanOrEqual(0.85);
  });
});
