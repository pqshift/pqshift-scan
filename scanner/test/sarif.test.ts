import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { scanRepo, toSarif } from "../src/index.ts";

const smoke = fileURLToPath(new URL("./fixtures/smoke-go", import.meta.url));
const cli = fileURLToPath(new URL("../../cli/main.ts", import.meta.url));

describe("SARIF output", async () => {
  const result = await scanRepo({ root: smoke, repo: "t/go", commitSha: "abc" });
  const sarif = toSarif(result) as any;

  it("is SARIF 2.1.0 with one result per finding and rule metadata for each", () => {
    expect(sarif.version).toBe("2.1.0");
    const run = sarif.runs[0];
    expect(run.results).toHaveLength(result.findings.length);
    const ruleIds = run.tool.driver.rules.map((r: any) => r.id);
    for (const r of run.results) {
      expect(ruleIds[r.ruleIndex]).toBe(r.ruleId);
      expect(r.locations[0].physicalLocation.region.startLine).toBeGreaterThan(0);
      expect(r.partialFingerprints.pqshiftFindingId).toMatch(/^f_/);
    }
  });

  it("maps severity to SARIF level", () => {
    const levels = new Set(sarif.runs[0].results.map((r: any) => r.level));
    for (const l of levels) expect(["error", "warning", "note"]).toContain(l);
  });

  it("is produced by the CLI with --sarif", () => {
    const out = execFileSync(process.execPath, ["--import", "tsx", cli, smoke, "--sarif"], { encoding: "utf8" });
    expect(JSON.parse(out).runs[0].results.length).toBe(result.findings.length);
  });
});
