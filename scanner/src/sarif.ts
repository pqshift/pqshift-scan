import type { Finding, ScanResult } from "../../core/src/index.ts";
import { DETECTORS } from "./registry.ts";
import type { RuleMeta } from "./engine/rule.ts";

/** SARIF 2.1.0 for GitHub code scanning (upload with github/codeql-action/upload-sarif). */
export function toSarif(result: ScanResult, rules: RuleMeta[] = DETECTORS.flatMap((d) => d.rules)): object {
  const used = new Set(result.findings.map((f) => f.ruleId));
  const ruleList = uniqueRules(rules).filter((r) => used.has(r.id));
  const index = new Map(ruleList.map((r, i) => [r.id, i]));
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [{
      tool: {
        driver: {
          name: "pqshift",
          informationUri: "https://pqshift.dev",
          semanticVersion: result.scannerVersion,
          rules: ruleList.map((r) => ({
            id: r.id,
            shortDescription: { text: r.message },
            defaultConfiguration: { level: level(r.severity) },
            properties: { primitive: r.primitive, usage: r.usage, fixability: r.fixability, tags: ["security", "post-quantum", r.primitive] },
          })),
        },
      },
      automationDetails: { id: `pqshift/${result.repo}/${result.commitSha}` },
      results: result.findings.map((f) => toResult(f, index.get(f.ruleId))),
    }],
  };
}

function toResult(f: Finding, ruleIndex: number | undefined) {
  return {
    ruleId: f.ruleId,
    ...(ruleIndex != null ? { ruleIndex } : {}),
    level: level(f.severity),
    message: { text: f.message },
    locations: [{
      physicalLocation: {
        artifactLocation: { uri: f.location.path, uriBaseId: "%SRCROOT%" },
        region: { startLine: f.location.startLine, endLine: f.location.endLine, snippet: { text: f.snippet } },
      },
    }],
    partialFingerprints: { pqshiftFindingId: f.id },
    properties: { language: f.language, primitive: f.primitive, usage: f.usage, fixability: f.fixability, ...(f.recipeHint ? { recipeHint: f.recipeHint } : {}) },
  };
}

function level(s: Finding["severity"]): "error" | "warning" | "note" {
  return s === "high" ? "error" : s === "medium" ? "warning" : "note";
}

function uniqueRules(rules: RuleMeta[]): RuleMeta[] {
  const m = new Map<string, RuleMeta>();
  for (const r of rules) if (!m.has(r.id)) m.set(r.id, r);
  return [...m.values()];
}
