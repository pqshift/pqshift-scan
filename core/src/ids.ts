import { createHash } from "node:crypto";

/** Stable id: same rule + file + normalized snippet => same id across scans, so fixes and dismissals stick. */
export function findingId(ruleId: string, path: string, snippet: string): string {
  const norm = snippet.replace(/\s+/g, " ").trim();
  return "f_" + createHash("sha256").update(`${ruleId}\0${path}\0${norm}`).digest("hex").slice(0, 16);
}

export function fixGroupId(findingIds: readonly string[]): string {
  return "g_" + createHash("sha256").update([...findingIds].sort().join(",")).digest("hex").slice(0, 16);
}
