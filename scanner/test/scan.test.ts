import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { ScanResult } from "../../core/src/index.ts";
import { scanRepo } from "../src/index.ts";

const fixtures = fileURLToPath(new URL("./fixtures", import.meta.url));

describe("scanRepo (go fixture)", async () => {
  // The fixtures dir is itself a "fixtures/" path, so findings are marked low; scan the go dir as root.
  const result = await scanRepo({ root: fixtures + "/smoke-go", repo: "t/go", commitSha: "x" });

  it("returns a schema-valid ScanResult", () => {
    expect(() => ScanResult.parse(result)).not.toThrow();
  });

  it("finds TLS pinning, RSA key wrapping, ECDH and the pre-1.24 go line", () => {
    const rules = result.findings.map((f) => f.ruleId).sort();
    expect(rules).toEqual(["go.crypto.ecdh", "go.crypto.rsa-encrypt", "go.runtime.no-hybrid-pq", "go.tls.curve-preferences-classical"]);
    expect(result.findings.every((f) => f.severity === "high")).toBe(true);
  });

  it("flags Go < 1.24 as lacking hybrid PQ", () => {
    expect(result.ecosystem).toEqual([
      expect.objectContaining({ name: "go", version: "1.22", supportsHybridPq: false }),
    ]);
  });

  it("produces stable ids", async () => {
    const again = await scanRepo({ root: fixtures + "/smoke-go", repo: "t/go", commitSha: "y" });
    expect(again.findings.map((f) => f.id).sort()).toEqual(result.findings.map((f) => f.id).sort());
  });
});
