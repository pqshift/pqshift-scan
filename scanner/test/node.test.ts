import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { nodeDetector, nodeEcosystem } from "../src/detectors/node.ts";
import { rangeMinimum, supportsHybridPq } from "../src/detectors/node/runtime.ts";

const dir = fileURLToPath(new URL("./fixtures/node/ecosystem/", import.meta.url));
const read = (path: string) => nodeEcosystem.read({ path, content: readFileSync(dir + path, "utf8"), language: "node" });

describe("node ecosystem reader", () => {
  it("reads engines, volta and tracked dependencies from package.json", () => {
    expect(read("app/package.json")).toEqual([
      { language: "node", kind: "runtime-version", name: "node", version: "^22.20.0 || >=24.5.0", path: "app/package.json", supportsHybridPq: true },
      { language: "node", kind: "runtime-version", name: "node", version: "24.11.1", path: "app/package.json", supportsHybridPq: true },
      { language: "node", kind: "dependency-version", name: "node-forge", version: "1.3.1", path: "app/package.json", supportsHybridPq: false },
      { language: "node", kind: "dependency-version", name: "jose", version: "^6.0.11", path: "app/package.json" },
      { language: "node", kind: "dependency-version", name: "jsonwebtoken", version: "9.0.2", path: "app/package.json" },
    ]);
  });

  it("treats a bare major in .nvmrc as the newest release of that line", () => {
    expect(read("app/.nvmrc")).toEqual([{ language: "node", kind: "runtime-version", name: "node", version: "22", path: "app/.nvmrc", supportsHybridPq: true }]);
  });

  it("judges engines ranges by their minimum", () => {
    expect(read("legacy/package.json")).toEqual([
      { language: "node", kind: "runtime-version", name: "node", version: "^18", path: "legacy/package.json", supportsHybridPq: false },
    ]);
  });

  it("reads .node-version and .tool-versions", () => {
    expect(read("legacy/.node-version")).toEqual([
      { language: "node", kind: "runtime-version", name: "node", version: "20.19.5", path: "legacy/.node-version", supportsHybridPq: false },
    ]);
    expect(read("pinned/.tool-versions")).toEqual([
      { language: "node", kind: "runtime-version", name: "node", version: "24.4.1", path: "pinned/.tool-versions", supportsHybridPq: false },
    ]);
  });

  it("ignores malformed package.json", () => {
    expect(nodeEcosystem.read({ path: "package.json", content: "{ nope", language: "node" })).toEqual([]);
  });
});

describe("node runtime thresholds (OpenSSL >= 3.5 bundled)", () => {
  it.each([
    ["22.19.0", "pin", false], ["22.20.0", "pin", true], ["22", "pin", true], ["22.x", "pin", true], ["22.19", "pin", false],
    ["23.11.1", "pin", false], ["23", "pin", false], ["24.4.1", "pin", false], ["24.5.0", "pin", true], ["24", "pin", true],
    ["25.0.0", "pin", true], ["26.1.0", "pin", true], ["20.19.5", "pin", false], ["lts/iron", "pin", false], ["lts/jod", "pin", true],
    ["lts/*", "pin", true], ["node", "pin", true], ["system", "pin", undefined],
    [">=18", "range", false], ["^22", "range", false], ["^22.20.0", "range", true], [">=24.5", "range", true],
    ["22.x", "range", false], [">=22.20.0 <23 || >=24.5.0", "range", true], [">=20 || >=24", "range", false],
    [">24", "range", true], ["<=20", "range", undefined], ["*", "range", undefined],
  ] as const)("%s (%s) -> %s", (spec, mode, want) => {
    expect(supportsHybridPq(spec, mode)).toBe(want);
  });

  it("computes range minimums", () => {
    expect(rangeMinimum("~22.21.1")).toEqual({ major: 22, minor: 21, patch: 1 });
    expect(rangeMinimum("22.1.0 - 24")).toEqual({ major: 22, minor: 1, patch: 0 });
  });
});

describe("node runtime finding", () => {
  it("is emitted on the engines line with the bump recipe", () => {
    const content = readFileSync(dir + "legacy/package.json", "utf8");
    const [f, ...rest] = nodeDetector.detect({ path: "legacy/package.json", content, language: "node" }, { isNonProduction: false });
    expect(rest).toEqual([]);
    expect(f).toMatchObject({ ruleId: "node.runtime.no-hybrid-pq", primitive: "runtime", usage: "dependency", severity: "high",
      fixability: "recipe", recipeHint: "node.runtime.bump", location: { startLine: 4 } });
  });
});
