import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { beforeAll, describe, expect, it } from "vitest";
import { goDetector, goEcosystem } from "../src/detectors/go.ts";
import { scanRepo } from "../src/index.ts";

const eco = fileURLToPath(new URL("./fixtures/go/ecosystem", import.meta.url));
const facts = (dir: string) => goEcosystem.read({ path: `${dir}/go.mod`, content: readFileSync(`${eco}/${dir}/go.mod`, "utf8"), language: "go" });

describe("go ecosystem reader (go.mod)", () => {
  it("go < 1.24 without toolchain: no hybrid PQ; old x/crypto lacks mlkem768x25519 SSH KEX", () => {
    expect(facts("old")).toEqual([
      { language: "go", kind: "runtime-version", name: "go", version: "1.21", path: "old/go.mod", supportsHybridPq: false },
      { language: "go", kind: "dependency-version", name: "golang.org/x/crypto", version: "v0.31.0", path: "old/go.mod", supportsHybridPq: false },
    ]);
  });

  it("toolchain go1.24 does not enable hybrid when the go line is older (GODEBUG defaults follow the go line)", () => {
    expect(facts("toolchain")).toEqual([
      { language: "go", kind: "runtime-version", name: "go", version: "1.23.4", path: "toolchain/go.mod", supportsHybridPq: false },
      { language: "go", kind: "runtime-version", name: "go-toolchain", version: "1.24.2", path: "toolchain/go.mod", supportsHybridPq: true },
      { language: "go", kind: "dependency-version", name: "golang.org/x/crypto", version: "v0.38.0", path: "toolchain/go.mod", supportsHybridPq: true },
    ]);
  });

  it("toolchain go1.24 plus godebug tlsmlkem=1 does enable hybrid", () => {
    expect(facts("forced")).toContainEqual(expect.objectContaining({ name: "go", version: "1.23", supportsHybridPq: true }));
  });

  it("go 1.24+ and recent x/crypto support hybrid", () => {
    expect(facts("modern")).toEqual([
      expect.objectContaining({ name: "go", version: "1.24.3", supportsHybridPq: true, path: "modern/go.mod" }),
      expect.objectContaining({ name: "golang.org/x/crypto", version: "v0.43.0", supportsHybridPq: true }),
    ]);
  });

  it("pseudo-versions before v0.38.0 are treated as lacking ML-KEM SSH", () => {
    expect(facts("pseudo")).toContainEqual(expect.objectContaining({ name: "golang.org/x/crypto", supportsHybridPq: false }));
  });
});

describe("go detector", () => {
  beforeAll(async () => { await goDetector.init!(); });
  const run = (content: string, path = "svc/main.go") => goDetector.detect({ path, content, language: "go" }, { isNonProduction: false });

  it("CurvePreferences findings carry the Go TLS recipe hint", () => {
    const [f] = run(`package x\nimport "crypto/tls"\nvar c = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}\n`);
    expect(f).toMatchObject({ ruleId: "go.tls.curve-preferences-classical", recipeHint: "go.tls.add-x25519mlkem768", fixability: "recipe", severity: "high" });
    expect(f!.location.startLine).toBe(3);
  });

  it("resolves aliases and ignores same-named fields without the crypto import", () => {
    expect(run(`package x\nimport t "crypto/tls"\nvar c = t.Config{CurvePreferences: []t.CurveID{t.CurveP256}}\n`)).toHaveLength(1);
    expect(run(`package x\ntype C struct{ CurvePreferences []int }\nvar c = C{CurvePreferences: []int{29}}\n`)).toHaveLength(0);
  });

  it("does not flag lists that already include a hybrid group", () => {
    expect(run(`package x\nimport "crypto/tls"\nvar c = tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}}\n`)).toHaveLength(0);
  });

  it("emits go.runtime.no-hybrid-pq on the go line of go.mod", () => {
    const fs = run("module m\n\ngo 1.22\n", "go.mod");
    expect(fs).toEqual([expect.objectContaining({ ruleId: "go.runtime.no-hybrid-pq", recipeHint: "go.runtime.bump", location: expect.objectContaining({ startLine: 3 }) })]);
    expect(run("module m\n\ngo 1.24\n", "go.mod")).toHaveLength(0);
  });

  it("scans the ecosystem fixtures without throwing", async () => {
    const r = await scanRepo({ root: eco, repo: "t/go-eco", commitSha: "x" });
    expect(r.ecosystem.filter((f) => f.name === "go")).toHaveLength(5);
  });
});
