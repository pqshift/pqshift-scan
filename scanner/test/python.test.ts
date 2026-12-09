import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import type { EcosystemFact } from "../../core/src/index.ts";
import { beforeAll, describe, expect, it } from "vitest";
import { pythonDetector, pythonEcosystem } from "../src/detectors/python.ts";
import { parseSpec, supportsFrom } from "../src/detectors/python/versions.ts";

const dir = fileURLToPath(new URL("./fixtures/python/ecosystem/", import.meta.url));

function facts(rel: string): EcosystemFact[] {
  return pythonEcosystem.read({ path: rel, content: readFileSync(dir + rel, "utf8"), language: "python" });
}
function pick(fs: EcosystemFact[], name: string) {
  const f = fs.filter((x) => x.name === name);
  expect(f, `fact ${name}`).toHaveLength(1);
  const { version, supportsHybridPq, path, kind } = f[0]!;
  return { version, supportsHybridPq, path, kind };
}

describe("python ecosystem reader", () => {
  it("reads .python-version (old runtime -> no hybrid)", () => {
    expect(pick(facts("pyenv-old/.python-version"), "python")).toEqual({ version: "3.8.18", supportsHybridPq: false, path: "pyenv-old/.python-version", kind: "runtime-version" });
  });

  it("leaves supportsHybridPq unknown for current runtimes (it depends on the linked OpenSSL)", () => {
    expect(pick(facts("pyenv-new/.python-version"), "python")).toEqual({ version: "3.13", supportsHybridPq: undefined, path: "pyenv-new/.python-version", kind: "runtime-version" });
  });

  it("reads runtime.txt", () => {
    expect(pick(facts("heroku/runtime.txt"), "python")).toMatchObject({ version: "3.7.17", supportsHybridPq: false });
  });

  it("reads requirements files with markers, extras and comments", () => {
    const fs = facts("reqs/requirements-prod.txt");
    expect(fs).toHaveLength(3);
    expect(pick(fs, "cryptography")).toMatchObject({ version: "44.0.2", supportsHybridPq: false, kind: "dependency-version" });
    expect(pick(fs, "pyOpenSSL")).toMatchObject({ version: "24.2.1", supportsHybridPq: undefined });
    expect(pick(fs, "paramiko")).toMatchObject({ version: "3.4", supportsHybridPq: false });
  });

  it("reads PEP 621 pyproject (requires-python, dependencies, optional deps; ignores keywords/build-system)", () => {
    const fs = facts("pep621/pyproject.toml");
    expect(fs).toHaveLength(4);
    expect(pick(fs, "python")).toMatchObject({ version: "3.11", supportsHybridPq: undefined, path: "pep621/pyproject.toml" });
    expect(pick(fs, "cryptography")).toMatchObject({ version: "45.0.1", supportsHybridPq: true });
    expect(pick(fs, "paramiko")).toMatchObject({ version: "5.1.0", supportsHybridPq: true });
    expect(pick(fs, "pyOpenSSL")).toMatchObject({ version: "25.1", supportsHybridPq: undefined });
  });

  it("reads Poetry dependencies (^, inline tables, bare pins)", () => {
    const fs = facts("poetry/pyproject.toml");
    expect(pick(fs, "python")).toMatchObject({ version: "3.10", supportsHybridPq: undefined });
    expect(pick(fs, "cryptography")).toMatchObject({ version: "43.0", supportsHybridPq: false });
    expect(pick(fs, "paramiko")).toMatchObject({ version: "5.2.0", supportsHybridPq: true });
  });

  it("reads Pipfile", () => {
    const fs = facts("pipenv/Pipfile");
    expect(pick(fs, "python")).toMatchObject({ version: "3.12", supportsHybridPq: undefined });
    expect(pick(fs, "cryptography")).toMatchObject({ version: undefined, supportsHybridPq: undefined });
    expect(pick(fs, "paramiko")).toMatchObject({ version: undefined, supportsHybridPq: false });
  });

  it("reads setup.cfg", () => {
    const fs = facts("setupcfg/setup.cfg");
    expect(fs).toHaveLength(2);
    expect(pick(fs, "python")).toMatchObject({ version: "3.6", supportsHybridPq: false });
    expect(pick(fs, "cryptography")).toMatchObject({ version: "46", supportsHybridPq: true });
  });

  it("reads setup.py", () => {
    const fs = facts("setuppy/setup.py");
    expect(pick(fs, "python")).toMatchObject({ version: "3.9", supportsHybridPq: undefined });
    expect(pick(fs, "cryptography")).toMatchObject({ version: "42.0", supportsHybridPq: false });
    expect(pick(fs, "paramiko")).toMatchObject({ version: "5.1", supportsHybridPq: true });
  });
});

describe("python manifest findings", () => {
  beforeAll(async () => { await pythonDetector.init?.(); });
  const run = (rel: string) => pythonDetector.detect({ path: rel, content: readFileSync(dir + rel, "utf8"), language: "python" }, { isNonProduction: false });

  it("flags a runtime pinned to <= 3.8 with the runtime.bump recipe", () => {
    const [f, ...rest] = run("pyenv-old/.python-version");
    expect(rest).toHaveLength(0);
    expect(f).toMatchObject({ ruleId: "python.runtime.no-hybrid-pq", primitive: "runtime", usage: "dependency", severity: "high", fixability: "recipe", recipeHint: "python.runtime.bump", location: { startLine: 1 } });
  });

  it("does not flag open-ended or current runtimes", () => {
    expect(run("pyenv-new/.python-version")).toEqual([]);
    expect(run("pep621/pyproject.toml")).toEqual([]);
    expect(run("setuppy/setup.py")).toEqual([]);
  });

  it("flags paramiko pinned below 5.1.0", () => {
    const fs = run("reqs/requirements-prod.txt");
    expect(fs.map((f) => [f.ruleId, f.location.startLine])).toEqual([["python.paramiko.no-pq-kex", 5]]);
    expect(fs[0]!.recipeHint).toBeUndefined();
  });
});

describe("version ranges", () => {
  it.each([
    ["==45.0.1", true], [">=45.0.1", true], [">=44", undefined], ["<45", false], ["~=44.0", false], ["^44.0.0", false], ["^46", true], ["", undefined],
  ])("%s vs cryptography 45.0.1", (spec, want) => {
    expect(supportsFrom(parseSpec(spec), [45, 0, 1])).toBe(want);
  });
});
