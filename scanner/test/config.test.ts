import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { scanRepo } from "../src/index.ts";
import { configDetector } from "../src/detectors/config.ts";
import { goVerdict, javaVerdict, nodeVerdict, pythonVersionVerdict } from "../src/detectors/config/thresholds.ts";
import { analyzeSsh } from "../src/detectors/config/ssh.ts";
import { parseYaml } from "../src/detectors/config/yaml.ts";

const eco = fileURLToPath(new URL("./fixtures/config/ecosystem", import.meta.url));

describe("config ecosystem facts", () => {
  it("emits docker image facts with supportsHybridPq", async () => {
    const r = await scanRepo({ root: eco, repo: "t/config", commitSha: "x", detectors: [configDetector] });
    const facts = r.ecosystem.filter((f) => f.name.startsWith("docker:")).map(({ language, name, version, path, supportsHybridPq }) => ({ language, name, version, path, supportsHybridPq }));
    expect(facts).toEqual(expect.arrayContaining([
      { language: "go", name: "docker:golang", version: "1.22-bookworm", path: "svc/Dockerfile", supportsHybridPq: false },
      { language: "node", name: "docker:node", version: "24.4-alpine", path: "svc/Dockerfile", supportsHybridPq: false },
      { language: "java", name: "docker:eclipse-temurin", version: "27-jre", path: "svc/Dockerfile", supportsHybridPq: true },
      { language: "python", name: "docker:python", version: "3.13-slim-trixie", path: "svc/Dockerfile", supportsHybridPq: true },
      { language: "config", name: "docker:ubuntu", version: "24.04", path: "svc/Dockerfile", supportsHybridPq: false },
      { language: "config", name: "docker:debian", version: "trixie-slim", path: "svc/Dockerfile", supportsHybridPq: true },
      { language: "config", name: "docker:ubi8", version: "8.10", path: "svc/deploy/Containerfile", supportsHybridPq: false },
      { language: "node", name: "docker:node", version: "22.20.0-bookworm", path: "svc/.github/workflows/ci.yml", supportsHybridPq: true },
    ]));
    // Unknown images and `latest` produce no fact.
    expect(facts.some((f) => f.name.includes("custom") || f.version === "latest")).toBe(false);
    // golang:1.22 build stage is flagged; the Dockerfile final stage (golang:latest) is not; the ubi8 Containerfile is.
    expect(r.findings.map((f) => f.ruleId).sort()).toEqual(["config.docker.base-openssl-old", "config.docker.go-runtime-old"]);
  });
});

describe("config thresholds", () => {
  it("go", () => {
    expect(["1.23", "1.22.x", "~1.21", "1.23.4", "1.0"].map(goVerdict)).toEqual(["old", "old", "old", "old", "old"]);
    expect(["1.24", "1.24rc1", "1.25.1", "stable", "oldstable", "1.x", "^1.21", "1"].map(goVerdict).every((v) => v === "ok")).toBe(true);
  });
  it("node", () => {
    expect(["18", "20.x", "22.19.0", "24.4", "23", "lts/iron", "hydrogen"].map(nodeVerdict).every((v) => v === "old")).toBe(true);
    expect(["22", "22.20.0", "24", "24.5.0", "25", "lts/*", "lts/jod", "krypton", "^22.1"].map(nodeVerdict).every((v) => v === "ok")).toBe(true);
  });
  it("java", () => {
    expect(["1.8", "8", "17", "21.0.5", "25.0.4", "25.0.0", "26", "26.0.1"].map(javaVerdict).every((v) => v === "old")).toBe(true);
    expect(["27", "28-ea", "25", "25.0.5", "25.0.6", "25-jre", "25.1"].map(javaVerdict).every((v) => v === "ok")).toBe(true);
  });
  it("python", () => {
    expect(["3.8", "3.9.18", "2.7"].map(pythonVersionVerdict).every((v) => v === "old")).toBe(true);
    expect(["3.10", "3.12", "3.x", "3"].map(pythonVersionVerdict).every((v) => v === "ok")).toBe(true);
    expect(pythonVersionVerdict("pypy3.10")).toBe("unknown");
  });
});

describe("ssh KexAlgorithms", () => {
  const ids = (path: string, line: string) => analyzeSsh(path, line).map((h) => h.ruleId);
  it("handles + - ^ and plain lists", () => {
    expect(ids("etc/ssh/sshd_config", "KexAlgorithms +diffie-hellman-group14-sha256")).toEqual([]);
    expect(ids("etc/ssh/sshd_config", "KexAlgorithms -sntrup761x25519-sha512@openssh.com")).toEqual([]);
    expect(ids("etc/ssh/sshd_config", "KexAlgorithms -mlkem*")).toEqual(["config.ssh.kex-removes-pq"]);
    expect(ids("etc/ssh/sshd_config", "KexAlgorithms ^curve25519-sha256")).toEqual([]);
    expect(ids("home/.ssh/config", "KexAlgorithms ^curve25519-sha256")).toEqual(["config.ssh.kex-prefers-classical"]);
    expect(ids("home/.ssh/config", "KexAlgorithms curve25519-sha256,mlkem768x25519-sha256")).toEqual(["config.ssh.kex-prefers-classical"]);
    expect(ids("etc/ssh/sshd_config", "KexAlgorithms curve25519-sha256,mlkem768x25519-sha256")).toEqual([]);
    expect(ids("etc/ssh/sshd_config", "KexAlgorithms curve25519-sha256")).toEqual(["config.ssh.kex-classical"]);
    expect(ids("etc/ssh/sshd_config", "# KexAlgorithms curve25519-sha256")).toEqual([]);
  });
});

describe("yaml subset", () => {
  it("parses workflow shapes with line numbers", () => {
    const y = parseYaml("jobs:\n  a:\n    steps:\n      - uses: x@v1\n        with:\n          v: [1, '2']  # c\n      - run: |\n          echo hi\n");
    expect(y?.kind).toBe("map");
    const steps = (y as any).entries[0].value.entries[0].value.entries[0].value;
    expect(steps.kind).toBe("seq");
    expect(steps.items).toHaveLength(2);
    const v = steps.items[0].entries[1].value.entries[0].value;
    expect(v.items.map((i: any) => i.value)).toEqual(["1", "2"]);
    expect(v.line).toBe(6);
  });
});
