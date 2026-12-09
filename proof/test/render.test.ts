import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { VerificationSpec } from "../../core/src/index.ts";
import { describe, expect, it } from "vitest";
import { DEFAULT_IMAGES, EXPECT_LINE_PREFIX, PROOF_WORKFLOW_PATH, parseResult, proofSteps, renderVerification } from "../src/index.ts";

const goSpec: VerificationSpec = {
  language: "go", requiredGroup: "X25519MLKEM768", checkClassicalFallback: true,
  targets: [{ kind: "tls-client", endpoint: "pq.cloudflareresearch.com:443", entry: "tlsconf/tlsconf.go#Client" }],
};

const allTargets: VerificationSpec = {
  language: "go", requiredGroup: "X25519MLKEM768", checkClassicalFallback: true,
  targets: [
    { kind: "tls-client", endpoint: "pq.cloudflareresearch.com:443", entry: "tlsconf/tlsconf.go#Client" },
    { kind: "tls-server", startCommand: "PORT=8443 go run ./cmd/server", port: 8443 },
    { kind: "ssh", configPath: "deploy/sshd_config" },
    { kind: "kem-roundtrip", testCommand: "go test ./kem -run 'TestHybrid|TestOldCiphertext'" },
    { kind: "build-and-test", command: "go build ./... && go test ./..." },
  ],
};

describe("renderVerification", () => {
  it("renders a workflow, spec, pqprobe and harnesses", () => {
    const files = renderVerification(goSpec);
    const paths = files.map((f) => f.path);
    expect(paths).toEqual(expect.arrayContaining([
      PROOF_WORKFLOW_PATH, ".pqshift/spec.json", ".pqshift/.gitignore",
      ".pqshift/probe/pqprobe/main.go", ".pqshift/probe/pqprobe/go.mod",
      ".pqshift/probe/harness/python_harness.py", ".pqshift/probe/harness/node_harness.mjs", ".pqshift/probe/harness/PqshiftHarness.java",
    ]));
    const wf = files.find((f) => f.path === PROOF_WORKFLOW_PATH)!.content!;
    expect(wf).toContain("name: pqshift proof");
    expect(wf).toContain("pqprobe observe --name 'repo-client:tlsconf/tlsconf.go#Client' -- pqprobe go-harness --entry 'tlsconf/tlsconf.go#Client'");
    expect(wf).toContain("pqprobe dial 'pq.cloudflareresearch.com:443'");
    expect(wf).toContain('PQSHIFT_CHECK_FALLBACK: "true"');
    expect(wf).toContain(`echo "${EXPECT_LINE_PREFIX}2"`);
    expect(JSON.parse(files.find((f) => f.path === ".pqshift/spec.json")!.content!)).toEqual(goSpec);
  });

  it("skips the live endpoint check for endpoint 'local'", () => {
    const steps = proofSteps({ ...goSpec, targets: [{ kind: "tls-client", endpoint: "local" }] });
    expect(steps).toHaveLength(1);
    expect(steps[0]!.command).toContain("go-harness --entry ''");
  });

  it("covers every target kind with one docker step each", () => {
    const steps = proofSteps(allTargets);
    expect(steps.map((s) => s.target)).toEqual(["tls-client", "tls-client", "tls-server", "ssh", "kem-roundtrip", "build-and-test"]);
    expect(steps.find((s) => s.target === "ssh")!.image).toBe(DEFAULT_IMAGES.ssh);
    expect(steps.find((s) => s.target === "tls-server")!.command).toBe("pqprobe tls-server --port 8443 --start 'PORT=8443 go run ./cmd/server'");
    expect(steps.find((s) => s.target === "kem-roundtrip")!.command).toContain("pqprobe run --name kem-roundtrip -- sh -c");
  });

  it("picks language images and server images for config repos", () => {
    for (const language of ["python", "node", "java"] as const) {
      const [step] = proofSteps({ ...goSpec, language, targets: [{ kind: "tls-client", endpoint: "local", entry: "x" }] });
      expect(step!.image).toBe(DEFAULT_IMAGES[language]);
    }
    const cfg = { ...goSpec, language: "config" } as unknown as VerificationSpec;
    expect(proofSteps({ ...cfg, targets: [{ kind: "tls-server", startCommand: "nginx -c /work/nginx.conf -g 'daemon off;'", port: 443 }] })[0]!.image).toBe(DEFAULT_IMAGES.nginx);
    expect(proofSteps({ ...cfg, targets: [{ kind: "tls-server", startCommand: "./run.sh", port: 443 }] })[0]!.image).toBe(DEFAULT_IMAGES.config);
    // No client harness for config: fail closed with a reason instead of proving something else.
    const [c] = proofSteps({ ...cfg, targets: [{ kind: "tls-client", endpoint: "local" }] });
    expect(c!.command).toContain("no tls-client harness for language config");
    expect(c!.command).toContain("exit 1");
  });

  it("produces a workflow that passes actionlint", () => {
    let actionlint: string;
    try {
      actionlint = execFileSync("sh", ["-c", "command -v actionlint || ls $HOME/go/bin/actionlint"], { encoding: "utf8" }).trim().split("\n")[0]!;
    } catch {
      if (process.env.CI) throw new Error("actionlint is required in CI");
      return; // not installed locally
    }
    for (const spec of [goSpec, allTargets]) {
      const dir = mkdtempSync(join(tmpdir(), "pqshift-al-"));
      mkdirSync(join(dir, ".github/workflows"), { recursive: true });
      execFileSync("git", ["init", "-q", dir]);
      writeFileSync(join(dir, PROOF_WORKFLOW_PATH), renderVerification(spec).find((f) => f.path === PROOF_WORKFLOW_PATH)!.content!);
      execFileSync(actionlint, { cwd: dir, stdio: "pipe" });
    }
  });
});

describe("parseResult", () => {
  it("merges result lines and fails closed", () => {
    const log = [
      "noise",
      '2026-12-03T00:00:00Z PQSHIFT_RESULT={"passed":true,"checks":[{"name":"hybrid-pq","passed":true,"detail":"ok","negotiatedGroup":"X25519MLKEM768"}]}',
      'PQSHIFT_RESULT={"passed":false,"checks":[{"name":"classical-fallback","passed":false,"detail":"timeout"}]}',
    ].join("\n");
    const r = parseResult(log, "github-actions");
    expect(r.checks).toHaveLength(2);
    expect(r.passed).toBe(false);
    expect(parseResult("no result lines", "sandbox").passed).toBe(false);
  });

  const ok = 'PQSHIFT_RESULT={"passed":true,"checks":[{"name":"hybrid-pq:x","passed":true,"detail":"ok"}]}';

  it("fails when a step ended without reporting", () => {
    expect(parseResult(`PQSHIFT_EXPECT=2\n${ok}`, "github-actions").passed).toBe(false);
    expect(parseResult(`PQSHIFT_EXPECT=2\n${ok}\n${ok}`, "github-actions").passed).toBe(true);
    expect(parseResult(ok, "sandbox", undefined, { expectedSteps: 3 }).checks.at(-1)!.name).toBe("proof-steps");
  });

  it("ignores garbled lines and empty check lists", () => {
    expect(parseResult("PQSHIFT_RESULT={not json", "sandbox").passed).toBe(false);
    expect(parseResult('PQSHIFT_RESULT={"passed":true,"checks":[]}', "sandbox").passed).toBe(false);
    expect(parseResult('PQSHIFT_RESULT={"passed":false,"checks":[{"name":"a","passed":true,"detail":""}]}', "sandbox").passed).toBe(false);
  });
});
