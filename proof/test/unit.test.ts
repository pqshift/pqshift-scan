import { mkdtempSync, readFileSync, existsSync } from "node:fs";
import { createServer } from "node:tls";
import { execFileSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { VerificationResult } from "../../core/src/index.ts";
import { describe, expect, it } from "vitest";
import {
  PQ_ENDPOINT_FALLBACKS, PROOF_COMMENT_MARKER, checkPqEndpoint, endpointList, proofReport, splitCheckName,
} from "../src/index.ts";

describe("endpoints", () => {
  it("puts the spec endpoint first and de-duplicates", () => {
    const list = endpointList("pq.example.com:443");
    expect(list[0]).toBe("pq.example.com:443");
    expect(endpointList(PQ_ENDPOINT_FALLBACKS[0])).toEqual([...new Set(PQ_ENDPOINT_FALLBACKS)]);
    expect(endpointList("local")).toEqual([]);
  });

  const [maj = 0, min = 0] = (process.versions.openssl ?? "0.0").split(".").map(Number);
  it.skipIf(maj < 3 || (maj === 3 && min < 5))("health check passes for a hybrid server and fails for a classical one", async () => {
    const dir = mkdtempSync(join(tmpdir(), "pqshift-cert-"));
    execFileSync("openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "1",
      "-subj", "/CN=localhost", "-keyout", join(dir, "k.pem"), "-out", join(dir, "c.pem")], { stdio: "ignore" });
    const key = readFileSync(join(dir, "k.pem"));
    const cert = readFileSync(join(dir, "c.pem"));
    const serve = (ecdhCurve: string) => new Promise<{ port: number; close: () => void }>((res) => {
      const s = createServer({ key, cert, ecdhCurve }, (c) => c.end()).listen(0, "127.0.0.1", () =>
        res({ port: (s.address() as { port: number }).port, close: () => s.close() }));
    });
    const pq = await serve("X25519MLKEM768:X25519");
    const cl = await serve("X25519:P-256");
    try {
      expect((await checkPqEndpoint(`127.0.0.1:${pq.port}`, { rejectUnauthorized: false })).ok).toBe(true);
      const bad = await checkPqEndpoint(`127.0.0.1:${cl.port}`, { rejectUnauthorized: false });
      expect(bad.ok).toBe(false);
      expect(bad.error).toBeTruthy();
    } finally {
      pq.close();
      cl.close();
    }
  });
});

describe("proofReport", () => {
  const result: VerificationResult = {
    passed: true, logs: "", ranAt: "2026-12-04T00:01:35.123Z", runner: "github-actions", runUrl: "https://github.com/o/r/actions/runs/1",
    checks: [
      { name: "hybrid-pq:repo-client:./tlsconf:Client", passed: true, detail: "negotiated X25519MLKEM768", negotiatedGroup: "X25519MLKEM768" },
      { name: "classical-fallback:repo-client:./tlsconf:Client", passed: true, detail: "still connects", negotiatedGroup: "X25519" },
      { name: "openssl-cross-check:127.0.0.1:8443", passed: true, detail: "a|b", negotiatedGroup: "X25519MLKEM768" },
    ],
  };

  it("splits check names into kind and peer", () => {
    expect(splitCheckName("hybrid-pq-endpoint:pq.cloudflareresearch.com:443")).toEqual({ kind: "hybrid-pq-endpoint", peer: "pq.cloudflareresearch.com:443" });
    expect(splitCheckName("kem-roundtrip")).toEqual({ kind: "kem-roundtrip", peer: "" });
    expect(splitCheckName("weird")).toEqual({ kind: "other", peer: "weird" });
  });

  it("renders markdown and JSON with group, peer, runner and run URL", () => {
    const { markdown, json } = proofReport(result, { repo: "o/r", prNumber: 7, commitSha: "abcdef1234567" });
    expect(json).toMatchObject({ version: 1, status: "verified", negotiatedGroup: "X25519MLKEM768", classicalFallback: "verified", runner: "github-actions", prNumber: 7 });
    expect(json.checks[0]).toMatchObject({ kind: "hybrid-pq", peer: "repo-client:./tlsconf:Client" });
    expect(markdown.startsWith(PROOF_COMMENT_MARKER)).toBe(true);
    expect(markdown).toContain("Negotiated **X25519MLKEM768**");
    expect(markdown).toContain("([run](https://github.com/o/r/actions/runs/1))");
    expect(markdown).toContain("a\\|b");
    expect(markdown).toContain("`abcdef1`");
  });

  it("summarises the interop matrix and calls out a silent downgrade", () => {
    const matrix: VerificationResult = {
      ...result, passed: false,
      checks: [
        { name: "hybrid-pq:tls-server:8443", passed: true, detail: "negotiated X25519MLKEM768", negotiatedGroup: "X25519MLKEM768" },
        { name: "pq-preferred:tls-server:8443", passed: false, detail: "silent downgrade", negotiatedGroup: "X25519" },
        { name: "split-clienthello:tls-server:8443", passed: true, detail: "ok", negotiatedGroup: "X25519MLKEM768" },
      ],
    };
    const { markdown, json } = proofReport(matrix);
    expect(splitCheckName("pq-preferred:tls-server:8443")).toEqual({ kind: "pq-preferred", peer: "tls-server:8443" });
    expect(json.interop).toEqual({ realClients: "failed", splitClientHello: "verified" });
    expect(markdown).toContain("real clients **downgraded to classical**");
    expect(markdown).toContain("| ❌ | Real clients get PQ | tls-server:8443 | X25519 |");
    // No matrix checks (client-only proofs): no interop block.
    expect(proofReport(result).json.interop).toBeUndefined();
  });

  it("shows failures, including an empty result", () => {
    const r = proofReport({ ...result, passed: false, checks: [] });
    expect(r.json.status).toBe("failed");
    expect(r.markdown).toContain("❌ pqshift proof failed");
    expect(r.markdown).toContain("fail closed");
  });
});
