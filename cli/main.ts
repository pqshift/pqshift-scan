#!/usr/bin/env node
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { parseArgs } from "node:util";
import { ScanResult, VerificationSpec, type Severity } from "../core/src/index.ts";
import { scanRepo, SCANNER_VERSION, toSarif } from "../scanner/src/index.ts";
import { parseResult, proofReport, renderVerification } from "../proof/src/index.ts";

const HELP = `pqshift-scan ${SCANNER_VERSION}

Usage:
  pqshift-scan [dir] [--format text|json|sarif] [--output FILE] [--fail-on high|medium|low|none]
  pqshift-scan proof render --spec spec.json [--out DIR]
  pqshift-scan proof check  LOGFILE [--expect-steps N]

Scan finds code and config that keeps a repo on classical key exchange: pinned curve lists,
RSA/ECDH key transport, TLS 1.2 caps, SSH KEX lists, and runtimes too old for hybrid
post-quantum TLS. It reads files only and never sends anything over the network.

proof render writes the GitHub Actions workflow and probe sources that prove a repo negotiates
X25519MLKEM768 (or mlkem768x25519-sha256 for SSH) and still reaches classical-only peers.
proof check reads a proof job log and exits non-zero unless every expected step passed.`;

const RANK: Record<Severity, number> = { high: 3, medium: 2, low: 1 };

async function scan(argv: string[]): Promise<number> {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: {
      format: { type: "string", default: "text" },
      json: { type: "boolean" },
      sarif: { type: "boolean" },
      output: { type: "string", short: "o" },
      "fail-on": { type: "string", default: "none" },
    },
  });
  const format = values.sarif ? "sarif" : values.json ? "json" : values.format;
  if (!["text", "json", "sarif"].includes(format)) throw new Error(`unknown format: ${format}`);
  const failOn = values["fail-on"];
  if (failOn !== "none" && !(failOn in RANK)) throw new Error(`--fail-on must be high, medium, low or none`);

  const root = resolve(positionals[0] ?? ".");
  const repo = process.env.GITHUB_REPOSITORY ?? `local/${root.split("/").pop()}`;
  const result = ScanResult.parse(await scanRepo({ root, repo, commitSha: process.env.GITHUB_SHA ?? "local" }));

  let text: string;
  if (format === "sarif") text = JSON.stringify(toSarif(result), null, 2);
  else if (format === "json") text = JSON.stringify(result, null, 2);
  else {
    const lines = result.findings.map((f) =>
      `${f.severity.padEnd(6)} ${f.location.path}:${f.location.startLine}  ${f.ruleId}\n       ${f.message}`);
    lines.push("", `${result.findings.length} findings in ${result.stats.filesScanned} files (${result.stats.durationMs} ms)`);
    for (const e of result.ecosystem) {
      lines.push(`toolchain: ${e.name} ${e.version ?? "?"} (${e.path})${e.supportsHybridPq === false ? "  <- too old for hybrid PQ" : ""}`);
    }
    text = lines.join("\n");
  }
  if (values.output) {
    mkdirSync(dirname(resolve(values.output)), { recursive: true });
    writeFileSync(values.output, text + "\n");
    console.error(`${result.findings.length} findings, written to ${values.output}`);
  } else console.log(text);

  if (process.env.GITHUB_OUTPUT) {
    const high = result.findings.filter((f) => f.severity === "high").length;
    writeFileSync(process.env.GITHUB_OUTPUT, `findings=${result.findings.length}\nhigh=${high}\n`, { flag: "a" });
  }
  if (failOn === "none") return 0;
  const min = RANK[failOn as Severity];
  return result.findings.some((f) => RANK[f.severity] >= min) ? 1 : 0;
}

function proof(argv: string[]): number {
  const [cmd, ...rest] = argv;
  if (cmd === "render") {
    const { values } = parseArgs({ args: rest, options: { spec: { type: "string" }, out: { type: "string", default: "." } } });
    if (!values.spec) throw new Error("--spec is required");
    const spec = VerificationSpec.parse(JSON.parse(readFileSync(values.spec, "utf8")));
    for (const f of renderVerification(spec)) {
      if (f.content == null) continue;
      const path = join(values.out, f.path);
      mkdirSync(dirname(path), { recursive: true });
      writeFileSync(path, f.content);
      console.log(path);
    }
    return 0;
  }
  if (cmd === "check") {
    const { values, positionals } = parseArgs({ args: rest, allowPositionals: true, options: { "expect-steps": { type: "string" } } });
    const log = readFileSync(positionals[0] ?? "/dev/stdin", "utf8");
    const expected = values["expect-steps"] ? Number(values["expect-steps"]) : undefined;
    const result = parseResult(log, process.env.GITHUB_ACTIONS ? "github-actions" : "sandbox", undefined, expected ? { expectedSteps: expected } : {});
    console.log(proofReport(result).markdown);
    return result.passed ? 0 : 1;
  }
  throw new Error(`unknown proof command: ${cmd ?? "(none)"}`);
}

async function main(argv: string[]): Promise<number> {
  if (argv.includes("--help") || argv.includes("-h")) { console.log(HELP); return 0; }
  if (argv.includes("--version")) { console.log(SCANNER_VERSION); return 0; }
  if (argv[0] === "proof") return proof(argv.slice(1));
  if (argv[0] === "scan") argv = argv.slice(1);
  return scan(argv);
}

main(process.argv.slice(2)).then((code) => process.exit(code), (err: unknown) => {
  console.error(`pqshift-scan: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(2);
});
