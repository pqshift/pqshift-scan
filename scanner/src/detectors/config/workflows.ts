import type { EcosystemFact } from "../../../../core/src/index.ts";
import { classifyImage, parseImageRef } from "./images.ts";
import { runtimeRuleId } from "./rules.ts";
import { goVerdict, javaVerdict, nodeVerdict, pythonVersionVerdict, type Verdict } from "./thresholds.ts";
import { get, getEntry, parseYaml, type YMap, type YNode } from "./yaml.ts";
import type { RuntimeHit } from "./dockerfile.ts";

/**
 * GitHub Actions workflows (.github/workflows/*.yml|yaml).
 *
 * - actions/setup-{go,node,java,python} `<lang>-version` inputs are judged against the thresholds table.
 *   `${{ matrix.X }}` and `${{ env.X }}` are resolved (step → job → workflow env; matrix values + include entries).
 *   `*-version-file` inputs are left to the language detectors (go.mod, .nvmrc, ...).
 * - Matrices / multi-line version lists: flagged only when EVERY version is too old. A matrix that also tests a
 *   hybrid-capable runtime is a compatibility matrix; asking it to drop old versions would be a bogus PR.
 *   Any unresolvable or unknown entry → no finding (conservative).
 * - python-version: only CPython <= 3.9 is flagged. On hosted Linux runners every CPython links the runner's
 *   OpenSSL (3.0 on ubuntu-22.04/24.04), so bumping 3.10+ would not by itself buy hybrid PQ.
 * - Job `container:` images are judged like a Dockerfile's runtime image (go/node/java/python). Base-OS
 *   containers (ubuntu:22.04 ...) in CI are not flagged: the CI job's system OpenSSL never ships.
 */

const SETUP = /^actions\/setup-(go|node|java|python)@/i;
const VERDICT: Record<string, (s: string) => Verdict> = { go: goVerdict, node: nodeVerdict, java: javaVerdict, python: pythonVersionVerdict };

export function isWorkflowPath(path: string): boolean {
  return /(^|\/)\.github\/workflows\/[^/]+\.ya?ml$/i.test(path);
}

interface Src { value: string; line: number; endLine: number }

function scalars(n: YNode | null): Src[] | null {
  if (!n) return null;
  if (n.kind === "scalar") return [{ value: n.value, line: n.line, endLine: n.endLine }];
  if (n.kind === "seq") {
    const out: Src[] = [];
    for (const it of n.items) { if (it.kind !== "scalar") return null; out.push({ value: it.value, line: it.line, endLine: it.endLine }); }
    return out;
  }
  return null;
}

function resolve(value: string, line: number, endLine: number, scopes: { matrix: YNode | null; envs: (YNode | null)[] }): Src[] | null {
  const v = value.trim();
  if (!v.includes("${{")) {
    const parts = v.split("\n").map((x) => x.trim()).filter(Boolean);
    return parts.map((p) => ({ value: p, line, endLine }));
  }
  const m = v.match(/^\$\{\{\s*(matrix|env)\.([\w-]+)\s*\}\}$/);
  if (!m) return null;
  if (m[1] === "env") {
    for (const env of scopes.envs) {
      const e = getEntry(env, m[2]!);
      if (e?.value?.kind === "scalar") return [{ value: e.value.value, line: e.line, endLine: e.line }];
    }
    return null;
  }
  const out: Src[] = [];
  const e = getEntry(scopes.matrix, m[2]!);
  if (e) {
    const vals = scalars(e.value);
    if (!vals) return null;
    // Report the whole matrix entry (key line .. last value) so a fix edits one place.
    out.push(...vals.map((x) => ({ value: x.value, line: e.line, endLine: Math.max(e.value!.endLine, e.line) })));
  }
  const include = get(scopes.matrix, "include");
  if (include?.kind === "seq") {
    for (const it of include.items) {
      const ie = getEntry(it, m[2]!);
      if (ie?.value?.kind === "scalar") out.push({ value: ie.value.value, line: ie.line, endLine: ie.line });
    }
  }
  return out.length ? out : null;
}

function imageOf(container: YNode | null): { image: string; line: number } | null {
  if (!container) return null;
  if (container.kind === "scalar") return { image: container.value, line: container.line };
  const img = get(container, "image");
  return img?.kind === "scalar" ? { image: img.value, line: img.line } : null;
}

export type WorkflowHit = Omit<RuntimeHit, "snippet"> & { endLine: number };

export function analyzeWorkflow(content: string): { hits: WorkflowHit[]; facts: Omit<EcosystemFact, "path">[] } {
  const hits: WorkflowHit[] = [];
  const facts: Omit<EcosystemFact, "path">[] = [];
  const root = parseYaml(content);
  const jobs = get(root, "jobs");
  if (!jobs || jobs.kind !== "map") return { hits, facts };
  const rootEnv = get(root, "env");

  for (const jobEntry of jobs.entries) {
    const job = jobEntry.value;
    if (!job || job.kind !== "map") continue;
    const matrix = get(get(job, "strategy"), "matrix");
    const jobEnv = get(job, "env");

    const c = imageOf(get(job, "container"));
    if (c && !c.image.includes("${{")) {
      const ref = parseImageRef(c.image);
      const cls = ref && classifyImage(ref);
      if (cls) {
        facts.push({ language: cls.language, kind: "runtime-version", name: cls.name, version: cls.version, ...(cls.verdict === "unknown" ? {} : { supportsHybridPq: cls.verdict === "ok" }) });
        if (cls.verdict === "old" && cls.kind !== "os") {
          hits.push({ ruleId: runtimeRuleId("ci", cls.kind), startLine: c.line, endLine: c.line, message: `CI job container ${c.image}: ${cls.reason}.`, metadata: { image: c.image, job: jobEntry.key, runtime: cls.kind, version: cls.version } });
        }
      }
    }

    const steps = get(job, "steps");
    if (!steps || steps.kind !== "seq") continue;
    for (const step of steps.items) {
      const uses = get(step, "uses");
      if (uses?.kind !== "scalar") continue;
      const sm = uses.value.match(SETUP);
      if (!sm) continue;
      const lang = sm[1]!.toLowerCase() as "go" | "node" | "java" | "python";
      const input = getEntry(get(step, "with"), `${lang}-version`);
      if (!input?.value || input.value.kind !== "scalar") continue;
      const srcs = resolve(input.value.value, input.line, Math.max(input.line, input.value.endLine), { matrix, envs: [get(step, "env"), jobEnv, rootEnv] });
      if (!srcs || !srcs.length) continue;
      const verdicts = srcs.map((s) => VERDICT[lang]!(s.value));
      if (!verdicts.every((v) => v === "old")) continue;
      const startLine = Math.min(...srcs.map((s) => s.line));
      const endLine = Math.max(...srcs.map((s) => s.endLine));
      if (hits.some((h) => h.ruleId === runtimeRuleId("ci", lang) && h.startLine === startLine)) continue;
      const versions = srcs.map((s) => s.value);
      hits.push({
        ruleId: runtimeRuleId("ci", lang), startLine, endLine,
        message: `${uses.value.split("@")[0]} pins ${lang}-version ${versions.join(", ")}, too old for hybrid post-quantum TLS (X25519MLKEM768); bump it.`,
        metadata: { action: uses.value, job: jobEntry.key, versions, stepLine: (step as YMap).line, versionLines: [...new Set(srcs.map((s) => s.line))] },
      });
    }
  }
  return { hits, facts };
}
