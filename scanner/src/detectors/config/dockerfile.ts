import type { EcosystemFact } from "../../../../core/src/index.ts";
import { classifyImage, parseImageRef, type ImageClass } from "./images.ts";
import { runtimeRuleId } from "./rules.ts";

/**
 * Dockerfile / Containerfile analysis.
 *
 * Which FROM lines matter (multi-stage builds):
 * - golang stages: EVERY stage. Go compiles crypto/tls into the binary, so the Go toolchain of the build stage
 *   decides whether the shipped binary offers X25519MLKEM768, wherever it ends up (scratch, distroless, debian).
 *   Official golang images set GOTOOLCHAIN=local; if the stage overrides GOTOOLCHAIN (e.g. go1.24.2 or auto) the
 *   image's Go is not the compiler, so we don't judge that stage.
 * - node / java / python / base OS: only the image the FINAL stage runs on (following `FROM <stage>` chains).
 *   Build stages (e.g. node:18 compiling frontend assets) never terminate TLS in production.
 * - Base OS images (debian/ubuntu/alpine/ubi/rocky/alma) are flagged only when the Dockerfile has no Go build
 *   stage (a Go binary ignores system OpenSSL) and the final stage doesn't install a JDK (JSSE ignores OpenSSL).
 * - Tags are resolved through global ARGs (ARG before the first FROM, default values only). `--platform` flags and
 *   `@sha256:` digests are ignored; a digest without a tag, `latest`, or an unresolved variable → no finding.
 * The finding spans from the first ARG that fed the image reference to the FROM line (snippet = those ARG lines +
 * the FROM line), so a fix can edit whichever holds the version; metadata.argLines lists the ARG lines.
 */

export interface RuntimeHit {
  ruleId: string;
  startLine: number;
  endLine?: number;
  snippet: string;
  message: string;
  metadata: Record<string, unknown>;
}

interface Stage {
  index: number;
  fromLine: number;
  rawImage: string;
  image?: string;          // after ARG substitution; undefined when unresolved
  argLines: number[];      // global ARG lines whose defaults were substituted into the image
  name?: string;
  parent?: number;         // index of a stage this one builds FROM
  cls?: ImageClass;
  goToolchainOverride: boolean;
  installsJdk: boolean;
}

interface Instr { keyword: string; args: string; line: number }

export function isDockerfilePath(path: string): boolean {
  const base = path.split("/").pop() ?? "";
  return /^(dockerfile|containerfile)([.-][^/]*)?$/i.test(base) || /\.(dockerfile|containerfile)$/i.test(base);
}

function instructions(content: string): Instr[] {
  const lines = content.split("\n");
  const out: Instr[] = [];
  for (let i = 0; i < lines.length; i++) {
    const first = lines[i]!;
    const t = first.trim();
    if (!t || t.startsWith("#")) continue;
    const start = i;
    let text = t;
    while (text.endsWith("\\") && i + 1 < lines.length) {
      text = text.slice(0, -1);
      i++;
      const nxt = lines[i]!.trim();
      if (nxt.startsWith("#")) { text += "\\"; continue; } // comment lines inside continuations are dropped
      text += " " + nxt;
    }
    const m = text.match(/^([A-Za-z]+)\s+([\s\S]*)$/);
    if (!m) continue;
    out.push({ keyword: m[1]!.toUpperCase(), args: m[2]!.trim(), line: start + 1 });
    // Heredocs (RUN <<EOF ... EOF): skip their bodies so a body line never parses as an instruction.
    const hd = /^(RUN|COPY|ADD)$/i.test(m[1]!) ? [...text.matchAll(/(?<!<)<<-?\s*["']?([A-Za-z_]\w*)["']?/g)].map((x) => x[1]!) : [];
    for (const word of hd) {
      while (i + 1 < lines.length && lines[i + 1]!.trim() !== word) i++;
      i++;
    }
  }
  return out;
}

function parseAssignments(args: string): { name: string; value?: string }[] {
  const out: { name: string; value?: string }[] = [];
  for (const m of args.matchAll(/([A-Za-z_]\w*)(?:=("[^"]*"|'[^']*'|\S*))?/g)) {
    out.push({ name: m[1]!, value: m[2]?.replace(/^["']|["']$/g, "") });
  }
  return out;
}

export function analyzeDockerfile(content: string): { stages: Stage[]; hits: RuntimeHit[] } {
  const globalArgs = new Map<string, { value?: string; line: number }>();
  const stages: Stage[] = [];
  for (const ins of instructions(content)) {
    const cur = stages[stages.length - 1];
    if (ins.keyword === "ARG") {
      for (const a of parseAssignments(ins.args)) {
        if (!cur) globalArgs.set(a.name, { value: a.value, line: ins.line });
        else if (a.name === "GOTOOLCHAIN" && a.value && a.value !== "local") cur.goToolchainOverride = true;
      }
      continue;
    }
    if (ins.keyword === "ENV" && cur) {
      // ENV GOTOOLCHAIN=go1.24.2  |  ENV GOTOOLCHAIN go1.24.2
      const m = ins.args.match(/\bGOTOOLCHAIN(?:=|\s+)["']?([\w.+-]+)/);
      if (m && m[1] !== "local") cur.goToolchainOverride = true;
      continue;
    }
    if (ins.keyword === "RUN" && cur && /\b(openjdk|temurin|corretto|default-j(re|dk)|java-\d+-openjdk)/i.test(ins.args)) {
      cur.installsJdk = true;
      continue;
    }
    if (ins.keyword !== "FROM") continue;
    const toks = ins.args.split(/\s+/).filter((x) => !x.startsWith("--"));
    const raw = toks[0];
    if (!raw) continue;
    const name = toks[1]?.toLowerCase() === "as" ? toks[2]?.toLowerCase() : undefined;
    const argLines: number[] = [];
    let unresolved = false;
    const image = raw.replace(/\$\{(\w+)(?::?([-+])([^}]*))?\}|\$(\w+)/g, (_m, n1: string, op: string, word: string, n2: string) => {
      const n = n1 ?? n2;
      const def = globalArgs.get(n);
      const val = def?.value;
      if (op === "+") return val ? word : "";
      if (val !== undefined && val !== "") { if (!argLines.includes(def!.line)) argLines.push(def!.line); return val; }
      if (op === "-") return word;
      unresolved = true;
      return "";
    });
    const stage: Stage = {
      index: stages.length, fromLine: ins.line, rawImage: raw, argLines: argLines.sort((a, b) => a - b), name,
      goToolchainOverride: false, installsJdk: false,
    };
    if (!unresolved) {
      stage.image = image;
      const parent = stages.findIndex((s) => s.name !== undefined && s.name === image.toLowerCase());
      if (parent >= 0) stage.parent = parent;
      else if (image.toLowerCase() !== "scratch") {
        const ref = parseImageRef(image);
        if (ref) stage.cls = classifyImage(ref);
      }
    }
    stages.push(stage);
  }

  const hits: RuntimeHit[] = [];
  const lines = content.split("\n");
  const add = (s: Stage, extra: string) => {
    const cls = s.cls!;
    const ruleId = runtimeRuleId("docker", cls.kind);
    const startLine = Math.min(s.fromLine, ...s.argLines);
    if (hits.some((h) => h.ruleId === ruleId && h.startLine === startLine && h.endLine === s.fromLine)) return;
    hits.push({
      ruleId, startLine, endLine: s.fromLine,
      snippet: [...s.argLines, s.fromLine].map((l) => lines[l - 1]!.trim()).join("\n"),
      message: `${s.image}: ${cls.reason}.${extra}`,
      metadata: { image: s.image, runtime: cls.kind, version: cls.version, fromLine: s.fromLine, argLines: s.argLines, stage: s.name ?? s.index },
    });
  };

  const hasGoStage = stages.some((s) => s.cls?.kind === "go");
  for (const s of stages) {
    if (s.cls?.kind === "go" && s.cls.verdict === "old" && !s.goToolchainOverride) {
      add(s, " Go compiles crypto/tls into the binary, so this build stage's Go decides the shipped binary's TLS.");
    }
  }
  // Runtime image of the final stage.
  const final = stages[stages.length - 1];
  if (final) {
    let s: Stage = final;
    let installsJdk = final.installsJdk;
    const visited = new Set<number>();
    while (s.parent !== undefined && !visited.has(s.index)) { visited.add(s.index); s = stages[s.parent]!; installsJdk ||= s.installsJdk; }
    const cls = s.cls;
    if (cls && cls.verdict === "old" && cls.kind !== "go") {
      if (cls.kind !== "os" || (!hasGoStage && !installsJdk)) add(s, " This is the image the final stage runs on.");
    }
  }
  return { stages, hits };
}

export function dockerFacts(path: string, content: string): EcosystemFact[] {
  const { stages } = analyzeDockerfile(content);
  const facts: EcosystemFact[] = [];
  for (const s of stages) {
    if (!s.cls) continue;
    facts.push({
      language: s.cls.language, kind: "runtime-version", name: s.cls.name, version: s.cls.version, path,
      ...(s.cls.verdict === "unknown" ? {} : { supportsHybridPq: s.cls.verdict === "ok" }),
    });
  }
  return facts;
}
