import type { EcosystemFact } from "../../../core/src/index.ts";
import { FindingSink, type RuleMeta } from "../engine/rule.ts";
import type { Detector, EcosystemReader } from "../types.ts";

/**
 * Rust / rustls. Facts (rustls 0.23.x, checked Dec 2026):
 * - X25519MLKEM768 exists only in the aws-lc-rs crypto provider (rustls >= 0.23.22). The `ring` provider
 *   has no ML-KEM, so anything built on `rustls::crypto::ring::default_provider()` or a rustls-family
 *   crate compiled with only the `ring` feature never offers a hybrid group.
 * - From 0.23.27 the default feature `prefer-post-quantum` puts X25519MLKEM768 first. With
 *   `default-features = false` and no `prefer-post-quantum`, it is offered last and the first key share is
 *   plain X25519, so servers that follow the client's order (OpenSSL 3.5, JDK 25) stay classical.
 * - rustls < 0.23.22 (0.21, 0.22, early 0.23) has no hybrid group at all.
 * Fixes need a Cargo.lock change, which can't be made offline, so every rule here is manual for now.
 */
const RULES: RuleMeta[] = [
  {
    id: "rust.rustls.ring-provider",
    primitive: "tls-config", usage: "tls-client", severity: "high", fixability: "manual",
    message: "rustls runs on the ring crypto provider, which has no ML-KEM, so this endpoint never offers X25519MLKEM768. Use rustls::crypto::aws_lc_rs::default_provider() (rustls >= 0.23.27 prefers X25519MLKEM768 with it) and enable the aws_lc_rs feature.",
  },
  {
    id: "rust.cargo.rustls-ring-only",
    primitive: "tls-config", usage: "tls-client", severity: "high", fixability: "manual",
    message: "This rustls-family dependency is built with only the ring provider, which has no ML-KEM, so TLS through it never offers X25519MLKEM768. Switch the feature to aws-lc-rs (rustls >= 0.23.27).",
  },
  {
    id: "rust.cargo.rustls-pq-not-preferred",
    primitive: "tls-config", usage: "tls-client", severity: "medium", fixability: "manual",
    message: "rustls is built without default features and without `prefer-post-quantum`, so X25519MLKEM768 is offered last and the first key share is classical X25519. Add the `prefer-post-quantum` feature (rustls >= 0.23.27).",
  },
  {
    id: "rust.rustls.kx-groups-classical",
    primitive: "tls-config", usage: "tls-client", severity: "high", fixability: "manual",
    message: "rustls key-exchange groups are pinned to classical curves only; add X25519MLKEM768 first (aws-lc-rs provider) and keep the classical groups as fallback.",
  },
  {
    id: "rust.rustls.old",
    primitive: "tls-config", usage: "tls-client", severity: "medium", fixability: "manual",
    message: "Cargo.lock resolves rustls below 0.23.22, which has no hybrid post-quantum key exchange. Upgrade to rustls >= 0.23.27 with the aws-lc-rs provider.",
  },
];

/**
 * Crates that pick a rustls crypto provider through a feature: their ring and aws-lc-rs feature names, and
 * whether their default features build on ring. rustls 0.23, tokio-rustls 0.26 and hyper-rustls 0.27
 * default to aws-lc-rs, so `features = ["ring"]` alone still builds aws-lc-rs unless defaults are off.
 * quinn / quinn-proto 0.11-0.12 default to rustls-ring, and quinn's own provider choice prefers ring
 * whenever the rustls-ring feature is on, even with rustls-aws-lc-rs enabled too.
 */
const PROVIDER_FEATURES: Record<string, { ring: RegExp; aws: RegExp; defaultRing: boolean; ringWins: boolean }> = {
  "rustls": { ring: /^ring$/, aws: /^aws[-_]lc[-_]rs$|^fips$/, defaultRing: false, ringWins: false },
  "tokio-rustls": { ring: /^ring$/, aws: /^aws[-_]lc[-_]rs$|^fips$/, defaultRing: false, ringWins: false },
  "hyper-rustls": { ring: /^ring$/, aws: /^aws[-_]lc[-_]rs$|^fips$/, defaultRing: false, ringWins: false },
  "quinn": { ring: /^rustls-ring$/, aws: /^rustls-aws-lc-rs(-fips)?$|^aws-lc-rs(-fips)?$/, defaultRing: true, ringWins: true },
  "quinn-proto": { ring: /^rustls-ring$/, aws: /^rustls-aws-lc-rs(-fips)?$|^aws-lc-rs(-fips)?$/, defaultRing: true, ringWins: true },
};

/** Strip a TOML comment (a `#` outside a string). */
const strip = (line: string) => line.replace(/^((?:[^"#]|"(?:[^"\\]|\\.)*")*)#.*$/, "$1");

/** Dependency declarations in a Cargo.toml: inline tables (one or more lines), plain version strings,
 * dotted keys (`rustls.features = [...]`) and [dependencies.<name>] sections. Dev and build deps are skipped. */
export interface CargoDep { name: string; line: number; endLine: number; body: string; target: boolean }

const DEPS_SECTION = /^(?:target\..+\.|workspace\.)?dependencies$/;

export function cargoDeps(content: string): CargoDep[] {
  const lines = content.split("\n");
  const deps: CargoDep[] = [];
  const dotted = new Map<string, CargoDep>();
  let section = "";
  for (let i = 0; i < lines.length; i++) {
    const line = strip(lines[i]!);
    const header = line.match(/^\s*\[\[?([^\]]+)\]\]?\s*$/);
    if (header) {
      section = /^\s*\[\[/.test(line) ? "" : header[1]!.trim();
      dotted.clear();
      const sub = section.match(/^((?:target\..+\.|workspace\.)?)dependencies\.("?)([\w-]+)\2$/);
      if (sub) {
        let j = i + 1;
        while (j < lines.length && !/^\s*\[/.test(lines[j]!)) j++;
        deps.push({ name: sub[3]!, line: i + 1, endLine: j, body: lines.slice(i + 1, j).map(strip).join("\n"), target: section.startsWith("target.") });
      }
      continue;
    }
    if (!DEPS_SECTION.test(section)) continue;
    const dot = line.match(/^\s*([\w-]+)\.([\w-]+)\s*=\s*(.*)$/);
    if (dot) {
      // rustls.version = "0.23" / rustls.features = ["ring"]: gather the keys into one declaration.
      let dep = dotted.get(dot[1]!);
      if (!dep) { dep = { name: dot[1]!, line: i + 1, endLine: i + 1, body: "", target: section.startsWith("target.") }; dotted.set(dot[1]!, dep); deps.push(dep); }
      dep.body += `${dot[2]} = ${dot[3]}\n`;
      dep.endLine = i + 1;
      continue;
    }
    const plain = line.match(/^\s*([\w-]+)\s*=\s*"([^"]*)"\s*$/);
    if (plain) { deps.push({ name: plain[1]!, line: i + 1, endLine: i + 1, body: `version = "${plain[2]}"`, target: section.startsWith("target.") }); continue; }
    const m = line.match(/^\s*([\w-]+)\s*=\s*(\{.*)$/);
    if (!m) continue;
    let body = m[2]!;
    let j = i;
    let depth = (body.match(/[{[]/g) ?? []).length - (body.match(/[}\]]/g) ?? []).length;
    while (depth > 0 && j + 1 < lines.length) {
      j++;
      const next = strip(lines[j]!);
      body += "\n" + next;
      depth += (next.match(/[{[]/g) ?? []).length - (next.match(/[}\]]/g) ?? []).length;
    }
    deps.push({ name: m[1]!, line: i + 1, endLine: j + 1, body, target: section.startsWith("target.") });
  }
  return deps;
}

/** `package = "rustls"` renames count as rustls. */
function crateName(dep: CargoDep): string {
  return dep.body.match(/\bpackage\s*=\s*"([\w-]+)"/)?.[1] ?? dep.name;
}

function features(body: string): string[] {
  const m = body.match(/\bfeatures\s*=\s*\[([^\]]*)\]/);
  return m ? [...m[1]!.matchAll(/"([^"]+)"/g)].map((x) => x[1]!) : [];
}

const noDefaults = (body: string) => /\bdefault[-_]features\s*=\s*false\b/.test(body);
/** `workspace = true`: provider defaults come from the workspace declaration, which is judged on its own. */
const inheritsWorkspace = (body: string) => /\bworkspace\s*=\s*true\b/.test(body);

/** Lowest version a Cargo requirement allows (`"0.23.12"`, `"^0.23"`, `">=0.23.20, <0.24"`), or null. */
function minVersion(body: string): string | null {
  const v = body.match(/\bversion\s*=\s*"\s*(?:[\^~]|>=|=)?\s*(\d+(?:\.\d+){0,2})/)?.[1];
  return v ?? null;
}

function analyzeCargoToml(content: string, sink: FindingSink): void {
  const lines = content.split("\n");
  for (const dep of cargoDeps(content)) {
    const crate = crateName(dep);
    const prov = PROVIDER_FEATURES[crate];
    // Path deps are crates of this repo: their own Cargo.toml (and their users') carry the provider choice.
    if (!prov || inheritsWorkspace(dep.body) || /\bpath\s*=/.test(dep.body)) continue;
    const feats = features(dep.body);
    const defaults = !noDefaults(dep.body);
    const snippet = lines.slice(dep.line - 1, Math.min(dep.endLine, dep.line + 5)).join("\n");
    const ring = feats.some((f) => prov.ring.test(f)) || (defaults && prov.defaultRing);
    const aws = feats.some((f) => prov.aws.test(f)) || (defaults && !prov.defaultRing);
    if (ring && (!aws || prov.ringWins)) {
      sink.add("rust.cargo.rustls-ring-only", { startLine: dep.line, endLine: dep.endLine, snippet, metadata: { crate, features: feats, defaultFeatures: defaults } });
      continue;
    }
    if (crate === "rustls" && !defaults && aws && !feats.includes("prefer-post-quantum") && !feats.includes("fips")) {
      const min = minVersion(dep.body);
      const old = min != null && !versionAtLeast(min, [0, 23, 27]);
      sink.add("rust.cargo.rustls-pq-not-preferred", {
        startLine: dep.line, endLine: dep.endLine, snippet, metadata: { crate, features: feats, minVersion: min },
        ...(old ? { message: `rustls is built without default features and without \`prefer-post-quantum\`, so X25519MLKEM768 is offered last (or, below 0.23.22, not at all) and the first key share is classical X25519. Raise the requirement to "0.23.27" and add the \`prefer-post-quantum\` feature, which exists from 0.23.27.` } : {}),
      });
    }
  }
}

const RING_PROVIDER = /\bcrypto::ring::default_provider\b/;
const KX_LIST = /\b(?:kx_groups\s*:\s*vec!\s*\[|with_kx_groups\s*\(\s*&?\s*(?:vec!\s*)?\[)([^\]]*)\]/g;
const CLASSICAL_GROUP = /\b(X25519|SECP256R1|SECP384R1|SECP521R1)\b/;

/** A `#[cfg(...)]` that turns on with a ring-named Cargo feature (`not(feature = "ring")` doesn't count). */
function ringFeatureGate(attr: string): boolean {
  if (!/^\s*#\[cfg\(/.test(attr)) return false;
  const positive = attr.replace(/not\s*\([^()]*\)/g, "");
  return [...positive.matchAll(/feature\s*=\s*"([^"]+)"/g)].some((m) => /(^|[-_])ring($|[-_])/.test(m[1]!));
}

/**
 * Attribute text directly above line `i`: attributes (also multi-line ones such as
 * `#[expect(\n deprecated,\n reason = "..."\n)]`), skipping blank lines and comments. Stops at the
 * previous statement or block boundary.
 */
function attributesAbove(lines: string[], i: number): string[] {
  const chunk: string[] = [];
  for (let j = i - 1; j >= 0; j--) {
    const l = lines[j]!.trim();
    if (l === "" || l.startsWith("//")) continue;
    if (/[;{}]$/.test(l) && !l.endsWith(")]")) break;
    if (/^(pub|fn|let|impl|struct|enum|mod|use|const|static|async|unsafe)\b/.test(l)) break;
    chunk.unshift(l);
  }
  return [...chunk.join(" ").matchAll(/#\[cfg\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\)\]/g)].map((m) => m[0]);
}

/**
 * True when line `i` is compiled only under a ring feature: a gate on the statement itself, or on any
 * enclosing block (a `#[cfg(feature = "ring")] { ... }` block, the fn, the impl) up to 80 lines above.
 */
function underRingGate(lines: string[], i: number): boolean {
  if (attributesAbove(lines, i).some(ringFeatureGate)) return true;
  const indent = (s: string) => s.match(/^\s*/)![0].length;
  let threshold = indent(lines[i]!);
  for (let j = i - 1; j >= Math.max(0, i - 80) && threshold > 0; j--) {
    const l = lines[j]!;
    if (l.trim() === "" || indent(l) >= threshold) continue;
    threshold = indent(l);
    if (/\{\s*$/.test(l) && attributesAbove(lines, j).some(ringFeatureGate)) return true;
  }
  return false;
}

/** [start, end) 0-based line ranges of `#[cfg(test)]` / `#[cfg(all(test, ...))]` inline modules. */
function testModuleRanges(lines: string[]): Array<[number, number]> {
  const ranges: Array<[number, number]> = [];
  for (let i = 0; i < lines.length; i++) {
    if (!/^\s*#\[cfg\((?:all\(\s*)?test\b(?!-)/.test(lines[i]!)) continue;
    let j = i + 1;
    while (j < lines.length && /^\s*(#\[|$|\/\/)/.test(lines[j]!)) j++;
    if (j >= lines.length || !/^\s*(pub(\([^)]*\))?\s+)?mod\s+\w+\s*\{/.test(lines[j]!)) continue;
    let depth = 0;
    let k = j;
    for (; k < lines.length; k++) {
      depth += (lines[k]!.match(/\{/g) ?? []).length - (lines[k]!.match(/\}/g) ?? []).length;
      if (depth <= 0 && k > j) break;
      if (depth <= 0 && /\}/.test(lines[k]!)) break;
    }
    ranges.push([j, k + 1]);
    i = k;
  }
  return ranges;
}

function analyzeRust(content: string, sink: FindingSink, testSink: FindingSink): void {
  // Blank out block comments (keeping line numbers), then line comments.
  const code = content.replace(/\/\*[\s\S]*?\*\//g, (c) => c.replace(/[^\n]/g, " ")).replace(/\/\/[^\n]*/g, (c) => " ".repeat(c.length));
  const lines = content.split("\n");
  const codeLines = code.split("\n");
  const tests = testModuleRanges(codeLines);
  const inTest = (i: number) => tests.some(([a, b]) => i >= a && i < b);
  const uses = [...code.matchAll(/^\s*(?:pub(?:\([^)]*\))?\s+)?use\s+([^;]+);/gm)].map((m) => m[1]!.replace(/\s+/g, ""));
  // `use rustls::crypto::ring::default_provider;` (or `crypto::{ring::default_provider, ..}`) makes a bare
  // `default_provider()` the ring one; `use rustls::crypto::ring;` makes `ring::default_provider()` it.
  const importsFn = uses.some((u) => /crypto::(?:ring::(?:default_provider|\{[^}]*\bdefault_provider\b[^}]*\})|\{[^}]*\bring::default_provider\b[^}]*\})$/.test(u));
  const importsModule = uses.some((u) => /crypto::(?:ring|\{[^}]*(?<![\w:])ring(?![\w:])[^}]*\})$/.test(u));
  codeLines.forEach((line, i) => {
    const raw = lines[i]!;
    if (/^\s*(?:pub(?:\([^)]*\))?\s+)?use\b/.test(line)) return;
    const hit = RING_PROVIDER.test(line) ||
      (importsFn && /(?<![\w:])default_provider\s*\(/.test(line)) ||
      (importsModule && /(?<![\w:])ring::default_provider\s*\(/.test(line));
    if (!hit || underRingGate(codeLines, i)) return;
    // Server vs client: the nearest config builder within a few lines.
    const near = lines.slice(Math.max(0, i - 4), i + 5).join("\n");
    const usage = /\bServerConfig\b/.test(near) ? "tls-server" : "tls-client";
    (inTest(i) ? testSink : sink).add("rust.rustls.ring-provider", { startLine: i + 1, snippet: raw.trim(), usage });
  });
  for (const m of code.matchAll(KX_LIST)) {
    const inner = m[1]!;
    if (/MLKEM/i.test(inner) || !CLASSICAL_GROUP.test(inner)) continue;
    const start = content.slice(0, m.index).split("\n").length;
    const end = start + m[0].split("\n").length - 1;
    (inTest(start - 1) ? testSink : sink).add("rust.rustls.kx-groups-classical", { startLine: start, endLine: end, snippet: lines.slice(start - 1, end).join("\n") });
  }
}

/** rustls versions resolved in a Cargo.lock. */
export function lockRustlsVersions(content: string): string[] {
  return [...content.matchAll(/^\[\[package\]\]\s*\nname\s*=\s*"rustls"\s*\nversion\s*=\s*"([^"]+)"/gm)].map((m) => m[1]!);
}

function versionAtLeast(v: string, min: [number, number, number]): boolean {
  const p = v.split(/[.+-]/).map((x) => Number.parseInt(x, 10));
  for (let i = 0; i < 3; i++) {
    const a = Number.isNaN(p[i]!) ? 0 : p[i]!;
    if (a !== min[i]) return a > min[i]!;
  }
  return true;
}

export const rustlsSupportsHybrid = (v: string) => versionAtLeast(v, [0, 23, 22]);

function analyzeLock(content: string, sink: FindingSink): void {
  const old = lockRustlsVersions(content).filter((v) => !rustlsSupportsHybrid(v));
  if (old.length === 0) return;
  const line = content.split("\n").findIndex((l, i, all) => l.trim() === 'name = "rustls"' && all[i + 1]?.includes(`"${old[0]}"`)) + 1;
  sink.add("rust.rustls.old", { startLine: Math.max(line - 1, 1), endLine: line + 1, snippet: `rustls ${old.join(", ")}`, metadata: { versions: old } });
}

export const rustDetector: Detector = {
  id: "rust",
  language: "rust",
  include: ["**/Cargo.toml", "**/Cargo.lock", "**/*.rs"],
  rules: RULES,
  detect(file, ctx) {
    const sink = new FindingSink(RULES, "rust", file, ctx);
    const testSink = new FindingSink(RULES, "rust", file, { ...ctx, isNonProduction: true });
    const base = file.path.split("/").pop();
    if (base === "Cargo.toml") {
      if (/rustls|quinn/.test(file.content)) analyzeCargoToml(file.content, sink);
    } else if (base === "Cargo.lock") {
      analyzeLock(file.content, sink);
    } else if (/rustls|kx_groups/.test(file.content)) {
      // `tests.rs` / `testing.rs` hold `#[cfg(test)] mod tests;` or test-only helpers.
      analyzeRust(file.content, /^(tests?|testing|test_utils?)\.rs$/.test(base ?? "") ? testSink : sink, testSink);
    }
    return [...sink.findings, ...testSink.findings];
  },
};

export const rustEcosystem: EcosystemReader = {
  language: "rust",
  include: ["**/Cargo.lock"],
  read(file): EcosystemFact[] {
    return lockRustlsVersions(file.content).map((version) => ({
      language: "rust", kind: "dependency-version", name: "rustls", version, path: file.path,
      supportsHybridPq: rustlsSupportsHybrid(version),
    }));
  },
};
