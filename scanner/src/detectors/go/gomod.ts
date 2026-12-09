import type { EcosystemFact } from "../../../../core/src/index.ts";

/**
 * go.mod reader shared by the Go detector (findings) and the Go ecosystem reader (facts).
 *
 * Version thresholds (verified Dec 2026):
 * - Go 1.24 is the first release whose crypto/tls offers X25519MLKEM768, enabled by default when
 *   Config.CurvePreferences is nil (https://go.dev/doc/go1.24, https://tip.golang.org/doc/godebug).
 * - GODEBUG defaults follow the MAIN MODULE's `go` line, not the toolchain: "the defaults for the Go
 *   toolchain used to build the program, amended to match the Go version listed in go.mod"
 *   (https://tip.golang.org/doc/godebug). internal/godebugs (go1.24.0) has
 *   `{Name: "tlsmlkem", Package: "crypto/tls", Changed: 24, Old: "0"}`, so a module with `go 1.22`
 *   built by `toolchain go1.24.x` still runs with tlsmlkem=0 (no hybrid) unless it sets
 *   `godebug tlsmlkem=1`. That is why a newer toolchain line does not clear go.runtime.no-hybrid-pq.
 * - `godebug tlsmlkem=0` (go.mod godebug block, //go:debug, or GODEBUG env) turns X25519MLKEM768 off;
 *   `godebug default=go1.23` (or older) does the same through the version-based defaults.
 * - golang.org/x/crypto/ssh gained mlkem768x25519-sha256 in commit 4bc0711 (committed 2025-04-11),
 *   first tagged in v0.38.0; it needs crypto/mlkem (Go 1.24).
 */
export const GO_HYBRID_MIN: Ver = [1, 24, 0];
export const XCRYPTO_SSH_MLKEM_MIN: Ver = [0, 38, 0];

export type Ver = [number, number, number];

/** "1.22", "1.22.3", "go1.24.1", "1.24rc1", "v0.31.0", "v0.0.0-2024..." -> [maj, min, patch]. */
export function parseVer(s: string | undefined): Ver | null {
  if (!s) return null;
  const m = s.trim().replace(/^go/, "").replace(/^v/, "").match(/^(\d+)\.(\d+)(?:\.(\d+))?/);
  if (!m) return null;
  return [Number(m[1]), Number(m[2]), Number(m[3] ?? 0)];
}

export function cmpVer(a: Ver, b: Ver): number {
  for (let i = 0; i < 3; i++) if (a[i] !== b[i]) return a[i]! - b[i]!;
  return 0;
}

export const atLeast = (v: Ver | null, min: Ver): boolean => v != null && cmpVer(v, min) >= 0;

export interface GoModEntry { value: string; line: number; text: string }
export interface GoMod {
  go?: GoModEntry;
  toolchain?: GoModEntry;
  /** godebug key=value settings, in file order. */
  godebug: Array<GoModEntry & { key: string }>;
  /** require lines by module path. */
  requires: Map<string, GoModEntry>;
}

export function parseGoMod(content: string): GoMod {
  const out: GoMod = { godebug: [], requires: new Map() };
  const lines = content.split("\n");
  let block: string | null = null;
  lines.forEach((raw, i) => {
    const line = raw.replace(/\/\/.*$/, "").trim();
    const ln = i + 1;
    if (!line) return;
    if (block) {
      if (line === ")") { block = null; return; }
      handle(block, line, ln, raw);
      return;
    }
    const open = line.match(/^(\w+)\s*\($/);
    if (open) { block = open[1]!; return; }
    const m = line.match(/^(\w+)\s+(.+)$/);
    if (m) handle(m[1]!, m[2]!.trim(), ln, raw);
  });

  function handle(directive: string, rest: string, ln: number, raw: string): void {
    const text = raw.trim();
    if (directive === "go") out.go = { value: rest.split(/\s+/)[0]!, line: ln, text };
    else if (directive === "toolchain") out.toolchain = { value: rest.split(/\s+/)[0]!, line: ln, text };
    else if (directive === "godebug") {
      for (const kv of rest.split(/[\s,]+/)) {
        const [k, v] = kv.split("=");
        if (k && v != null) out.godebug.push({ key: k, value: v, line: ln, text });
      }
    } else if (directive === "require") {
      const [path, ver] = rest.split(/\s+/);
      if (path && ver) out.requires.set(path, { value: ver, line: ln, text });
    }
  }
  return out;
}

/** True when the go.mod's own settings leave X25519MLKEM768 available by default (ignoring CurvePreferences). */
export function goModHybrid(mod: GoMod): { runtimeOk: boolean; goVer: Ver | null; toolchainVer: Ver | null } {
  const goVer = parseVer(mod.go?.value);
  const toolchainVer = parseVer(mod.toolchain?.value);
  const forcedOn = mod.godebug.some((g) => g.key === "tlsmlkem" && g.value !== "0");
  const builtWith = toolchainVer && goVer && cmpVer(toolchainVer, goVer) > 0 ? toolchainVer : goVer;
  const runtimeOk = atLeast(goVer, GO_HYBRID_MIN) || (forcedOn && atLeast(builtWith, GO_HYBRID_MIN));
  return { runtimeOk, goVer, toolchainVer };
}

/** Godebug settings that switch hybrid PQ TLS off: tlsmlkem=0 or default=go1.23 and older. */
export function disablesMlkem(key: string, value: string): boolean {
  if (key === "tlsmlkem" || key === "tlskyber") return value.trim() === "0";
  if (key === "default") { const v = parseVer(value); return v != null && cmpVer(v, GO_HYBRID_MIN) < 0; }
  return false;
}

export function goModFacts(path: string, content: string): EcosystemFact[] {
  const mod = parseGoMod(content);
  const facts: EcosystemFact[] = [];
  const { runtimeOk } = goModHybrid(mod);
  if (mod.go) facts.push({ language: "go", kind: "runtime-version", name: "go", version: mod.go.value, path, supportsHybridPq: runtimeOk });
  if (mod.toolchain) {
    facts.push({
      language: "go", kind: "runtime-version", name: "go-toolchain", version: mod.toolchain.value.replace(/^go/, ""), path,
      supportsHybridPq: atLeast(parseVer(mod.toolchain.value), GO_HYBRID_MIN),
    });
  }
  const xc = mod.requires.get("golang.org/x/crypto");
  if (xc) {
    facts.push({
      language: "go", kind: "dependency-version", name: "golang.org/x/crypto", version: xc.value, path,
      supportsHybridPq: atLeast(parseVer(xc.value), XCRYPTO_SSH_MLKEM_MIN),
    });
  }
  return facts;
}
