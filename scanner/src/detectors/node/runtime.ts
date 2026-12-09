/**
 * Node.js runtime version handling: which Node releases can negotiate the hybrid PQ TLS group
 * X25519MLKEM768, and where a repo pins its Node version.
 *
 * Node negotiates X25519MLKEM768 once it bundles OpenSSL >= 3.5 (OpenSSL 3.5's default group list
 * puts X25519MLKEM768 first, and Node's default ecdhCurve is "auto", i.e. OpenSSL's defaults).
 * Verified against the official release notes (Dec 2026):
 *   - v22.20.0 (LTS "Jod"): "Node.js now bundles OpenSSL 3.5.2"
 *       https://nodejs.org/en/blog/release/v22.20.0
 *   - v24.5.0: "This release is distributed with OpenSSL 3.5.1" (deps: upgrade openssl sources to
 *       openssl-3.5.1, #59234)       https://nodejs.org/en/blog/release/v24.5.0
 *   - v25.0.0 and later branch from main after #59234, so every 25.x+ ships OpenSSL 3.5.x.
 *   - v20.x ("Iron", EOL April 2026), v23.x (EOL June 2025) and older stay on OpenSSL 3.0.x / 1.1.1.
 * Third-party builds linked against a system OpenSSL may differ; we judge the official builds.
 */

export interface NodeVersion { major: number; minor: number; patch: number }

/** First release of each line that bundles OpenSSL >= 3.5. Lines >= 25 always qualify. */
const HYBRID_SINCE: Record<number, [number, number]> = { 22: [20, 0], 24: [5, 0] };
const FIRST_ALWAYS_MAJOR = 25;

export const MIN_HYBRID_VERSION = "22.20.0";

export function versionSupportsHybrid(v: NodeVersion): boolean {
  if (v.major >= FIRST_ALWAYS_MAJOR) return true;
  const since = HYBRID_SINCE[v.major];
  if (!since) return false;
  return v.minor > since[0] || (v.minor === since[0] && v.patch >= since[1]);
}

/** Latest release of a line (what `nvm install 22` / `.nvmrc: 22` resolves to) supports hybrid PQ. */
function lineSupportsHybrid(major: number): boolean {
  return major >= FIRST_ALWAYS_MAJOR || major in HYBRID_SINCE;
}

const LTS_CODENAMES: Record<string, number> = {
  argon: 4, boron: 6, carbon: 8, dubnium: 10, erbium: 12, fermium: 14, gallium: 16, hydrogen: 18,
  iron: 20, jod: 22, krypton: 24,
};

/**
 * How a version string should be read.
 *  - "pin": a tool selector (.nvmrc, .node-version, .tool-versions, volta). A partial version like
 *    "22" or "22.x" resolves to the newest release of that line.
 *  - "range": a semver range (package.json engines.node). Judged by its minimum ("^22" -> 22.0.0,
 *    ">=18" -> 18.0.0), because the project declares that it runs there.
 */
export type VersionMode = "pin" | "range";

/** undefined = cannot tell (unparseable, "system", only upper bounds, ...). */
export function supportsHybridPq(spec: string, mode: VersionMode): boolean | undefined {
  const s = spec.trim().toLowerCase();
  if (!s) return undefined;
  if (["node", "latest", "current", "stable", "lts", "lts/*", "*", "x"].includes(s)) return mode === "pin" ? true : undefined;
  const lts = s.match(/^lts\/([a-z]+)$/);
  if (lts) { const m = LTS_CODENAMES[lts[1]!]; return m == null ? undefined : lineSupportsHybrid(m); }

  if (mode === "pin") {
    const m = s.match(/^v?(\d+)(?:\.(\d+|x|\*))?(?:\.(\d+|x|\*))?$/);
    if (!m) return supportsHybridPq(spec, "range");
    const major = Number(m[1]);
    const minor = m[2] && /^\d+$/.test(m[2]) ? Number(m[2]) : undefined;
    const patch = m[3] && /^\d+$/.test(m[3]) ? Number(m[3]) : undefined;
    if (minor == null) return lineSupportsHybrid(major);
    if (patch == null) {
      // "22.20" -> newest 22.20.x; "22.19" -> never
      return versionSupportsHybrid({ major, minor, patch: Number.MAX_SAFE_INTEGER });
    }
    return versionSupportsHybrid({ major, minor, patch });
  }

  const min = rangeMinimum(s);
  return min ? versionSupportsHybrid(min) : undefined;
}

/**
 * Whether an engines range admits ANY Node release with hybrid PQ. engines is a support floor: ">=12"
 * means "also runs on 12", not "runs on 12", so only a range capped below every hybrid-capable release
 * ("^18", "18.x", ">=16 <21", "20") is a reason to bump.
 */
export function rangeAllowsHybrid(range: string): boolean {
  const s = range.trim().toLowerCase();
  if (!s || s === "*" || s === "x") return true;
  return s.split("||").some((alt) => altAllowsHybrid(alt.trim()));
}

function altAllowsHybrid(alt: string): boolean {
  if (!alt) return true;
  const hyphen = alt.match(/^v?\d+(?:\.[\dx*]+){0,2}\s+-\s+v?(\d+(?:\.[\dx*]+){0,2})$/);
  if (hyphen) return upperAdmits(hyphen[1]!, true);
  const toks = alt.split(/\s+/).filter(Boolean);
  const upper = toks.find((t) => t.startsWith("<"));
  if (upper) { const m = upper.match(/^<(=?)\s*v?(\d+(?:\.[\dx*]+){0,2})$/); return m ? upperAdmits(m[2]!, m[1] === "=") : true; }
  if (toks.some((t) => t.startsWith(">"))) return true; // open-ended upward
  const m = toks[0]!.match(/^(\^|~|=|v)?\s*v?(\d+)(?:\.(\d+|x|\*))?(?:\.(\d+|x|\*))?$/);
  if (!m) return true;
  const major = Number(m[2]);
  const minor = m[3] && /^\d+$/.test(m[3]) ? Number(m[3]) : undefined;
  const patch = m[4] && /^\d+$/.test(m[4]) ? Number(m[4]) : undefined;
  if (m[1] === "^" || minor == null) return lineSupportsHybrid(major);       // ^22.1, 22, 22.x -> newest 22.x
  if (m[1] === "~" || patch == null) return versionSupportsHybrid({ major, minor, patch: Number.MAX_SAFE_INTEGER });
  return versionSupportsHybrid({ major, minor, patch });                      // exact version
}

/** Is some hybrid-capable release below (or at, if inclusive) this upper bound? */
function upperAdmits(raw: string, inclusive: boolean): boolean {
  const v = parsePartial(raw);
  if (!v) return true;
  const first: NodeVersion = { major: 22, minor: 20, patch: 0 };
  const c = cmp(first, v);
  return c < 0 || (c === 0 && inclusive) || (inclusive && raw.split(".").length < 3 && first.major === v.major && (raw.split(".").length === 1 || first.minor === v.minor));
}

/** Smallest version a semver range admits (lowest across `||` alternatives). */
export function rangeMinimum(range: string): NodeVersion | undefined {
  let best: NodeVersion | undefined;
  for (const alt of range.split("||")) {
    const v = altMinimum(alt.trim());
    if (!v) return undefined; // an alternative without a lower bound admits anything old
    if (!best || cmp(v, best) < 0) best = v;
  }
  return best;
}

function altMinimum(alt: string): NodeVersion | undefined {
  if (!alt) return undefined;
  const hyphen = alt.match(/^v?(\d+(?:\.[\dx*]+){0,2})\s+-\s+/);
  if (hyphen) return parsePartial(hyphen[1]!);
  for (const tok of alt.split(/\s+/)) {
    const m = tok.match(/^(>=|>|\^|~|=|v)?\s*v?(\d+(?:\.[\dx*]+){0,2})$/);
    if (!m) continue; // "<23" etc. are upper bounds
    const v = parsePartial(m[2]!);
    if (!v) continue;
    if (m[1] === ">") return bumpAfter(m[2]!, v);
    return v;
  }
  return undefined;
}

function parsePartial(s: string): NodeVersion | undefined {
  const parts = s.split(".");
  const num = (p: string | undefined) => (p == null || !/^\d+$/.test(p) ? 0 : Number(p));
  if (!/^\d+$/.test(parts[0] ?? "")) return undefined;
  return { major: num(parts[0]), minor: num(parts[1]), patch: num(parts[2]) };
}

/** ">22" means >=23.0.0, ">22.1" means >=22.2.0, ">22.1.3" means >=22.1.4. */
function bumpAfter(raw: string, v: NodeVersion): NodeVersion {
  const n = raw.split(".").filter((p) => /^\d+$/.test(p)).length;
  if (n <= 1) return { major: v.major + 1, minor: 0, patch: 0 };
  if (n === 2) return { major: v.major, minor: v.minor + 1, patch: 0 };
  return { ...v, patch: v.patch + 1 };
}

function cmp(a: NodeVersion, b: NodeVersion): number {
  return a.major - b.major || a.minor - b.minor || a.patch - b.patch;
}

/** A Node version declared in a manifest, with the 1-based line it sits on. */
export interface NodePin { source: "engines" | "volta" | "nvmrc" | "node-version" | "tool-versions"; version: string; line: number; mode: VersionMode }

const basename = (p: string) => p.slice(p.lastIndexOf("/") + 1);

export function isRuntimeManifest(path: string): boolean {
  const b = basename(path);
  return b === "package.json" || b === ".nvmrc" || b === ".node-version" || b === ".tool-versions";
}

/** Read every Node version pin in a manifest file. */
export function readNodePins(path: string, content: string): NodePin[] {
  const b = basename(path);
  const lines = content.split("\n");
  if (b === "package.json") {
    let pkg: any;
    try { pkg = JSON.parse(content); } catch { return []; }
    const out: NodePin[] = [];
    const engines = pkg?.engines?.node;
    if (typeof engines === "string") out.push({ source: "engines", version: engines, line: jsonLine(lines, "engines", engines), mode: "range" });
    const volta = pkg?.volta?.node;
    if (typeof volta === "string") out.push({ source: "volta", version: volta, line: jsonLine(lines, "volta", volta), mode: "pin" });
    return out;
  }
  if (b === ".nvmrc" || b === ".node-version") {
    for (let i = 0; i < lines.length; i++) {
      const v = lines[i]!.replace(/#.*$/, "").trim();
      if (!v) continue;
      return [{ source: b === ".nvmrc" ? "nvmrc" : "node-version", version: v.replace(/^v(?=\d)/, ""), line: i + 1, mode: "pin" }];
    }
    return [];
  }
  if (b === ".tool-versions") {
    for (let i = 0; i < lines.length; i++) {
      const m = lines[i]!.replace(/#.*$/, "").trim().match(/^(?:nodejs|node)\s+(\S+)/);
      // asdf allows fallbacks ("nodejs 22.20.0 20.11.1"); the first entry is what gets used.
      if (m) return [{ source: "tool-versions", version: m[1]!.replace(/^v(?=\d)/, ""), line: i + 1, mode: "pin" }];
    }
  }
  return [];
}

/** Line of `"node": "<version>"` after the `"<section>"` key (falls back to the first match). */
function jsonLine(lines: string[], section: string, version: string): number {
  const esc = version.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const nodeRe = new RegExp(`"node"\\s*:\\s*"${esc}"`);
  const start = lines.findIndex((l) => l.includes(`"${section}"`));
  for (let i = Math.max(start, 0); i < lines.length; i++) if (nodeRe.test(lines[i]!)) return i + 1;
  const any = lines.findIndex((l) => nodeRe.test(l));
  return any >= 0 ? any + 1 : 1;
}

/** Libraries whose presence matters for PQ migration. None of them offers a hybrid PQ KEM. */
export const TRACKED_DEPENDENCIES = ["node-forge", "jose", "jsonwebtoken"] as const;
