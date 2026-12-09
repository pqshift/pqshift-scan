import type { EcosystemFact } from "../../../../core/src/index.ts";
import { displayVersion, entirelyBelow, parseSpec, supportsFrom, type Range } from "./versions.ts";

/**
 * Python manifests: requirements*.txt, pyproject.toml (PEP 621 + Poetry), Pipfile, setup.cfg, setup.py,
 * .python-version, runtime.txt. Line-based on purpose (no TOML dependency); we only need a handful of keys.
 *
 * ── What makes Python negotiate X25519MLKEM768? (researched Dec 2026) ─────────────────────────────────
 * The stdlib `ssl` module offers whatever the OpenSSL it is linked against offers by default. OpenSSL 3.5
 * (Apr 2025) puts X25519MLKEM768 first in its default group list, so any CPython linked to OpenSSL >= 3.5
 * negotiates hybrid PQ with no code change. The *Python version alone does not decide it*:
 *   - python.org Windows/macOS installers bundled OpenSSL 3.0.x for years and moved to the 3.5 LTS series
 *     only recently (3.13.16 release notes: "Update bundled OpenSSL to 3.5.9 ... a jump from 3.0.21";
 *     3.14.8 also ships 3.5.9; Windows builds switched in gh-144551 "Update Windows builds to use OpenSSL 3.5.5").
 *     https://www.python.org/downloads/release/python-31316/ , https://www.python.org/downloads/release/python-3148/
 *   - Linux builds (distro packages, Docker python:*-trixie images, manylinux/pyenv builds) use the system
 *     OpenSSL: Debian 13 / Ubuntu 25.10+ ship 3.5 (hybrid), Ubuntu 24.04 / Debian 12 ship 3.0 (no hybrid),
 *     for *every* Python minor version.
 *   - Python 3.15 (released 2026-10-09) adds SSLContext.set_groups()/get_groups()/SSLSocket.group()
 *     (gh-136306); before 3.15 the only group knob is set_ecdh_curve(), which pins one classical curve.
 *     https://docs.python.org/3.15/library/ssl.html
 * So `supportsHybridPq` for the python runtime is left undefined (unknown) except where the evidence is
 * solid: a manifest that restricts the runtime to Python <= 3.8. 3.8 went EOL in Oct 2024, before OpenSSL 3.5
 * existed (Apr 2025) and before any OpenSSL-3.5 distro (Debian 13, Aug 2025); no official 3.8 build
 * (python.org, Docker library, distro) ever linked OpenSSL 3.5, and 3.8 never officially supported OpenSSL 3.
 * Only that case gets python.runtime.no-hybrid-pq. (3.9 went EOL Oct 2025, after trixie, so it is not solid.)
 *
 * ── Libraries ─────────────────────────────────────────────────────────────────────────────────────────
 * cryptography: the Windows/macOS/Linux wheels bundle their own OpenSSL, which is what pyOpenSSL (and
 *   urllib3's pyopenssl contrib) uses for TLS. 45.0.1 (2025-05-17) is the first release whose wheels are
 *   "compiled with OpenSSL 3.5.0"; every later release keeps >= 3.5 (47.0.0+ ship OpenSSL 4.x).
 *   App-level ML-KEM: 48.0.0 "Added support for ML-KEM key encapsulation ... when using OpenSSL 3.5.0 or later".
 *   https://cryptography.io/en/latest/changelog/
 * paramiko: 5.1.0 (2026-10-17) added mlkem768x25519-sha256, preferred automatically when the installed
 *   cryptography exposes ML-KEM. Anything older is classical-only SSH key exchange.
 *   https://paramiko.org/changelog.html
 * pyOpenSSL: no PQ behaviour of its own; it inherits cryptography's OpenSSL, so supportsHybridPq stays unknown.
 */

export const CRYPTOGRAPHY_HYBRID_TLS = [45, 0, 1];
export const PARAMIKO_PQ_KEX = [5, 1, 0];
export const PYTHON_LAST_NO_HYBRID = [3, 9]; // exclusive: runtimes entirely below 3.9 can't get OpenSSL 3.5 builds

export interface ManifestEntry {
  kind: "runtime" | "dep";
  /** "python" or a normalized package name. */
  name: string;
  spec: string;
  range: Range;
  line: number;
  text: string;
}

const TRACKED = new Set(["cryptography", "pyopenssl", "paramiko"]);
const DISPLAY: Record<string, string> = { cryptography: "cryptography", pyopenssl: "pyOpenSSL", paramiko: "paramiko" };

export function normName(n: string): string { return n.toLowerCase().replace(/[_.]+/g, "-"); }

const MANIFEST_RE = /(^|\/)(requirements[^/]*\.txt|requirements\/[^/]+\.txt|constraints[^/]*\.txt|pyproject\.toml|Pipfile|setup\.cfg|setup\.py|\.python-version|runtime\.txt)$/;
export function isManifest(path: string): boolean { return MANIFEST_RE.test(path); }

/** PEP 508 requirement string: "cryptography[ssh]>=41,<43 ; python_version>'3.8'". */
function parseRequirement(s: string): { name: string; spec: string } | null {
  const m = s.trim().match(/^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(\(?[^;#@]*\)?)?/);
  if (!m) return null;
  return { name: normName(m[1]!), spec: (m[2] ?? "").replace(/[()\s]/g, "") };
}

function entry(kind: ManifestEntry["kind"], name: string, spec: string, line: number, text: string, bareIsSeries = false): ManifestEntry {
  return { kind, name, spec, range: parseSpec(spec, bareIsSeries), line, text: text.trim() };
}

export function readManifest(path: string, content: string): ManifestEntry[] {
  const base = path.split("/").pop()!;
  const lines = content.split("\n");
  const out: ManifestEntry[] = [];

  if (base === ".python-version") {
    lines.forEach((l, i) => {
      const t = l.replace(/#.*/, "").trim();
      const m = t.match(/^(?:python-|cpython-)?(\d+\.\d+(?:\.\d+)?)\b/);
      if (m && !out.length) out.push(entry("runtime", "python", m[1]!, i + 1, l, true));
    });
    return out;
  }
  if (base === "runtime.txt") {
    lines.forEach((l, i) => {
      const m = l.trim().match(/^python-(\d+\.\d+(?:\.\d+)?)/);
      if (m) out.push(entry("runtime", "python", m[1]!, i + 1, l, true));
    });
    return out;
  }
  if (base.endsWith(".txt")) {
    lines.forEach((l, i) => {
      const t = l.replace(/(^|\s)#.*/, "").trim();
      if (!t || t.startsWith("-")) return;
      const r = parseRequirement(t);
      if (r && TRACKED.has(r.name)) out.push(entry("dep", r.name, r.spec, i + 1, l));
    });
    return out;
  }
  if (base === "setup.py") {
    lines.forEach((l, i) => {
      const code = l.replace(/#.*/, "");
      const pr = code.match(/python_requires\s*=\s*["']([^"']+)["']/);
      if (pr) out.push(entry("runtime", "python", pr[1]!, i + 1, l));
      for (const m of code.matchAll(/["']([A-Za-z0-9][A-Za-z0-9._-]*\s*(?:\[[^\]]*\])?\s*[=<>~!][^"']*|[A-Za-z0-9][A-Za-z0-9._-]*)["']/g)) {
        const r = parseRequirement(m[1]!);
        if (r && TRACKED.has(r.name)) out.push(entry("dep", r.name, r.spec, i + 1, l));
      }
    });
    return out;
  }
  if (base === "setup.cfg") {
    let section = "";
    let inInstall = false;
    lines.forEach((l, i) => {
      const t = l.replace(/(^|\s)[#;].*/, "");
      const sec = t.match(/^\s*\[([^\]]+)\]/);
      if (sec) { section = sec[1]!.trim(); inInstall = false; return; }
      if (section !== "options" && section !== "options.extras_require") return;
      const kv = t.match(/^(\S[^=]*?)\s*=\s*(.*)$/);
      if (kv) {
        inInstall = false;
        const key = kv[1]!.trim();
        if (key === "python_requires" && kv[2]!.trim()) out.push(entry("runtime", "python", kv[2]!.trim(), i + 1, l));
        if (key === "install_requires" || section === "options.extras_require") {
          inInstall = true;
          const r = kv[2]!.trim() ? parseRequirement(kv[2]!) : null;
          if (r && TRACKED.has(r.name)) out.push(entry("dep", r.name, r.spec, i + 1, l));
        }
        return;
      }
      if (inInstall && /^\s+\S/.test(t)) {
        const r = parseRequirement(t);
        if (r && TRACKED.has(r.name)) out.push(entry("dep", r.name, r.spec, i + 1, l));
      }
    });
    return out;
  }
  // TOML: pyproject.toml and Pipfile.
  let table = "";
  let inArray = false;
  lines.forEach((l, i) => {
    const t = stripTomlComment(l);
    const tm = t.match(/^\s*\[\[?\s*([^\]]+?)\s*\]\]?\s*$/);
    if (tm) { table = tm[1]!.replace(/["']/g, ""); inArray = false; return; }
    const kv0 = t.match(/^\s*(?:"([^"]+)"|([A-Za-z0-9_.-]+))\s*=(?!=)\s*(.*)$/);
    const kv = kv0 ? [kv0[0], kv0[1] ?? kv0[2]!, kv0[3]!] as const : null;
    const key = kv ? normName(kv[1]) : null;

    if (base === "Pipfile") {
      if (table === "requires" && key && (key === "python-version" || key === "python-full-version")) {
        const v = kv![2]!.match(/["']([^"']+)["']/);
        if (v) out.push(entry("runtime", "python", v[1]!, i + 1, l, key === "python-version"));
      } else if ((table === "packages" || table === "dev-packages") && key && TRACKED.has(key)) {
        const spec = tomlDepSpec(kv![2]!);
        if (spec != null) out.push(entry("dep", key, spec === "*" ? "" : spec, i + 1, l));
      }
      return;
    }
    // pyproject.toml
    if (table === "project" && key === "requires-python") {
      const v = kv![2]!.match(/["']([^"']+)["']/);
      if (v) out.push(entry("runtime", "python", v[1]!, i + 1, l));
      return;
    }
    if (/^tool\.poetry(\.group\.[^.]+)?\.(dependencies|dev-dependencies)$/.test(table) && key) {
      const spec = tomlDepSpec(kv![2]!);
      if (spec == null) return;
      if (key === "python") out.push(entry("runtime", "python", spec, i + 1, l));
      else if (TRACKED.has(key)) out.push(entry("dep", key, spec === "*" ? "" : spec, i + 1, l));
      return;
    }
    if (table === "project" || table === "project.optional-dependencies" || table === "dependency-groups") {
      // Requirement strings in dependency arrays, possibly spanning lines.
      let body: string | null = null;
      if (kv) {
        inArray = false;
        const isDeps = table !== "project" || key === "dependencies";
        if (isDeps && kv[2]!.trim().startsWith("[")) { body = kv[2]!; inArray = !body.includes("]"); }
      } else if (inArray) {
        body = t;
        if (t.includes("]")) inArray = false;
      }
      if (body == null) return;
      for (const m of body.matchAll(/"([^"]+)"|'([^']+)'/g)) {
        const r = parseRequirement(m[1] ?? m[2]!);
        if (r && TRACKED.has(r.name)) out.push(entry("dep", r.name, r.spec, i + 1, l));
      }
    } else inArray = false;
  });
  return out;
}

function stripTomlComment(l: string): string {
  let q: string | null = null;
  for (let i = 0; i < l.length; i++) {
    const c = l[i]!;
    if (q) { if (c === q) q = null; continue; }
    if (c === '"' || c === "'") q = c;
    else if (c === "#") return l.slice(0, i);
  }
  return l;
}

/** `"^41.0"` or `{ version = ">=41", extras = [...] }` -> spec; null when it's a git/path dep. */
function tomlDepSpec(v: string): string | null {
  const s = v.trim();
  const str = s.match(/^["']([^"']*)["']/);
  if (str) return str[1]!.trim();
  const ver = s.match(/version\s*=\s*["']([^"']*)["']/);
  if (ver) return ver[1]!.trim();
  return null;
}

export function factsFor(path: string, entries: ManifestEntry[]): EcosystemFact[] {
  return entries.map((e): EcosystemFact => {
    if (e.kind === "runtime") {
      const tooOld = entirelyBelow(e.range, PYTHON_LAST_NO_HYBRID);
      return {
        language: "python", kind: "runtime-version", name: "python", version: displayVersion(e.range) ?? e.spec, path,
        ...(tooOld ? { supportsHybridPq: false } : {}),
      };
    }
    const supports = e.name === "cryptography" ? supportsFrom(e.range, CRYPTOGRAPHY_HYBRID_TLS)
      : e.name === "paramiko" ? supportsFrom(e.range, PARAMIKO_PQ_KEX)
      : undefined;
    const v = displayVersion(e.range);
    return {
      language: "python", kind: "dependency-version", name: DISPLAY[e.name] ?? e.name, path,
      ...(v ? { version: v } : {}),
      ...(supports !== undefined ? { supportsHybridPq: supports } : {}),
    };
  });
}
