/**
 * Small version-range helpers for Python manifests (PEP 440 specifiers and Poetry's ^ / ~ syntax).
 * We only need "what is the lowest / highest version this spec can resolve to", not full PEP 440.
 */

export type Ver = number[];

export interface Range {
  /** Lowest allowed version (inclusive), if bounded below. */
  min?: Ver;
  /** Upper bound, if bounded above. */
  max?: Ver;
  maxInclusive?: boolean;
  /** Set when the spec pins one version (==X, bare X, or ==X.* / X.Y in .python-version). */
  exact?: string;
}

export function parseVer(s: string): Ver | null {
  const m = s.trim().match(/^v?(\d+(?:\.\d+)*)/);
  return m ? m[1]!.split(".").map(Number) : null;
}

export function cmp(a: Ver, b: Ver): number {
  const n = Math.max(a.length, b.length);
  for (let i = 0; i < n; i++) {
    const d = (a[i] ?? 0) - (b[i] ?? 0);
    if (d) return d;
  }
  return 0;
}

/** X.Y.Z -> X.(Y+1) style upper bound: bump the component at `idx` and drop the rest. */
function bump(v: Ver, idx: number): Ver {
  const out = v.slice(0, idx + 1);
  while (out.length < idx + 1) out.push(0);
  out[idx] = out[idx]! + 1;
  return out;
}

function setMin(r: Range, v: Ver) { if (!r.min || cmp(v, r.min) > 0) r.min = v; }
function setMax(r: Range, v: Ver, inclusive: boolean) {
  if (!r.max || cmp(v, r.max) < 0 || (cmp(v, r.max) === 0 && !inclusive)) { r.max = v; r.maxInclusive = inclusive; }
}

/**
 * Parse a specifier string: ">=3.8,<3.11", "==41.0.7", "~=3.8.0", "^3.8", "~3.8", "3.8.12", "3.8", "==3.8.*", "*".
 * `bareIsSeries`: treat a bare "3.8" as the 3.8.x series (.python-version / Pipfile python_version semantics).
 */
export function parseSpec(spec: string, bareIsSeries = false): Range {
  const r: Range = {};
  const clauses = spec.split(/[,|]/).map((c) => c.trim()).filter(Boolean);
  for (const c of clauses) {
    const m = c.match(/^(===|==|!=|~=|>=|<=|>|<|\^|~)?\s*v?([\d.]+(?:\.\*)?)\S*$/);
    if (!m) continue;
    const op = m[1] ?? "";
    const raw = m[2]!;
    const wildcard = raw.endsWith(".*");
    const v = parseVer(raw);
    if (!v) continue;
    switch (op) {
      case "==": case "===": case "":
        if (wildcard || (op === "" && bareIsSeries && v.length < 3)) {
          setMin(r, v); setMax(r, bump(v, v.length - 1), false);
        } else if (op === "" && !bareIsSeries) {
          // Poetry bare version == exact pin.
          setMin(r, v); setMax(r, v, true); r.exact = raw;
        } else {
          setMin(r, v); setMax(r, v, true); r.exact = raw;
        }
        break;
      case ">=": setMin(r, v); break;
      case ">": setMin(r, v); break; // close enough for our thresholds
      case "<=": setMax(r, v, true); break;
      case "<": setMax(r, v, false); break;
      case "~=": setMin(r, v); setMax(r, bump(v, Math.max(0, v.length - 2)), false); break;
      case "^": {
        setMin(r, v);
        const first = v.findIndex((x) => x !== 0);
        setMax(r, bump(v, first < 0 ? v.length - 1 : first), false);
        break;
      }
      case "~": setMin(r, v); setMax(r, bump(v, v.length >= 2 ? 1 : 0), false); break;
      case "!=": break;
    }
  }
  return r;
}

/** True when every version the range allows is below `threshold`. */
export function entirelyBelow(r: Range, threshold: Ver): boolean {
  if (!r.max) return false;
  const c = cmp(r.max, threshold);
  return c < 0 || (c === 0 && !r.maxInclusive);
}

/** true = all allowed versions >= threshold, false = all below, undefined = range straddles / unbounded. */
export function supportsFrom(r: Range, threshold: Ver): boolean | undefined {
  if (r.min && cmp(r.min, threshold) >= 0) return true;
  if (entirelyBelow(r, threshold)) return false;
  return undefined;
}

/** A display version for an EcosystemFact: the exact pin, else the lower bound. */
export function displayVersion(r: Range): string | undefined {
  if (r.exact) return r.exact;
  if (r.min) return r.min.join(".");
  return undefined;
}
