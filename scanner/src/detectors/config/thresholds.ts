/**
 * Version thresholds for hybrid post-quantum TLS (X25519MLKEM768) by runtime / base image.
 * Single source of truth for the config detector (Dockerfiles, CI workflows). Facts as of Dec 2026.
 *
 * Sources (verified Dec 2026):
 * - Go: crypto/tls enables X25519MLKEM768 by default from Go 1.24 (go.dev/doc/go1.24, "crypto/tls").
 *   Official golang images set GOTOOLCHAIN=local, so the image's Go is the toolchain that compiles crypto/tls in.
 * - Node: Node bundles OpenSSL statically. 22.20.0 "now bundles OpenSSL 3.5.2" (nodejs.org/en/blog/release/v22.20.0);
 *   24.5.0 "is distributed with OpenSSL 3.5.1" (nodejs.org/en/blog/release/v24.5.0); 20.x stays on OpenSSL 3.0.x
 *   (nodejs.org/en/blog/vulnerability/openssl-fixes-in-regular-releases-jan2026). 23.x (EOL) never got 3.5.
 *   With OpenSSL >= 3.5 and the default ecdhCurve ("auto") Node offers X25519MLKEM768 first.
 * - Java: JEP 527 "Post-Quantum Hybrid Key Exchange for TLS 1.3" (openjdk.org/jeps/527) ships in JDK 27
 *   (release note JDK-8377391, "Affects Version/s: 27"; inside.java 2026-05-17 heads-up); enabled by default
 *   with X25519MLKEM768 first. Backported to JDK 25.0.5 (Oct 2026 CPU) per the Java detector's research
 *   (coordinator, Dec 2026); JDK 26 lacks it; 17/21 backports are planned for H1 2027 (not yet shipped → old).
 * - Python: the ssl module uses the linked OpenSSL's default groups; OpenSSL 3.5 puts X25519MLKEM768 first.
 *   So for python images what matters is the distro suffix: Debian bookworm = OpenSSL 3.0, bullseye = 1.1.1,
 *   trixie = 3.5 (tracker.debian.org/pkg/openssl, 3.5.x-1~deb13uN); Alpine 3.22+ = 3.5 (pkgs.alpinelinux.org v3.22 openssl).
 *   docker-library switched the default (unsuffixed / -slim) Debian variant to trixie in Aug 2025.
 *   CPython <= 3.9 is EOL (3.9 EOL Oct 2025), so its images/installers are not rebuilt against OpenSSL 3.5;
 *   CPython 3.14 Windows builds bundle OpenSSL 3.5 (python/cpython gh-144551).
 * - Base OS OpenSSL: Debian 12 bookworm 3.0, Debian 13 trixie 3.5; Ubuntu 22.04 3.0, 24.04 3.0, 25.04 3.4, 25.10+ 3.5;
 *   Alpine < 3.22 <= 3.3; UBI 8 1.1.1, UBI 9 3.0-3.2; RHEL/UBI 10.1+ 3.5.
 */
export const THRESHOLDS = {
  /** Minimum Go minor (1.x) whose crypto/tls offers X25519MLKEM768 by default. */
  go: { minMinor: 24, label: "Go 1.24" },
  /** Per Node major: minimum minor bundling OpenSSL >= 3.5. Majors >= `allFrom` are always fine; others absent = too old. */
  node: { byMajor: { 22: 20, 24: 5 } as Record<number, number>, allFrom: 25, label: "Node 22.20 / 24.5 (OpenSSL 3.5)" },
  /** Minimum JDK feature release with hybrid X25519MLKEM768 in JSSE. */
  java: { minMajor: 27, backports: { 25: { minor: 0, patch: 5 } } as Record<number, { minor: number; patch: number }>, label: "JDK 27 / 25.0.5 (JEP 527)" },
  /** Minimum CPython minor still built against OpenSSL 3.5 somewhere (older lines are EOL). */
  python: { minMinor: 10, label: "CPython 3.10+ on an OpenSSL 3.5 base (Debian trixie / Alpine 3.22+)" },
  /** Alpine minor (3.x) shipping OpenSSL 3.5. */
  alpine: { minMinor: 22 },
  /** Ubuntu release (YY.MM as number) shipping OpenSSL 3.5. */
  ubuntu: { min: 25.10 },
  /** Debian major shipping OpenSSL 3.5. */
  debian: { minMajor: 13 },
  /** RHEL-family (UBI/Rocky/Alma) major shipping OpenSSL 3.5. */
  rhel: { minMajor: 10 },
} as const;

export type Verdict = "ok" | "old" | "unknown";

const NODE_CODENAMES: Record<string, number> = { argon: 4, boron: 6, carbon: 8, dubnium: 10, erbium: 12, fermium: 14, gallium: 16, hydrogen: 18, iron: 20, jod: 22, krypton: 24 };
const DEBIAN_CODENAMES: Record<string, number> = { stretch: 9, buster: 10, bullseye: 11, bookworm: 12, trixie: 13, forky: 14 };
const UBUNTU_CODENAMES: Record<string, number> = { bionic: 18.04, focal: 20.04, jammy: 22.04, kinetic: 22.10, lunar: 23.04, mantic: 23.10, noble: 24.04, oracular: 24.10, plucky: 25.04, questing: 25.10, resolute: 26.04 };

/**
 * Go version spec as used in image tags or setup-go: "1.22", "1.22.5", "1.22.x", "~1.22", "1.22rc1".
 * "stable", "oldstable", "1", "1.x", "^1.21", ">=1.21", "latest", "tip" resolve to a current release → ok.
 */
export function goVerdict(spec: string): Verdict {
  const s = spec.trim().replace(/^['"]|['"]$/g, "").replace(/^go/, "");
  if (/^(stable|oldstable|latest|tip)$/i.test(s) || /^(\^|>=?)/.test(s)) return "ok";
  const m = s.replace(/^[~=v]+/, "").match(/^(\d+)(?:\.(\d+|x|\*))?/);
  if (!m) return "unknown";
  const major = Number(m[1]);
  if (major > 1) return "ok";
  if (major < 1) return "old";
  if (m[2] === undefined || m[2] === "x" || m[2] === "*") return "ok";
  return Number(m[2]) >= THRESHOLDS.go.minMinor ? "ok" : "old";
}

/** Node version spec: "20", "20.11.1", "22.x", "lts/*", "lts/iron", "iron", "current", "^22", ">=20". */
export function nodeVerdict(spec: string): Verdict {
  let s = spec.trim().replace(/^['"]|['"]$/g, "").toLowerCase().replace(/^v/, "");
  if (/^(lts\/\*|lts|node|latest|current|\*)$/.test(s) || /^>=?/.test(s)) return "ok";
  s = s.replace(/^lts\//, "");
  const code = s.match(/^([a-z]+)/)?.[1];
  if (code && NODE_CODENAMES[code] !== undefined) s = String(NODE_CODENAMES[code]);
  const caret = s.startsWith("^");
  const m = s.replace(/^[\^~=]+/, "").match(/^(\d+)(?:\.(\d+|x|\*))?/);
  if (!m) return "unknown";
  const major = Number(m[1]);
  if (major >= THRESHOLDS.node.allFrom) return "ok";
  const minMinor = THRESHOLDS.node.byMajor[major];
  if (minMinor === undefined) return "old";
  // A bare major (or ^major / major.x) resolves to the latest release of that line, which has OpenSSL 3.5.
  if (caret || m[2] === undefined || m[2] === "x" || m[2] === "*") return "ok";
  return Number(m[2]) >= minMinor ? "ok" : "old";
}

/**
 * JDK version: "21", "17.0.9", "1.8", "8u402", "21-jre", "25", "25.0.4_7-jre", "27-ea".
 * >= 27 ok; 26 old; 25 ok when bare ("25", "25-jre", resolves to the latest 25.0.x) or >= 25.0.5; below 25 old.
 */
export function javaVerdict(spec: string): Verdict {
  const s = spec.trim().replace(/^['"]|['"]$/g, "");
  const m = s.match(/^(\d+)(?:\.(\d+))?(?:\.(\d+))?/);
  if (!m) return "unknown";
  let major = Number(m[1]);
  let minor = m[2], patch = m[3];
  if (major === 1 && minor !== undefined) { major = Number(minor); minor = patch; patch = undefined; }
  if (major >= THRESHOLDS.java.minMajor) return "ok";
  const bp = THRESHOLDS.java.backports[major];
  if (!bp) return "old";
  if (minor === undefined) return "ok"; // bare major = latest update of that line
  const mi = Number(minor), pa = Number(patch ?? 0);
  return mi > bp.minor || (mi === bp.minor && pa >= bp.patch) ? "ok" : "old";
}

/** CPython version (minor only matters): "3.8", "3.12.1", "3.x", "pypy3.10" (unknown). */
export function pythonVersionVerdict(spec: string): Verdict {
  const s = spec.trim().replace(/^['"]|['"]$/g, "");
  if (/^(\^|>=?|~=)/.test(s)) return "ok";
  const m = s.match(/^(\d+)(?:\.(\d+|x))?/);
  if (!m) return "unknown";
  const major = Number(m[1]);
  if (major > 3) return "ok";
  if (major < 3) return "old";
  if (m[2] === undefined || m[2] === "x") return "ok";
  return Number(m[2]) >= THRESHOLDS.python.minMinor ? "ok" : "old";
}

/** Debian release from a codename or number ("bookworm", "12", "12.5", "stable"). */
export function debianVerdict(tag: string): Verdict {
  const t = tag.toLowerCase();
  if (/^(stable|testing|unstable|sid|latest|experimental)/.test(t)) return "ok";
  const code = t.match(/^([a-z]+)/)?.[1];
  const major = code && DEBIAN_CODENAMES[code] !== undefined ? DEBIAN_CODENAMES[code]! : Number(t.match(/^(\d+)/)?.[1] ?? NaN);
  if (Number.isNaN(major)) return "unknown";
  return major >= THRESHOLDS.debian.minMajor ? "ok" : "old";
}

/** Debian codename embedded in a tag suffix ("3.12-slim-bookworm" → bookworm), if any. */
export function debianSuffix(tag: string): string | undefined {
  const m = tag.toLowerCase().match(/(?:^|-)(stretch|buster|bullseye|bookworm|trixie|forky)(?:-|$)/);
  return m?.[1];
}

/** Alpine version from an image tag ("3.21", "3.21.3", "latest", "edge", "3"). */
export function alpineVerdict(version: string): Verdict {
  const t = version.toLowerCase();
  if (/^(latest|edge)$/.test(t) || t === "") return "ok";
  const m = t.match(/^(\d+)(?:\.(\d+))?/);
  if (!m) return "unknown";
  if (Number(m[1]) > 3) return "ok";
  if (m[2] === undefined) return "ok";
  return Number(m[2]) >= THRESHOLDS.alpine.minMinor ? "ok" : "old";
}

/** "alpine3.19" / "alpine" suffix in a runtime image tag. Bare "alpine" = current Alpine → ok. */
export function alpineSuffix(tag: string): { version: string } | undefined {
  const m = tag.toLowerCase().match(/(?:^|-)alpine(\d+(?:\.\d+)?)?(?:-|$)/);
  return m ? { version: m[1] ?? "" } : undefined;
}

export function ubuntuVerdict(tag: string): Verdict {
  const t = tag.toLowerCase();
  if (/^(latest|rolling|devel)$/.test(t)) return "ok";
  const code = t.match(/^([a-z]+)/)?.[1];
  const ver = code && UBUNTU_CODENAMES[code] !== undefined ? UBUNTU_CODENAMES[code]! : Number(t.match(/^(\d+\.\d+)/)?.[1] ?? NaN);
  if (Number.isNaN(ver)) return "unknown";
  return ver >= THRESHOLDS.ubuntu.min ? "ok" : "old";
}

/** RHEL-family major ("8", "9", "10"); "10.0" shipped OpenSSL 3.2, 10.1+ ships 3.5. */
export function rhelVerdict(major: number, tag?: string): Verdict {
  if (major < THRESHOLDS.rhel.minMajor) return "old";
  if (major === 10 && tag && /^10\.0(\D|$)/.test(tag)) return "old";
  return "ok";
}
