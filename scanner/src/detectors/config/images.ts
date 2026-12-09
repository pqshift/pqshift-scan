import type { Language } from "../../../../core/src/index.ts";
import {
  THRESHOLDS, alpineSuffix, alpineVerdict, debianSuffix, debianVerdict, goVerdict, javaVerdict, nodeVerdict,
  pythonVersionVerdict, rhelVerdict, ubuntuVerdict, type Verdict,
} from "./thresholds.ts";

export interface ImageRef {
  /** Path segments after the registry host, with "library/" (and "docker/library/") removed. */
  path: string[];
  tag?: string;
  digest?: string;
}

/** Parse "registry:5000/ns/name:tag@sha256:..." (variables must already be substituted). */
export function parseImageRef(ref: string): ImageRef | undefined {
  let s = ref.trim();
  if (!s || /[\s$]/.test(s)) return undefined;
  let digest: string | undefined;
  const at = s.indexOf("@");
  if (at >= 0) { digest = s.slice(at + 1); s = s.slice(0, at); }
  const segs = s.split("/");
  const last = segs[segs.length - 1]!;
  const colon = last.lastIndexOf(":");
  let tag: string | undefined;
  if (colon >= 0) { tag = last.slice(colon + 1); segs[segs.length - 1] = last.slice(0, colon); }
  if (segs.length > 1 && /[.:]|^localhost$/.test(segs[0]!)) segs.shift();
  if (segs[0] === "docker" && segs[1] === "library") segs.splice(0, 2);
  else if (segs[0] === "library") segs.shift();
  return { path: segs.map((x) => x.toLowerCase()), tag, digest };
}

export type ImageKind = "go" | "node" | "java" | "python" | "os";

export interface ImageClass {
  kind: ImageKind;
  /** Fact name, e.g. "docker:golang". */
  name: string;
  /** The runtime version we judged (tag, or the part of it that matters). */
  version?: string;
  verdict: Verdict;
  /** Why (shown in messages). */
  reason: string;
  /** Fact language. */
  language: Language;
}

const JAVA_IMAGES = new Set(["eclipse-temurin", "openjdk", "amazoncorretto", "sapmachine", "ibm-semeru-runtimes", "ibmjava"]);
const RHEL_FAMILY = new Set(["rockylinux", "almalinux", "centos"]);

/**
 * Classify an image whose runtime decides hybrid-PQ TLS. Returns undefined for images we do not know
 * (custom images, nginx, scratch, distroless/static...), and for tags we can't judge (latest, digests only).
 */
export function classifyImage(ref: ImageRef): ImageClass | undefined {
  const p = ref.path;
  const name = p.join("/");
  const tag = ref.tag;

  // gcr.io/distroless/java17-debian12, distroless/python3-debian12
  if (p[0] === "distroless" && p.length === 2) {
    const j = p[1]!.match(/^java(\d+)/);
    if (j) {
      const v = javaVerdict(j[1]!);
      return { kind: "java", name: `docker:${name}`, version: j[1], verdict: v, reason: `JDK ${j[1]} (hybrid X25519MLKEM768 needs ${THRESHOLDS.java.label})`, language: "java" };
    }
    const py = p[1]!.match(/^python3-debian(\d+)/);
    if (py) {
      const v = debianVerdict(py[1]!);
      return { kind: "python", name: `docker:${name}`, version: `debian${py[1]}`, verdict: v, reason: `Python linked against Debian ${py[1]}'s OpenSSL (${v === "old" ? "< 3.5" : ">= 3.5"})`, language: "python" };
    }
    return undefined;
  }

  // UBI: registry.access.redhat.com/ubi9/ubi-minimal, redhat/ubi9, ubi8
  const ubi = (p[0] === "redhat" ? p[1] : p[0])?.match(/^ubi(\d+)(?:-[a-z]+)?$/);
  if (ubi) {
    const major = Number(ubi[1]);
    const v = rhelVerdict(major, tag);
    return { kind: "os", name: `docker:ubi${major}`, version: tag ?? String(major), verdict: v, reason: `UBI ${major} ships OpenSSL ${major <= 8 ? "1.1.1" : major === 9 ? "3.0-3.2" : "3.5"}`, language: "config" };
  }

  if (p.length !== 1) {
    // mcr.microsoft.com/openjdk/jdk:21-ubuntu
    if (p[0] === "openjdk" && p[1] === "jdk" && tag) return java(name, tag);
    return undefined;
  }
  const base = p[0]!;
  if (!tag) return undefined;
  const t = tag.toLowerCase();
  if (t === "latest") return undefined;

  switch (base) {
    case "golang": {
      if (!/^\d/.test(t)) return undefined; // "alpine", "bookworm" = latest Go → no judgement needed
      const v = goVerdict(t);
      if (v === "unknown") return undefined;
      return { kind: "go", name: "docker:golang", version: tag, verdict: v, reason: `Go ${t.match(/^[\d.]+/)?.[0] ?? t} (crypto/tls offers X25519MLKEM768 from ${THRESHOLDS.go.label})`, language: "go" };
    }
    case "node": {
      const v = nodeVerdict(t.replace(/-.*$/, ""));
      if (v === "unknown") return undefined;
      return { kind: "node", name: "docker:node", version: tag, verdict: v, reason: `Node ${t.replace(/-.*$/, "")} bundles OpenSSL ${v === "old" ? "< 3.5" : ">= 3.5"} (hybrid needs ${THRESHOLDS.node.label})`, language: "node" };
    }
    case "python": return python(t, tag);
    case "maven": case "gradle": {
      const m = t.match(/(?:temurin|corretto|openjdk|jdk|sapmachine|semeru|graal)-?(\d+)/);
      return m ? java(`${base}`, tag, m[1]!) : undefined;
    }
    case "debian": {
      const v = debianVerdict(t);
      if (v === "unknown") return undefined;
      return { kind: "os", name: "docker:debian", version: tag, verdict: v, reason: `Debian ${t} ships OpenSSL ${v === "old" ? "3.0 or older" : "3.5"}`, language: "config" };
    }
    case "ubuntu": {
      const v = ubuntuVerdict(t);
      if (v === "unknown") return undefined;
      return { kind: "os", name: "docker:ubuntu", version: tag, verdict: v, reason: `Ubuntu ${t} ships OpenSSL ${v === "old" ? "< 3.5" : ">= 3.5"}`, language: "config" };
    }
    case "alpine": {
      const v = alpineVerdict(t);
      if (v === "unknown") return undefined;
      return { kind: "os", name: "docker:alpine", version: tag, verdict: v, reason: `Alpine ${t} ships OpenSSL ${v === "old" ? "< 3.5" : "3.5"} (3.5 from Alpine 3.22)`, language: "config" };
    }
    default:
      if (JAVA_IMAGES.has(base)) return java(base, tag);
      if (RHEL_FAMILY.has(base)) {
        const m = t.match(/^(\d+)/);
        if (!m) return undefined;
        const v = rhelVerdict(Number(m[1]), t);
        return { kind: "os", name: `docker:${base}`, version: tag, verdict: v, reason: `${base} ${m[1]} ships OpenSSL ${v === "old" ? "< 3.5" : "3.5"}`, language: "config" };
      }
      return undefined;
  }
}

function java(base: string, tag: string, majorOverride?: string): ImageClass | undefined {
  const t = tag.toLowerCase();
  const ver = majorOverride ?? t.match(/^(?:open-)?(\d+(?:\.\d+){0,2})/)?.[1];
  if (!ver) return undefined;
  const v = javaVerdict(ver);
  if (v === "unknown") return undefined;
  const major = ver.startsWith("1.") ? ver.slice(2) : ver.split(".")[0];
  return { kind: "java", name: `docker:${base}`, version: tag, verdict: v, reason: `JDK ${major} (JSSE offers X25519MLKEM768 from ${THRESHOLDS.java.label})`, language: "java" };
}

/**
 * Python images link the distro's libssl, so the tag suffix decides:
 * -bookworm/-bullseye/-buster → OpenSSL 3.0/1.1 (old); -alpine3.x < 3.22 → old; unsuffixed, -slim, -trixie,
 * bare -alpine → current base (trixie / Alpine 3.22+, OpenSSL 3.5) → ok. CPython <= 3.9 is EOL → old regardless.
 * Windows images (windowsservercore/nanoserver) are unknown.
 */
function python(t: string, tag: string): ImageClass | undefined {
  if (/windows|nanoserver/.test(t)) return undefined;
  const verM = t.match(/^(\d+(?:\.\d+)*)/);
  const pyVer = verM?.[1];
  const base = { kind: "python" as const, name: "docker:python", version: tag, language: "python" as const };
  if (pyVer && pythonVersionVerdict(pyVer) === "old") {
    return { ...base, verdict: "old", reason: `CPython ${pyVer} is end-of-life and its images link OpenSSL < 3.5` };
  }
  const deb = debianSuffix(t);
  if (deb) {
    const v = debianVerdict(deb);
    return { ...base, verdict: v, reason: `the ${deb} variant links Debian's OpenSSL ${v === "old" ? "3.0 or older" : "3.5"} (trixie ships 3.5)` };
  }
  const alp = alpineSuffix(t);
  if (alp) {
    const v = alpineVerdict(alp.version);
    return { ...base, verdict: v === "unknown" ? "ok" : v, reason: `the alpine${alp.version} variant links OpenSSL ${v === "old" ? "< 3.5" : "3.5"} (3.5 from Alpine 3.22)` };
  }
  if (!pyVer && !/^(slim|alpine|trixie)/.test(t)) return undefined;
  return { ...base, verdict: "ok", reason: "default variant is Debian trixie (OpenSSL 3.5)" };
}
