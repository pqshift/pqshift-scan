import type { EcosystemFact } from "../../../../core/src/index.ts";
import type { FindingSink } from "../../engine/rule.ts";
import { R } from "./rules.ts";

/*
 * Version thresholds (verified Dec 2026):
 *
 * JDK / JSSE hybrid TLS (X25519MLKEM768, enabled by default and most preferred):
 *  - JEP 527 "Post-Quantum Hybrid Key Exchange for TLS 1.3" was integrated into mainline in Jan 2026
 *    (after the JDK 26 fork), so it first ships in JDK 27. JDK 26 does not have it.
 *    https://openjdk.org/jeps/527 , https://inside.java/2026/05/17/quality-heads-up/ ("JDK 27: Post-Quantum Hybrid Key Exchange for TLS 1.3")
 *  - Backported to JDK 25.0.5 (Oct 2026 CPU): "The X25519MLKEM768 group is enabled by default and is
 *    the most preferred group." https://www.oracle.com/java/technologies/javase/25-0-5-relnotes.html ,
 *    OpenJDK 25.0.5 lists JDK-8314323 https://builds.shipilev.net/backports-monitor/release-notes-25.0.5.txt
 *  - JDK 21 and 17: Oracle expects comparable functionality in H1 2027, i.e. not available yet.
 *    https://blogs.oracle.com/java/post-quantum-cryptography-in-long-term-support-jdk-releases
 *  - JDK 24 (JEP 496) only added ML-KEM through the javax.crypto.KEM API, not in TLS.
 *  => supportsHybridPq: major >= 27, or 25 with update >= 5 (a bare "25" pin resolves to the latest
 *     25 update, so it counts as supported).
 *
 * Bouncy Castle BCJSSE (bctls): BC Java 1.81 "JSSE now includes TLS support for ML-KEM-only and
 *   hybrid ML-KEM/classical" groups. https://www.bouncycastle.org/resources/bouncy-castle-releases-java-1-81-and-c-net-2-6-1/
 *   => bctls/bcprov >= 1.81 supportsHybridPq. The *-jdk15on artifacts stopped at 1.70 (never).
 */

export interface JavaVersion { raw: string; major: number; update: number | null }

export function parseJavaVersion(raw: string): JavaVersion | null {
  // Strip vendor prefixes/suffixes: temurin-21.0.2+13.0.LTS, 21.0.2-tem, openjdk-17, corretto-17.0.9.8.1, 1.8, 11
  // vendor-prefixed (temurin64-21.0.2) or -suffixed (21.0.2-tem): use the first dash segment starting with a digit
  const seg = raw.split("-").find((s) => /^\d/.test(s)) ?? raw;
  const m = seg.match(/(?:^|[^\d.])(1\.(\d+)|\d+)(?:\.(\d+)(?:\.(\d+))?)?/);
  if (!m) return null;
  let major: number;
  let update: number | null = null;
  if (m[2] != null) { major = Number(m[2]); update = null; }        // 1.8 -> 8
  else { major = Number(m[1]); update = m[4] != null ? Number(m[4]) : null; }
  if (!Number.isFinite(major) || major < 5 || major > 99) return null;
  return { raw, major, update };
}

export function jdkSupportsHybridPq(v: JavaVersion): boolean {
  if (v.major >= 27) return true;
  if (v.major === 25) return v.update == null || v.update >= 5;
  return false;
}

export function bcSupportsHybridPq(artifact: string, version: string): boolean {
  if (/jdk15on|jdk16|jdk14/.test(artifact)) return false;
  const m = version.match(/^(\d+)\.(\d+)/);
  if (!m) return false;
  const [maj, min] = [Number(m[1]), Number(m[2])];
  return maj > 1 || (maj === 1 && min >= 81);
}

/** A version pin and where it is. `kind` says whether it pins the runtime or only the bytecode target. */
interface Pin { version: JavaVersion; line: number; snippet: string; source: string }

const lineAt = (content: string, idx: number) => content.slice(0, idx).split("\n").length;
const lineText = (content: string, ln: number) => content.split("\n")[ln - 1]!.trim();

function pin(content: string, idx: number, value: string, source: string): Pin | null {
  const v = parseJavaVersion(value);
  if (!v) return null;
  const ln = lineAt(content, idx);
  return { version: v, line: ln, snippet: lineText(content, ln), source };
}

/** Maven: resolve ${prop} against <properties>. Returns the pins in priority order. */
function pomPins(content: string): Pin[] {
  const props = new Map<string, { value: string; idx: number }>();
  const propsBlock = content.match(/<properties>([\s\S]*?)<\/properties>/);
  if (propsBlock) {
    const base = propsBlock.index! + "<properties>".length;
    for (const m of propsBlock[1]!.matchAll(/<([\w.-]+)>\s*([^<]*?)\s*<\/\1>/g)) props.set(m[1]!, { value: m[2]!, idx: base + m.index! });
  }
  const resolve = (value: string, idx: number, depth = 0): { value: string; idx: number } => {
    const r = value.match(/^\$\{([\w.-]+)\}$/);
    if (r && depth < 5) { const p = props.get(r[1]!); if (p) return resolve(p.value, p.idx, depth + 1); }
    return { value, idx };
  };
  const out: Pin[] = [];
  const take = (re: RegExp, source: string) => {
    for (const m of content.matchAll(re)) {
      const r = resolve(m[1]!.trim(), m.index! + m[0].lastIndexOf(m[1]!));
      const p = pin(content, r.idx, r.value, source);
      if (p) out.push(p);
    }
  };
  // toolchains plugin pins the JDK that builds and tests; compiler release/target pin the bytecode level
  take(/<jdk>\s*(?:<[^>]*>[^<]*<\/[^>]*>\s*)*?<version>([^<]+)<\/version>/g, "maven-toolchains");
  take(/<maven\.compiler\.release>([^<]+)</g, "maven.compiler.release");
  take(/<release>([^<]+)<\/release>/g, "maven-compiler-plugin release");
  take(/<maven\.compiler\.target>([^<]+)</g, "maven.compiler.target");
  take(/<java\.version>([^<]+)</g, "java.version");
  take(/<maven\.compiler\.source>([^<]+)</g, "maven.compiler.source");
  return out;
}

function gradlePins(content: string): Pin[] {
  const out: Pin[] = [];
  const take = (re: RegExp, source: string) => {
    for (const m of content.matchAll(re)) {
      const ln = lineAt(content, m.index!);
      if (/^\s*\/\//.test(lineText(content, ln))) continue;
      const p = pin(content, m.index! + m[0].lastIndexOf(m[1]!), m[1]!.replace("_", "."), source);
      if (p) out.push(p);
    }
  };
  take(/languageVersion(?:\.set\(|\s*=\s*)\s*JavaLanguageVersion\.of\(\s*["']?(\d+)["']?\s*\)/g, "gradle toolchain");
  take(/jvmToolchain\(\s*(\d+)\s*\)/g, "kotlin jvmToolchain");
  take(/(?:sourceCompatibility|targetCompatibility)\s*=?\s*(?:JavaVersion\.VERSION_|["']?)(1[._]\d+|\d+)/g, "gradle compatibility");
  take(/jvmTarget(?:\.set\(|\s*=\s*)\s*(?:JvmTarget\.JVM_|["'])(1[._]\d+|\d+)/g, "kotlin jvmTarget");
  return out;
}

/** Runtime pins from the file at `path`, best first. Empty if this file pins nothing. */
export function javaPins(path: string, content: string): Pin[] {
  const base = path.split("/").pop()!;
  if (base === "pom.xml") return pomPins(content);
  if (/^build\.gradle(\.kts)?$/.test(base)) return gradlePins(content);
  if (base === ".java-version") {
    const m = content.match(/^\s*(\S+)/m);
    return m ? [pin(content, m.index! + m[0].indexOf(m[1]!), m[1]!, ".java-version")].filter((p): p is Pin => !!p) : [];
  }
  if (base === ".sdkmanrc") {
    const m = content.match(/^\s*java\s*=\s*(\S+)/m);
    return m ? [pin(content, m.index!, m[1]!, ".sdkmanrc")].filter((p): p is Pin => !!p) : [];
  }
  if (base === ".tool-versions") {
    const m = content.match(/^\s*java\s+(\S+)/m);
    return m ? [pin(content, m.index!, m[1]!, ".tool-versions")].filter((p): p is Pin => !!p) : [];
  }
  if (base === "system.properties") {
    const m = content.match(/^\s*java\.runtime\.version\s*[=:]\s*(\S+)/m);
    return m ? [pin(content, m.index!, m[1]!, "system.properties")].filter((p): p is Pin => !!p) : [];
  }
  return [];
}

export const RUNTIME_FILES = /(^|\/)(pom\.xml|build\.gradle(\.kts)?|\.java-version|\.sdkmanrc|\.tool-versions|system\.properties)$/;

/** Emit java.runtime.no-hybrid-pq for the primary pin of a manifest when it is too old. */
/**
 * Bytecode-level settings say which JDKs can *load* the classes, not which JDK runs them; libraries keep
 * them low on purpose. They stay ecosystem facts but never produce a bump finding.
 */
const BYTECODE_ONLY = new Set(["maven.compiler.release", "maven-compiler-plugin release", "maven.compiler.target", "maven.compiler.source", "gradle compatibility", "kotlin jvmTarget"]);

export function detectRuntime(path: string, content: string, sink: FindingSink): void {
  const p = javaPins(path, content).find((x) => !BYTECODE_ONLY.has(x.source));
  if (!p || jdkSupportsHybridPq(p.version)) return;
  sink.add(R.runtime, {
    startLine: p.line, snippet: p.snippet,
    metadata: { version: p.version.raw, major: p.version.major, source: p.source, minimum: "25.0.5 (or 27+)" },
  });
}

/** Bouncy Castle artifacts in pom.xml / build.gradle(.kts) / libs.versions.toml. */
function bcDeps(path: string, content: string): { artifact: string; version: string }[] {
  const out: { artifact: string; version: string }[] = [];
  const base = path.split("/").pop()!;
  if (base === "pom.xml") {
    const props = new Map<string, string>();
    for (const m of content.matchAll(/<([\w.-]+)>\s*([^<]*?)\s*<\/\1>/g)) props.set(m[1]!, m[2]!);
    for (const m of content.matchAll(/<dependency>([\s\S]*?)<\/dependency>/g)) {
      const g = m[1]!.match(/<groupId>\s*([^<]+?)\s*</)?.[1];
      const a = m[1]!.match(/<artifactId>\s*([^<]+?)\s*</)?.[1];
      let v = m[1]!.match(/<version>\s*([^<]+?)\s*</)?.[1];
      if (g !== "org.bouncycastle" || !a || !v) continue;
      const r = v.match(/^\$\{([\w.-]+)\}$/);
      if (r) v = props.get(r[1]!) ?? v;
      out.push({ artifact: a, version: v });
    }
  } else if (/^build\.gradle(\.kts)?$/.test(base)) {
    const vars = new Map<string, string>();
    for (const m of content.matchAll(/(?:val|def|ext\.)?\s*(\w+)\s*=\s*["'](\d[\w.-]*)["']/g)) vars.set(m[1]!, m[2]!);
    for (const m of content.matchAll(/["']org\.bouncycastle:([\w.-]+):([^"'\s]+)["']/g)) {
      let v = m[2]!;
      const r = v.match(/^\$\{?(\w+)\}?$/);
      if (r) v = vars.get(r[1]!) ?? v;
      out.push({ artifact: m[1]!, version: v });
    }
  } else if (base === "libs.versions.toml") {
    const vers = new Map<string, string>();
    const vb = content.match(/^\[versions\]([\s\S]*?)(^\[|$(?![\s\S]))/m);
    if (vb) for (const m of vb[1]!.matchAll(/^\s*([\w.-]+)\s*=\s*["']([^"']+)["']/gm)) vers.set(m[1]!, m[2]!);
    for (const m of content.matchAll(/module\s*=\s*["']org\.bouncycastle:([\w.-]+)["']\s*,\s*version(?:\.ref\s*=\s*["']([^"']+)["']|\s*=\s*["']([^"']+)["'])/g)) {
      const v = m[3] ?? vers.get(m[2]!);
      if (v) out.push({ artifact: m[1]!, version: v });
    }
    for (const m of content.matchAll(/["']org\.bouncycastle:([\w.-]+):([^"']+)["']/g)) out.push({ artifact: m[1]!, version: m[2]! });
  }
  return out.filter((d) => /^\d/.test(d.version));
}

export function readJavaEcosystem(path: string, content: string): EcosystemFact[] {
  const facts: EcosystemFact[] = [];
  const p = javaPins(path, content)[0];
  if (p) {
    facts.push({ language: "java", kind: "runtime-version", name: "java", version: p.version.raw, path, supportsHybridPq: jdkSupportsHybridPq(p.version) });
  }
  for (const d of bcDeps(path, content)) {
    facts.push({
      language: "java", kind: "dependency-version", name: `org.bouncycastle:${d.artifact}`, version: d.version, path,
      supportsHybridPq: bcSupportsHybridPq(d.artifact, d.version),
    });
  }
  return facts;
}
