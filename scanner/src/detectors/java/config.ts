import type { FindingSink, Hit } from "../../engine/rule.ts";
import { ciphersBlockTls13, groupsLackPq, items, protocolsBlockTls13 } from "./classify.ts";
import { R } from "./rules.ts";

/**
 * Line-oriented config files: *.properties (Spring Boot application*.properties, gradle.properties,
 * system.properties), .mvn/jvm.config / jvm.config (JVM flags), and Spring Boot application*.yml /
 * bootstrap*.yml. Dockerfile ENV JAVA_OPTS belongs to the config detector.
 */

/** Spring relaxed binding: `enabled-protocols`, `enabledProtocols`, `enabled_protocols` are the same key. */
const canon = (k: string) => k.toLowerCase().replace(/[-_]/g, "");

type Kind = "groups" | "protocols" | "ciphers";

interface Setting { kind: Kind; usage?: Hit["usage"] }

/** Spring property paths (canonicalised, `*` = one segment) that restrict TLS. */
const SPRING_KEYS: [RegExp, Setting][] = [
  [/^server\.ssl\.enabledprotocols$/, { kind: "protocols", usage: "tls-server" }],
  [/^server\.ssl\.ciphers$/, { kind: "ciphers", usage: "tls-server" }],
  [/^spring\.ssl\.bundle\.(jks|pem)\.[^.]+\.options\.enabledprotocols$/, { kind: "protocols" }],
  [/^spring\.ssl\.bundle\.(jks|pem)\.[^.]+\.options\.ciphers$/, { kind: "ciphers" }],
  [/^spring\.rabbitmq\.ssl\.algorithm$/, { kind: "protocols" }],
  [/^spring\.kafka\.(properties\.)?ssl\.enabled\.?protocols$/, { kind: "protocols" }],
  [/^spring\.kafka\.(properties\.)?ssl\.protocol$/, { kind: "protocols" }],
];

/** JVM system properties (in .properties files or -D flags). */
const JVM_KEYS: Record<string, Setting> = {
  "jdk.tls.namedGroups": { kind: "groups" },
  "jdk.tls.client.protocols": { kind: "protocols" },
  "https.protocols": { kind: "protocols" },
  "jdk.tls.server.protocols": { kind: "protocols", usage: "tls-server" },
};

function springSetting(path: string): Setting | null {
  const c = path.split(".").map(canon).join(".");
  for (const [re, s] of SPRING_KEYS) if (re.test(c)) return s;
  return null;
}

function check(sink: FindingSink, s: Setting, values: string[], startLine: number, endLine: number, snippet: string, form: string): void {
  if (s.kind === "groups" && groupsLackPq(values)) {
    sink.add(R.namedGroups, { startLine, endLine, snippet, metadata: { form, groups: items(values) } });
  } else if (s.kind === "protocols" && protocolsBlockTls13(values)) {
    sink.add(R.tls12Only, { startLine, endLine, snippet, usage: s.usage, metadata: { form, protocols: items(values) } });
  } else if (s.kind === "ciphers" && ciphersBlockTls13(values)) {
    sink.add(R.noTls13Ciphers, { startLine, endLine, snippet, usage: s.usage, metadata: { form, ciphers: items(values) } });
  }
}

/** `-Djdk.tls.namedGroups=x25519,secp256r1` anywhere on a line (jvm.config, org.gradle.jvmargs, JAVA_OPTS=...). */
const DFLAG = /-D(jdk\.tls\.namedGroups|jdk\.tls\.client\.protocols|jdk\.tls\.server\.protocols|https\.protocols)=("([^"]*)"|'([^']*)'|(\S+))/g;

function scanDFlags(sink: FindingSink, text: string, lineNo: number, raw: string): boolean {
  let hit = false;
  for (const m of text.matchAll(DFLAG)) {
    const s = JVM_KEYS[m[1]!]!;
    check(sink, s, [m[3] ?? m[4] ?? m[5] ?? ""], lineNo, lineNo, raw.trim(), "jvm-flag");
    hit = true;
  }
  return hit;
}

/** Java .properties, including `\` line continuations; `#`/`!` comments. */
export function detectProperties(content: string, sink: FindingSink, isSpring: boolean): void {
  const lines = content.split("\n");
  for (let i = 0; i < lines.length; i++) {
    const start = i;
    let raw = lines[i]!;
    let logical = raw.replace(/\r$/, "");
    while (/(^|[^\\])(\\\\)*\\$/.test(logical) && i + 1 < lines.length) {
      logical = logical.slice(0, -1) + lines[++i]!.replace(/\r$/, "").trimStart();
      raw += "\n" + lines[i];
    }
    const t = logical.trimStart();
    if (!t || t.startsWith("#") || t.startsWith("!")) continue;
    if (scanDFlags(sink, t, start + 1, raw)) continue;
    const m = t.match(/^([^=:\s]+)\s*[=:\s]\s*(.*)$/);
    if (!m) continue;
    let key = m[1]!;
    const value = m[2]!.trim();
    key = key.replace(/^systemProp\./, ""); // gradle.properties systemProp.jdk.tls.namedGroups=...
    const jvm = JVM_KEYS[key];
    const s = jvm ?? (isSpring ? springSetting(key) : null);
    if (s) check(sink, s, [value], start + 1, i + 1, raw.trim(), jvm ? "properties" : "spring");
  }
}

/** jvm.config / .mvn/jvm.config: whitespace-separated JVM flags, `#` comments. */
export function detectJvmConfig(content: string, sink: FindingSink): void {
  content.split("\n").forEach((raw, i) => {
    const t = raw.replace(/(^|\s)#.*$/, "");
    if (t.trim()) scanDFlags(sink, t, i + 1, raw);
  });
}

/**
 * Minimal indentation-tracking YAML walker for Spring config: resolves each `key: value` to its full
 * dotted path (multi-document aware), and collects block sequences (`- TLSv1.2`) and flow sequences.
 */
export function detectSpringYaml(content: string, sink: FindingSink): void {
  const lines = content.split("\n");
  let stack: { indent: number; key: string }[] = [];
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i]!;
    const noComment = stripYamlComment(raw);
    if (!noComment.trim()) continue;
    if (/^(---|\.\.\.)\s*$/.test(noComment)) { stack = []; continue; }
    const m = noComment.match(/^(\s*)(?:-\s+)?(["']?)([^"':#][^:]*?)\2\s*:(?:\s+(.*)|\s*)$/);
    if (!m) continue;
    const indent = m[1]!.length;
    if (/^\s*-\s/.test(noComment)) continue; // keys inside sequence items are not Spring paths we track
    while (stack.length && stack[stack.length - 1]!.indent >= indent) stack.pop();
    const key = m[3]!.trim();
    stack.push({ indent, key });
    const path = stack.map((s) => s.key).join(".");
    const s = springSetting(path);
    if (!s) continue;
    let value = (m[4] ?? "").trim();
    let end = i;
    const values: string[] = [];
    if (value && !/^[|>]/.test(value)) {
      values.push(value.replace(/^\[|\]$/g, ""));
    } else {
      // block sequence on the following, more-indented (or same-indented "- ") lines
      for (let j = i + 1; j < lines.length; j++) {
        const l = stripYamlComment(lines[j]!);
        if (!l.trim()) continue;
        const sm = l.match(/^(\s*)-\s+(.*)$/);
        const lind = l.match(/^\s*/)![0].length;
        if (sm && lind >= indent) { values.push(sm[2]!.trim()); end = j; continue; }
        if (!sm && lind > indent && /^[|>]/.test(value)) { values.push(l.trim()); end = j; continue; }
        break;
      }
      value = values.join(",");
    }
    if (!values.length) continue;
    check(sink, s, values, i + 1, end + 1, lines.slice(i, end + 1).join("\n").trim(), "spring");
  }
}

function stripYamlComment(l: string): string {
  // a '#' starts a comment at line start or after whitespace (good enough outside quoted scalars)
  const m = l.match(/(^|\s)#/);
  return m ? l.slice(0, m.index! + m[1]!.length) : l;
}
