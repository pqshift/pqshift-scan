import type { Usage } from "../../../../core/src/index.ts";
import { groupsHaveHybrid } from "./rules.ts";

/**
 * TLS server configs: nginx, Caddy, HAProxy, Apache httpd.
 *
 * Spellings/defaults (verified Dec 2026):
 * - nginx: `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;` (blog.nginx.org/blog/pqc-nginx). Default is `auto`,
 *   i.e. OpenSSL's default group list, which in OpenSSL 3.5 starts with X25519MLKEM768 → unset/auto is fine.
 *   `ssl_conf_command Groups ...` is treated the same. Hybrid groups only exist in TLS 1.3.
 * - Caddy: `tls { curves x25519mlkem768 x25519 ... }` (caddyserver.com/docs/caddyfile/directives/tls); Caddy 2.10+
 *   enables x25519mlkem768 by default (Go 1.24 crypto/tls), "it is recommended to not change the defaults".
 * - HAProxy: `ssl-default-bind-curves` / `ssl-default-server-curves` (global) and the `curves` bind/server keyword,
 *   colon-separated, e.g. X25519MLKEM768:X25519:P-256 (haproxy.com blog "How to enable post-quantum cryptography").
 * - Apache: `SSLOpenSSLConfCmd Groups|Curves <list>` (mod_ssl passes it to SSL_CONF_cmd); `SSLProtocol`.
 * Values containing template variables ($VAR, {{ }}) are skipped.
 */
export interface ServerHit { ruleId: string; line: number; snippet: string; usage?: Usage; metadata: Record<string, unknown> }

export function isCaddyPath(path: string): boolean {
  return /(^|\/)caddyfile([.-][^/]*)?$|\.caddyfile$/i.test(path);
}
export function isHaproxyPath(path: string): boolean {
  return /(^|\/)haproxy[^/]*\.cfg$|(^|\/)haproxy\/.*\.cfg$/i.test(path);
}

const TEMPLATED = /\$|\{\{|<%/;

function strip(raw: string): string { return raw.replace(/(^|\s)#.*$/, ""); }

export function analyzeNginxApache(content: string): ServerHit[] {
  if (!/ssl_ecdh_curve|ssl_protocols|ssl_conf_command|SSLOpenSSLConfCmd|SSLProtocol/i.test(content)) return [];
  const hits: ServerHit[] = [];
  content.split("\n").forEach((raw, i) => {
    const line = strip(raw);
    const add = (ruleId: string, metadata: Record<string, unknown>) => hits.push({ ruleId, line: i + 1, snippet: raw.trim(), metadata });
    // nginx (lower-case directives terminated by ';')
    let m = line.match(/^\s*ssl_ecdh_curve\s+([^;]+);/);
    if (m && !TEMPLATED.test(m[1]!)) {
      const v = m[1]!.trim().replace(/^["']|["']$/g, "");
      if (v.toLowerCase() !== "auto" && !groupsHaveHybrid(v)) add("config.nginx.ecdh-curve-classical", { groups: v, server: "nginx", plannedRecipe: "nginx.ssl-groups" });
      return;
    }
    m = line.match(/^\s*ssl_conf_command\s+(Groups|Curves)\s+([^;]+);/i);
    if (m && !TEMPLATED.test(m[2]!)) {
      if (!groupsHaveHybrid(m[2]!.trim())) add("config.nginx.ecdh-curve-classical", { groups: m[2]!.trim(), server: "nginx", plannedRecipe: "nginx.ssl-groups" });
      return;
    }
    m = line.match(/^\s*ssl_protocols\s+([^;]+);/);
    if (m && !TEMPLATED.test(m[1]!)) {
      const protos = m[1]!.trim().split(/\s+/);
      if (!protos.some((p) => /^TLSv1\.3$/i.test(p))) add("config.tls.tls13-disabled", { protocols: protos, server: "nginx" });
      return;
    }
    // Apache httpd (directive names are case-insensitive)
    m = line.match(/^\s*SSLOpenSSLConfCmd\s+(Groups|Curves)\s+"?([^"\s]+)"?/i);
    if (m && !TEMPLATED.test(m[2]!)) {
      if (!groupsHaveHybrid(m[2]!)) add("config.apache.groups-classical", { groups: m[2], server: "apache" });
      return;
    }
    m = line.match(/^\s*SSLProtocol\s+(.+)$/i);
    if (m && !TEMPLATED.test(m[1]!)) {
      const set = new Set<string>();
      const ALL = ["sslv3", "tlsv1", "tlsv1.1", "tlsv1.2", "tlsv1.3"];
      for (const tok of m[1]!.trim().toLowerCase().split(/\s+/)) {
        const op = tok[0] === "-" ? "-" : "+";
        const name = tok.replace(/^[+-]/, "");
        const names = name === "all" ? ALL : [name];
        for (const n of names) op === "-" ? set.delete(n) : set.add(n);
      }
      if (!set.has("tlsv1.3")) add("config.tls.tls13-disabled", { protocols: m[1]!.trim(), server: "apache" });
    }
  });
  return hits;
}

export function analyzeCaddy(content: string): ServerHit[] {
  if (!/\bcurves\b/.test(content)) return [];
  const hits: ServerHit[] = [];
  content.split("\n").forEach((raw, i) => {
    const m = strip(raw).match(/^\s*curves\s+(.+)$/);
    if (!m || TEMPLATED.test(m[1]!) || m[1]!.includes("{")) return;
    const curves = m[1]!.trim().split(/\s+/);
    if (!curves.some((c) => /mlkem/i.test(c))) hits.push({ ruleId: "config.caddy.curves-classical", line: i + 1, snippet: raw.trim(), metadata: { curves, server: "caddy", plannedRecipe: "caddy.tls-curves" } });
  });
  return hits;
}

export function analyzeHaproxy(content: string): ServerHit[] {
  if (!/curves/.test(content)) return [];
  const hits: ServerHit[] = [];
  content.split("\n").forEach((raw, i) => {
    const line = strip(raw);
    let list: string | undefined;
    let usage: Usage = "tls-server";
    const g = line.match(/^\s*ssl-default-(bind|server)-curves\s+(\S+)/);
    if (g) { list = g[2]; usage = g[1] === "server" ? "tls-client" : "tls-server"; }
    else {
      const kw = line.match(/^\s*(bind|server|default-server)\b.*\scurves\s+(\S+)/);
      if (kw) { list = kw[2]; usage = kw[1] === "bind" ? "tls-server" : "tls-client"; }
    }
    if (!list || TEMPLATED.test(list)) return;
    if (!groupsHaveHybrid(list)) hits.push({ ruleId: "config.haproxy.curves-classical", line: i + 1, snippet: raw.trim(), usage, metadata: { curves: list, server: "haproxy", plannedRecipe: "haproxy.curves" } });
  });
  return hits;
}
