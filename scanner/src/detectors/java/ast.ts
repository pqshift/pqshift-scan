import { endLine, line, walk, withTree, type Node } from "../../engine/parsers.ts";
import { sliceLines, type FindingSink, type Hit } from "../../engine/rule.ts";
import { ciphersBlockTls13, groupsLackPq, items, protocolsBlockTls13 } from "./classify.ts";
import { R } from "./rules.ts";

/**
 * AST detection for .java (tree-sitter-java) and .kt/.kts (tree-sitter-kotlin).
 * Both grammars are normalised into `Call`s (method calls and constructor calls) and property
 * assignments (Kotlin `params.namedGroups = arrayOf(...)`), and string arguments are resolved through
 * literals, same-file constants (`static final String X = "..."`, `const val X = "..."`, array
 * initialisers) and the usual list builders (new String[]{}, Arrays.asList, List.of, arrayOf, listOf).
 * Anything that does not resolve is skipped: a bogus PR costs more than a missed finding.
 */

type G = "java" | "kotlin";

/** Cheap pre-check: files without any of these never get parsed. */
export const AST_KEYWORDS = /getInstance|NamedGroups|namedGroups|[pP]rotocols|tlsVersions|CipherSuites|cipherSuites|setProperty|bouncycastle|SignatureAlgorithm|JWSAlgorithm|JWEAlgorithm|Jwts|com\.auth0|OpenSslContextOption|SSLConnectionSocketFactory|ClientTlsStrategy/;

interface Call {
  node: Node;
  /** Node to start the finding at (the method name, so chained builders point at the right line). */
  at: Node;
  name: string;
  receiver: string | null;   // receiver text with whitespace removed, alias-resolved last segment
  args: Node[];
  isNew: boolean;
}

interface Ctx {
  g: G;
  src: string;
  consts: Map<string, Node | null>;
  aliases: Map<string, string>;
  sink: FindingSink;
  seen: Set<string>;
  hasBC: boolean;
  hasJwtLib: boolean;
  hasAuth0: boolean;
  serverHints: boolean;
}

export function detectSource(g: G, src: string, sink: FindingSink): void {
  if (!AST_KEYWORDS.test(src)) return;
  withTree(g, src, (root) => {
    if (!root) return;
    const ctx: Ctx = {
      g, src, sink, seen: new Set(),
      consts: new Map(),
      aliases: kotlinAliases(g, src),
      hasBC: /^\s*import\s+(static\s+)?org\.bouncycastle\./m.test(src),
      hasJwtLib: /^\s*import\s+(static\s+)?(io\.jsonwebtoken|com\.nimbusds|org\.springframework\.security\.oauth2\.jose)/m.test(src),
      hasAuth0: /^\s*import\s+com\.auth0\.jwt/m.test(src),
      serverHints: /getServerSocketFactory|setUseClientMode\(\s*false|useClientMode\s*=\s*false|forServer\s*\(|SSLServerSocket/.test(src),
    };
    collectConsts(ctx, root);
    walk(root, (n) => {
      if (n.type === "import_declaration" || n.type === "import_list" || n.type === "package_declaration" || n.type === "package_header") return false;
      const call = asCall(ctx, n);
      if (call) onCall(ctx, call);
      else if (g === "kotlin" && n.type === "assignment") onKotlinAssign(ctx, n);
      if (n.type === "field_access" || (n.type === "navigation_expression" && !isCallee(n))) onSymbol(ctx, n);
      return true;
    });
  });
}

// ---------------------------------------------------------------------------------------------
// Normalisation

function kotlinAliases(g: G, src: string): Map<string, string> {
  const m = new Map<string, string>();
  if (g !== "kotlin") return m;
  for (const a of src.matchAll(/^\s*import\s+([\w.]+)\s+as\s+(\w+)/gm)) m.set(a[2]!, a[1]!.split(".").pop()!);
  return m;
}

const lastSeg = (s: string) => s.replace(/<[^>]*>/g, "").split(".").pop()!;
const squash = (s: string) => s.replace(/\s+/g, "");

function isCallee(n: Node): boolean {
  const p = n.parent;
  return !!p && p.type === "call_expression" && p.namedChild(0)?.id === n.id;
}

function asCall(ctx: Ctx, n: Node): Call | null {
  if (ctx.g === "java") {
    if (n.type === "method_invocation") {
      const name = n.childForFieldName("name");
      const obj = n.childForFieldName("object");
      const args = n.childForFieldName("arguments");
      if (!name || !args) return null;
      return { node: n, at: name, name: name.text, receiver: obj ? lastSeg(squash(obj.text)) : null, args: named(args), isNew: false };
    }
    if (n.type === "object_creation_expression") {
      const t = n.childForFieldName("type");
      const args = n.childForFieldName("arguments");
      if (!t || !args) return null;
      return { node: n, at: n, name: lastSeg(squash(t.text)), receiver: null, args: named(args), isNew: true };
    }
    return null;
  }
  if (n.type !== "call_expression") return null;
  const callee = n.namedChild(0);
  const suffix = n.namedChildren.find((c) => c?.type === "call_suffix");
  if (!callee || !suffix) return null;
  const va = suffix.namedChildren.find((c) => c?.type === "value_arguments");
  const args = va ? named(va).map((a) => (a.type === "value_argument" ? a.namedChild(a.namedChildCount - 1) : a)).filter((x): x is Node => !!x) : [];
  if (callee.type === "navigation_expression") {
    const ns = callee.namedChildren.filter((c) => c?.type === "navigation_suffix");
    const sfx = ns[ns.length - 1];
    const id = sfx?.namedChildren.find((c) => c?.type === "simple_identifier");
    const recv = callee.namedChild(0);
    if (!id || !recv) return null;
    const r = lastSeg(squash(recv.text));
    return { node: n, at: id, name: id.text, receiver: ctx.aliases.get(r) ?? r, args, isNew: false };
  }
  if (callee.type === "simple_identifier") {
    const name = ctx.aliases.get(callee.text) ?? callee.text;
    return { node: n, at: callee, name, receiver: null, args, isNew: /^[A-Z]/.test(name) };
  }
  return null;
}

function named(n: Node): Node[] { return n.namedChildren.filter((c): c is Node => !!c && c.type !== "comment" && c.type !== "line_comment" && c.type !== "block_comment"); }

// ---------------------------------------------------------------------------------------------
// Constant resolution

function collectConsts(ctx: Ctx, root: Node): void {
  const put = (name: string, value: Node | null) => {
    if (ctx.consts.has(name)) ctx.consts.set(name, null); // declared twice: ambiguous
    else ctx.consts.set(name, value);
  };
  walk(root, (n) => {
    if (ctx.g === "java" && n.type === "variable_declarator") {
      const name = n.childForFieldName("name");
      const value = n.childForFieldName("value");
      if (name) put(name.text, value);
    } else if (ctx.g === "kotlin" && n.type === "property_declaration") {
      const kids = named(n);
      const i = kids.findIndex((k) => k.type === "variable_declaration");
      const id = kids[i]?.namedChildren.find((c) => c?.type === "simple_identifier");
      const value = i >= 0 && i < kids.length - 1 ? kids[kids.length - 1]! : null;
      if (id) put(id.text, value && !/^(property_delegate|getter|setter|type_constraints)$/.test(value.type) ? value : null);
    }
    return true;
  });
}

const LIST_BUILDERS = new Set(["asList", "of", "arrayOf", "listOf", "setOf", "mutableListOf", "arrayListOf", "mutableSetOf", "hashSetOf", "listOfNotNull", "stream"]);

/**
 * Resolve an expression to the list of string values it denotes. Enum-style constants that do not
 * resolve to a same-file declaration (TlsVersion.TLS_1_2) come back as their dotted text.
 * Returns null when anything in it is dynamic.
 */
function evalStrings(ctx: Ctx, n: Node | null | undefined, depth = 0): string[] | null {
  if (!n || depth > 8) return null;
  switch (n.type) {
    case "string_literal": return strLit(ctx, n);
    case "text_block": return [n.text.slice(3, -3).trim()];
    case "parenthesized_expression": return evalStrings(ctx, n.namedChild(0), depth + 1);
    case "identifier":
    case "simple_identifier": {
      const v = ctx.consts.get(n.text);
      return v ? evalStrings(ctx, v, depth + 1) : null;
    }
    case "field_access":
    case "navigation_expression": {
      const text = squash(n.text);
      const v = ctx.consts.get(lastSeg(text));
      if (v) return evalStrings(ctx, v, depth + 1);
      return /^[A-Za-z_][\w.]*$/.test(text) ? [text] : null;
    }
    case "array_creation_expression": return evalStrings(ctx, n.childForFieldName("value"), depth + 1);
    case "array_initializer": return concat(named(n).map((c) => evalStrings(ctx, c, depth + 1)));
    case "binary_expression":
    case "additive_expression": {
      const kids = named(n);
      if (kids.length !== 2 || !n.text.includes("+")) return null;
      const [a, b] = kids.map((k) => evalStrings(ctx, k, depth + 1));
      return a?.length === 1 && b?.length === 1 ? [a[0]! + b[0]!] : null;
    }
    case "method_invocation":
    case "call_expression": {
      const c = asCall(ctx, n);
      if (!c) return null;
      if (LIST_BUILDERS.has(c.name)) return concat(c.args.map((a) => evalStrings(ctx, a, depth + 1)));
      // listOf(...).toTypedArray(), Arrays.asList(...).toArray(new String[0]), List.of(..).toArray(String[]::new)
      if (/^(toTypedArray|toArray|toList|toSet)$/.test(c.name)) {
        const recv = ctx.g === "java" ? n.childForFieldName("object") : n.namedChild(0)?.namedChild(0);
        return evalStrings(ctx, recv, depth + 1);
      }
      return null;
    }
    default: return null;
  }
}

function concat(parts: (string[] | null)[]): string[] | null {
  if (parts.some((p) => p == null)) return null;
  return parts.flat() as string[];
}

function strLit(ctx: Ctx, n: Node): string[] | null {
  if (ctx.g === "kotlin") {
    if (n.namedChildren.some((c) => c && /interpolat/.test(c.type))) return null;
    const t = n.text;
    return [t.startsWith('"""') ? t.slice(3, -3) : t.slice(1, -1)];
  }
  const t = n.text;
  return [t.startsWith('"""') ? t.slice(3, -3).trim() : t.slice(1, -1)];
}

function evalOne(ctx: Ctx, n: Node | undefined): string | null {
  const v = evalStrings(ctx, n);
  return v && v.length === 1 ? v[0]! : null;
}

// ---------------------------------------------------------------------------------------------
// Rules

function add(ctx: Ctx, ruleId: string, from: Node, to: Node, extra: Partial<Hit> = {}): void {
  const start = line(from);
  const end = Math.max(endLine(to), start);
  const key = `${ruleId}:${start}`;
  if (ctx.seen.has(key)) return;
  ctx.seen.add(key);
  ctx.sink.add(ruleId, { startLine: start, endLine: end, snippet: sliceLines(ctx.src, start, end), ...extra });
}

const SUITES_METHODS = new Set(["setEnabledCipherSuites", "setCipherSuites", "cipherSuites"]);
const PROTOCOL_METHODS = new Set(["setProtocols", "setEnabledProtocols", "protocols", "tlsVersions", "setSupportedProtocols", "setTlsVersions"]);

function onCall(ctx: Ctx, c: Call): void {
  const allArgs = () => concat(c.args.map((a) => evalStrings(ctx, a)));
  const recv = c.receiver;

  // System.setProperty("jdk.tls.namedGroups", "...") and friends
  if (c.name === "setProperty" && recv === "System" && c.args.length === 2) {
    const key = evalOne(ctx, c.args[0]);
    const val = evalStrings(ctx, c.args[1]);
    if (!key || !val) return;
    if (key === "jdk.tls.namedGroups" && groupsLackPq(val)) add(ctx, R.namedGroups, c.at, c.node, { metadata: { form: "system-property", groups: items(val) } });
    else if (/^(jdk\.tls\.client\.protocols|https\.protocols)$/.test(key) && protocolsBlockTls13(val)) add(ctx, R.tls12Only, c.at, c.node, { metadata: { protocols: items(val) } });
    else if (key === "jdk.tls.server.protocols" && protocolsBlockTls13(val)) add(ctx, R.tls12Only, c.at, c.node, { usage: "tls-server", metadata: { protocols: items(val) } });
    return;
  }

  if (c.name === "setNamedGroups" && c.args.length) {
    const v = allArgs();
    if (v && groupsLackPq(v)) add(ctx, R.namedGroups, c.at, c.node, { metadata: { form: "setNamedGroups", groups: items(v) } });
    return;
  }

  if (PROTOCOL_METHODS.has(c.name) && c.args.length) {
    const v = allArgs();
    if (v && protocolsBlockTls13(v)) add(ctx, R.tls12Only, c.at, c.node, { metadata: { protocols: items(v) } });
    return;
  }

  if (SUITES_METHODS.has(c.name) && c.args.length) {
    const v = allArgs();
    if (v && ciphersBlockTls13(v)) add(ctx, R.noTls13Ciphers, c.at, c.node, { metadata: { ciphers: items(v) } });
    return;
  }

  // Netty: .option(OpenSslContextOption.GROUPS, new String[]{"X25519", "P-256"})
  if (c.name === "option" && c.args.length === 2 && /(^|\.)OpenSslContextOption\.GROUPS$/.test(squash(c.args[0]!.text))) {
    const v = evalStrings(ctx, c.args[1]);
    if (v && groupsLackPq(v)) add(ctx, R.nettyGroups, c.at, c.node, { metadata: { groups: items(v) } });
    return;
  }

  // Apache HttpClient: new SSLConnectionSocketFactory(ctx, new String[]{"TLSv1.2"}, ...), new DefaultClientTlsStrategy(ctx, protocols, ...)
  if (c.isNew && /^(SSLConnectionSocketFactory|DefaultClientTlsStrategy|ClientTlsStrategyBuilder)$/.test(c.name) && c.args.length >= 2) {
    const v = evalStrings(ctx, c.args[1]);
    if (v && protocolsBlockTls13(v)) add(ctx, R.tls12Only, c.node, c.node, { metadata: { protocols: items(v) } });
    return;
  }

  if (c.name === "getInstance" && recv && c.args.length >= 1) {
    const alg = evalOne(ctx, c.args[0]);
    if (!alg) return;
    switch (recv) {
      case "Cipher":
        if (/^RSA(\/|$)/i.test(alg)) add(ctx, R.rsaEncrypt, c.at, c.node, { metadata: { algorithm: alg } });
        else if (/^(EC)?IES|^DHIES|^ECIES/i.test(alg)) add(ctx, R.ecies, c.at, c.node, { metadata: { algorithm: alg } });
        return;
      case "KeyAgreement":
        if (/^(ECDH|ECCDH|ECMQV|X25519|X448|XDH)/i.test(alg)) add(ctx, R.ecdh, c.at, c.node, { metadata: { algorithm: alg } });
        else if (/^(DH|DiffieHellman)($|with)/i.test(alg)) add(ctx, R.dh, c.at, c.node, { metadata: { algorithm: alg } });
        return;
      case "KEM":
        if (/^DHKEM$/i.test(alg)) add(ctx, R.ecdh, c.at, c.node, { metadata: { algorithm: alg } });
        return;
      case "Signature":
        if (/ML-?DSA|SLH-?DSA|HSS|LMS|XMSS|SPHINCS|DILITHIUM|FALCON/i.test(alg)) return;
        if (/RSA/i.test(alg)) add(ctx, R.rsaSig, c.at, c.node, { metadata: { algorithm: alg } });
        else if (/ECDSA|EdDSA|Ed25519|Ed448|DSA|ECNR|SM2/i.test(alg)) add(ctx, R.ecSig, c.at, c.node, { metadata: { algorithm: alg } });
        return;
      case "SSLContext":
        // A "TLSv1.2" SSLContext enables only TLS <= 1.2 for clients (server contexts still enable 1.3).
        if (/^TLSv1(\.[012])?$/i.test(alg) && !ctx.serverHints) add(ctx, R.tls12Only, c.at, c.node, { metadata: { protocols: [alg], form: "SSLContext.getInstance" } });
        return;
    }
    return;
  }

  // auth0 java-jwt: Algorithm.RSA256(pub, priv), Algorithm.ECDSA256(...)
  if (ctx.hasAuth0 && recv === "Algorithm") {
    if (/^RSA(256|384|512)$/.test(c.name)) add(ctx, R.jwtRsa, c.at, c.node, { metadata: { algorithm: c.name } });
    else if (/^ECDSA(256|384|512)$/.test(c.name)) add(ctx, R.jwtEc, c.at, c.node, { metadata: { algorithm: c.name } });
    return;
  }

  if (c.isNew && (ctx.hasBC || squash(c.node.text).startsWith("neworg.bouncycastle."))) {
    const rule = BC_CLASSES[c.name];
    if (rule) add(ctx, rule, c.node, c.node, { metadata: { class: c.name } });
  }
}

/** Bouncy Castle lightweight API classes (only applied in files that reference org.bouncycastle). */
const BC_CLASSES: Record<string, string> = {
  RSAEngine: R.rsaEncrypt, RSABlindedEngine: R.rsaEncrypt, OAEPEncoding: R.rsaEncrypt, PKCS1Encoding: R.rsaEncrypt, RSAKeyEncapsulation: R.rsaEncrypt, RSAKEMGenerator: R.rsaEncrypt,
  IESEngine: R.ecies, ECIESKeyEncapsulation: R.ecies, ECIESKEMGenerator: R.ecies, ECIESKEMExtractor: R.ecies,
  ECDHBasicAgreement: R.ecdh, ECDHCBasicAgreement: R.ecdh, ECDHCUnifiedAgreement: R.ecdh, ECMQVBasicAgreement: R.ecdh, X25519Agreement: R.ecdh, X448Agreement: R.ecdh, XDHBasicAgreement: R.ecdh, XDHUnifiedAgreement: R.ecdh,
  DHBasicAgreement: R.dh, DHAgreement: R.dh, DHUnifiedAgreement: R.dh, MQVBasicAgreement: R.dh,
  RSADigestSigner: R.rsaSig, PSSSigner: R.rsaSig, ISO9796d2Signer: R.rsaSig, ISO9796d2PSSSigner: R.rsaSig,
  ECDSASigner: R.ecSig, Ed25519Signer: R.ecSig, Ed25519ctxSigner: R.ecSig, Ed448Signer: R.ecSig, DSASigner: R.ecSig, ECNRSigner: R.ecSig,
};

function onKotlinAssign(ctx: Ctx, n: Node): void {
  const target = n.namedChild(0);
  const value = n.namedChild(n.namedChildCount - 1);
  if (!target || !value || target.type !== "directly_assignable_expression") return;
  const ids: Node[] = [];
  walk(target, (k) => { if (k.type === "simple_identifier") ids.push(k); });
  const prop = ids[ids.length - 1];
  if (!prop) return;
  const at = prop;
  switch (prop.text) {
    case "namedGroups": {
      const v = evalStrings(ctx, value);
      if (v && groupsLackPq(v)) add(ctx, R.namedGroups, at, n, { metadata: { form: "setNamedGroups", groups: items(v) } });
      return;
    }
    case "protocols":
    case "enabledProtocols": {
      const v = evalStrings(ctx, value);
      if (v && protocolsBlockTls13(v)) add(ctx, R.tls12Only, at, n, { metadata: { protocols: items(v) } });
      return;
    }
    case "cipherSuites":
    case "enabledCipherSuites": {
      const v = evalStrings(ctx, value);
      if (v && ciphersBlockTls13(v)) add(ctx, R.noTls13Ciphers, at, n, { metadata: { ciphers: items(v) } });
      return;
    }
  }
}

/** JWT algorithm constants: jjwt, Nimbus JOSE, Spring Security JOSE. */
function onSymbol(ctx: Ctx, n: Node): void {
  if (!ctx.hasJwtLib) return;
  const t = squash(n.text);
  const m = t.match(/(?:^|\.)(SignatureAlgorithm|JWSAlgorithm|JWEAlgorithm|SIG|KEY)\.([A-Za-z0-9_]+)$/);
  if (!m) return;
  const [, cls, alg] = m as unknown as [string, string, string];
  if (cls === "SignatureAlgorithm" || cls === "JWSAlgorithm" || cls === "SIG") {
    if (/^(RS|PS)(256|384|512)$/.test(alg)) add(ctx, R.jwtRsa, n, n, { metadata: { algorithm: alg } });
    else if (/^(ES(256|384|512|256K)|EdDSA|Ed25519|Ed448)$/.test(alg)) add(ctx, R.jwtEc, n, n, { metadata: { algorithm: alg } });
  } else {
    if (/^(RSA_OAEP\w*|RSA1_5)$/.test(alg)) add(ctx, R.jweRsa, n, n, { metadata: { algorithm: alg } });
    else if (/^ECDH_ES\w*$/.test(alg)) add(ctx, R.jweEcdh, n, n, { metadata: { algorithm: alg } });
  }
}
