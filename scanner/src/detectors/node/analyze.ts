import type { Usage } from "../../../../core/src/index.ts";
import { endLine, line, walk, type Node } from "../../engine/parsers.ts";
import type { Hit } from "../../engine/rule.ts";

/**
 * AST analysis for one JS/TS file. Everything is per-file and flow-insensitive: imports and `const`
 * aliases are resolved to dotted "qualified paths" rooted at a module name, e.g.
 *   import { publicEncrypt as pe } from "node:crypto"   ->  pe            = "crypto.publicEncrypt"
 *   const { subtle } = require("crypto").webcrypto      ->  subtle        = "$webcrypto.subtle"
 *   globalThis.crypto.subtle                            ->                  "$webcrypto.subtle"
 * Unresolved identifiers resolve to nothing, so a user-defined `publicEncrypt()` or
 * `rsa.publicEncrypt()` on an unrelated object is never mistaken for node:crypto.
 */

export interface Emit { (ruleId: string, hit: Hit): void }

const MLKEM = /ml[-_]?kem|x25519mlkem|mlkem768/i;
const TLS_CAP = new Set(["tlsv1.2", "tlsv1.1", "tlsv1"]);
const SECURE_PROTOCOL_CAP = /^TLSv1(_[12])?_(client_|server_)?method$/;
const ASYM_JWS = /^(RS|ES|PS)(256|384|512)$|^ES256K$|^EdDSA$|^Ed25519$|^Ed448$/;

const TLS_SERVER_CALLS = new Set([
  "tls.createServer", "tls.Server", "https.createServer", "https.Server", "http2.createSecureServer",
]);
const TLS_CLIENT_CALLS = new Set([
  "tls.connect", "https.request", "https.get", "https.Agent", "http2.connect", "tls.TLSSocket",
]);
const TLS_CONTEXT_CALLS = new Set(["tls.createSecureContext"]);

export function analyze(root: Node, emit: Emit): void {
  const bindings = new Map<string, string>();      // local name -> qualified path
  const consts = new Map<string, Node | null>();   // local name -> initializer (null = ambiguous)
  const calls: Node[] = [];
  const pairs: Node[] = [];
  const assigns: Node[] = [];
  let hasMlKem = false;

  // Pass 1: collect in document order (walk is pre-order, children left-to-right).
  walk(root, (n) => {
    switch (n.type) {
      case "comment": return false;
      case "import_statement": collectImport(n, bindings); return false;
      case "variable_declarator": collectDeclarator(n, bindings, consts); break;
      case "call_expression": case "new_expression": calls.push(n); break;
      case "pair": pairs.push(n); break;
      case "shorthand_property_identifier": if (n.text === "ecdhCurve") pairs.push(n); break;
      case "assignment_expression": assigns.push(n); break;
      case "identifier": case "property_identifier": case "string_fragment": case "shorthand_property_identifier_pattern":
        if (!hasMlKem && MLKEM.test(n.text)) hasMlKem = true;
        break;
    }
  });

  const ctx = new Ctx(bindings, consts);
  ctx.init(calls);
  const tlsUsage = new Map<number, Usage>(); // object node id -> usage

  // Pass 2: calls.
  for (const c of calls) {
    const callee = c.childForFieldName(c.type === "new_expression" ? "constructor" : "function");
    if (!callee) continue;
    const args = c.childForFieldName("arguments")?.namedChildren.filter((a): a is Node => !!a && a.type !== "comment") ?? [];
    const q = ctx.qual(callee);
    if (q === "crypto.encapsulate" || q === "crypto.decapsulate") hasMlKem = true;

    if (q && (TLS_SERVER_CALLS.has(q) || TLS_CLIENT_CALLS.has(q) || TLS_CONTEXT_CALLS.has(q))) {
      const usage: Usage = TLS_CLIENT_CALLS.has(q) ? "tls-client" : "tls-server";
      for (const a of args) { const o = ctx.obj(a); if (o) tlsUsage.set(o.id, usage); }
    }
  }

  for (const c of calls) {
    const callee = c.childForFieldName(c.type === "new_expression" ? "constructor" : "function");
    if (!callee) continue;
    const args = c.childForFieldName("arguments")?.namedChildren.filter((a): a is Node => !!a && a.type !== "comment") ?? [];
    const q = ctx.qual(callee);
    const method = callee.type === "member_expression" ? callee.childForFieldName("property")?.text : undefined;
    const hit = (extra?: Partial<Hit>): Hit => ({ startLine: line(c), endLine: endLine(c), snippet: c.text, ...extra });

    switch (q) {
      case "crypto.publicEncrypt": case "crypto.privateDecrypt":
        emit("node.crypto.rsa-encrypt", hit({ metadata: { api: q } }));
        continue;
      case "crypto.createECDH": case "crypto.diffieHellman":
        if (!hasMlKem) emit("node.crypto.ecdh", hit({ metadata: { api: q } }));
        continue;
      case "crypto.createDiffieHellman": case "crypto.getDiffieHellman": case "crypto.createDiffieHellmanGroup": case "crypto.DiffieHellman":
        if (!hasMlKem) emit("node.crypto.dh", hit({ metadata: { api: q } }));
        continue;
      case "crypto.createSign":
        emit("node.crypto.classical-signature", hit({ metadata: { api: q, algorithm: ctx.str(args[0]) } }));
        continue;
      case "crypto.sign": {
        const a0 = args[0];
        const alg = ctx.str(a0);
        const nullAlg = !a0 || a0.type === "null" || a0.type === "undefined" || a0.text === "undefined";
        // A digest name means RSA/ECDSA/DSA. With a null digest the key may be Ed25519 *or* ML-DSA,
        // so only flag when the file itself generates an Ed25519/Ed448 key and no ML-DSA one.
        if (alg != null) emit("node.crypto.classical-signature", hit({ metadata: { api: q, algorithm: alg } }));
        else if (nullAlg && ctx.edKeyGen && !ctx.mlDsa) emit("node.crypto.classical-signature", hit({ metadata: { api: q, algorithm: "ed25519" } }));
        continue;
      }
      case "jsonwebtoken.sign": {
        const alg = ctx.str(ctx.prop(ctx.obj(args[2]), "algorithm"));
        if (alg && ASYM_JWS.test(alg)) emit("node.jwt.classical-signature", hit({ metadata: { library: "jsonwebtoken", alg } }));
        continue;
      }
      case "node-forge.pki.rsa.encrypt": case "node-forge.pki.rsa.decrypt":
        emit("node.forge.rsa-encrypt", hit({ metadata: { api: q } }));
        continue;
    }

    if (!method) continue;
    const receiver = callee.childForFieldName("object");

    // WebCrypto: subtle.deriveBits/deriveKey({ name: "ECDH" | "X25519" }, ...)
    if (method === "deriveBits" || method === "deriveKey") {
      const name = ctx.algName(args[0]);
      if (name && /^(ECDH|X25519|X448)$/i.test(name) && !hasMlKem) emit("node.webcrypto.ecdh", hit({ metadata: { algorithm: name } }));
      continue;
    }
    // WebCrypto: subtle.encrypt/decrypt({ name: "RSA-OAEP" }, ...), wrapKey/unwrapKey(..., "RSA-OAEP")
    if (method === "encrypt" || method === "decrypt" || method === "wrapKey" || method === "unwrapKey") {
      const algArg = method === "wrapKey" || method === "unwrapKey" ? args[3] : args[0];
      const name = ctx.algName(algArg);
      if (name && name.toUpperCase() === "RSA-OAEP") { emit("node.webcrypto.rsa-oaep", hit({ metadata: { algorithm: name, api: method } })); continue; }
    }
    // node-forge: publicKey.encrypt(data, "RSA-OAEP"), privateKey.decrypt(...)
    if ((method === "encrypt" || method === "decrypt") && ctx.forge && receiver) {
      const rq = ctx.qual(receiver);
      if (rq?.startsWith("$webcrypto")) continue;
      const scheme = ctx.str(args[1]);
      const forgeScheme = scheme != null && /^(RSA-OAEP|RSAES-PKCS1-V1_5|RAW|NONE)$/i.test(scheme);
      const keyLike = /(public|private)_?key$/i.test(lastName(receiver)) || ctx.isForgeKey(receiver);
      if (forgeScheme || keyLike) emit("node.forge.rsa-encrypt", hit({ metadata: { api: `${method}`, scheme } }));
      continue;
    }
    // jose: new SignJWT(..).setProtectedHeader({ alg: "RS256" }) / new CompactSign(..).setProtectedHeader(..)
    if (method === "setProtectedHeader" && ctx.jose) {
      const alg = ctx.str(ctx.prop(ctx.obj(args[0]), "alg"));
      if (alg && ASYM_JWS.test(alg)) emit("node.jwt.classical-signature", hit({ metadata: { library: "jose", alg } }));
      continue;
    }
  }

  // Pass 3: option objects (ecdhCurve, maxVersion, secureProtocol).
  for (const p of pairs) {
    const isShort = p.type === "shorthand_property_identifier";
    const key = isShort ? p.text : keyName(p.childForFieldName("key"));
    const value = isShort ? p : p.childForFieldName("value");
    if (!key || !value) continue;
    const obj = p.parent;
    const usage = obj ? tlsUsage.get(obj.id) : undefined;
    const hit = (meta: Record<string, unknown>, message?: string): Hit => ({
      startLine: line(p), endLine: endLine(p), snippet: p.text, ...(usage ? { usage } : {}), metadata: meta, ...(message ? { message } : {}),
    });
    if (key === "ecdhCurve") {
      const curves = ctx.curveValue(value);
      if (curves) emit("node.tls.ecdh-curve", hit({ curves, kind: "options" }));
    } else if (key === "maxVersion") {
      const v = ctx.str(value);
      if (v && TLS_CAP.has(v.toLowerCase())) emit("node.tls.max-version-blocks-hybrid", hit({ maxVersion: v }));
    } else if (key === "secureProtocol") {
      const v = ctx.str(value);
      if (v && SECURE_PROTOCOL_CAP.test(v)) emit("node.tls.max-version-blocks-hybrid", hit({ secureProtocol: v },
        `secureProtocol '${v}' caps the connection below TLS 1.3, so the hybrid X25519MLKEM768 key exchange can never be negotiated.`));
    }
  }

  // Pass 4: assignments (tls.DEFAULT_ECDH_CURVE = ..., opts.ecdhCurve = ..., tls.DEFAULT_MAX_VERSION = ...).
  for (const a of assigns) {
    const left = a.childForFieldName("left");
    const right = a.childForFieldName("right");
    if (!left || !right || left.type !== "member_expression") continue;
    const prop = left.childForFieldName("property")?.text;
    const hit = (meta: Record<string, unknown>, message?: string): Hit => ({
      startLine: line(a), endLine: endLine(a), snippet: a.text, metadata: meta, ...(message ? { message } : {}),
    });
    if (prop === "DEFAULT_ECDH_CURVE" || prop === "ecdhCurve") {
      if (prop === "DEFAULT_ECDH_CURVE" && ctx.qual(left) !== "tls.DEFAULT_ECDH_CURVE") continue;
      const curves = ctx.curveValue(right);
      if (curves) emit("node.tls.ecdh-curve", hit({ curves, kind: prop === "DEFAULT_ECDH_CURVE" ? "default-ecdh-curve" : "assignment" },
        prop === "DEFAULT_ECDH_CURVE" ? "tls.DEFAULT_ECDH_CURVE pins classical groups process-wide; put X25519MLKEM768 first so hybrid PQ can be negotiated." : undefined));
    } else if (prop === "DEFAULT_MAX_VERSION" || prop === "maxVersion") {
      if (prop === "DEFAULT_MAX_VERSION" && ctx.qual(left) !== "tls.DEFAULT_MAX_VERSION") continue;
      const v = ctx.str(right);
      if (v && TLS_CAP.has(v.toLowerCase())) emit("node.tls.max-version-blocks-hybrid", hit({ maxVersion: v }));
    }
  }
}

class Ctx {
  forge = false;
  jose = false;
  edKeyGen = false;
  mlDsa = false;
  constructor(private bindings: Map<string, string>, private consts: Map<string, Node | null>) {}

  /** File-level facts, computed once after bindings are collected. */
  init(calls: Node[]): void {
    const roots = new Set([...this.bindings.values()].map((v) => v.split(".")[0]));
    this.forge = roots.has("node-forge");
    this.jose = roots.has("jose");
    for (const c of calls) {
      if (c.type !== "call_expression") continue;
      const q = this.qual(c.childForFieldName("function"));
      if (q !== "crypto.generateKeyPairSync" && q !== "crypto.generateKeyPair") continue;
      const t = this.str(c.childForFieldName("arguments")?.namedChildren[0] ?? undefined)?.toLowerCase();
      if (t === "ed25519" || t === "ed448") this.edKeyGen = true;
      if (t?.startsWith("ml-dsa")) this.mlDsa = true;
    }
  }

  /** Qualified path of an expression, or undefined. */
  qual(n: Node | null | undefined, depth = 0): string | undefined {
    if (!n || depth > 8) return undefined;
    switch (n.type) {
      case "identifier": {
        const b = this.bindings.get(n.text);
        if (b) return b;
        if (this.consts.has(n.text)) return undefined; // a local, not a global
        if (n.text === "crypto") return "$webcrypto";
        if (n.text === "globalThis" || n.text === "window" || n.text === "self") return "$global";
        return undefined;
      }
      case "member_expression": {
        const o = this.qual(n.childForFieldName("object"), depth + 1);
        const p = n.childForFieldName("property")?.text;
        return o && p ? canon(`${o}.${p}`) : undefined;
      }
      case "subscript_expression": {
        const o = this.qual(n.childForFieldName("object"), depth + 1);
        const p = this.str(n.childForFieldName("index"));
        return o && p ? canon(`${o}.${p}`) : undefined;
      }
      case "call_expression": {
        const mod = requireTarget(n);
        return mod ? canon(normModule(mod)) : undefined;
      }
      case "await_expression": case "parenthesized_expression": case "non_null_expression": case "as_expression":
      case "satisfies_expression": case "type_assertion":
        return this.qual(n.namedChildren.find((k) => k && !k.type.includes("type")) ?? null, depth + 1);
    }
    return undefined;
  }

  /** Static string value: literals, untagged templates without substitutions, consts, `+` concat. */
  str(n: Node | null | undefined, depth = 0): string | undefined {
    if (!n || depth > 6) return undefined;
    switch (n.type) {
      case "string": return n.namedChildren.filter((k) => k?.type === "string_fragment" || k?.type === "escape_sequence").map((k) => k!.text).join("");
      case "template_string":
        if (n.namedChildren.some((k) => k?.type === "template_substitution")) return undefined;
        return n.namedChildren.filter((k) => k?.type === "string_fragment").map((k) => k!.text).join("");
      case "identifier": case "shorthand_property_identifier": {
        const v = this.consts.get(n.text);
        return v ? this.str(v, depth + 1) : undefined;
      }
      case "binary_expression": {
        if (n.childForFieldName("operator")?.text !== "+") return undefined;
        const l = this.str(n.childForFieldName("left"), depth + 1);
        const r = this.str(n.childForFieldName("right"), depth + 1);
        return l != null && r != null ? l + r : undefined;
      }
      case "parenthesized_expression": case "as_expression": case "satisfies_expression":
        return this.str(n.namedChildren[0], depth + 1);
    }
    return undefined;
  }

  /** Object literal behind an expression (direct or via a const). */
  obj(n: Node | null | undefined, depth = 0): Node | undefined {
    if (!n || depth > 6) return undefined;
    if (n.type === "object") return n;
    if (n.type === "identifier") { const v = this.consts.get(n.text); return v ? this.obj(v, depth + 1) : undefined; }
    if (n.type === "parenthesized_expression" || n.type === "as_expression" || n.type === "satisfies_expression") return this.obj(n.namedChildren[0], depth + 1);
    return undefined;
  }

  prop(o: Node | undefined, key: string): Node | undefined {
    if (!o) return undefined;
    for (const k of o.namedChildren) {
      if (!k) continue;
      if (k.type === "pair" && keyName(k.childForFieldName("key")) === key) return k.childForFieldName("value") ?? undefined;
      if (k.type === "shorthand_property_identifier" && k.text === key) return k;
    }
    return undefined;
  }

  /** WebCrypto algorithm identifier: "RSA-OAEP" or { name: "RSA-OAEP", ... }. */
  algName(n: Node | null | undefined): string | undefined {
    if (!n) return undefined;
    const s = this.str(n);
    if (s != null) return s;
    return this.str(this.prop(this.obj(n), "name"));
  }

  /**
   * The classical curve list an ecdhCurve value pins, or undefined when it is fine or unknowable:
   * already includes an ML-KEM hybrid, is "auto" (OpenSSL defaults, hybrid-first on OpenSSL 3.5),
   * or comes only from the environment. For `env.X || "P-256"` the literal fallbacks are judged.
   */
  curveValue(n: Node): string | undefined {
    const s = this.str(n);
    const candidates = s != null ? [s] : this.literalsIn(n);
    if (!candidates.length) return undefined;
    if (candidates.some((c) => MLKEM.test(c))) return undefined;
    const pinned = candidates.filter((c) => c.trim() && c.trim().toLowerCase() !== "auto");
    return pinned.length ? pinned.join(" | ") : undefined;
  }

  private literalsIn(n: Node): string[] {
    if (!["binary_expression", "ternary_expression", "parenthesized_expression"].includes(n.type)) return [];
    const out: string[] = [];
    walk(n, (k) => {
      if (k.type === "string" || k.type === "template_string") { const v = this.str(k); if (v != null) out.push(v); return false; }
      if (k.type === "identifier") { const v = this.str(k); if (v != null) out.push(v); }
    });
    return out;
  }

  /** `const key = forge.pki.publicKeyFromPem(pem)` / `forge.pki.rsa.generateKeyPair(...).publicKey`. */
  isForgeKey(n: Node): boolean {
    if (n.type === "member_expression") return this.isForgeKey(n.childForFieldName("object")!) ;
    if (n.type !== "identifier") return false;
    const v = this.consts.get(n.text);
    if (!v) return false;
    const call = v.type === "await_expression" ? v.namedChildren[0] : v;
    if (call?.type !== "call_expression") return false;
    return this.qual(call.childForFieldName("function"))?.startsWith("node-forge.pki") ?? false;
  }
}

function collectImport(n: Node, bindings: Map<string, string>): void {
  const src = n.childForFieldName("source");
  if (!src) return;
  const mod = normModule(src.namedChildren.filter((k) => k?.type === "string_fragment").map((k) => k!.text).join(""));
  const clause = n.namedChildren.find((k) => k?.type === "import_clause");
  if (!clause) return;
  for (const k of clause.namedChildren) {
    if (!k) continue;
    if (k.type === "identifier") bindings.set(k.text, canon(mod)); // default import
    else if (k.type === "namespace_import") { const id = k.namedChildren.find((x) => x?.type === "identifier"); if (id) bindings.set(id.text, canon(mod)); }
    else if (k.type === "named_imports") {
      for (const s of k.namedChildren) {
        if (s?.type !== "import_specifier") continue;
        const name = s.childForFieldName("name")?.text;
        const alias = s.childForFieldName("alias")?.text ?? name;
        if (!name || !alias) continue;
        bindings.set(alias, canon(name === "default" ? mod : `${mod}.${name}`));
      }
    }
  }
}

function collectDeclarator(n: Node, bindings: Map<string, string>, consts: Map<string, Node | null>): void {
  const name = n.childForFieldName("name");
  const value = n.childForFieldName("value");
  if (!name) return;
  if (name.type === "identifier") {
    if (consts.has(name.text)) consts.set(name.text, null); else consts.set(name.text, value ?? null);
  }
  if (!value) return;
  const q = new Ctx(bindings, consts).qual(value);
  if (!q) return;
  if (name.type === "identifier") bindings.set(name.text, q);
  else if (name.type === "object_pattern") {
    for (const p of name.namedChildren) {
      if (!p) continue;
      if (p.type === "shorthand_property_identifier_pattern") bindings.set(p.text, canon(`${q}.${p.text}`));
      else if (p.type === "pair_pattern") {
        const key = keyName(p.childForFieldName("key"));
        const val = p.childForFieldName("value");
        const id = val?.type === "identifier" ? val : val?.type === "assignment_pattern" ? val.childForFieldName("left") : undefined;
        if (key && id?.type === "identifier") bindings.set(id.text, canon(`${q}.${key}`));
      }
    }
  }
}

/** `require("x")`, `import("x")` -> "x". */
function requireTarget(n: Node): string | undefined {
  const f = n.childForFieldName("function");
  if (!f || (f.text !== "require" && f.type !== "import")) return undefined;
  const a = n.childForFieldName("arguments")?.namedChildren[0];
  if (a?.type !== "string") return undefined;
  return a.namedChildren.filter((k) => k?.type === "string_fragment").map((k) => k!.text).join("");
}

function normModule(m: string): string {
  const s = m.replace(/^node:/, "");
  if (s === "crypto/webcrypto") return "$webcrypto";
  return s;
}

/** Fold aliases of the same object into one spelling. */
function canon(q: string): string {
  if (q === "$global.crypto" || q.startsWith("$global.crypto.")) q = "$webcrypto" + q.slice("$global.crypto".length);
  if (q === "crypto.webcrypto" || q.startsWith("crypto.webcrypto.")) q = "$webcrypto" + q.slice("crypto.webcrypto".length);
  if (q === "crypto.subtle" || q.startsWith("crypto.subtle.")) q = "$webcrypto" + q.slice("crypto".length);
  // `import crypto from "crypto"; crypto.default.x` and `require("crypto").default`
  if (q.startsWith("crypto.default")) q = "crypto" + q.slice("crypto.default".length);
  return q;
}

function keyName(k: Node | null | undefined): string | undefined {
  if (!k) return undefined;
  if (k.type === "property_identifier" || k.type === "identifier") return k.text;
  if (k.type === "string") return k.namedChildren.filter((x) => x?.type === "string_fragment").map((x) => x!.text).join("");
  return undefined;
}

function lastName(n: Node): string {
  if (n.type === "member_expression") return n.childForFieldName("property")?.text ?? "";
  return n.type === "identifier" ? n.text : "";
}
