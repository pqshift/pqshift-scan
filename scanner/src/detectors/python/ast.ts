import type { Node } from "../../engine/parsers.ts";
import { endLine, line, walk } from "../../engine/parsers.ts";
import type { Hit } from "../../engine/rule.ts";

/**
 * AST checks for Python source. Everything keys on fully-qualified names resolved through the file's
 * imports (`from cryptography.hazmat.primitives.asymmetric import padding as p` -> p.OAEP is
 * cryptography.hazmat.primitives.asymmetric.padding.OAEP), so comments, docstrings and look-alike
 * names never match. Method calls on unknown receivers (ctx.set_ecdh_curve, key.encrypt) are gated on the
 * file importing the relevant library.
 */

export interface PyHit extends Hit { ruleId: string }

const ASYM = "cryptography.hazmat.primitives.asymmetric";
const PADDING_ENC = new Set([`${ASYM}.padding.OAEP`, `${ASYM}.padding.PKCS1v15`]);
const PADDING_SIG = new Set([`${ASYM}.padding.PSS`, `${ASYM}.padding.PKCS1v15`]);
const ECDSA = `${ASYM}.ec.ECDSA`;
const ECDH = `${ASYM}.ec.ECDH`;
const KEX_KEYS = new Set([
  `${ASYM}.x25519.X25519PrivateKey.generate`, `${ASYM}.x25519.X25519PrivateKey.from_private_bytes`,
  `${ASYM}.x448.X448PrivateKey.generate`, `${ASYM}.x448.X448PrivateKey.from_private_bytes`,
]);
const ED_KEYS = new Set([
  `${ASYM}.ed25519.Ed25519PrivateKey.generate`, `${ASYM}.ed25519.Ed25519PrivateKey.from_private_bytes`,
  `${ASYM}.ed448.Ed448PrivateKey.generate`, `${ASYM}.ed448.Ed448PrivateKey.from_private_bytes`,
]);
const DH_CALLS = new Set([`${ASYM}.dh.generate_parameters`, `${ASYM}.dh.DHParameterNumbers`]);

const OLD_TLS_PROTOCOLS = new Set(["ssl.PROTOCOL_TLSv1", "ssl.PROTOCOL_TLSv1_1", "ssl.PROTOCOL_TLSv1_2", "ssl.PROTOCOL_SSLv3",
  "OpenSSL.SSL.TLSv1_METHOD", "OpenSSL.SSL.TLSv1_1_METHOD", "OpenSSL.SSL.TLSv1_2_METHOD", "OpenSSL.SSL.SSLv3_METHOD"]);
const OLD_TLS_VERSIONS = new Set(["ssl.TLSVersion.TLSv1_2", "ssl.TLSVersion.TLSv1_1", "ssl.TLSVersion.TLSv1", "ssl.TLSVersion.SSLv3",
  "OpenSSL.SSL.TLS1_2_VERSION", "OpenSSL.SSL.TLS1_1_VERSION", "OpenSSL.SSL.TLS1_VERSION"]);
const NO_TLS13 = new Set(["ssl.OP_NO_TLSv1_3", "OpenSSL.SSL.OP_NO_TLSv1_3"]);
const MAX_VERSION_KEYS = new Set(["maximum_version", "ssl_maximum_version", "max_version"]);

const PYCRYPTO_ENC = new Set(["Crypto.Cipher.PKCS1_OAEP.new", "Crypto.Cipher.PKCS1_v1_5.new"]);
const PYCRYPTO_RSA_SIG = new Set(["Crypto.Signature.pkcs1_15.new", "Crypto.Signature.pss.new", "Crypto.Signature.PKCS1_v1_5.new", "Crypto.Signature.PKCS1_PSS.new"]);
const PYCRYPTO_EC_SIG = new Set(["Crypto.Signature.DSS.new", "Crypto.Signature.eddsa.new"]);
const PYCRYPTO_KA = "Crypto.Protocol.DH.key_agreement";

const JWT_ENCODE = new Set(["jwt.encode", "jwt.api_jwt.encode", "jwt.api_jws.encode", "jose.jwt.encode", "jose.jws.sign", "authlib.jose.jwt.encode"]);
const JWT_RSA = /^(RS|PS)(256|384|512)$/;
const JWT_EC = /^(ES(256K?|384|512)|EdDSA|Ed25519|Ed448)$/;

const PQ_KEX = "mlkem768x25519-sha256";

export function analyzePython(root: Node, content: string): PyHit[] {
  const a = new Analysis(root, content);
  a.run();
  return a.hits;
}

class Analysis {
  readonly hits: PyHit[] = [];
  /** local name -> dotted module path ("p" -> "cryptography.hazmat.primitives.asymmetric.padding"). */
  private imports = new Map<string, string>();
  /** Last simple `name = expr` assignment per name (scope-insensitive; good enough for same-file constants). */
  private assigns = new Map<string, Node>();
  private calls: Node[] = [];
  private attrs: Node[] = [];
  private assignments: Node[] = [];
  private kwargs: Node[] = [];
  private hybridHint = false;
  private serverHint: boolean;
  private clientHint: boolean;

  constructor(private root: Node, private content: string) {
    this.serverHint = /PROTOCOL_TLS_SERVER|Purpose\.CLIENT_AUTH|server_side\s*=\s*True|\.load_cert_chain\(|use_privatekey|wrap_server|start_server|serve_forever/.test(content);
    this.clientHint = /PROTOCOL_TLS_CLIENT|create_default_context\(\s*\)|Purpose\.SERVER_AUTH|create_urllib3_context|HTTPAdapter|PoolManager|server_hostname/.test(content);
  }

  run(): void {
    walk(this.root, (n) => {
      switch (n.type) {
        case "comment": case "string": return false;
        case "import_statement": this.addImport(n); return false;
        case "import_from_statement": this.addFromImport(n); return false;
        case "call": this.calls.push(n); break;
        case "attribute": this.attrs.push(n); break;
        case "assignment": case "augmented_assignment": {
          this.assignments.push(n);
          const left = n.childForFieldName("left");
          const right = n.childForFieldName("right");
          if (n.type === "assignment" && left?.type === "identifier" && right) this.assigns.set(left.text, right);
          break;
        }
        case "keyword_argument": this.kwargs.push(n); break;
        case "identifier":
          if (/mlkem|ml_kem|kyber|^oqs$|pqcrypto/i.test(n.text)) this.hybridHint = true;
          // Bare names imported with `from ssl import OP_NO_TLSv1_3` are checked like attributes.
          if (n.parent?.type !== "attribute" && !(n.parent?.type === "keyword_argument" && n.parent.childForFieldName("name")?.id === n.id)) this.attrs.push(n);
          break;
      }
      return true;
    });
    // Imports of PQ libraries also count as "this file already does hybrid".
    for (const mod of this.imports.values()) if (/mlkem|kyber|^oqs\b|pqcrypto|liboqs/i.test(mod)) this.hybridHint = true;

    this.checkCalls();
    this.checkAttributes();
    this.checkAssignments();
    this.checkKwargs();
  }

  // ── imports & names ──────────────────────────────────────────────────────────────────────────────────
  private addImport(n: Node): void {
    for (const c of n.childrenForFieldName("name")) {
      if (!c) continue;
      if (c.type === "aliased_import") {
        const name = c.childForFieldName("name")?.text; const alias = c.childForFieldName("alias")?.text;
        if (name && alias) this.imports.set(alias, canon(name));
      } else if (c.type === "dotted_name") {
        const first = c.text.split(".")[0]!;
        this.imports.set(first, canon(first));
      }
    }
  }

  private addFromImport(n: Node): void {
    const mod = n.childForFieldName("module_name");
    if (!mod || mod.type === "relative_import") return;
    const base = canon(mod.text);
    for (const c of n.childrenForFieldName("name")) {
      if (!c) continue;
      if (c.type === "aliased_import") {
        const name = c.childForFieldName("name")?.text; const alias = c.childForFieldName("alias")?.text;
        if (name && alias) this.imports.set(alias, `${base}.${name}`);
      } else if (c.type === "dotted_name") {
        this.imports.set(c.text, `${base}.${c.text}`);
      }
    }
  }

  private imported(prefix: RegExp): boolean {
    for (const v of this.imports.values()) if (prefix.test(v)) return true;
    return false;
  }

  /** Fully-qualified dotted name of an identifier/attribute chain, or null if the root isn't imported. */
  private qname(n: Node | null, depth = 0): string | null {
    if (!n || depth > 8) return null;
    if (n.type === "identifier") {
      const imp = this.imports.get(n.text);
      if (imp) return imp;
      // A local alias of an imported thing: `pad = padding` / `Cls = X25519PrivateKey`.
      const v = this.assigns.get(n.text);
      if (v && (v.type === "identifier" || v.type === "attribute") && v.text !== n.text) return this.qname(v, depth + 1);
      return null;
    }
    if (n.type === "attribute") {
      const obj = this.qname(n.childForFieldName("object"), depth + 1);
      const attr = n.childForFieldName("attribute")?.text;
      return obj && attr ? `${obj}.${attr}` : null;
    }
    return null;
  }

  /** qname of a call's callee, or of a variable bound to such a call (`pad = padding.OAEP(...)`). */
  private calleeOf(n: Node | null, depth = 0): string | null {
    if (!n || depth > 4) return null;
    if (n.type === "call") return this.qname(n.childForFieldName("function"));
    if (n.type === "identifier") { const v = this.assigns.get(n.text); return v ? this.calleeOf(v, depth + 1) : null; }
    return null;
  }

  /** Resolve a string literal (or a same-file constant holding one). null when dynamic. */
  private str(n: Node | null, depth = 0): string | null {
    if (!n || depth > 4) return null;
    if (n.type === "string") {
      let s = "";
      for (const c of n.namedChildren) {
        if (!c) continue;
        if (c.type === "interpolation") return null;
        if (c.type === "string_content" || c.type === "escape_sequence") s += c.text;
      }
      return s;
    }
    if (n.type === "concatenated_string") {
      let s = "";
      for (const c of n.namedChildren) { const p = this.str(c, depth + 1); if (p == null) return null; s += p; }
      return s;
    }
    if (n.type === "parenthesized_expression") return this.str(n.namedChildren[0] ?? null, depth + 1);
    if (n.type === "identifier") { const v = this.assigns.get(n.text); return v ? this.str(v, depth + 1) : null; }
    return null;
  }

  /** Elements of a list/tuple/set literal as strings (null if not a literal or any element is dynamic). */
  private strList(n: Node | null, depth = 0): string[] | null {
    if (!n || depth > 4) return null;
    if (n.type === "identifier") { const v = this.assigns.get(n.text); return v ? this.strList(v, depth + 1) : null; }
    if (n.type === "parenthesized_expression") return this.strList(n.namedChildren[0] ?? null, depth + 1);
    if (n.type !== "list" && n.type !== "tuple" && n.type !== "set") return null;
    const out: string[] = [];
    for (const c of n.namedChildren) { if (!c) continue; if (c.type === "comment") continue; const s = this.str(c); if (s == null) return null; out.push(s); }
    return out;
  }

  private args(call: Node): { pos: Node[]; kw: Map<string, Node> } {
    const pos: Node[] = []; const kw = new Map<string, Node>();
    const al = call.childForFieldName("arguments");
    for (const c of al?.namedChildren ?? []) {
      if (!c || c.type === "comment") continue;
      if (c.type === "keyword_argument") {
        const k = c.childForFieldName("name")?.text; const v = c.childForFieldName("value");
        if (k && v) kw.set(k, v);
      } else pos.push(c);
    }
    return { pos, kw };
  }

  private hit(ruleId: string, n: Node, extra: Partial<PyHit> = {}): void {
    const stmt = statementOf(n);
    const start = line(n);
    const end = Math.max(endLine(n), start);
    this.hits.push({ ruleId, startLine: start, endLine: end, snippet: lines(this.content, line(stmt), Math.min(endLine(stmt), line(stmt) + 19)), ...extra });
  }

  private tlsUsage(defaultUsage: "tls-server" | "tls-client"): "tls-server" | "tls-client" {
    if (this.serverHint && !this.clientHint) return "tls-server";
    if (this.clientHint && !this.serverHint) return "tls-client";
    return defaultUsage;
  }

  private get sslish(): boolean {
    return this.imported(/^(ssl|urllib3|requests|httpx|aiohttp|asyncio|socket|http\.client|OpenSSL|twisted|tornado|websockets|grpc)\b/);
  }

  // ── calls ────────────────────────────────────────────────────────────────────────────────────────────
  private checkCalls(): void {
    const hasCryptography = this.imported(/^cryptography\.hazmat/);
    for (const call of this.calls) {
      const fn = call.childForFieldName("function");
      if (!fn) continue;
      const q = this.qname(fn);
      const method = fn.type === "attribute" ? fn.childForFieldName("attribute")?.text : undefined;
      const { pos, kw } = this.args(call);

      // stdlib ssl: set_ecdh_curve pins exactly one classical group (OpenSSL 3: SSL_CTX_set1_groups with one nid).
      if (method === "set_ecdh_curve" && pos.length + kw.size >= 1 && (this.sslish || q?.startsWith("ssl."))) {
        const curve = this.str(pos[0] ?? null);
        this.hit("python.ssl.set-ecdh-curve", call, {
          usage: this.tlsUsage("tls-server"),
          metadata: curve ? { curve } : {},
          ...(curve ? { message: `ssl context pins ECDH curve "${curve}", which disables hybrid X25519MLKEM768; use set_groups() (Python 3.15+) with X25519MLKEM768 first, or drop the pin.` } : {}),
        });
        continue;
      }
      // Python 3.15+ ssl: set_groups("...") without a hybrid group.
      if (method === "set_groups" && pos.length === 1 && (this.sslish || q?.startsWith("ssl."))) {
        const groups = this.str(pos[0]!);
        if (groups != null && !/mlkem/i.test(groups)) {
          this.hit("python.ssl.set-groups-classical", call, { usage: this.tlsUsage("tls-client"), metadata: { groups } });
        }
        continue;
      }
      // pyOpenSSL: Context.set_tmp_ecdh(curve) pins one classical curve.
      if (method === "set_tmp_ecdh" && this.imported(/^OpenSSL\b/)) {
        this.hit("python.pyopenssl.set-tmp-ecdh", call, { usage: this.tlsUsage("tls-server") });
        continue;
      }
      // pyOpenSSL: set_max_proto_version(TLS1_2_VERSION) / set_options(OP_NO_TLSv1_3)
      if (method === "set_max_proto_version" && pos[0] && OLD_TLS_VERSIONS.has(this.qname(pos[0]) ?? "")) {
        this.hit("python.ssl.max-tls12", call, { usage: this.tlsUsage("tls-client") });
        continue;
      }

      if (hasCryptography && method && (method === "encrypt" || method === "decrypt")) {
        const pad = [...pos, ...kw.values()].find((a) => PADDING_ENC.has(this.calleeOf(a) ?? ""));
        if (pad) {
          const scheme = (this.calleeOf(pad) ?? "").split(".").pop();
          this.hit("python.cryptography.rsa-encrypt", call, { metadata: { padding: scheme, op: method } });
          continue;
        }
      }
      if (hasCryptography && method && (method === "sign" || method === "verify")) {
        const all = [...pos, ...kw.values()];
        if (all.some((a) => PADDING_SIG.has(this.calleeOf(a) ?? ""))) { this.hit("python.cryptography.rsa-signature", call, { metadata: { op: method } }); continue; }
        if (all.some((a) => this.calleeOf(a) === ECDSA)) { this.hit("python.cryptography.ec-signature", call, { metadata: { op: method } }); continue; }
      }
      if (hasCryptography && method === "exchange" && pos[0] && this.calleeOf(pos[0]) === ECDH) {
        if (!this.hybridHint) this.hit("python.cryptography.ecdh", call, { metadata: { scheme: "ECDH" } });
        continue;
      }
      if (!q) continue;
      if (KEX_KEYS.has(q)) {
        if (!this.hybridHint) this.hit("python.cryptography.ecdh", call, { metadata: { scheme: q.includes("x448") ? "X448" : "X25519" } });
        continue;
      }
      if (ED_KEYS.has(q)) { this.hit("python.cryptography.ec-signature", call, { metadata: { scheme: q.includes("ed448") ? "Ed448" : "Ed25519" } }); continue; }
      if (DH_CALLS.has(q)) { if (!this.hybridHint) this.hit("python.cryptography.dh", call); continue; }

      if (PYCRYPTO_ENC.has(q)) { this.hit("python.pycryptodome.rsa-encrypt", call, { metadata: { scheme: q.split(".")[2] } }); continue; }
      if (PYCRYPTO_RSA_SIG.has(q)) { this.hit("python.pycryptodome.rsa-signature", call); continue; }
      if (PYCRYPTO_EC_SIG.has(q)) { this.hit("python.pycryptodome.ec-signature", call); continue; }
      if (q === PYCRYPTO_KA) { if (!this.hybridHint) this.hit("python.pycryptodome.ecdh", call); continue; }

      if (JWT_ENCODE.has(q)) { this.checkJwt(call, q, pos, kw); continue; }
    }
  }

  private checkJwt(call: Node, q: string, pos: Node[], kw: Map<string, Node>): void {
    let alg: string | null = null;
    if (q === "authlib.jose.jwt.encode") {
      const header = pos[0];
      if (header?.type === "dictionary") {
        for (const p of header.namedChildren) {
          if (p?.type === "pair" && this.str(p.childForFieldName("key")) === "alg") alg = this.str(p.childForFieldName("value"));
        }
      }
    } else {
      alg = this.str(kw.get("algorithm") ?? pos[2] ?? null);
    }
    if (!alg) return;
    if (JWT_RSA.test(alg)) this.hit("python.jwt.rsa-signature", call, { metadata: { algorithm: alg } });
    else if (JWT_EC.test(alg)) this.hit("python.jwt.ec-signature", call, { metadata: { algorithm: alg } });
  }

  // ── attribute references: protocol constants that pin TLS <= 1.2 ─────────────────────────────────────
  private checkAttributes(): void {
    for (const a of this.attrs) {
      // Only the outermost attribute of a chain.
      if (a.parent?.type === "attribute" && a.parent.childForFieldName("object")?.id === a.id) continue;
      if (a.type === "identifier" && !this.imports.has(a.text)) continue;
      const q = this.qname(a);
      if (!q) continue;
      if (OLD_TLS_PROTOCOLS.has(q) && isValuePosition(a)) {
        this.hit("python.ssl.max-tls12", a, { usage: this.tlsUsage("tls-client"), metadata: { protocol: q.split(".").pop() } });
      } else if (NO_TLS13.has(q) && disablesViaOptions(a)) {
        this.hit("python.ssl.max-tls12", a, { usage: this.tlsUsage("tls-client"), metadata: { option: "OP_NO_TLSv1_3" } });
      }
    }
  }

  // ── assignments: ctx.maximum_version = ..., paramiko kex lists ────────────────────────────────────────
  private checkAssignments(): void {
    const paramiko = this.imported(/^paramiko\b/);
    for (const asg of this.assignments) {
      const left = asg.childForFieldName("left");
      const right = asg.childForFieldName("right");
      if (!left || !right || asg.type !== "assignment") continue;
      const key = left.type === "attribute" ? left.childForFieldName("attribute")?.text
        : left.type === "subscript" ? this.str(left.childForFieldName("subscript")) : null;
      if (!key) continue;
      if (MAX_VERSION_KEYS.has(key) && OLD_TLS_VERSIONS.has(this.qname(right) ?? "")) {
        this.hit("python.ssl.max-tls12", asg, { usage: this.tlsUsage("tls-client"), metadata: { maximum_version: right.text } });
        continue;
      }
      if (paramiko && (key === "kex" || key === "_preferred_kex") && left.type === "attribute") {
        const kex = this.strList(right);
        if (kex && kex.length && !kex.includes(PQ_KEX)) this.hit("python.paramiko.kex-classical", asg, { metadata: { kex } });
      }
    }
  }

  // ── keyword args: ssl_maximum_version=..., disabled_algorithms={"kex": [...mlkem...]} ─────────────────
  private checkKwargs(): void {
    const paramiko = this.imported(/^paramiko\b/);
    for (const k of this.kwargs) {
      const name = k.childForFieldName("name")?.text;
      const value = k.childForFieldName("value");
      if (!name || !value) continue;
      if (MAX_VERSION_KEYS.has(name) && OLD_TLS_VERSIONS.has(this.qname(value) ?? "")) {
        this.hit("python.ssl.max-tls12", k, { usage: this.tlsUsage("tls-client"), metadata: { [name]: value.text } });
      } else if (paramiko && name === "disabled_algorithms") {
        const dict = value.type === "identifier" ? this.assigns.get(value.text) : value;
        if (dict?.type !== "dictionary") continue;
        for (const p of dict.namedChildren) {
          if (p?.type !== "pair" || this.str(p.childForFieldName("key")) !== "kex") continue;
          const list = this.strList(p.childForFieldName("value"));
          if (list?.includes(PQ_KEX)) this.hit("python.paramiko.kex-classical", k, { message: "paramiko disabled_algorithms turns off the mlkem768x25519-sha256 hybrid key exchange.", metadata: { disabled: list } });
        }
      }
    }
  }
}

function canon(mod: string): string {
  return mod.replace(/^Cryptodome\b/, "Crypto");
}

/** An attribute used as a value: call argument, kwarg value, assignment RHS, dict value, subscript store. */
function isValuePosition(n: Node): boolean {
  const p = n.parent;
  if (!p) return false;
  if (p.type === "argument_list") return true;
  if (p.type === "keyword_argument") return p.childForFieldName("value")?.id === n.id;
  if (p.type === "assignment") {
    if (p.childForFieldName("right")?.id !== n.id) return false;
    // `kwargs["ssl_version"] = X` pins; `_versions[ssl.PROTOCOL_TLSv1] = X` is a lookup table.
    const left = p.childForFieldName("left");
    return left?.type !== "subscript" || left.childForFieldName("subscript")?.type === "string";
  }
  // {"ssl_version": X} pins; {ssl.PROTOCOL_TLSv1: X} is a lookup table.
  if (p.type === "pair") return p.childForFieldName("value")?.id === n.id && p.childForFieldName("key")?.type === "string";
  return false;
}

/** OP_NO_TLSv1_3 being OR-ed into options (not cleared with `&= ~`, not compared). */
function disablesViaOptions(n: Node): boolean {
  let cur: Node | null = n;
  for (let i = 0; cur && i < 6; i++) {
    const p: Node | null = cur.parent;
    if (!p) return false;
    if (p.type === "unary_operator" || p.type === "comparison_operator" || p.type === "not_operator") return false;
    if (p.type === "augmented_assignment") return /\|=/.test(p.text.slice(0, 200)) && /options/.test(p.childForFieldName("left")?.text ?? "");
    if (p.type === "assignment") return /options/.test(p.childForFieldName("left")?.text ?? "");
    if (p.type === "argument_list") {
      const call = p.parent;
      const fn = call?.childForFieldName("function");
      return fn?.type === "attribute" && fn.childForFieldName("attribute")?.text === "set_options";
    }
    if (p.type === "keyword_argument") return /options/.test(p.childForFieldName("name")?.text ?? "");
    cur = p;
  }
  return false;
}

function statementOf(n: Node): Node {
  let cur: Node = n;
  while (cur.parent && !/statement$|^module$|^block$|definition$/.test(cur.parent.type)) cur = cur.parent;
  return cur;
}

function lines(content: string, start: number, end: number): string {
  return content.split("\n").slice(start - 1, end).join("\n");
}
