import type { EcosystemFact } from "../../../core/src/index.ts";
import { FindingSink, sliceLines, type RuleMeta } from "../engine/rule.ts";
import { endLine, initParsers, line, walk, withTree, type Node } from "../engine/parsers.ts";
import type { DetectContext, Detector, EcosystemReader, SourceFile } from "../types.ts";
import { GO_HYBRID_MIN, atLeast, disablesMlkem, goModFacts, goModHybrid, parseGoMod, parseVer } from "./go/gomod.ts";

/**
 * Go detector: tree-sitter AST over *.go plus a go.mod reader.
 * Import aliases are resolved per file (`import ctls "crypto/tls"`), so `ctls.Config{...}` is seen as tls.Config.
 */
const R = {
  curvePrefs: "go.tls.curve-preferences-classical",
  maxVersion: "go.tls.max-version-below-13",
  godebug: "go.tls.godebug-mlkem-disabled",
  rsaEncrypt: "go.crypto.rsa-encrypt",
  ecdh: "go.crypto.ecdh",
  sshKex: "go.ssh.kex-classical",
  sshKexFips: "go.ssh.kex-fips-classical",
  jwt: "go.jwt.classical-signing",
  sig: "go.crypto.signature",
  rsaSig: "go.crypto.rsa-signature",
  runtime: "go.runtime.no-hybrid-pq",
} as const;

export const GO_RULES: RuleMeta[] = [
  {
    id: R.curvePrefs, primitive: "tls-config", usage: "tls-client", severity: "high", fixability: "recipe",
    recipeHint: "go.tls.add-x25519mlkem768",
    message: "tls.Config.CurvePreferences pins classical groups only; without tls.X25519MLKEM768 in the list the hybrid PQ key exchange is disabled.",
  },
  {
    id: R.maxVersion, primitive: "tls-config", usage: "tls-client", severity: "high", fixability: "ai",
    message: "tls.Config.MaxVersion is pinned below TLS 1.3, which rules out the hybrid X25519MLKEM768 key exchange.",
  },
  {
    id: R.godebug, primitive: "tls-config", usage: "tls-client", severity: "high", fixability: "ai",
    message: "GODEBUG tlsmlkem=0 (or a pre-1.24 godebug default) switches off Go's default hybrid X25519MLKEM768 key exchange.",
  },
  {
    id: R.rsaEncrypt, primitive: "rsa", usage: "key-wrapping", severity: "high", fixability: "ai",
    message: "RSA encryption/key transport is exposed to harvest-now-decrypt-later; wrap with hybrid ML-KEM (crypto/mlkem).",
  },
  {
    id: R.ecdh, primitive: "ecdh", usage: "key-exchange", severity: "high", fixability: "ai",
    message: "Classical ECDH/X25519 key agreement; combine with ML-KEM-768 (crypto/mlkem) for a hybrid KEM.",
  },
  {
    id: R.sshKex, primitive: "ssh-config", usage: "ssh", severity: "high", fixability: "recipe", recipeHint: "ssh.kex",
    message: "ssh.Config.KeyExchanges pins classical KEX only; add mlkem768x25519-sha256 first (golang.org/x/crypto >= v0.38.0, Go 1.24).",
  },
  {
    id: R.sshKexFips, primitive: "ssh-config", usage: "ssh", severity: "high", fixability: "manual",
    message: "FIPS-only SSH key exchange list with no post-quantum option. mlkem768x25519-sha256 pairs ML-KEM-768 (FIPS 203) with X25519, which is not FIPS-approved, so whether it belongs in this list is a compliance decision; pqshift reports it rather than changing it.",
  },
  {
    id: R.jwt, primitive: "rsa", usage: "signature", severity: "medium", fixability: "manual",
    message: "JWT/JOSE signed with a classical algorithm (RSA/ECDSA/EdDSA). No retroactive risk; plan ML-DSA once verifiers support it.",
  },
  {
    id: R.sig, primitive: "ecdsa", usage: "signature", severity: "medium", fixability: "manual",
    message: "Classical ECDSA/Ed25519 signature. No retroactive risk; plan ML-DSA once your verifiers support it.",
  },
  {
    id: R.rsaSig, primitive: "rsa", usage: "signature", severity: "medium", fixability: "manual",
    message: "Classical RSA signature. No retroactive risk; plan ML-DSA once your verifiers support it.",
  },
  {
    id: R.runtime, primitive: "runtime", usage: "dependency", severity: "high", fixability: "recipe", recipeHint: "go.runtime.bump",
    message: "go.mod targets Go < 1.24, so crypto/tls does not negotiate hybrid X25519MLKEM768; bump the go line to 1.24+.",
  },
];

// ---- crypto vocab -------------------------------------------------------------------------------

const PQ_CURVES = new Set(["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM1024"]);
const CLASSICAL_CURVES = new Set(["X25519", "CurveP256", "CurveP384", "CurveP521"]);
// IANA codepoints usable as tls.CurveID(n).
const PQ_CODES = new Set([0x11ec, 0x11eb, 0x11ed, 0x0202]);
const CLASSICAL_CODES = new Set([29, 23, 24, 25]);
const OLD_TLS_VERSIONS = new Set(["VersionSSL30", "VersionTLS10", "VersionTLS11", "VersionTLS12"]);
const OLD_TLS_CODES = new Set([0x0300, 0x0301, 0x0302, 0x0303]);

const RSA_ENCRYPT = new Set(["EncryptOAEP", "EncryptPKCS1v15", "DecryptOAEP", "DecryptPKCS1v15", "DecryptPKCS1v15SessionKey"]);
const RSA_DECRYPT_OPTS = new Set(["OAEPOptions", "PKCS1v15DecryptOptions"]);
const RSA_SIGN = new Set(["SignPSS", "SignPKCS1v15"]);
const ECDH_CURVES = new Set(["P256", "P384", "P521", "X25519"]);
const CURVE25519_FUNCS = new Set(["X25519", "ScalarMult", "ScalarBaseMult"]);
const BOX_FUNCS = new Set(["GenerateKey", "Seal", "Open", "Precompute", "SealAnonymous", "OpenAnonymous"]);

/** Every SSH key exchange name x/crypto/ssh or OpenSSH knows that is not post-quantum. */
const SSH_CLASSICAL_KEX = /^(curve25519-sha256(@libssh\.org)?|ecdh-sha2-nistp(256|384|521)|diffie-hellman-group(1|14|16|18)-sha(1|256|512)|diffie-hellman-group-exchange-sha(1|256))$/;
const SSH_PQ_KEX = /mlkem|sntrup|kyber/i;

const JWT_GOLANG = /^SigningMethod(?:(?:RS|ES|PS)(?:256|384|512)|EdDSA|Ed25519|RSA|RSAPSS|ECDSA)$/;
const JOSE_SIG = /^(?:RS|ES|PS)(?:256|384|512)$|^EdDSA$/;
const JOSE_RSA_WRAP = new Set(["RSA_OAEP", "RSA_OAEP_256", "RSA1_5"]);
const JOSE_ECDH_WRAP = /^ECDH_ES(?:_A(?:128|192|256)KW)?$/;

type Pkg = "tls" | "rsa" | "ecdh" | "ecdsa" | "ed25519" | "elliptic" | "curve25519" | "box" | "ssh" | "jwt" | "jose" | "jwa" | "os" | "pqkem";

function classifyImport(path: string): Pkg | null {
  switch (path) {
    case "crypto/tls": return "tls";
    case "crypto/rsa": return "rsa";
    case "crypto/ecdh": return "ecdh";
    case "crypto/ecdsa": return "ecdsa";
    case "crypto/ed25519": case "golang.org/x/crypto/ed25519": return "ed25519";
    case "crypto/elliptic": return "elliptic";
    case "golang.org/x/crypto/curve25519": return "curve25519";
    case "golang.org/x/crypto/nacl/box": return "box";
    case "golang.org/x/crypto/ssh": return "ssh";
    case "os": return "os";
    case "crypto/mlkem": case "filippo.io/mlkem768": return "pqkem";
  }
  if (/^github\.com\/(golang-jwt\/jwt|dgrijalva\/jwt-go|form3tech-oss\/jwt-go)(\/v\d+)?$/.test(path)) return "jwt";
  if (/^(github\.com\/go-jose\/go-jose(\/v\d+)?|gopkg\.in\/(square|go-jose)\/go-jose\.v\d+)$/.test(path)) return "jose";
  if (/^github\.com\/lestrrat-go\/jwx(\/v\d+)?\/jwa$/.test(path)) return "jwa";
  if (/^github\.com\/cloudflare\/circl\/kem\//.test(path) || /mlkem|xwing/i.test(path)) return "pqkem";
  return null;
}

/** Package name a path binds when imported without an alias. */
function defaultName(path: string, pkg: Pkg | null): string {
  if (pkg === "jwt") return "jwt";
  if (pkg === "jose") return "jose";
  const segs = path.split("/");
  let last = segs[segs.length - 1]!;
  if (/^v\d+$/.test(last) && segs.length > 1) last = segs[segs.length - 2]!;
  return last.replace(/\.v\d+$/, "").replace(/^go-/, "");
}

// ---- per-file AST context -----------------------------------------------------------------------

interface Ctx {
  root: Node;
  /** local package name -> kind */
  alias: Map<string, Pkg>;
  /** kinds imported with `.` */
  dotted: Set<Pkg>;
  imported: Set<Pkg>;
  /** identifier -> RHS expressions / function bodies, for one-level resolution of variables. */
  defs: Map<string, Node[]>;
}

const unquote = (s: string) => s.replace(/^["`]|["`]$/g, "");

function buildCtx(root: Node): Ctx {
  const alias = new Map<string, Pkg>();
  const dotted = new Set<Pkg>();
  const imported = new Set<Pkg>();
  const defs = new Map<string, Node[]>();
  const addDef = (name: string | undefined, n: Node | null | undefined) => {
    if (!name || !n) return;
    const arr = defs.get(name) ?? [];
    arr.push(n);
    defs.set(name, arr);
  };
  walk(root, (n) => {
    switch (n.type) {
      case "import_spec": {
        const p = n.childForFieldName("path");
        if (!p) return false;
        const path = unquote(p.text);
        const kind = classifyImport(path);
        if (!kind) return false;
        imported.add(kind);
        const nm = n.childForFieldName("name");
        if (nm?.type === "dot") dotted.add(kind);
        else if (nm?.type !== "blank_identifier") alias.set(nm ? nm.text : defaultName(path, kind), kind);
        return false;
      }
      case "var_spec": case "const_spec": {
        const names = n.childrenForFieldName("name");
        const vals = n.childForFieldName("value")?.namedChildren ?? [];
        names.forEach((nm, i) => addDef(nm?.text, vals[i] ?? vals[0]));
        return;
      }
      case "short_var_declaration": case "assignment_statement": {
        const l = n.childForFieldName("left")?.namedChildren ?? [];
        const r = n.childForFieldName("right")?.namedChildren ?? [];
        l.forEach((nm, i) => { if (nm?.type === "identifier") addDef(nm.text, r[i] ?? r[0]); });
        return;
      }
      case "function_declaration":
        addDef(n.childForFieldName("name")?.text, n.childForFieldName("body"));
        return;
    }
  });
  return { root, alias, dotted, imported, defs };
}

/** If `n` is `<pkg>.Name` for an import of kind `kind`, return Name. */
function qualified(ctx: Ctx, n: Node | null | undefined, kind: Pkg): string | null {
  if (!n) return null;
  if (n.type === "selector_expression") {
    const op = n.childForFieldName("operand");
    if (op?.type === "identifier" && ctx.alias.get(op.text) === kind) return n.childForFieldName("field")?.text ?? null;
  } else if (n.type === "qualified_type") {
    const p = n.childForFieldName("package");
    if (p && ctx.alias.get(p.text) === kind) return n.childForFieldName("name")?.text ?? null;
  } else if ((n.type === "identifier" || n.type === "type_identifier") && ctx.dotted.has(kind)) {
    return n.text;
  }
  return null;
}

/** Strip `&` and parens. */
function unwrap(n: Node | null | undefined): Node | null {
  while (n && (n.type === "unary_expression" || n.type === "parenthesized_expression" || n.type === "literal_element")) {
    n = n.type === "unary_expression" ? n.childForFieldName("operand") : n.namedChildren[0] ?? null;
  }
  return n ?? null;
}

/** keyed_element -> [keyName, valueNode] */
function keyed(n: Node): [string, Node | null] {
  const [k, v] = n.namedChildren;
  const key = unwrap(k)?.text ?? "";
  return [key, unwrap(v)];
}

function intVal(text: string): number | null {
  const t = text.replace(/_/g, "");
  const v = /^0[xX]/.test(t) ? parseInt(t, 16) : /^0[oO]?[0-7]+$/.test(t) && t !== "0" ? parseInt(t.replace(/^0[oO]?/, ""), 8) : Number(t);
  return Number.isFinite(v) ? v : null;
}

/** Leaf tokens of an expression (selector fields, identifiers, ints, strings), resolving local identifiers `depth` levels. */
interface Tokens { names: Set<string>; ints: Set<number>; strings: string[]; unresolved: boolean }

function collect(ctx: Ctx, expr: Node, depth = 2, seen = new Set<string>(), out: Tokens = { names: new Set(), ints: new Set(), strings: [], unresolved: false }): Tokens {
  walk(expr, (n) => {
    switch (n.type) {
      case "selector_expression": {
        const op = n.childForFieldName("operand");
        const f = n.childForFieldName("field")?.text;
        if (op?.type === "identifier" && ctx.alias.has(op.text)) { if (f) out.names.add(f); return false; }
        if (f) out.names.add(f);
        out.unresolved = true; // x.Field: something we cannot see
        return false;
      }
      case "identifier": {
        const t = n.text;
        if (t === "nil" || t === "append" || t === "true" || t === "false") return false;
        out.names.add(t);
        const ds = ctx.defs.get(t);
        if (ds && depth > 0 && !seen.has(t)) {
          seen.add(t);
          for (const d of ds) collect(ctx, d, depth - 1, seen, out);
        } else if (!ds) out.unresolved = true;
        return false;
      }
      case "int_literal": { const v = intVal(n.text); if (v != null) out.ints.add(v); return false; }
      case "interpreted_string_literal": case "raw_string_literal": out.strings.push(unquote(n.text)); return false;
      case "type_identifier": case "qualified_type": case "slice_type": return false;
    }
  });
  return out;
}

/**
 * A package-level or local `name = []string{"curve25519-sha256", ...}` whose items are all classical SSH
 * key exchange names: the default list a Go SSH client/server is configured with, often in another
 * package than the ssh.Config that uses it. Returns the variable name, or null.
 */
function kexListDeclaration(lit: Node): string | null {
  const type = lit.childForFieldName("type");
  if (type?.type !== "slice_type" || type.childForFieldName("element")?.text !== "string") return null;
  const items = lit.childForFieldName("body")?.namedChildren.filter((c) => c?.type !== "comment").map((c) => unwrap(c)) ?? [];
  if (items.length === 0) return null;
  const strs: string[] = [];
  for (const it of items) {
    if (it?.type !== "interpreted_string_literal" && it?.type !== "raw_string_literal") return null;
    strs.push(unquote(it.text));
  }
  if (strs.some((x) => SSH_PQ_KEX.test(x)) || !strs.every((x) => SSH_CLASSICAL_KEX.test(x))) return null;
  // Walk up: expression_list -> var_spec / short_var_declaration / assignment_statement.
  let p = lit.parent;
  if (p?.type === "expression_list") p = p.parent;
  if (p?.type === "var_spec") return p.childForFieldName("name")?.text ?? null;
  if (p?.type === "short_var_declaration" || p?.type === "assignment_statement") return p.childForFieldName("left")?.namedChildren[0]?.text ?? null;
  return null;
}

// ---- detector -----------------------------------------------------------------------------------

const KEYWORDS = /crypto\/|jwt|jose|jwx|tlsmlkem|tlskyber|go:debug|mlkem|curve25519-sha256|ecdh-sha2-|diffie-hellman-group/;

export const goDetector: Detector = {
  id: "go",
  language: "go",
  include: ["**/*.go", "**/go.mod"],
  rules: GO_RULES,
  async init() { await initParsers(["go"]); },
  detect(file: SourceFile, ctx: DetectContext) {
    const sink = new FindingSink(GO_RULES, "go", file, ctx);
    if (/(^|\/)go\.mod$/.test(file.path)) { detectGoMod(file, sink); return sink.findings; }
    if (!KEYWORDS.test(file.content)) return [];
    detectGoDebugDirectives(file, sink);
    withTree("go", file.content, (root) => { if (root) detectSource(file, root, sink); });
    return dedupeByLine(sink.findings);
  },
};

function dedupeByLine<T extends { ruleId: string; location: { startLine: number } }>(fs: T[]): T[] {
  const seen = new Set<string>();
  return fs.filter((f) => { const k = `${f.ruleId}:${f.location.startLine}`; if (seen.has(k)) return false; seen.add(k); return true; });
}

function detectGoMod(file: SourceFile, sink: FindingSink): void {
  const mod = parseGoMod(file.content);
  const { runtimeOk, goVer, toolchainVer } = goModHybrid(mod);
  if (mod.go && goVer && !runtimeOk) {
    const tcNote = atLeast(toolchainVer, GO_HYBRID_MIN)
      ? ` The toolchain ${mod.toolchain!.value} line does not help: GODEBUG defaults follow the go line, so tlsmlkem=0 applies until it is 1.24+.`
      : "";
    sink.add(R.runtime, {
      startLine: mod.go.line, snippet: mod.go.text,
      message: `go.mod targets Go ${mod.go.value} (< 1.24), so crypto/tls does not negotiate hybrid X25519MLKEM768; bump the go line to 1.24+.${tcNote}`,
      metadata: { go: mod.go.value, toolchain: mod.toolchain?.value ?? null, target: "1.24" },
    });
  }
  for (const g of mod.godebug) {
    if (disablesMlkem(g.key, g.value)) {
      sink.add(R.godebug, { startLine: g.line, snippet: g.text, metadata: { setting: `${g.key}=${g.value}`, source: "go.mod" } });
    }
  }
}

function detectGoDebugDirectives(file: SourceFile, sink: FindingSink): void {
  if (!file.content.includes("go:debug")) return;
  file.content.split("\n").forEach((l, i) => {
    const m = l.match(/^\/\/go:debug\s+(.+)$/);
    if (!m) return;
    for (const kv of m[1]!.trim().split(/[\s,]+/)) {
      const [k, v] = kv.split("=");
      if (k && v != null && disablesMlkem(k, v)) sink.add(R.godebug, { startLine: i + 1, snippet: l.trim(), metadata: { setting: kv, source: "//go:debug" } });
    }
  });
}

function detectSource(file: SourceFile, root: Node, sink: FindingSink): void {
  const ctx = buildCtx(root);
  if (ctx.imported.size === 0 && !/curve25519-sha256|ecdh-sha2-|diffie-hellman-group/.test(file.content)) return;
  const has = (k: Pkg) => ctx.imported.has(k);
  const snippetOf = (n: Node) => sliceLines(file.content, line(n), endLine(n));
  const hit = (rule: string, n: Node, metadata?: Record<string, unknown>, message?: string) =>
    sink.add(rule, { startLine: line(n), endLine: endLine(n), snippet: snippetOf(n), ...(metadata ? { metadata } : {}), ...(message ? { message } : {}) });

  // Hybrid KEM files (X-Wing, HPKE with ML-KEM, ...) use X25519 as the classical half: don't flag that.
  const hybridKemFile = has("pqkem");
  const curvePrefHits: Array<{ node: Node; meta: Record<string, unknown> }> = [];
  let curvePrefsGetPq = false;
  let ecdhConstructorSeen = false;
  const ecdhMethodCalls: Node[] = [];

  /** CurvePreferences value -> "pq" | "classical" | null (unknown / default). */
  const curveVerdict = (val: Node): { verdict: "pq" | "classical" | null; curves: string[] } => {
    const t = collect(ctx, val);
    const names = [...t.names];
    if (names.some((x) => PQ_CURVES.has(x)) || [...t.ints].some((x) => PQ_CODES.has(x))) return { verdict: "pq", curves: names.filter((x) => PQ_CURVES.has(x)) };
    const classical = names.filter((x) => CLASSICAL_CURVES.has(x));
    if (classical.length || [...t.ints].some((x) => CLASSICAL_CODES.has(x))) {
      // A list built partly from something we can't see (e.g. append(opts.Curves, tls.X25519)) may already hold the hybrid.
      if (t.unresolved && val.type !== "composite_literal") return { verdict: null, curves: classical };
      return { verdict: "classical", curves: classical };
    }
    return { verdict: null, curves: [] };
  };

  const kexVerdict = (val: Node): "pq" | "classical" | null => {
    const t = collect(ctx, val);
    const all = [...t.strings, ...t.names];
    if (all.some((s) => /mlkem|sntrup|kyber/i.test(s))) return "pq";
    if (all.some((s) => /^(curve25519|ecdh-sha2|diffie-hellman)|^KeyExchange(Curve25519|ECDH|DH)|^kexAlgo/i.test(s))) {
      if (t.unresolved && val.type !== "composite_literal") return null;
      return "classical";
    }
    return null;
  };

  const tlsMaxVersionOld = (val: Node): boolean => {
    const name = qualified(ctx, val, "tls");
    if (name) return OLD_TLS_VERSIONS.has(name);
    if (val.type === "int_literal") { const v = intVal(val.text); return v != null && OLD_TLS_CODES.has(v); }
    return false;
  };

  /** Shared handling of `Field: value` and `x.Field = value`. */
  const onField = (field: string, val: Node | null, at: Node, inTlsConfig: boolean, inSshConfig: boolean) => {
    if (!val) return;
    if (field === "CurvePreferences" && has("tls")) {
      const { verdict, curves } = curveVerdict(val);
      if (verdict === "pq") curvePrefsGetPq = true;
      else if (verdict === "classical") curvePrefHits.push({ node: at, meta: { curves, form: val.type === "composite_literal" ? "literal" : "expression" } });
    } else if (field === "MaxVersion" && has("tls") && (inTlsConfig || at.type === "assignment_statement")) {
      if (tlsMaxVersionOld(val)) hit(R.maxVersion, at, { maxVersion: val.text });
    } else if (field === "KeyExchanges" && has("ssh") && (inSshConfig || at.type === "assignment_statement")) {
      if (kexVerdict(val) !== "classical") return;
      // `KeyExchanges: defaultKex` with the list declared in this file: report the declaration, which is
      // the line a fix edits (and the declaration scan below reports it too; dedupe keeps one).
      const decl = val.type === "identifier" ? ctx.defs.get(val.text)?.map(unwrap).find((d) => d?.type === "composite_literal") : undefined;
      if (decl) hit(/fips/i.test(val.text) ? R.sshKexFips : R.sshKex, decl, { keyExchanges: decl.text.slice(0, 200), usedAt: line(at), variable: val.text });
      else hit(/fips/i.test(val.text) ? R.sshKexFips : R.sshKex, at, { keyExchanges: val.text.slice(0, 200) });
    }
  };

  walk(root, (n) => {
    switch (n.type) {
      case "comment": case "import_declaration": return false;

      case "composite_literal": {
        const type = n.childForFieldName("type");
        const tlsName = qualified(ctx, type, "tls");
        const sshName = qualified(ctx, type, "ssh");
        const rsaName = qualified(ctx, type, "rsa");
        if (rsaName && RSA_DECRYPT_OPTS.has(rsaName)) hit(R.rsaEncrypt, n, { api: `rsa.${rsaName}` });
        const body = n.childForFieldName("body");
        const kexDecl = kexListDeclaration(n);
        if (kexDecl && (has("ssh") || /kex|keyexchange/i.test(kexDecl))) hit(/fips/i.test(kexDecl) ? R.sshKexFips : R.sshKex, n, { keyExchanges: n.text.slice(0, 200), variable: kexDecl });
        for (const el of body?.namedChildren ?? []) {
          if (el?.type !== "keyed_element") continue;
          const [k, v] = keyed(el);
          onField(k, v, el, tlsName === "Config", sshName === "Config" || sshName === "ClientConfig" || sshName === "ServerConfig");
        }
        return;
      }

      case "assignment_statement": {
        const left = n.childForFieldName("left")?.namedChildren ?? [];
        const right = n.childForFieldName("right")?.namedChildren ?? [];
        left.forEach((l, i) => {
          if (l?.type !== "selector_expression") return;
          const f = l.childForFieldName("field")?.text;
          if (f) onField(f, unwrap(right[i] ?? null), n, false, false);
        });
        return;
      }

      case "call_expression": {
        const fn = n.childForFieldName("function");
        let name: string | null;
        if ((name = qualified(ctx, fn, "rsa")) && RSA_ENCRYPT.has(name)) hit(R.rsaEncrypt, n, { api: `rsa.${name}` });
        else if ((name = qualified(ctx, fn, "rsa")) && RSA_SIGN.has(name)) hit(R.rsaSig, n, { api: `rsa.${name}` });
        else if ((name = qualified(ctx, fn, "ecdsa")) && (name === "Sign" || name === "SignASN1")) hit(R.sig, n, { api: `ecdsa.${name}` });
        else if ((name = qualified(ctx, fn, "ed25519")) && name === "Sign") hit(R.sig, n, { api: "ed25519.Sign" });
        else if ((name = qualified(ctx, fn, "ecdh")) && ECDH_CURVES.has(name)) {
          ecdhConstructorSeen = true;
          if (!hybridKemFile) hit(R.ecdh, n, { api: `ecdh.${name}` });
        } else if ((name = qualified(ctx, fn, "curve25519")) && CURVE25519_FUNCS.has(name)) {
          if (!hybridKemFile) hit(R.ecdh, n, { api: `curve25519.${name}` });
        } else if ((name = qualified(ctx, fn, "box")) && BOX_FUNCS.has(name)) {
          if (!hybridKemFile) hit(R.ecdh, n, { api: `box.${name}` });
        } else if ((name = qualified(ctx, fn, "os")) && name === "Setenv") {
          const args = n.childForFieldName("arguments")?.namedChildren ?? [];
          if (args[0] && unquote(args[0].text) === "GODEBUG" && args[1]) {
            const kvs = collect(ctx, args[1]).strings.join(",").split(/[\s,]+/);
            if (kvs.some((kv) => { const [k, v] = kv.split("="); return !!k && v != null && disablesMlkem(k, v); })) hit(R.godebug, n, { source: "os.Setenv" });
          }
        } else if (fn?.type === "selector_expression") {
          const field = fn.childForFieldName("field")?.text;
          if (field === "ECDH" && has("ecdh")) ecdhMethodCalls.push(n);
          else if (field === "ScalarMult" && has("elliptic") && !hybridKemFile) hit(R.ecdh, n, { api: "elliptic.Curve.ScalarMult" });
        }
        return;
      }

      case "selector_expression": case "qualified_type": {
        let name: string | null;
        if ((name = qualified(ctx, n, "jwt")) && JWT_GOLANG.test(name)) hit(R.jwt, n, { alg: name });
        else if ((name = qualified(ctx, n, "jwa")) && JOSE_SIG.test(name)) hit(R.jwt, n, { alg: name });
        else if ((name = qualified(ctx, n, "jose"))) {
          if (JOSE_SIG.test(name)) hit(R.jwt, n, { alg: name });
          else if (JOSE_RSA_WRAP.has(name)) hit(R.rsaEncrypt, n, { api: `jose.${name}` });
          else if (JOSE_ECDH_WRAP.test(name) && !hybridKemFile) hit(R.ecdh, n, { api: `jose.${name}` });
        }
        return;
      }
    }
  });

  // A file that also appends/sets X25519MLKEM768 on CurvePreferences somewhere is treated as already hybrid.
  if (!curvePrefsGetPq) for (const h of curvePrefHits) hit(R.curvePrefs, h.node, h.meta);
  // Keys created elsewhere (parsed from PEM, passed in): flag the agreement itself.
  if (!ecdhConstructorSeen && !hybridKemFile) for (const c of ecdhMethodCalls) hit(R.ecdh, c, { api: "ecdh.PrivateKey.ECDH" });
}

export const goEcosystem: EcosystemReader = {
  language: "go",
  include: ["**/go.mod"],
  read(file): EcosystemFact[] {
    return goModFacts(file.path, file.content);
  },
};

export { parseVer };
