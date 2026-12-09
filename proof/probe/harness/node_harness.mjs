// pqshift repo-as-client harness for Node.js (run under `pqprobe observe`).
//
// Usage: node node_harness.mjs [ENTRY]
//
// ENTRY uses the VerificationTarget format "<repo-relative path>#<symbol>":
//
//   src/tls.js#tlsOptions        a function (exported or not) with no required arguments
//   src/tls.js#Client.options    a method: static, or on an instance made with no arguments
//   src/tls.js#AGENT             a top-level binding
//   src/tls.js                   module-level code: the module's exports that hold TLS options
//
// The symbol may give tls.connect options, a tls.SecureContext, an https.Agent, or a (possibly
// async) function returning one. Non-exported bindings are reached by loading a temporary copy of
// the module with one extra export appended; the copy sits next to the original (so relative
// imports resolve) and is deleted afterwards. The legacy "path:export" form is still accepted.
// Without an entry Node's defaults are used. Only trust (the observer's CA) and the server name
// change; key exchange settings are exactly the repo's.
import { existsSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { basename, dirname, extname, join, resolve } from "node:path";
import { createRequire } from "node:module";
import { pathToFileURL } from "node:url";
import tls from "node:tls";

const EXPORT = "__pqshiftEntry";

function fail(msg) {
  console.error(`pqshift: ${msg}`);
  process.exit(1);
}

function isCommonJS(file) {
  const ext = extname(file);
  if (ext === ".cjs" || ext === ".cts") return true;
  if (ext === ".mjs" || ext === ".mts") return false;
  let dir = dirname(resolve(file));
  for (;;) {
    const pj = join(dir, "package.json");
    if (existsSync(pj)) {
      try { return JSON.parse(readFileSync(pj, "utf8")).type !== "module"; } catch { return true; }
    }
    const up = dirname(dir);
    if (up === dir) return true;
    dir = up;
  }
}

/** Load `file` with `binding` exported as __pqshiftEntry (works for non-exported bindings too). */
async function loadBinding(file, binding) {
  const abs = resolve(file);
  if (!existsSync(abs)) fail(`entry file ${file} not found`);
  const src = readFileSync(abs, "utf8");
  const cjs = isCommonJS(abs);
  const ext = extname(abs);
  const copy = join(dirname(abs), `.${basename(abs, ext)}.pqshift-entry${ext || ".js"}`);
  const tail = cjs
    ? `\n;module.exports = Object.assign(module.exports || {}, { ${EXPORT}: (typeof ${binding} !== "undefined" ? ${binding} : undefined) });\n`
    : `\nexport { ${binding} as ${EXPORT} };\n`;
  writeFileSync(copy, src + tail);
  try {
    if (cjs) return createRequire(abs)(copy)[EXPORT];
    return (await import(pathToFileURL(copy).href))[EXPORT];
  } finally {
    rmSync(copy, { force: true });
  }
}

/** Pull tls options (or a SecureContext) out of whatever the entry gave. */
function asTlsOptions(v) {
  if (v == null || typeof v !== "object") return null;
  if (v.context && typeof v.context === "object" && typeof v.context.addCACert === "function") return { secureContext: v };
  if (v.options && typeof v.createConnection === "function") return { ...v.options }; // https.Agent
  const keys = ["ecdhCurve", "secureContext", "ciphers", "minVersion", "maxVersion", "sigalgs", "ca", "cert", "key", "secureOptions", "servername"];
  return keys.some((k) => k in v) ? v : null;
}

async function call(v, what) {
  if (typeof v !== "function") return v;
  const isClass = /^class[\s{]/.test(Function.prototype.toString.call(v));
  try {
    return isClass ? new v() : await v();
  } catch (e) {
    fail(`calling ${what} failed (it must work with no arguments): ${e.message}`);
  }
}

async function loadOptions(entry) {
  if (!entry) return {};
  let file, symbol;
  if (entry.includes("#")) {
    [file, symbol] = [entry.slice(0, entry.indexOf("#")), entry.slice(entry.indexOf("#") + 1)];
  } else if (/:[A-Za-z_$][\w$.]*$/.test(entry)) {
    [file, symbol] = [entry.slice(0, entry.lastIndexOf(":")), entry.slice(entry.lastIndexOf(":") + 1)]; // legacy path:export
  } else {
    [file, symbol] = [entry, ""];
  }

  if (!symbol) {
    const abs = resolve(file);
    if (!existsSync(abs)) fail(`entry file ${file} not found`);
    const mod = isCommonJS(abs) ? createRequire(abs)(abs) : await import(pathToFileURL(abs).href);
    for (const [k, v] of Object.entries(mod)) {
      const o = asTlsOptions(v);
      if (o) {
        console.error(`pqshift: using module-level export ${k}`);
        return o;
      }
    }
    fail(`no module-level export with TLS options in ${file}; name a function with ${file}#name`);
  }

  if (!/^[A-Za-z_$][\w$]*(\.[A-Za-z_$][\w$]*)?$/.test(symbol)) fail(`symbol ${symbol} must be name or Class.method`);
  const [head, method] = symbol.split(".");
  let v = await loadBinding(file, head);
  if (v === undefined) fail(`${head} not found in ${file}`);
  if (method) {
    if (typeof v === "function" && method in v) {
      v = v[method].bind(v); // static
    } else {
      const inst = typeof v === "function" ? await call(v, head) : v;
      if (typeof inst?.[method] !== "function" && inst?.[method] === undefined) fail(`${symbol} not found`);
      v = typeof inst[method] === "function" ? inst[method].bind(inst) : inst[method];
    }
  }
  const out = asTlsOptions(await call(v, symbol));
  if (!out) fail(`${entry} did not give tls options, a SecureContext or an https.Agent`);
  return out;
}

function connect(addr, base, ca, servername) {
  const [host, port] = [addr.slice(0, addr.lastIndexOf(":")), Number(addr.slice(addr.lastIndexOf(":") + 1))];
  const opts = { ...base };
  if (opts.secureContext) opts.secureContext.context.addCACert(ca);
  else opts.ca = [ca];
  return new Promise((done) => {
    const s = tls.connect({ ...opts, host, port, servername, rejectUnauthorized: true }, () => {
      console.error(`pqshift: connected to ${addr} (${s.getProtocol()})`);
      s.once("data", () => { s.end(); done(); });
      setTimeout(() => { s.destroy(); done(); }, 3000);
    });
    s.setTimeout(10_000, () => { s.destroy(); done(); });
    s.on("error", (e) => { console.error(`pqshift: dial ${addr}: ${e.message}`); done(); });
  });
}

const base = await loadOptions(process.argv[2] ?? "");
const ca = readFileSync(process.env.PQSHIFT_CA_FILE, "utf8");
for (const v of ["PQSHIFT_PQ_ADDR", "PQSHIFT_CLASSIC_ADDR"]) {
  const addr = process.env[v];
  if (addr) await connect(addr, base, ca, process.env.PQSHIFT_SERVER_NAME);
}
process.exit(0);
