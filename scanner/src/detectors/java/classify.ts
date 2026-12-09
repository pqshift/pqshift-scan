/** Classification of TLS settings values shared by the AST and the config-file paths. */

/** Split a groups/protocols/ciphers value list ("a,b", "a:b", ["a","b c"]) into items. */
export function items(values: string[]): string[] {
  return values.flatMap((v) => v.split(/[\s,:;]+/)).map((s) => s.trim().replace(/^["'[]+|["'\]]+$/g, "")).filter(Boolean);
}

/** True when a named-groups list is pinned and has no ML-KEM (hybrid or pure) group. */
export function groupsLackPq(values: string[]): boolean {
  const xs = items(values);
  if (!xs.length) return false;
  return !xs.some((g) => /mlkem|kyber/i.test(g));
}

/** Normalise a protocol token (string literal or enum constant like TlsVersion.TLS_1_2 / TLS.V_1_3). */
export function normProtocol(p: string): string | null {
  const lit = p.trim();
  const m = lit.match(/^(SSLv2Hello|SSLv3|TLSv1(?:\.([0-3]))?)$/i);
  if (m) return /^sslv2/i.test(lit) ? "SSLv2Hello" : /^sslv3/i.test(lit) ? "SSLv3" : m[2] ? `TLSv1.${m[2]}` : "TLSv1";
  const c = lit.replace(/^.*\./, ""); // enum constant: TlsVersion.TLS_1_2, TLS.V_1_3, SSL_3_0
  const e = c.match(/^(?:TLS_|V_)1_([0-3])$/i);
  if (e) return e[1] === "0" ? "TLSv1" : `TLSv1.${e[1]}`;
  if (/^SSL_3_0$/i.test(c)) return "SSLv3";
  return null;
}

/**
 * True when every value is a TLS protocol name and none is TLS 1.3 (i.e. the list restricts TLS to
 * 1.2 or older). Unknown tokens make the list unclassifiable -> false (precision first).
 */
export function protocolsBlockTls13(values: string[]): boolean {
  const xs = items(values);
  if (!xs.length) return false;
  const norm = xs.map(normProtocol);
  if (norm.some((p) => p == null)) return false;
  return !norm.includes("TLSv1.3");
}

const TLS13_SUITES = /^(TLS_AES_128_GCM_SHA256|TLS_AES_256_GCM_SHA384|TLS_CHACHA20_POLY1305_SHA256|TLS_AES_128_CCM_SHA256|TLS_AES_128_CCM_8_SHA256)$/i;

/**
 * True when a cipher-suite list consists only of recognisable suite names and contains no TLS 1.3
 * suite: JSSE/OkHttp then cannot negotiate TLS 1.3, so no hybrid key exchange.
 */
export function ciphersBlockTls13(values: string[]): boolean {
  const xs = items(values).map((c) => c.replace(/^.*\./, ""));
  if (!xs.length) return false;
  if (!xs.every((c) => /^(TLS|SSL)_[A-Z0-9_]+$/i.test(c))) return false;
  return !xs.some((c) => TLS13_SUITES.test(c));
}
