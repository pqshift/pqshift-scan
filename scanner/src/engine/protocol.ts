import type { Finding } from "../../../core/src/index.ts";

/**
 * Classical key exchange or RSA encryption that implements a named protocol or standard (an SSH kex
 * method, PKCS#7/CMS, JOSE, age, OpenPGP, a JCE algorithm class) or that runs for one value of a
 * user-chosen algorithm (`case KeyTypeRSA2048:`). The algorithm there is fixed by the spec or by the
 * user, so rewriting the call into a home-grown hybrid would break interop. The right change is a new
 * algorithm at the protocol level (e.g. mlkem768x25519-sha256 for SSH, a hybrid key type), which is a
 * design decision. Such findings stay reported but become manual.
 */
const STANDARD_PATH = /(^|\/)(kex[\w-]*|[\w-]+[_-]kex|pkcs\d*|jose|jwe|openpgp|pgp|jce)(\/|\.\w+$)|(^|\/)(age|hpke|ecies|kex[_\w]*)\.\w+$/i;
/** One file per algorithm in a crypto package (crypto/dh.py, jce/ECDHN.java) that wraps it in a class: library style. */
const ALGORITHM_FILE = /(^|\/)(crypto|cipher|ciphers|algorithms?|primitives)\/(?:[\w-]+\/)*(dh|ecdhn?|xdh|ecdh|x25519|x448|rsa|ec|ed|ed25519|curve25519)\.(py|java|kt|js|ts|rb)$/i;
const ALGORITHM_CLASS = /^\s*(?:export\s+)?(?:(?:public|final|abstract)\s+)*class\s+_?\w*(DH|ECDH|EC|Ed|XDH|X25519|X448|RSA|Rsa)\w*/m;
const KEM_RULE = /^(rsa|ecdh|dh)$/;

/** An algorithm name as its own token, in snake/kebab case or joined in camel case (KeyTypeRSA2048), not DHCP. */
const ALG = String.raw`(?:(?:\b|_|-|(?<=[a-z0-9]))(?:RSA|ECDH|ECDHE|X25519|DHE?)(?![A-Za-z])|(?:\b|_|-)(?:rsa|ecdh|x25519)(?![a-z]))`;
const CASE_LABEL = new RegExp(String.raw`^\s*case\b[^:]*${ALG}`);
const COMPARISON = new RegExp(String.raw`\b(?:alg|algorithm|keyType|key_type|kty)\b\s*(?:==|===|\.equals\()\s*[^:{]*${ALG}|"[^"]*${ALG}[^"]*"\s*\.equals\(\s*(?:alg|algorithm|keyType|kty)\b`);

const indentOf = (l: string) => l.match(/^[ \t]*/)![0].replace(/\t/g, "    ").length;

/**
 * Whether line `line` (1-based) runs only for a user-chosen algorithm: the line itself, or an enclosing
 * `case` arm / `if` (a line above with a smaller indent, so sibling arms and finished switches don't count),
 * names RSA/ECDH/DH. Also true inside a Go crypto.Decrypter implementation. Stops at the top-level item.
 */
function algorithmDispatch(lines: string[], line: number): boolean {
  const own = lines[line - 1] ?? "";
  if (CASE_LABEL.test(own) || COMPARISON.test(own)) return true;
  let min = indentOf(own);
  for (let i = line - 2; i >= 0 && min > 0; i--) {
    const l = lines[i]!;
    if (l.trim() === "" || indentOf(l) >= min) continue;
    min = indentOf(l);
    if (CASE_LABEL.test(l) || COMPARISON.test(l)) return true;
    // A Go func signature, possibly closing a multi-line parameter list (`) ([]byte, error) {`).
    let f = i;
    if (/^\)/.test(l)) while (f > 0 && f > i - 10 && !/^\s*func\b/.test(lines[f]!)) f--;
    if (/^\s*func\b/.test(lines[f]!)) return /crypto\.DecrypterOpts/.test(lines.slice(f, i + 1).join(" "));
  }
  return false;
}

export function markProtocolImplementations(findings: Finding[], path: string, content: string): Finding[] {
  if (!findings.some((f) => f.fixability === "ai" && KEM_RULE.test(f.primitive))) return findings;
  const lines = content.split("\n");
  const byPath = STANDARD_PATH.test(path) || (ALGORITHM_FILE.test(path) && ALGORITHM_CLASS.test(content));
  return findings.map((f) => {
    if (f.fixability !== "ai" || !KEM_RULE.test(f.primitive)) return f;
    const reason = byPath ? "standard" : algorithmDispatch(lines, f.location.startLine) ? "user-selected" : null;
    if (!reason) return f;
    const note = reason === "standard"
      ? " This code implements a protocol or standard algorithm, so the fix is a new hybrid algorithm at the protocol level (for example mlkem768x25519-sha256 for SSH), not a rewrite of this call."
      : " This branch runs for an algorithm the caller chose, so the fix is offering a hybrid option alongside it, not changing this one.";
    return { ...f, fixability: "manual", message: f.message + note, metadata: { ...f.metadata, protocolImplementation: reason } };
  });
}
