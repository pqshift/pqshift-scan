/**
 * sshd_config / ssh_config KexAlgorithms.
 *
 * OpenSSH semantics (ssh_config(5)/sshd_config(5); openssh.org/pq.html; release notes 9.0/9.9/10.0):
 * - sntrup761x25519-sha512 is the default since 9.0; mlkem768x25519-sha256 was added in 9.9 and is THE default
 *   KEX since 10.0 ("the hybrid post-quantum algorithm mlkem768x25519-sha256 is now used by default").
 * - "+list" appends to the default set → defaults (with PQ) remain → no finding.
 * - "-list" removes from the default set (wildcards allowed) → finding when it removes mlkem768x25519-sha256.
 * - "^list" moves the listed algorithms to the head of the default set. The negotiated KEX is the first CLIENT
 *   algorithm the server also supports (RFC 4253 §7.1), so a classical "^" head in ssh_config (client) demotes PQ,
 *   while in sshd_config (server) the order is irrelevant → finding only for clients.
 * - A plain list replaces the defaults: finding when it contains no PQ hybrid (mlkem768x25519 / sntrup761x25519);
 *   in a client config, also when a PQ hybrid is present but not first.
 */
const SOURCE_EXT = /\.(py|pyi|go|js|mjs|cjs|ts|tsx|jsx|rb|java|kt|scala|rs|c|h|cc|cpp|hpp|cs|php|swift|m|md|rst|txt|json|lock|pem|pub|key|crt|html|css|svg|png)$/i;

export function isSshPath(path: string): boolean {
  if (/(^|\/)(sshd?_config(\.[^/]*)?|sshd?_config\.d\/[^/]+|\.ssh\/config)$/i.test(path)) return true;
  // Other files in an ssh/ or .ssh/ directory (etc/ssh/ssh_known_hosts, deploy/ssh/server.conf, ...):
  // config-like names only. Source code in a package named ssh (twisted/conch/ssh/_kex.py, ssh/server.go)
  // is not an OpenSSH config file.
  const m = path.match(/(^|\/)\.?ssh\/([^/]+)$/i);
  return !!m && !SOURCE_EXT.test(m[2]!);
}

/** sshd_config, sshd_config.d/*.conf, ssh/sshd_* → server; everything else (ssh_config, ~/.ssh/config) → client. */
function isClient(path: string): boolean {
  return !/sshd/i.test(path);
}

const PQ = /^(mlkem\d+x25519-sha256|sntrup761x25519-sha512(@openssh\.com)?|mlkem.*)$/i;

function patternMatches(pattern: string, name: string): boolean {
  const re = new RegExp("^" + pattern.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".") + "$", "i");
  return re.test(name);
}

export interface SshHit { ruleId: string; line: number; snippet: string; message?: string; metadata: Record<string, unknown> }

export function analyzeSsh(path: string, content: string): SshHit[] {
  if (!/kexalgorithms/i.test(content)) return [];
  const client = isClient(path);
  const hits: SshHit[] = [];
  content.split("\n").forEach((raw, i) => {
    const line = raw.replace(/(^|\s)#.*$/, "");
    const m = line.match(/^\s*KexAlgorithms(?:\s*=\s*|\s+)"?([^"\s]+)"?/i);
    if (!m) return;
    const value = m[1]!;
    const prefix = /^[+\-^]/.test(value) ? value[0] : "";
    const algs = value.slice(prefix ? 1 : 0).split(",").map((s) => s.trim()).filter(Boolean);
    const meta = { algorithms: algs, prefix: prefix || null, side: client ? "client" : "server" };
    const add = (ruleId: string, message?: string) => hits.push({ ruleId, line: i + 1, snippet: raw.trim(), message, metadata: meta });
    if (prefix === "+") return;
    if (prefix === "-") {
      if (algs.some((a) => patternMatches(a, "mlkem768x25519-sha256"))) add("config.ssh.kex-removes-pq");
      return;
    }
    if (prefix === "^") {
      if (client && !PQ.test(algs[0] ?? "")) add("config.ssh.kex-prefers-classical");
      return;
    }
    if (!algs.some((a) => PQ.test(a))) { add("config.ssh.kex-classical"); return; }
    if (client && !PQ.test(algs[0]!)) add("config.ssh.kex-prefers-classical");
  });
  return hits;
}
