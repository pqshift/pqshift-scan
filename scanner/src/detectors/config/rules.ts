import type { RuleMeta } from "../../engine/rule.ts";
import type { ImageKind } from "./images.ts";

const RUNTIME_LANGS = ["go", "node", "java", "python"] as const;
const LANG_LABEL: Record<(typeof RUNTIME_LANGS)[number], string> = { go: "Go", node: "Node.js", java: "JDK", python: "Python/OpenSSL" };

function runtimeRules(source: "docker" | "ci"): RuleMeta[] {
  const where = source === "docker" ? "Docker image" : "CI workflow";
  return [
    ...RUNTIME_LANGS.map((l): RuleMeta => ({
      id: `config.${source}.${l}-runtime-old`,
      // CI runtimes only test the code; what ships is the Docker image or the deploy target. The exception is
      // Go: CI often builds the release binary, and Go's TLS stack is compiled into it.
      primitive: "runtime", usage: "dependency", severity: source === "ci" && l !== "go" ? "low" : "high", fixability: "recipe",
      recipeHint: `${l}.runtime.bump`,
      message: `${where} pins a ${LANG_LABEL[l]} runtime too old to negotiate hybrid post-quantum TLS (X25519MLKEM768); bump it.`,
    })),
    // Base-OS images are only judged in Dockerfiles (a CI job container's system OpenSSL never ships).
    ...(source === "ci" ? [] : [{
      id: `config.${source}.base-openssl-old`,
      primitive: "runtime", usage: "dependency", severity: "high", fixability: "manual",
      message: `${where} uses a base OS whose OpenSSL is older than 3.5, so software linked against it cannot negotiate X25519MLKEM768.`,
    } satisfies RuleMeta]),
  ];
}

export const CONFIG_RULES: RuleMeta[] = [
  ...runtimeRules("docker"),
  ...runtimeRules("ci"),
  {
    id: "config.ssh.kex-classical",
    primitive: "ssh-config", usage: "ssh", severity: "high", fixability: "recipe", recipeHint: "ssh.kex",
    message: "SSH KexAlgorithms is pinned without a post-quantum hybrid; put sntrup761x25519-sha512@openssh.com (OpenSSH 8.5+) or mlkem768x25519-sha256 (OpenSSH 9.9+) first so sessions use hybrid PQ key exchange.",
  },
  {
    id: "config.ssh.kex-removes-pq",
    primitive: "ssh-config", usage: "ssh", severity: "high", fixability: "recipe", recipeHint: "ssh.kex",
    message: "SSH KexAlgorithms removes the post-quantum hybrid algorithms (mlkem768x25519-sha256 / sntrup761x25519-sha512) from the defaults.",
  },
  {
    id: "config.ssh.kex-prefers-classical",
    primitive: "ssh-config", usage: "ssh", severity: "high", fixability: "recipe", recipeHint: "ssh.kex",
    message: "ssh_config moves classical KEX algorithms ahead of mlkem768x25519-sha256 (^ prefix); the client's first mutual algorithm wins, so sessions fall back to classical key exchange.",
  },
  {
    // No recipe id exists yet for server TLS groups; a fixer recipe (e.g. "nginx.ssl-ecdh-curve") can be added later.
    id: "config.nginx.ecdh-curve-classical",
    primitive: "tls-config", usage: "tls-server", severity: "high", fixability: "manual",
    message: "nginx ssl_ecdh_curve pins classical groups only; prepend X25519MLKEM768 (needs OpenSSL >= 3.5) or remove the directive to use the OpenSSL default list.",
  },
  {
    id: "config.tls.tls13-disabled",
    primitive: "tls-config", usage: "tls-server", severity: "high", fixability: "manual",
    message: "TLS 1.3 is disabled; hybrid post-quantum key exchange (X25519MLKEM768) only exists in TLS 1.3. Enable TLSv1.3.",
  },
  {
    id: "config.caddy.curves-classical",
    primitive: "tls-config", usage: "tls-server", severity: "high", fixability: "manual",
    message: "Caddy tls `curves` pins classical curves only; add x25519mlkem768 first or drop `curves` (Caddy 2.10+ enables it by default).",
  },
  {
    id: "config.haproxy.curves-classical",
    primitive: "tls-config", usage: "tls-server", severity: "high", fixability: "manual",
    message: "HAProxy curves list pins classical groups only; prepend X25519MLKEM768 (needs an OpenSSL 3.5 / AWS-LC build).",
  },
  {
    id: "config.apache.groups-classical",
    primitive: "tls-config", usage: "tls-server", severity: "high", fixability: "manual",
    message: "Apache SSLOpenSSLConfCmd Groups/Curves pins classical groups only; prepend X25519MLKEM768 (needs OpenSSL >= 3.5).",
  },
];

export const AWS_ELB_RULES: RuleMeta[] = [
  {
    id: "config.aws.elb-policy-classical",
    primitive: "tls-config", usage: "tls-server", severity: "high", fixability: "recipe", recipeHint: "aws.elb.ssl-policy",
    message: "AWS load balancer TLS policy has no post-quantum key exchange; switch to its -PQ-2025-09 equivalent (same TLS versions and ciphers, plus hybrid ML-KEM in TLS 1.3).",
  },
  {
    id: "config.aws.elb-policy-classical-manual",
    primitive: "tls-config", usage: "tls-server", severity: "high", fixability: "manual",
    message: "AWS load balancer TLS policy has no post-quantum key exchange, and no PQ policy has exactly the same reach; pick one of the ELBSecurityPolicy-TLS13-*-PQ-2025-09 policies (ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09 is the console default).",
  },
  {
    id: "config.aws.elb-policy-default",
    primitive: "tls-config", usage: "tls-server", severity: "high", fixability: "recipe", recipeHint: "aws.elb.ssl-policy",
    message: "HTTPS/TLS load balancer listener sets no TLS policy, so AWS applies ELBSecurityPolicy-2016-08: no TLS 1.3, no post-quantum key exchange. Set ELBSecurityPolicy-TLS13-1-0-PQ-2025-09 (same ciphers, plus TLS 1.3 with hybrid ML-KEM) or a stricter PQ policy.",
  },
];

export const CLOUD_LB_RULES: RuleMeta[] = [
  {
    id: "config.gcp.lb-pq-deferred",
    primitive: "tls-config", usage: "tls-server", severity: "high", fixability: "recipe", recipeHint: "gcp.lb.pq-key-exchange",
    message: "Google Cloud SSL policy sets postQuantumKeyExchange to DEFERRED, which keeps the load balancer from negotiating X25519MLKEM768 until October 2027. Set ENABLED (clients without ML-KEM still use classical key exchange).",
  },
  {
    id: "config.azure.frontdoor-groups-classical",
    primitive: "tls-config", usage: "tls-server", severity: "high", fixability: "recipe", recipeHint: "azure.frontdoor.tls-groups",
    message: "Azure Front Door custom TLS group list (serverTlsGroups) has no ML-KEM hybrid group, so post-quantum key exchange is off. Add X25519MLKEM768 first and keep the classical groups, or use the Standard policy.",
  },
];

export function runtimeRuleId(source: "docker" | "ci", kind: ImageKind): string {
  return kind === "os" ? `config.${source}.base-openssl-old` : `config.${source}.${kind}-runtime-old`;
}

/** Group lists: true when the list already offers an ML-KEM hybrid (or keeps OpenSSL's DEFAULT list) and doesn't remove it. */
export function groupsHaveHybrid(list: string): boolean {
  const toks = list.split(/[\s:,/]+/).map((t) => t.replace(/^[?*]+/, "")).filter(Boolean);
  if (toks.some((t) => t.startsWith("-") && /mlkem/i.test(t))) return false;
  return toks.some((t) => !t.startsWith("-") && (/mlkem/i.test(t) || /^default$/i.test(t)));
}
