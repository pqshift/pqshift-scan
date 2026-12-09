/**
 * Google Cloud and Azure load balancer settings that keep hybrid post-quantum key exchange off.
 *
 * - Google Cloud SSL policies (docs.cloud.google.com/load-balancing/docs/post-quantum-tls, Dec 2026):
 *   `postQuantumKeyExchange` is DEFAULT | ENABLED | DEFERRED. DEFAULT (or no SSL policy) has offered
 *   X25519MLKEM768 since October 2026; DEFERRED blocks it until October 2027. Terraform / Pulumi spell it
 *   `post_quantum_key_exchange` / `postQuantumKeyExchange`, gcloud `--post-quantum-key-exchange`.
 * - Azure Front Door custom domains (Microsoft.Cdn/profiles/customDomains 2026-07-01, tlsSettings):
 *   `serverTlsGroupPolicy` Standard (default, includes X25519MLKEM768 and SecP256r1MLKEM768) | Enhanced |
 *   Custom, with `serverTlsGroups` listing the groups for Custom. A Custom list with no ML-KEM group turns PQ off.
 */
export interface CloudLbHit { ruleId: string; line: number; snippet: string; metadata: Record<string, unknown> }

export const GCP_RULE = "config.gcp.lb-pq-deferred";
export const AZURE_RULE = "config.azure.frontdoor-groups-classical";

export const GCP_DEFERRED = /((?:post_quantum_key_exchange|postQuantumKeyExchange|post-quantum-key-exchange)["']?\s*[:=]\s*["']?)DEFERRED\b/;

/** The `[...]` array that follows `serverTlsGroups` at `index` in `src`: [start of '[', index of ']'] or null. */
export function groupsArray(src: string, index: number): [number, number] | null {
  const open = src.indexOf("[", index);
  if (open < 0 || /[^\s:="']/.test(src.slice(index, open).replace(/^["']?serverTlsGroups["']?/, ""))) return null;
  const close = src.indexOf("]", open);
  return close < 0 ? null : [open, close];
}

export function analyzeCloudLb(content: string): CloudLbHit[] {
  const hits: CloudLbHit[] = [];
  const lines = content.split("\n");
  if (/DEFERRED/.test(content)) {
    lines.forEach((raw, i) => {
      if (/^\s*(#|\/\/)/.test(raw)) return;
      if (GCP_DEFERRED.test(raw)) hits.push({ ruleId: GCP_RULE, line: i + 1, snippet: raw.trim(), metadata: { cloud: "gcp", value: "DEFERRED" } });
    });
  }
  if (/serverTlsGroups/.test(content)) {
    for (const m of content.matchAll(/["']?serverTlsGroups["']?/g)) {
      const span = groupsArray(content, m.index!);
      if (!span) continue;
      const groups = [...content.slice(span[0], span[1]).matchAll(/["']([A-Za-z0-9]+)["']/g)].map((g) => g[1]!);
      if (groups.length === 0 || groups.some((g) => /mlkem/i.test(g))) continue;
      const line = content.slice(0, m.index!).split("\n").length;
      hits.push({ ruleId: AZURE_RULE, line, snippet: lines[line - 1]!.trim(), metadata: { cloud: "azure", groups } });
    }
  }
  return hits;
}
