import { ELB_API_DEFAULT_POLICY, elbPolicyIsPq, elbPqEquivalent } from "../../../../core/src/index.ts";
import { parseYaml, type YMap, type YNode, unquote } from "./yaml.ts";

/**
 * AWS Application / Network Load Balancer listener TLS policies in infrastructure-as-code.
 *
 * - Explicit policy, any file: Terraform `ssl_policy = "..."` (aws_lb_listener and module listener maps),
 *   CloudFormation `SslPolicy`, the AWS Load Balancer Controller's `alb.ingress.kubernetes.io/ssl-policy`
 *   and `service.beta.kubernetes.io/aws-load-balancer-ssl-negotiation-policy` annotations.
 * - Missing policy: a Terraform `aws_lb_listener` / `aws_alb_listener` or CloudFormation
 *   `AWS::ElasticLoadBalancingV2::Listener` with protocol HTTPS or TLS and no policy gets the API default,
 *   ELBSecurityPolicy-2016-08, which has no TLS 1.3 and so no hybrid post-quantum key exchange.
 * Policies set from variables / references are skipped (no literal to judge).
 */
export interface ElbHit { ruleId: string; line: number; endLine?: number; snippet: string; metadata: Record<string, unknown> }

export const ELB_RULE_FIXABLE = "config.aws.elb-policy-classical";
export const ELB_RULE_MANUAL = "config.aws.elb-policy-classical-manual";
export const ELB_RULE_DEFAULT = "config.aws.elb-policy-default";

const POLICY_LINE = /(?:\bssl_policy|\bSslPolicy|ssl-policy|ssl-negotiation-policy)["']?\s*[:=]\s*["']?(ELBSecurityPolicy-[A-Za-z0-9-]+)/;

export function isTerraformPath(path: string): boolean { return /\.tf$/i.test(path); }
export function isElbCandidatePath(path: string): boolean {
  return isTerraformPath(path) || /\.(ya?ml|template|json|bicep)$/i.test(path);
}

function policyHit(raw: string, line: number, policy: string): ElbHit | null {
  if (elbPolicyIsPq(policy)) return null;
  const pq = elbPqEquivalent(policy);
  return { ruleId: pq ? ELB_RULE_FIXABLE : ELB_RULE_MANUAL, line, snippet: raw.trim(), metadata: { policy, ...(pq ? { pqPolicy: pq } : {}) } };
}

export function analyzeElb(path: string, content: string): ElbHit[] {
  const tf = isTerraformPath(path);
  const cfn = /AWS::ElasticLoadBalancingV2::Listener/.test(content);
  if (!/ELBSecurityPolicy-/.test(content) && !(tf && /resource\s+"aws_(?:a)?lb_listener"/.test(content)) && !cfn) return [];
  const lines = content.split("\n");
  const hits: ElbHit[] = [];
  lines.forEach((raw, i) => {
    if (/^\s*(#|\/\/)/.test(raw)) return;
    const m = raw.match(POLICY_LINE);
    if (!m) return;
    const h = policyHit(raw, i + 1, m[1]!);
    if (h) hits.push(h);
  });
  if (tf) hits.push(...terraformDefaults(lines));
  else if (cfn && !/\.json$/i.test(path)) hits.push(...cloudFormationDefaults(content, lines));
  return hits;
}

/** aws_lb_listener blocks with protocol HTTPS/TLS and no ssl_policy. */
function terraformDefaults(lines: string[]): ElbHit[] {
  const hits: ElbHit[] = [];
  for (let i = 0; i < lines.length; i++) {
    if (!/^\s*resource\s+"aws_(?:a)?lb_listener"\s+"[^"]+"\s*\{/.test(lines[i]!)) continue;
    let depth = 0;
    let end = i;
    const top: string[] = []; // lines directly inside the resource (nested blocks such as default_action/redirect are deeper)
    for (let j = i; j < lines.length; j++) {
      const code = lines[j]!.replace(/(#|\/\/).*$/, "").replace(/"(?:[^"\\]|\\.)*"/g, '""');
      if (j > i && depth === 1) top.push(lines[j]!);
      depth += (code.match(/\{/g) ?? []).length - (code.match(/\}/g) ?? []).length;
      end = j;
      if (depth <= 0) break;
    }
    const text = top.join("\n");
    const protocol = text.match(/^\s*protocol\s*=\s*"(HTTPS|TLS)"/im)?.[1];
    if (protocol && !/^\s*ssl_policy\s*=/m.test(text)) {
      hits.push({ ruleId: ELB_RULE_DEFAULT, line: i + 1, endLine: end + 1, snippet: lines[i]!.trim(), metadata: { policy: ELB_API_DEFAULT_POLICY, pqPolicy: elbPqEquivalent(ELB_API_DEFAULT_POLICY), protocol, format: "terraform" } });
    }
    i = end;
  }
  return hits;
}

function mapGet(m: YNode | null | undefined, key: string): YNode | null {
  if (!m || m.kind !== "map") return null;
  return (m as YMap).entries.find((e) => e.key === key)?.value ?? null;
}

/** CloudFormation YAML listeners with Protocol HTTPS/TLS and no SslPolicy. */
function cloudFormationDefaults(content: string, lines: string[]): ElbHit[] {
  const root = parseYaml(content);
  const resources = mapGet(root, "Resources");
  if (!resources || resources.kind !== "map") return [];
  const hits: ElbHit[] = [];
  for (const r of resources.entries) {
    const type = mapGet(r.value, "Type");
    if (type?.kind !== "scalar" || unquote(type.value) !== "AWS::ElasticLoadBalancingV2::Listener") continue;
    const props = mapGet(r.value, "Properties");
    if (!props || props.kind !== "map") continue;
    const proto = props.entries.find((e) => e.key === "Protocol");
    if (proto?.value?.kind !== "scalar") continue;
    const protocol = unquote(proto.value.value);
    if (!/^(HTTPS|TLS)$/.test(protocol)) continue;
    if (props.entries.some((e) => e.key === "SslPolicy")) continue;
    hits.push({ ruleId: ELB_RULE_DEFAULT, line: proto.line, snippet: lines[proto.line - 1]!.trim() + ` (${r.key})`, metadata: { policy: ELB_API_DEFAULT_POLICY, pqPolicy: elbPqEquivalent(ELB_API_DEFAULT_POLICY), protocol, format: "cloudformation", resource: r.key } });
  }
  return hits;
}
