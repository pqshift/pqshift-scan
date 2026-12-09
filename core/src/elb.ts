/**
 * AWS Elastic Load Balancing (Application and Network Load Balancer) TLS security policies, and the hybrid
 * post-quantum policy that keeps each one's protocols and ciphers while adding ML-KEM key exchange in TLS 1.3.
 *
 * Source: docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html (read Dec 2026).
 * The "-PQ-2025-09" policies add X25519MLKEM768 / SecP256r1MLKEM768 (and SecP384r1MLKEM1024) to TLS 1.3.
 * Shared by the scanner (which policies to flag, and whether a recipe can fix them) and the fixer recipe.
 */

/** The policy a listener gets when none is set through the API, CLI, CloudFormation, CDK or Terraform. */
export const ELB_API_DEFAULT_POLICY = "ELBSecurityPolicy-2016-08";

/** Listener policies with ML-KEM hybrid key exchange (backend-only CNSA 2.0 policies are not listed). */
export const ELB_PQ_POLICIES = [
  "ELBSecurityPolicy-TLS13-1-3-PQ-2025-09",
  "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09",
  "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09",
  "ELBSecurityPolicy-TLS13-1-2-Ext2-PQ-2025-09",
  "ELBSecurityPolicy-TLS13-1-2-Ext1-PQ-2025-09",
  "ELBSecurityPolicy-TLS13-1-0-PQ-2025-09",
  "ELBSecurityPolicy-TLS13-1-3-FIPS-PQ-2025-09",
  "ELBSecurityPolicy-TLS13-1-2-FIPS-PQ-2025-09",
  "ELBSecurityPolicy-TLS13-1-2-Res-FIPS-PQ-2025-09",
  "ELBSecurityPolicy-TLS13-1-2-Ext2-FIPS-PQ-2025-09",
  "ELBSecurityPolicy-TLS13-1-2-Ext1-FIPS-PQ-2025-09",
  "ELBSecurityPolicy-TLS13-1-2-Ext0-FIPS-PQ-2025-09",
  "ELBSecurityPolicy-TLS13-1-0-FIPS-PQ-2025-09",
] as const;
export type ElbPqPolicy = (typeof ELB_PQ_POLICIES)[number];

/**
 * Classical policy -> PQ policy with the same TLS versions and the same TLS 1.2-and-older ciphers (plus TLS 1.3),
 * so no client that connects today is cut off. Policies without such an equivalent are left out: TLS 1.1-minimum
 * policies (the only PQ superset also allows TLS 1.0), the FS-* family and the RFC 9151 / CNSA policies.
 */
export const ELB_PQ_EQUIVALENT: Readonly<Record<string, ElbPqPolicy>> = {
  // Legacy names (no TLS 1.3). Cipher lists match exactly.
  "ELBSecurityPolicy-2016-08": "ELBSecurityPolicy-TLS13-1-0-PQ-2025-09",
  "ELBSecurityPolicy-TLS-1-2-2017-01": "ELBSecurityPolicy-TLS13-1-2-Ext1-PQ-2025-09",
  "ELBSecurityPolicy-TLS-1-2-Ext-2018-06": "ELBSecurityPolicy-TLS13-1-2-Ext2-PQ-2025-09",
  // TLS 1.3 policies: same name with -PQ-2025-09.
  "ELBSecurityPolicy-TLS13-1-3-2021-06": "ELBSecurityPolicy-TLS13-1-3-PQ-2025-09",
  "ELBSecurityPolicy-TLS13-1-2-2021-06": "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09",
  "ELBSecurityPolicy-TLS13-1-2-Res-2021-06": "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09",
  "ELBSecurityPolicy-TLS13-1-2-Ext2-2021-06": "ELBSecurityPolicy-TLS13-1-2-Ext2-PQ-2025-09",
  "ELBSecurityPolicy-TLS13-1-2-Ext1-2021-06": "ELBSecurityPolicy-TLS13-1-2-Ext1-PQ-2025-09",
  "ELBSecurityPolicy-TLS13-1-0-2021-06": "ELBSecurityPolicy-TLS13-1-0-PQ-2025-09",
  // FIPS policies.
  "ELBSecurityPolicy-TLS13-1-3-FIPS-2023-04": "ELBSecurityPolicy-TLS13-1-3-FIPS-PQ-2025-09",
  "ELBSecurityPolicy-TLS13-1-2-FIPS-2023-04": "ELBSecurityPolicy-TLS13-1-2-FIPS-PQ-2025-09",
  "ELBSecurityPolicy-TLS13-1-2-Res-FIPS-2023-04": "ELBSecurityPolicy-TLS13-1-2-Res-FIPS-PQ-2025-09",
  "ELBSecurityPolicy-TLS13-1-2-Ext2-FIPS-2023-04": "ELBSecurityPolicy-TLS13-1-2-Ext2-FIPS-PQ-2025-09",
  "ELBSecurityPolicy-TLS13-1-2-Ext1-FIPS-2023-04": "ELBSecurityPolicy-TLS13-1-2-Ext1-FIPS-PQ-2025-09",
  "ELBSecurityPolicy-TLS13-1-2-Ext0-FIPS-2023-04": "ELBSecurityPolicy-TLS13-1-2-Ext0-FIPS-PQ-2025-09",
  "ELBSecurityPolicy-TLS13-1-0-FIPS-2023-04": "ELBSecurityPolicy-TLS13-1-0-FIPS-PQ-2025-09",
};

/** True for any ML-KEM policy, including ones newer than this table (AWS names them "...-PQ-<yyyy>-<mm>"). */
export function elbPolicyIsPq(name: string): boolean {
  return /-PQ-\d{4}-\d{2}$/.test(name);
}

/** The PQ policy to switch to, or null when there's none without changing who can connect. */
export function elbPqEquivalent(name: string): ElbPqPolicy | null {
  return ELB_PQ_EQUIVALENT[name] ?? null;
}
