/**
 * Ids of the deterministic fixes a finding can point to (Finding.recipeHint).
 * test/recipe-ids.test.ts checks every recipe rule against this list.
 */
export const RECIPE_IDS = [
  "go.tls.add-x25519mlkem768",
  "python.ssl.groups",
  "node.tls.ecdh-curve",
  "java.jsse.named-groups",
  "go.runtime.bump",
  "node.runtime.bump",
  "java.runtime.bump",
  "python.runtime.bump",
  "ssh.kex",
  "aws.elb.ssl-policy",
  "gcp.lb.pq-key-exchange",
  "azure.frontdoor.tls-groups",
] as const;
export type RecipeId = (typeof RECIPE_IDS)[number];
