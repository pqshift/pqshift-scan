import type { RuleMeta } from "../../engine/rule.ts";

/**
 * Java/Kotlin rule metadata. Only rules with a recipe from the shared table carry a recipeHint.
 *
 * Deliberately NOT flagged: KeyPairGenerator.getInstance("RSA"|"EC"|...). A key pair alone does not
 * say whether it is used for signatures (no harvest-now-decrypt-later exposure) or for encryption /
 * key agreement; we flag the use sites instead (Cipher, KeyAgreement, Signature, BC engines), which
 * is where a fix would actually go.
 */
export const R = {
  namedGroups: "java.jsse.named-groups",
  nettyGroups: "java.netty.groups-classical",
  tls12Only: "java.tls.protocols-tls12-only",
  noTls13Ciphers: "java.tls.ciphers-no-tls13",
  rsaEncrypt: "java.crypto.rsa-encrypt",
  ecies: "java.crypto.ecies",
  ecdh: "java.crypto.ecdh",
  dh: "java.crypto.dh",
  rsaSig: "java.crypto.rsa-signature",
  ecSig: "java.crypto.ecdsa-signature",
  jwtRsa: "java.jwt.rsa-signature",
  jwtEc: "java.jwt.ecdsa-signature",
  jweRsa: "java.jwt.jwe-rsa",
  jweEcdh: "java.jwt.jwe-ecdh",
  runtime: "java.runtime.no-hybrid-pq",
} as const;

export const JAVA_RULES: RuleMeta[] = [
  {
    id: R.namedGroups, primitive: "tls-config", usage: "tls-client", severity: "high", fixability: "recipe",
    recipeHint: "java.jsse.named-groups",
    message: "JSSE named groups are pinned to classical groups only; put X25519MLKEM768 first (JDK 27+, 25.0.5+, or BCJSSE 1.81+).",
  },
  {
    id: R.nettyGroups, primitive: "tls-config", usage: "tls-client", severity: "high", fixability: "ai",
    message: "Netty OpenSSL GROUPS option pins classical key-exchange groups; add X25519MLKEM768 so hybrid PQ can be negotiated.",
  },
  {
    id: R.tls12Only, primitive: "tls-config", usage: "tls-client", severity: "high", fixability: "ai",
    message: "TLS is restricted to TLS 1.2 or older; hybrid PQ key exchange (X25519MLKEM768) needs TLS 1.3 enabled.",
  },
  {
    id: R.noTls13Ciphers, primitive: "tls-config", usage: "tls-client", severity: "high", fixability: "ai",
    message: "Cipher suite list has no TLS 1.3 suites, which disables TLS 1.3 and with it hybrid PQ key exchange.",
  },
  {
    id: R.rsaEncrypt, primitive: "rsa", usage: "key-wrapping", severity: "high", fixability: "ai",
    message: "RSA encryption/key transport is exposed to harvest-now-decrypt-later; move to a hybrid ML-KEM scheme (JDK KEM API or Bouncy Castle).",
  },
  {
    id: R.ecies, primitive: "ecdh", usage: "key-wrapping", severity: "high", fixability: "ai",
    message: "ECIES encryption relies on classical ECDH; combine with ML-KEM-768 for a hybrid KEM.",
  },
  {
    id: R.ecdh, primitive: "ecdh", usage: "key-exchange", severity: "high", fixability: "ai",
    message: "Classical (EC/X25519) key agreement; add an ML-KEM hybrid (JDK 24+ KEM API or Bouncy Castle).",
  },
  {
    id: R.dh, primitive: "dh", usage: "key-exchange", severity: "high", fixability: "ai",
    message: "Finite-field Diffie-Hellman key agreement; add an ML-KEM hybrid (JDK 24+ KEM API or Bouncy Castle).",
  },
  {
    id: R.rsaSig, primitive: "rsa", usage: "signature", severity: "medium", fixability: "manual",
    message: "RSA signature. No retroactive risk; plan ML-DSA once your verifiers support it.",
  },
  {
    id: R.ecSig, primitive: "ecdsa", usage: "signature", severity: "medium", fixability: "manual",
    message: "ECDSA/EdDSA/DSA signature. No retroactive risk; plan ML-DSA once your verifiers support it.",
  },
  {
    id: R.jwtRsa, primitive: "rsa", usage: "signature", severity: "medium", fixability: "manual",
    message: "JWT signed with an RSA algorithm (RS*/PS*); plan a migration to ML-DSA JWS once your issuers/verifiers support it.",
  },
  {
    id: R.jwtEc, primitive: "ecdsa", usage: "signature", severity: "medium", fixability: "manual",
    message: "JWT signed with ECDSA/EdDSA (ES*/EdDSA); plan a migration to ML-DSA JWS once your issuers/verifiers support it.",
  },
  {
    id: R.jweRsa, primitive: "rsa", usage: "key-wrapping", severity: "high", fixability: "manual",
    message: "JWE key wrapping with RSA (RSA-OAEP/RSA1_5) is exposed to harvest-now-decrypt-later.",
  },
  {
    id: R.jweEcdh, primitive: "ecdh", usage: "key-wrapping", severity: "high", fixability: "manual",
    message: "JWE key agreement with ECDH-ES is exposed to harvest-now-decrypt-later.",
  },
  {
    id: R.runtime, primitive: "runtime", usage: "dependency", severity: "high", fixability: "recipe",
    recipeHint: "java.runtime.bump",
    message: "Pinned JDK has no hybrid PQ TLS (X25519MLKEM768 ships in JDK 27 and JDK 25.0.5+); move to JDK 25 (latest update) or newer.",
  },
];
