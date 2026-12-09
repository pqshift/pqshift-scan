// @ts-nocheck -- scanner fixture, not compiled
// API schema versions and feature flags; nothing to do with TLS.
export const apiCompat = {
  minVersion: "2023-10-01",
  maxVersion: "2026-06-01",
  curve: "P-256",
  protocol: "TLSv1.2 is documented in SECURITY.md",
};

export function signPayload(sign: (b: string) => string, body: string) {
  return sign(body);
}
