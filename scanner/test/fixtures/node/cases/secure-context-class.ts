// @ts-nocheck -- scanner fixture, not compiled
import { createSecureContext, type SecureContext } from "node:tls";

export class MtlsContextFactory {
  private readonly base = {
    minVersion: "TLSv1.2" as const,
    ecdhCurve: "P-521", // pqshift:expect node.tls.ecdh-curve
  };

  build(key: Buffer, cert: Buffer, ca: Buffer): SecureContext {
    return createSecureContext({ ...this.base, key, cert, ca });
  }
}
