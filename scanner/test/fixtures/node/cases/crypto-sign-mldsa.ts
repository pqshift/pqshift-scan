// @ts-nocheck -- scanner fixture, not compiled
import { sign, generateKeyPairSync } from "node:crypto";

// Post-quantum signatures (Node >= 24.7 with OpenSSL 3.5).
const { privateKey } = generateKeyPairSync("ml-dsa-65");

export function signRelease(artifact: Buffer): Buffer {
  return sign(null, artifact, privateKey);
}
