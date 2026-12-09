// @ts-nocheck -- scanner fixture, not compiled
import { sign, generateKeyPairSync } from "node:crypto";

const { privateKey } = generateKeyPairSync("ed25519");

export function signEvent(payload: Buffer): Buffer {
  return sign(null, payload, privateKey); // pqshift:expect node.crypto.classical-signature
}

export function signWithEc(payload: Buffer, ecKey: string): Buffer {
  return sign("sha256", payload, ecKey); // pqshift:expect node.crypto.classical-signature
}
