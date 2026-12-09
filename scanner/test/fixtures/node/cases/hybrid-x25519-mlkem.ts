// @ts-nocheck -- scanner fixture, not compiled
import crypto from "node:crypto";

// Already hybrid: X25519 combined with ML-KEM-768 (Node >= 24.7).
export function hybridEncapsulate(peerX25519: crypto.KeyObject, peerMlKem: crypto.KeyObject, ours: crypto.KeyObject) {
  const classical = crypto.diffieHellman({ privateKey: ours, publicKey: peerX25519 });
  const { sharedKey, ciphertext } = crypto.encapsulate(peerMlKem);
  const key = crypto.createHash("sha256").update(Buffer.concat([sharedKey, classical])).digest();
  return { key, ciphertext };
}
