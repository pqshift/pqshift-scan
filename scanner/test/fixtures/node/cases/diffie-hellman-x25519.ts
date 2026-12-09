// @ts-nocheck -- scanner fixture, not compiled
import crypto from "crypto";

export function deriveSharedSecret(privateKey: crypto.KeyObject, peerPublicKey: crypto.KeyObject): Buffer {
  // pqshift:expect-next node.crypto.ecdh
  const shared = crypto.diffieHellman({
    privateKey,
    publicKey: peerPublicKey,
  });
  return crypto.createHash("sha256").update(shared).digest();
}
