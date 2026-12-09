// @ts-nocheck -- scanner fixture, not compiled
const { subtle } = globalThis.crypto;

export async function deriveAesKey(privateKey: CryptoKey, peer: CryptoKey): Promise<CryptoKey> {
  // pqshift:expect-next node.webcrypto.ecdh
  return subtle.deriveKey(
    { name: "ECDH", public: peer },
    privateKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}
