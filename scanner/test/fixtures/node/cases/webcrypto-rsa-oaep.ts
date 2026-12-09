// @ts-nocheck -- scanner fixture, not compiled
export async function encryptForServer(serverKey: CryptoKey, data: Uint8Array): Promise<ArrayBuffer> {
  return crypto.subtle.encrypt({ name: "RSA-OAEP" }, serverKey, data); // pqshift:expect node.webcrypto.rsa-oaep
}

export async function wrapForServer(aesKey: CryptoKey, serverKey: CryptoKey): Promise<ArrayBuffer> {
  return crypto.subtle.wrapKey("raw", aesKey, serverKey, { name: "RSA-OAEP" }); // pqshift:expect node.webcrypto.rsa-oaep
}
