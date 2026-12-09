// @ts-nocheck -- scanner fixture, not compiled
import { privateDecrypt as rsaDecrypt, constants } from "node:crypto";
import { loadPrivateKey } from "./keys";

export async function unwrapSessionKey(wrapped: Buffer): Promise<Buffer> {
  const key = await loadPrivateKey();
  // pqshift:expect-next node.crypto.rsa-encrypt
  return rsaDecrypt({ key, padding: constants.RSA_PKCS1_OAEP_PADDING }, wrapped);
}
