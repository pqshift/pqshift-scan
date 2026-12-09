// @ts-nocheck -- scanner fixture, not compiled
import * as nodeCrypto from "node:crypto";

export function sealForServer(pem: string, secret: Uint8Array): string {
  const ct = nodeCrypto.publicEncrypt(pem, secret); // pqshift:expect node.crypto.rsa-encrypt
  return ct.toString("base64");
}
