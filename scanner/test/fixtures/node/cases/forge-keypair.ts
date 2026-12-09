// @ts-nocheck -- scanner fixture, not compiled
import forge from "node-forge";

const keypair = forge.pki.rsa.generateKeyPair({ bits: 2048, e: 0x10001 });

export function roundTrip(secret: string): string {
  const ct = keypair.publicKey.encrypt(secret); // pqshift:expect node.forge.rsa-encrypt
  return keypair.privateKey.decrypt(ct); // pqshift:expect node.forge.rsa-encrypt
}
