// @ts-nocheck -- scanner fixture, not compiled
import { createSign as createSignature } from "./my-signatures";
import { Vault } from "./vault";

const vault = new Vault();

export async function run(token: string) {
  // Our KMS client exposes encrypt/decrypt/sign; it is not node-forge or WebCrypto.
  const publicKey = await vault.getKey("transit/app");
  const ct = await vault.encrypt("transit/app", Buffer.from(token));
  const sig = createSignature("ed25519-kms").sign(ct);
  const ecdh = { createECDH: () => null };
  ecdh.createECDH();
  return { publicKey, ct, sig, alg: { name: "RSA-OAEP" } };
}
