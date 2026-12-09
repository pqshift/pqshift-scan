// @ts-nocheck -- scanner fixture, not compiled
export async function seal(key: CryptoKey, data: Uint8Array) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, data);
  const bits = await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: iv, info: new Uint8Array() }, key, 256);
  return { iv, ct, bits };
}
