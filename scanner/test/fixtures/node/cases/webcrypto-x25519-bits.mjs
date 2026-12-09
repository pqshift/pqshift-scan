import { webcrypto } from 'node:crypto';

const X25519 = { name: 'X25519' };

export async function sharedBits(ourPrivate, theirPublic) {
  const alg = { ...X25519, public: theirPublic };
  return webcrypto.subtle.deriveBits({ name: 'X25519', public: theirPublic }, ourPrivate, 256); // pqshift:expect node.webcrypto.ecdh
}
