const { createECDH, createHash } = require('node:crypto');

function handshake(peerPublicKey) {
  const ecdh = createECDH('prime256v1'); // pqshift:expect node.crypto.ecdh
  const ourPublic = ecdh.generateKeys();
  const shared = ecdh.computeSecret(peerPublicKey);
  return { ourPublic, key: createHash('sha256').update(shared).digest() };
}

module.exports = { handshake };
