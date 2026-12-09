const crypto = require('node:crypto');

function signManifest(manifest, privateKeyPem) {
  const signer = crypto.createSign('RSA-SHA256'); // pqshift:expect node.crypto.classical-signature
  signer.update(JSON.stringify(manifest));
  signer.end();
  return signer.sign(privateKeyPem, 'base64');
}

module.exports = { signManifest };
