const forge = require('node-forge');

function encryptLicense(pem, plaintext) {
  const publicKey = forge.pki.publicKeyFromPem(pem);
  const encrypted = publicKey.encrypt(plaintext, 'RSA-OAEP', { // pqshift:expect node.forge.rsa-encrypt
    md: forge.md.sha256.create(),
  });
  return forge.util.encode64(encrypted);
}

module.exports = { encryptLicense };
