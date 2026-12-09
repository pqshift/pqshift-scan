const crypto = require('crypto');
const fs = require('fs');

const publicKey = fs.readFileSync('keys/recipient.pub.pem', 'utf8');

function wrapDataKey(dataKey) {
  return crypto.publicEncrypt( // pqshift:expect node.crypto.rsa-encrypt
    { key: publicKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
    dataKey,
  );
}

module.exports = { wrapDataKey };
