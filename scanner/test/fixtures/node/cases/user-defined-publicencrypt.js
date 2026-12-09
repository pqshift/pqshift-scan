// Our own envelope helper; it is *named* publicEncrypt but uses libsodium sealed boxes.
const sodium = require('libsodium-wrappers');

function publicEncrypt(recipientPk, message) {
  return sodium.crypto_box_seal(message, recipientPk);
}

const rsa = { publicEncrypt: (k, m) => publicEncrypt(k, m) };

module.exports = {
  seal: (pk, msg) => publicEncrypt(pk, msg),
  sealViaWrapper: (pk, msg) => rsa.publicEncrypt(pk, msg),
};
