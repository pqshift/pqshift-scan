const forge = require('node-forge');

function encryptBlob(key, iv, data) {
  const cipher = forge.cipher.createCipher('AES-GCM', key);
  cipher.start({ iv });
  cipher.update(forge.util.createBuffer(data));
  cipher.finish();
  return { ct: cipher.output.getBytes(), tag: cipher.mode.tag.getBytes() };
}

const md = forge.md.sha256.create();
md.update('abc');

module.exports = { encryptBlob, digest: md.digest().toHex() };
