exports.wrap = (pem, buf) => require('crypto').publicEncrypt(pem, buf); // pqshift:expect node.crypto.rsa-encrypt
