const crypto = require('crypto');

const alice = crypto.getDiffieHellman('modp14'); // pqshift:expect node.crypto.dh
alice.generateKeys();
const bob = crypto.createDiffieHellman(alice.getPrime(), alice.getGenerator()); // pqshift:expect node.crypto.dh
bob.generateKeys();

module.exports = { alice, bob };
