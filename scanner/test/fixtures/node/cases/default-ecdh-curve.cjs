const tls = require('node:tls');

// Interop with an old load balancer that only speaks NIST curves.
tls.DEFAULT_ECDH_CURVE = 'P-256:P-384'; // pqshift:expect node.tls.ecdh-curve

module.exports = require('./server');
