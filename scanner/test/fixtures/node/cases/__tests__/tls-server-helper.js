const tls = require('tls');
const { describe: test } = require('mocha');

test('server rejects unknown curves', async () => {
  const server = tls.createServer({ key, cert, ecdhCurve: 'secp521r1' }); // pqshift:expect node.tls.ecdh-curve
  server.close();
});
