const http2 = require('http2');
const fs = require('fs');

const server = http2.createSecureServer({
  key: fs.readFileSync('localhost-privkey.pem'),
  cert: fs.readFileSync('localhost-cert.pem'),
  ecdhCurve: process.env.ECDH_CURVE || 'secp384r1', // pqshift:expect node.tls.ecdh-curve
});
server.on('stream', (stream) => stream.respond({ ':status': 200 }));
server.listen(8443);
