'use strict';
const tls = require('tls');
const fs = require('fs');

const server = tls.createServer({
  key: fs.readFileSync('server-key.pem'),
  cert: fs.readFileSync('server-cert.pem'),
  ecdhCurve: 'P-256:P-384', // pqshift:expect node.tls.ecdh-curve
  minVersion: 'TLSv1.2',
}, (socket) => {
  socket.write('welcome!\n');
  socket.pipe(socket);
});

server.listen(8000);
