const tls = require('tls');

// Operators choose the groups at deploy time; nothing pinned in code.
const server = tls.createServer({
  key: process.env.TLS_KEY,
  cert: process.env.TLS_CERT,
  ecdhCurve: process.env.TLS_ECDH_CURVE,
});
server.listen(Number(process.env.PORT));
