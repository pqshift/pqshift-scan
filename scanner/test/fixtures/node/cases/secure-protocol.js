const https = require('https');

const req = https.request({
  hostname: 'legacy.internal',
  port: 443,
  path: '/soap',
  method: 'POST',
  secureProtocol: 'TLSv1_2_method', // pqshift:expect node.tls.max-version-blocks-hybrid
}, (res) => res.resume());
req.end();
