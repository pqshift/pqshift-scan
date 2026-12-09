const https = require('https');

// "auto" lets OpenSSL pick its default group list (hybrid-first on OpenSSL 3.5).
https.createServer({ ecdhCurve: 'auto', key, cert }, handler).listen(8443);
