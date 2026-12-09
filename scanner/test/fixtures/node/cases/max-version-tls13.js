const tls = require('tls');

const socket = tls.connect({
  host: 'api.example.com',
  port: 443,
  minVersion: 'TLSv1.2',
  maxVersion: 'TLSv1.3',
});
socket.on('secureConnect', () => socket.end());
