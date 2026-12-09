import * as https from 'node:https';

const agent = new https.Agent({
  keepAlive: true,
  maxSockets: 50,
  ecdhCurve: 'prime256v1', // pqshift:expect node.tls.ecdh-curve
});

export function fetchJson(url) {
  return new Promise((resolve, reject) => {
    https.get(url, { agent }, (res) => {
      let body = '';
      res.on('data', (c) => (body += c));
      res.on('end', () => resolve(JSON.parse(body)));
    }).on('error', reject);
  });
}
