const { sign } = require('./hmac');
const crypto = require('crypto');

module.exports = function signWebhook(body) {
  const mac = crypto.createHmac('sha256', process.env.WEBHOOK_SECRET).update(body).digest('hex');
  return sign(body, mac);
};
