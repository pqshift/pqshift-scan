const jwt = require('jsonwebtoken');

// Symmetric HMAC: not quantum-vulnerable in the HNDL sense (Grover only halves the margin).
function issue(userId) {
  return jwt.sign({ sub: userId }, process.env.JWT_SECRET, { algorithm: 'HS256', expiresIn: '1h' });
}

function issueDefault(userId) {
  return jwt.sign({ sub: userId }, process.env.JWT_SECRET);
}

module.exports = { issue, issueDefault };
