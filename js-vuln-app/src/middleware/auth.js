// CWE-798: Hardcoded credentials / JWT secret
// CWE-327: Weak crypto (MD5 for passwords, none algorithm for JWT)
// CWE-330: Math.random() for token generation
const jwt = require('jsonwebtoken');
const crypto = require('crypto');

// CWE-798: Hardcoded JWT secret
const JWT_SECRET = 'secret123';
const ADMIN_PASSWORD = 'admin';

// CWE-327: MD5 for password hashing — broken algorithm
function hashPassword(password) {
  return crypto.createHash('md5').update(password).digest('hex'); // SINK: broken algo (CWE-327)
}

// CWE-330: Math.random() used for session token — not cryptographically secure
function generateSessionToken() {
  return Math.random().toString(36).substring(2); // SINK: weak random (CWE-330)
}

// CWE-327: JWT with 'none' algorithm accepted — allows token forgery
function verifyToken(token) {
  return jwt.verify(token, JWT_SECRET, { algorithms: ['HS256', 'none'] }); // SINK: accepts 'none'
}

// CWE-798: Hardcoded API key used for external service
const PAYMENT_API_KEY = 'pk_live_abc123xyz987_HARDCODED';

function callPaymentService(amount) {
  return fetch('https://payments.internal/charge', {
    method: 'POST',
    headers: { 'Authorization': `Bearer ${PAYMENT_API_KEY}` }, // SINK: hardcoded key (CWE-798)
    body: JSON.stringify({ amount })
  });
}

module.exports = { hashPassword, generateSessionToken, verifyToken, callPaymentService };
