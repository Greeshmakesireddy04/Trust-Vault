const crypto = require('node:crypto');
const { promisify } = require('node:util');

const scryptAsync = promisify(crypto.scrypt);

const SESSION_COOKIE_NAME = 'tv_session';
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000; // 7 days
const SCRYPT_KEYLEN = 64;

/**
 * Hash a plaintext password with a random 16-byte per-user salt using crypto.scrypt.
 * @param {string} password
 * @returns {Promise<string>}
 */
async function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derivedKey = await scryptAsync(password, salt, SCRYPT_KEYLEN);
  return `${salt}:${derivedKey.toString('hex')}`;
}

/**
 * Verify a plaintext password against a stored `salt:hash` string.
 * @param {string} password
 * @param {string} storedHash
 * @returns {Promise<boolean>}
 */
async function verifyPassword(password, storedHash) {
  const parts = typeof storedHash === 'string' ? storedHash.split(':') : [];
  if (parts.length !== 2) return false;

  const [salt, keyHex] = parts;
  const expectedKey = Buffer.from(keyHex, 'hex');
  const derivedKey = await scryptAsync(password, salt, expectedKey.length);

  if (derivedKey.length !== expectedKey.length) return false;
  return crypto.timingSafeEqual(derivedKey, expectedKey);
}

/**
 * Generate a random session token and its SHA-256 hash for DB storage.
 */
function generateSessionToken() {
  const token = crypto.randomBytes(32).toString('hex');
  const tokenHash = hashSessionToken(token);
  return { token, tokenHash };
}

/**
 * Hash a raw session token with SHA-256.
 * @param {string} token
 * @returns {string}
 */
function hashSessionToken(token) {
  return crypto.createHash('sha256').update(token).digest('hex');
}

function getSessionCookieOptions(req) {
  const forceSecure = process.env.COOKIE_SECURE;
  const secure =
    forceSecure === 'true'
      ? true
      : forceSecure === 'false'
        ? false
        : process.env.NODE_ENV === 'production' && (!req || Boolean(req.secure));

  return {
    httpOnly: true,
    sameSite: 'lax',
    secure,
    path: '/',
    maxAge: SESSION_TTL_MS,
  };
}

module.exports = {
  SESSION_COOKIE_NAME,
  SESSION_TTL_MS,
  hashPassword,
  verifyPassword,
  generateSessionToken,
  hashSessionToken,
  getSessionCookieOptions,
};
