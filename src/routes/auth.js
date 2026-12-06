const express = require('express');
const { db } = require('../db');
const {
  SESSION_COOKIE_NAME,
  SESSION_TTL_MS,
  hashPassword,
  verifyPassword,
  generateSessionToken,
  hashSessionToken,
  getSessionCookieOptions,
} = require('../auth');

const router = express.Router();

let stmts;
function getStatements() {
  if (!stmts) {
    stmts = {
      insertUser: db.prepare(
        "INSERT INTO users (email, password_hash, role) VALUES (?, ?, 'user')"
      ),
      findUserByEmail: db.prepare(
        'SELECT id, email, password_hash, role FROM users WHERE email = ?'
      ),
      insertSession: db.prepare(
        'INSERT INTO sessions (user_id, token_hash, expires_at) VALUES (?, ?, ?)'
      ),
      deleteSessionByHash: db.prepare(
        'DELETE FROM sessions WHERE token_hash = ?'
      ),
      findSessionWithUser: db.prepare(`
        SELECT s.id AS session_id, s.expires_at, u.id, u.email, u.role
        FROM sessions s
        JOIN users u ON u.id = s.user_id
        WHERE s.token_hash = ?
      `),
    };
  }
  return stmts;
}

function normalizeEmail(value) {
  if (typeof value !== 'string') return '';
  return value.trim().toLowerCase();
}

function isValidEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

function createSessionForUser(res, userId) {
  const { token, tokenHash } = generateSessionToken();
  const expiresAt = new Date(Date.now() + SESSION_TTL_MS).toISOString();
  getStatements().insertSession.run(userId, tokenHash, expiresAt);
  res.cookie(SESSION_COOKIE_NAME, token, getSessionCookieOptions());
}

router.post('/signup', async (req, res) => {
  const body = req.body || {};
  const email = normalizeEmail(body.email);
  const password = typeof body.password === 'string' ? body.password : '';

  if (!isValidEmail(email)) {
    return res.status(400).json({ error: 'A valid email is required.' });
  }
  if (password.length < 8) {
    return res
      .status(400)
      .json({ error: 'Password must be at least 8 characters long.' });
  }

  const passwordHash = await hashPassword(password);

  try {
    // Always force role = 'user' on signup; never trust req.body.role.
    const result = getStatements().insertUser.run(email, passwordHash);
    const user = {
      id: result.lastInsertRowid,
      email,
      role: 'user',
    };
    createSessionForUser(res, user.id);
    return res.status(201).json({ user });
  } catch (err) {
    if (err.code === 'SQLITE_CONSTRAINT_UNIQUE') {
      return res.status(409).json({ error: 'Email is already registered.' });
    }
    throw err;
  }
});

router.post('/login', async (req, res) => {
  const body = req.body || {};
  const email = normalizeEmail(body.email);
  const password = typeof body.password === 'string' ? body.password : '';

  if (!email || !password) {
    return res.status(400).json({ error: 'Email and password are required.' });
  }

  const userRecord = getStatements().findUserByEmail.get(email);
  if (!userRecord) {
    return res.status(401).json({ error: 'Invalid email or password.' });
  }

  const valid = await verifyPassword(password, userRecord.password_hash);
  if (!valid) {
    return res.status(401).json({ error: 'Invalid email or password.' });
  }

  createSessionForUser(res, userRecord.id);
  return res.status(200).json({
    user: {
      id: userRecord.id,
      email: userRecord.email,
      role: userRecord.role,
    },
  });
});

router.post('/logout', (req, res) => {
  const rawToken = req.cookies && req.cookies[SESSION_COOKIE_NAME];
  if (typeof rawToken === 'string' && rawToken.length > 0) {
    getStatements().deleteSessionByHash.run(hashSessionToken(rawToken));
  }

  const { maxAge: _ignored, ...clearOptions } = getSessionCookieOptions();
  res.clearCookie(SESSION_COOKIE_NAME, clearOptions);
  return res.status(200).json({ ok: true });
});

router.get('/me', (req, res) => {
  const rawToken = req.cookies && req.cookies[SESSION_COOKIE_NAME];
  if (typeof rawToken !== 'string' || rawToken.length === 0) {
    return res.status(401).json({ error: 'Unauthorized.' });
  }

  const tokenHash = hashSessionToken(rawToken);
  const session = getStatements().findSessionWithUser.get(tokenHash);
  if (!session) {
    return res.status(401).json({ error: 'Unauthorized.' });
  }

  if (Date.parse(session.expires_at) <= Date.now()) {
    getStatements().deleteSessionByHash.run(tokenHash);
    return res.status(401).json({ error: 'Session expired.' });
  }

  return res.status(200).json({
    user: {
      id: session.id,
      email: session.email,
      role: session.role,
    },
  });
});

module.exports = router;
