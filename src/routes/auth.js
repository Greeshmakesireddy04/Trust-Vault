const express = require('express');
const { query } = require('../db');
const {
  SESSION_COOKIE_NAME,
  SESSION_TTL_MS,
  hashPassword,
  verifyPassword,
  generateSessionToken,
  hashSessionToken,
  getSessionCookieOptions,
} = require('../auth');
const { requireAuth } = require('../middleware/requireAuth');
const { recordAuditEvent } = require('../audit');

const router = express.Router();

function normalizeEmail(value) {
  if (typeof value !== 'string') return '';
  return value.trim().toLowerCase();
}

function isValidEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

async function createSessionForUser(req, res, userId) {
  const { token, tokenHash } = generateSessionToken();
  const expiresAt = new Date(Date.now() + SESSION_TTL_MS).toISOString();
  await query(
    'INSERT INTO sessions (user_id, token_hash, expires_at) VALUES ($1, $2, $3)',
    [userId, tokenHash, expiresAt]
  );
  res.cookie(SESSION_COOKIE_NAME, token, getSessionCookieOptions(req));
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
    const { rows } = await query(
      "INSERT INTO users (email, password_hash, role) VALUES ($1, $2, 'user') RETURNING id, email, role",
      [email, passwordHash]
    );
    const user = rows[0];
    await createSessionForUser(req, res, user.id);
    await recordAuditEvent({
      actorUserId: user.id,
      actorEmail: user.email,
      action: 'auth.signup',
    });
    return res.status(201).json({ user });
  } catch (err) {
    if (err.code === '23505') {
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

  const { rows } = await query(
    'SELECT id, email, password_hash, role FROM users WHERE email = $1',
    [email]
  );
  const userRecord = rows[0];
  if (!userRecord) {
    await recordAuditEvent({
      actorEmail: email,
      action: 'auth.login_failed',
      details: 'unknown email',
    });
    return res.status(401).json({ error: 'Invalid email or password.' });
  }

  const valid = await verifyPassword(password, userRecord.password_hash);
  if (!valid) {
    await recordAuditEvent({
      actorUserId: userRecord.id,
      actorEmail: userRecord.email,
      action: 'auth.login_failed',
      details: 'invalid password',
    });
    return res.status(401).json({ error: 'Invalid email or password.' });
  }

  await createSessionForUser(req, res, userRecord.id);
  await recordAuditEvent({
    actorUserId: userRecord.id,
    actorEmail: userRecord.email,
    action: 'auth.login',
  });
  return res.status(200).json({
    user: {
      id: userRecord.id,
      email: userRecord.email,
      role: userRecord.role,
    },
  });
});

router.post('/logout', async (req, res) => {
  const rawToken = req.cookies && req.cookies[SESSION_COOKIE_NAME];
  if (typeof rawToken === 'string' && rawToken.length > 0) {
    const tokenHash = hashSessionToken(rawToken);
    const { rows } = await query(
      `
        SELECT u.id, u.email
        FROM sessions s
        JOIN users u ON u.id = s.user_id
        WHERE s.token_hash = $1
      `,
      [tokenHash]
    );
    await query('DELETE FROM sessions WHERE token_hash = $1', [tokenHash]);
    const sessionUser = rows[0];
    if (sessionUser) {
      await recordAuditEvent({
        actorUserId: sessionUser.id,
        actorEmail: sessionUser.email,
        action: 'auth.logout',
      });
    }
  }

  const { maxAge: _ignored, ...clearOptions } = getSessionCookieOptions(req);
  res.clearCookie(SESSION_COOKIE_NAME, clearOptions);
  return res.status(200).json({ ok: true });
});

router.get('/me', requireAuth, (req, res) => {
  return res.status(200).json({ user: req.user });
});

module.exports = router;
