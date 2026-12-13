const { query } = require('../db');
const { SESSION_COOKIE_NAME, hashSessionToken } = require('../auth');

/**
 * Verify the HttpOnly session cookie against PostgreSQL and attach req.user.
 */
async function requireAuth(req, res, next) {
  const rawToken = req.cookies && req.cookies[SESSION_COOKIE_NAME];
  if (typeof rawToken !== 'string' || rawToken.length === 0) {
    return res.status(401).json({ error: 'Unauthorized.' });
  }

  const tokenHash = hashSessionToken(rawToken);
  const { rows } = await query(
    `
      SELECT s.id AS session_id, s.expires_at, u.id, u.email, u.role
      FROM sessions s
      JOIN users u ON u.id = s.user_id
      WHERE s.token_hash = $1
    `,
    [tokenHash]
  );

  const session = rows[0];
  if (!session) {
    return res.status(401).json({ error: 'Unauthorized.' });
  }

  const expiresMs =
    session.expires_at instanceof Date
      ? session.expires_at.getTime()
      : Date.parse(session.expires_at);
  if (expiresMs <= Date.now()) {
    await query('DELETE FROM sessions WHERE token_hash = $1', [tokenHash]);
    return res.status(401).json({ error: 'Session expired.' });
  }

  req.user = {
    id: session.id,
    email: session.email,
    role: session.role,
  };
  return next();
}

module.exports = { requireAuth };
