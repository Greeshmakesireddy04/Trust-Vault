const { db } = require('../db');
const { SESSION_COOKIE_NAME, hashSessionToken } = require('../auth');

let stmts;
function getStatements() {
  if (!stmts) {
    stmts = {
      findSessionWithUser: db.prepare(`
        SELECT s.id AS session_id, s.expires_at, u.id, u.email, u.role
        FROM sessions s
        JOIN users u ON u.id = s.user_id
        WHERE s.token_hash = ?
      `),
      deleteSessionByHash: db.prepare(
        'DELETE FROM sessions WHERE token_hash = ?'
      ),
    };
  }
  return stmts;
}

/**
 * Verify the HttpOnly session cookie against SQLite and attach req.user.
 */
function requireAuth(req, res, next) {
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

  req.user = {
    id: session.id,
    email: session.email,
    role: session.role,
  };
  return next();
}

module.exports = { requireAuth };
