const express = require('express');
const { db } = require('../db');
const { requireAuth } = require('../middleware/requireAuth');
const { verifyAuditChain } = require('../audit');

const router = express.Router();
router.use(requireAuth);

// Reject any attempt to mutate or delete audit entries over HTTP.
router.use((req, res, next) => {
  if (
    req.method === 'PUT' ||
    req.method === 'PATCH' ||
    req.method === 'DELETE'
  ) {
    res.setHeader('Allow', 'GET');
    return res
      .status(405)
      .json({ error: 'Method not allowed. Audit logs are append-only.' });
  }
  return next();
});

let stmts;
function getStatements() {
  if (!stmts) {
    stmts = {
      listAllLogs: db.prepare(`
        SELECT
          id,
          actor_user_id,
          actor_email,
          action,
          document_id,
          document_name,
          document_owner_id,
          target_user_id,
          target_email,
          details,
          created_at,
          prev_hash,
          entry_hash
        FROM audit_logs
        ORDER BY id DESC
        LIMIT 500
      `),
      listUserLogs: db.prepare(`
        SELECT
          id,
          actor_user_id,
          actor_email,
          action,
          document_id,
          document_name,
          document_owner_id,
          target_user_id,
          target_email,
          details,
          created_at,
          prev_hash,
          entry_hash
        FROM audit_logs
        WHERE actor_user_id = ?
           OR document_owner_id = ?
           OR target_user_id = ?
        ORDER BY id DESC
        LIMIT 500
      `),
    };
  }
  return stmts;
}

router.get('/', (req, res) => {
  const logs =
    req.user.role === 'admin'
      ? getStatements().listAllLogs.all()
      : getStatements().listUserLogs.all(req.user.id, req.user.id, req.user.id);

  return res.status(200).json({ logs });
});

router.get('/verify', (_req, res) => {
  const result = verifyAuditChain();
  return res.status(200).json(result);
});

module.exports = router;
