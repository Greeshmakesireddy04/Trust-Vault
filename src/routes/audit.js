const express = require('express');
const { query } = require('../db');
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

const AUDIT_COLUMNS = `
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
`;

router.get('/', async (req, res) => {
  const { rows } =
    req.user.role === 'admin'
      ? await query(
          `SELECT ${AUDIT_COLUMNS} FROM audit_logs ORDER BY id DESC LIMIT 500`
        )
      : await query(
          `
            SELECT ${AUDIT_COLUMNS}
            FROM audit_logs
            WHERE actor_user_id = $1
               OR document_owner_id = $1
               OR target_user_id = $1
            ORDER BY id DESC
            LIMIT 500
          `,
          [req.user.id]
        );

  return res.status(200).json({ logs: rows });
});

router.get('/verify', async (_req, res) => {
  const result = await verifyAuditChain();
  return res.status(200).json(result);
});

module.exports = router;
