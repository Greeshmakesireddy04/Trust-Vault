const express = require('express');
const { db } = require('../db');
const { requireAuth } = require('../middleware/requireAuth');

const router = express.Router();
router.use(requireAuth);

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
          created_at
        FROM audit_logs
        ORDER BY id DESC
        LIMIT 200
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
          created_at
        FROM audit_logs
        WHERE actor_user_id = ?
           OR document_owner_id = ?
           OR target_user_id = ?
        ORDER BY id DESC
        LIMIT 200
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

module.exports = router;
