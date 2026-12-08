const { db } = require('./db');

let insertAuditStmt;
function getInsertStmt() {
  if (!insertAuditStmt) {
    insertAuditStmt = db.prepare(`
      INSERT INTO audit_logs (
        actor_user_id,
        actor_email,
        action,
        document_id,
        document_name,
        document_owner_id,
        target_user_id,
        target_email,
        details
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
  }
  return insertAuditStmt;
}

/**
 * Record an audit event in SQLite without disrupting the primary request on log failure.
 */
function recordAuditEvent({
  actorUserId = null,
  actorEmail = null,
  action,
  documentId = null,
  documentName = null,
  documentOwnerId = null,
  targetUserId = null,
  targetEmail = null,
  details = null,
}) {
  try {
    getInsertStmt().run(
      actorUserId,
      actorEmail,
      action,
      documentId,
      documentName,
      documentOwnerId,
      targetUserId,
      targetEmail,
      details
    );
  } catch (err) {
    console.error('Failed to record audit event:', err);
  }
}

module.exports = { recordAuditEvent };
