const { db } = require('./db');
const { GENESIS_HASH, computeAuditEntryHash } = require('./auditHash');

let stmts;
let appendAuditTx;

function getStatements() {
  if (!stmts) {
    stmts = {
      getTail: db.prepare(
        'SELECT id, entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1'
      ),
      insertAudit: db.prepare(`
        INSERT INTO audit_logs (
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
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `),
      listAllChronological: db.prepare(`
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
        ORDER BY id ASC
      `),
    };
  }
  return stmts;
}

function getAppendTransaction() {
  if (!appendAuditTx) {
    appendAuditTx = db.transaction((entry) => {
      const { getTail, insertAudit } = getStatements();
      const tail = getTail.get();
      const nextId = tail ? tail.id + 1 : 1;
      const prevHash = tail ? tail.entry_hash : GENESIS_HASH;
      const createdAt = new Date().toISOString();

      const entryHash = computeAuditEntryHash({
        id: nextId,
        actor_user_id: entry.actorUserId,
        actor_email: entry.actorEmail,
        action: entry.action,
        document_id: entry.documentId,
        document_name: entry.documentName,
        document_owner_id: entry.documentOwnerId,
        target_user_id: entry.targetUserId,
        target_email: entry.targetEmail,
        details: entry.details,
        created_at: createdAt,
        prev_hash: prevHash,
      });

      insertAudit.run(
        nextId,
        entry.actorUserId,
        entry.actorEmail,
        entry.action,
        entry.documentId,
        entry.documentName,
        entry.documentOwnerId,
        entry.targetUserId,
        entry.targetEmail,
        entry.details,
        createdAt,
        prevHash,
        entryHash
      );

      return { id: nextId, prev_hash: prevHash, entry_hash: entryHash };
    });
  }
  return appendAuditTx;
}

/**
 * Append a tamper-evident, hash-chained audit entry inside a BEGIN IMMEDIATE transaction.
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
    // Use BEGIN IMMEDIATE so concurrent writers serialize cleanly when linking prev_hash.
    return getAppendTransaction().immediate({
      actorUserId,
      actorEmail,
      action,
      documentId,
      documentName,
      documentOwnerId,
      targetUserId,
      targetEmail,
      details,
    });
  } catch (err) {
    console.error('Failed to record audit event:', err);
    return null;
  }
}

/**
 * Recompute and verify the entire audit_logs SHA-256 hash chain from genesis to head.
 */
function verifyAuditChain() {
  const rows = getStatements().listAllChronological.all();
  let expectedPrevHash = GENESIS_HASH;

  for (let i = 0; i < rows.length; i += 1) {
    const row = rows[i];
    if (row.prev_hash !== expectedPrevHash) {
      return {
        valid: false,
        checkedCount: i + 1,
        totalCount: rows.length,
        brokenAtId: row.id,
        reason: 'prev_hash mismatch',
      };
    }

    const expectedHash = computeAuditEntryHash(row);
    if (row.entry_hash !== expectedHash) {
      return {
        valid: false,
        checkedCount: i + 1,
        totalCount: rows.length,
        brokenAtId: row.id,
        reason: 'entry_hash mismatch',
      };
    }

    expectedPrevHash = row.entry_hash;
  }

  return {
    valid: true,
    checkedCount: rows.length,
    totalCount: rows.length,
    brokenAtId: null,
    headHash: expectedPrevHash,
  };
}

module.exports = { recordAuditEvent, verifyAuditChain };
