const { query, withTransaction } = require('./db');
const { GENESIS_HASH, computeAuditEntryHash } = require('./auditHash');

/**
 * Append a tamper-evident, hash-chained audit entry inside a locked PostgreSQL transaction.
 */
async function recordAuditEvent({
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
    return await withTransaction(async (client) => {
      // Serialize concurrent audit writers so prev_hash links deterministically.
      await client.query('LOCK TABLE audit_logs IN EXCLUSIVE MODE');

      const { rows } = await client.query(
        'SELECT id, entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1'
      );
      const tail = rows[0];
      const nextId = tail ? tail.id + 1 : 1;
      const prevHash = tail ? tail.entry_hash : GENESIS_HASH;
      const createdAt = new Date().toISOString();

      const entryHash = computeAuditEntryHash({
        id: nextId,
        actor_user_id: actorUserId,
        actor_email: actorEmail,
        action,
        document_id: documentId,
        document_name: documentName,
        document_owner_id: documentOwnerId,
        target_user_id: targetUserId,
        target_email: targetEmail,
        details,
        created_at: createdAt,
        prev_hash: prevHash,
      });

      await client.query(
        `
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
          ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
        `,
        [
          nextId,
          actorUserId,
          actorEmail,
          action,
          documentId,
          documentName,
          documentOwnerId,
          targetUserId,
          targetEmail,
          details,
          createdAt,
          prevHash,
          entryHash,
        ]
      );

      return { id: nextId, prev_hash: prevHash, entry_hash: entryHash };
    });
  } catch (err) {
    console.error('Failed to record audit event:', err);
    return null;
  }
}

/**
 * Recompute and verify the entire audit_logs SHA-256 hash chain from genesis to head.
 */
async function verifyAuditChain() {
  const { rows } = await query(`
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
  `);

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
