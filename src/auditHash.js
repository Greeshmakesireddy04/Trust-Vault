const crypto = require('node:crypto');

const GENESIS_HASH = '0'.repeat(64);

/**
 * Compute deterministic SHA-256 entry hash linking this audit row to prev_hash.
 */
function computeAuditEntryHash({
  id,
  actor_user_id = null,
  actor_email = null,
  action,
  document_id = null,
  document_name = null,
  document_owner_id = null,
  target_user_id = null,
  target_email = null,
  details = null,
  created_at,
  prev_hash,
}) {
  const canonicalPayload = JSON.stringify([
    id,
    actor_user_id ?? null,
    actor_email ?? null,
    action,
    document_id ?? null,
    document_name ?? null,
    document_owner_id ?? null,
    target_user_id ?? null,
    target_email ?? null,
    details ?? null,
    created_at,
    prev_hash,
  ]);
  return crypto.createHash('sha256').update(canonicalPayload).digest('hex');
}

module.exports = { GENESIS_HASH, computeAuditEntryHash };
