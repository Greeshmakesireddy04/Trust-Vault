const { db } = require('./db');

let findDocWithShareStmt;
function getStmt() {
  if (!findDocWithShareStmt) {
    findDocWithShareStmt = db.prepare(`
      SELECT
        d.id,
        d.owner_id,
        owner.email AS owner_email,
        d.original_name,
        d.storage_key,
        d.mime_type,
        d.size_bytes,
        d.created_at,
        s.permission AS share_permission
      FROM documents d
      JOIN users owner ON owner.id = d.owner_id
      LEFT JOIN shares s
        ON s.document_id = d.id AND s.user_id = ?
      WHERE d.id = ?
    `);
  }
  return findDocWithShareStmt;
}

function parsePositiveInt(value) {
  if (typeof value === 'number') {
    return Number.isSafeInteger(value) && value > 0 ? value : null;
  }
  if (typeof value === 'string' && /^\d+$/.test(value.trim())) {
    const parsed = Number(value.trim());
    return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : null;
  }
  return null;
}

/**
 * Query SQLite live on every request to resolve whether `user` can access `docId`.
 * @param {{ id: number }} user
 * @param {number|string} docId
 */
function getDocumentAccess(user, docId) {
  const denied = {
    exists: false,
    allowed: false,
    permission: null,
    canView: false,
    canDownload: false,
    document: null,
  };

  if (!user || !Number.isInteger(user.id) || user.id <= 0) {
    return denied;
  }

  const parsedDocId = parsePositiveInt(docId);
  if (!parsedDocId) {
    return denied;
  }

  const row = getStmt().get(user.id, parsedDocId);
  if (!row) {
    return denied;
  }

  let permission = null;
  if (row.owner_id === user.id) {
    permission = 'owner';
  } else if (row.share_permission === 'download') {
    permission = 'download';
  } else if (row.share_permission === 'view') {
    permission = 'view';
  }

  const canView = permission !== null;
  const canDownload = permission === 'owner' || permission === 'download';

  return {
    exists: true,
    allowed: canView,
    permission,
    canView,
    canDownload,
    document: {
      id: row.id,
      owner_id: row.owner_id,
      owner_email: row.owner_email,
      original_name: row.original_name,
      storage_key: row.storage_key,
      mime_type: row.mime_type,
      size_bytes: row.size_bytes,
      created_at: row.created_at,
    },
  };
}

module.exports = { getDocumentAccess, parsePositiveInt };
