const crypto = require('node:crypto');
const path = require('node:path');
const express = require('express');
const multer = require('multer');
const { query, withTransaction } = require('../db');
const { getDocumentAccess, parsePositiveInt } = require('../access');
const { requireAuth } = require('../middleware/requireAuth');
const { recordAuditEvent } = require('../audit');

const router = express.Router();
router.use(requireAuth);

const MAX_UPLOAD_BYTES =
  Number(process.env.MAX_UPLOAD_BYTES) || 25 * 1024 * 1024;
const VIEW_CSP =
  "default-src 'none'; script-src 'none'; style-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'; sandbox";

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: MAX_UPLOAD_BYTES },
});

function toPublicDocument(doc, permission) {
  return {
    id: doc.id,
    owner_id: doc.owner_id,
    owner_email: doc.owner_email,
    original_name: doc.original_name,
    mime_type: doc.mime_type,
    size_bytes: Number(doc.size_bytes),
    created_at: doc.created_at,
    permission,
  };
}

function sanitizeOriginalName(name) {
  const raw = typeof name === 'string' ? name : 'file';
  const base = path.basename(raw).replace(/[\r\n\0]/g, '').trim();
  return base || 'file';
}

function formatContentDisposition(dispositionType, filename) {
  const asciiFallback =
    filename
      .replace(/["\\\r\n;]/g, '_')
      .replace(/[^\x20-\x7E]/g, '_')
      .trim() || 'file';
  const encoded = encodeURIComponent(filename).replace(
    /['()*!]/g,
    (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`
  );
  return `${dispositionType}; filename="${asciiFallback}"; filename*=UTF-8''${encoded}`;
}

async function resolveAuthorizedAccess(req, res, { requireDownload = false } = {}) {
  const access = await getDocumentAccess(req.user, req.params.id);
  if (!access.exists) {
    res.status(404).json({ error: 'Document not found.' });
    return null;
  }
  if (!access.allowed) {
    await recordAuditEvent({
      actorUserId: req.user.id,
      actorEmail: req.user.email,
      action: 'access.denied',
      documentId: access.document.id,
      documentName: access.document.original_name,
      documentOwnerId: access.document.owner_id,
      details: requireDownload ? 'G1 denied on download' : 'G1 denied on view/metadata',
    });
    res.status(403).json({ error: 'Forbidden.' });
    return null;
  }
  if (requireDownload && !access.canDownload) {
    await recordAuditEvent({
      actorUserId: req.user.id,
      actorEmail: req.user.email,
      action: 'access.denied',
      documentId: access.document.id,
      documentName: access.document.original_name,
      documentOwnerId: access.document.owner_id,
      details: 'G3 view-only share blocked on download',
    });
    res.status(403).json({ error: 'Download permission required.' });
    return null;
  }
  return access;
}

/**
 * Enforce G4: only the document owner or an admin can manage shares or delete the document.
 */
async function resolveOwnerOrAdminAccess(req, res, actionName) {
  const docId = parsePositiveInt(req.params.id);
  if (!docId) {
    res.status(404).json({ error: 'Document not found.' });
    return null;
  }
  const { rows } = await query(
    `
      SELECT
        d.id,
        d.owner_id,
        owner.email AS owner_email,
        d.original_name,
        d.mime_type,
        d.size_bytes,
        d.created_at
      FROM documents d
      JOIN users owner ON owner.id = d.owner_id
      WHERE d.id = $1
    `,
    [docId]
  );
  const doc = rows[0];
  if (!doc) {
    res.status(404).json({ error: 'Document not found.' });
    return null;
  }
  if (doc.owner_id !== req.user.id && req.user.role !== 'admin') {
    await recordAuditEvent({
      actorUserId: req.user.id,
      actorEmail: req.user.email,
      action: 'access.denied',
      documentId: doc.id,
      documentName: doc.original_name,
      documentOwnerId: doc.owner_id,
      details: `G4 owner/admin required for ${actionName}`,
    });
    res
      .status(403)
      .json({ error: 'Only the document owner or an admin can perform this action.' });
    return null;
  }
  return doc;
}

async function serveDocumentFile(req, res, access, { dispositionType, csp, auditAction }) {
  const doc = access.document;
  const { rows } = await query(
    'SELECT content FROM document_blobs WHERE document_id = $1',
    [doc.id]
  );
  const blobRow = rows[0];
  if (!blobRow) {
    return res.status(404).json({ error: 'Stored file not found.' });
  }

  const contentBuf = Buffer.isBuffer(blobRow.content)
    ? blobRow.content
    : Buffer.from(blobRow.content);

  await recordAuditEvent({
    actorUserId: req.user.id,
    actorEmail: req.user.email,
    action: auditAction,
    documentId: doc.id,
    documentName: doc.original_name,
    documentOwnerId: doc.owner_id,
    details: `permission=${access.permission}`,
  });

  res.setHeader('Cache-Control', 'no-store, private');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Content-Type', doc.mime_type || 'application/octet-stream');
  res.setHeader('Content-Length', String(contentBuf.length));
  res.setHeader(
    'Content-Disposition',
    formatContentDisposition(dispositionType, doc.original_name)
  );
  if (csp) {
    res.setHeader('Content-Security-Policy', csp);
  }

  return res.status(200).send(contentBuf);
}

router.post('/', upload.single('file'), async (req, res) => {
  if (!req.file) {
    return res
      .status(400)
      .json({ error: 'File is required (multipart field "file").' });
  }

  const originalName = sanitizeOriginalName(req.file.originalname);
  const storageKey = crypto.randomUUID();
  const mimeType =
    typeof req.file.mimetype === 'string' && req.file.mimetype
      ? req.file.mimetype
      : 'application/octet-stream';
  const sizeBytes = req.file.size;

  const created = await withTransaction(async (client) => {
    const docRes = await client.query(
      `
        INSERT INTO documents (owner_id, original_name, storage_key, mime_type, size_bytes)
        VALUES ($1, $2, $3, $4, $5)
        RETURNING id, owner_id, original_name, mime_type, size_bytes, created_at
      `,
      [req.user.id, originalName, storageKey, mimeType, sizeBytes]
    );
    const docRow = docRes.rows[0];
    await client.query(
      'INSERT INTO document_blobs (document_id, content) VALUES ($1, $2)',
      [docRow.id, req.file.buffer]
    );
    return docRow;
  });

  await recordAuditEvent({
    actorUserId: req.user.id,
    actorEmail: req.user.email,
    action: 'document.upload',
    documentId: created.id,
    documentName: created.original_name,
    documentOwnerId: created.owner_id,
    details: `${created.size_bytes} bytes (${created.mime_type})`,
  });

  return res.status(201).json({
    document: toPublicDocument(
      { ...created, owner_email: req.user.email },
      'owner'
    ),
  });
});

router.get('/', async (req, res) => {
  const { rows } = await query(
    `
      SELECT
        d.id,
        d.owner_id,
        owner.email AS owner_email,
        d.original_name,
        d.mime_type,
        d.size_bytes,
        d.created_at,
        CASE
          WHEN d.owner_id = $1 THEN 'owner'
          ELSE s.permission
        END AS permission
      FROM documents d
      JOIN users owner ON owner.id = d.owner_id
      LEFT JOIN shares s
        ON s.document_id = d.id AND s.user_id = $1
      WHERE d.owner_id = $1 OR s.user_id = $1
      ORDER BY d.id DESC
    `,
    [req.user.id]
  );

  return res.status(200).json({
    documents: rows.map((row) => toPublicDocument(row, row.permission)),
  });
});

router.get('/:id', async (req, res) => {
  const access = await resolveAuthorizedAccess(req, res);
  if (!access) return;
  return res.status(200).json({
    document: toPublicDocument(access.document, access.permission),
  });
});

router.get('/:id/view', async (req, res) => {
  const access = await resolveAuthorizedAccess(req, res);
  if (!access) return;
  return serveDocumentFile(req, res, access, {
    dispositionType: 'inline',
    csp: VIEW_CSP,
    auditAction: 'document.view',
  });
});

router.get('/:id/download', async (req, res) => {
  const access = await resolveAuthorizedAccess(req, res, { requireDownload: true });
  if (!access) return;
  return serveDocumentFile(req, res, access, {
    dispositionType: 'attachment',
    auditAction: 'document.download',
  });
});

router.get('/:id/shares', async (req, res) => {
  const doc = await resolveOwnerOrAdminAccess(req, res, 'list shares');
  if (!doc) return;
  const { rows } = await query(
    `
      SELECT
        s.id,
        s.document_id,
        s.user_id,
        u.email,
        s.permission,
        s.created_at
      FROM shares s
      JOIN users u ON u.id = s.user_id
      WHERE s.document_id = $1
      ORDER BY s.created_at DESC, s.id DESC
    `,
    [doc.id]
  );
  return res.status(200).json({ shares: rows });
});

router.post('/:id/shares', async (req, res) => {
  const doc = await resolveOwnerOrAdminAccess(req, res, 'grant share');
  if (!doc) return;

  const body = req.body || {};
  const permission = body.permission === undefined ? 'view' : body.permission;
  if (permission !== 'view' && permission !== 'download') {
    return res
      .status(400)
      .json({ error: 'Permission must be "view" or "download".' });
  }

  let targetUser = null;
  if (typeof body.email === 'string' && body.email.trim()) {
    const normalizedEmail = body.email.trim().toLowerCase();
    const { rows } = await query(
      'SELECT id, email FROM users WHERE email = $1',
      [normalizedEmail]
    );
    targetUser = rows[0] || null;
  } else if (body.userId !== undefined) {
    const parsedUserId = parsePositiveInt(body.userId);
    if (!parsedUserId) {
      return res.status(400).json({ error: 'Valid userId is required.' });
    }
    const { rows } = await query('SELECT id, email FROM users WHERE id = $1', [
      parsedUserId,
    ]);
    targetUser = rows[0] || null;
  } else {
    return res
      .status(400)
      .json({ error: 'Target user email or userId is required.' });
  }

  if (!targetUser) {
    return res.status(404).json({ error: 'Target user not found.' });
  }
  if (targetUser.id === doc.owner_id) {
    return res
      .status(400)
      .json({ error: 'Cannot share a document with its owner.' });
  }

  await query(
    `
      INSERT INTO shares (document_id, user_id, permission)
      VALUES ($1, $2, $3)
      ON CONFLICT (document_id, user_id)
      DO UPDATE SET permission = EXCLUDED.permission, created_at = NOW()
    `,
    [doc.id, targetUser.id, permission]
  );

  const { rows } = await query(
    `
      SELECT s.id, s.document_id, s.user_id, u.email, s.permission, s.created_at
      FROM shares s
      JOIN users u ON u.id = s.user_id
      WHERE s.document_id = $1 AND s.user_id = $2
    `,
    [doc.id, targetUser.id]
  );
  const share = rows[0];

  await recordAuditEvent({
    actorUserId: req.user.id,
    actorEmail: req.user.email,
    action: 'share.grant',
    documentId: doc.id,
    documentName: doc.original_name,
    documentOwnerId: doc.owner_id,
    targetUserId: targetUser.id,
    targetEmail: targetUser.email,
    details: `permission=${permission}`,
  });

  return res.status(201).json({ share });
});

router.delete('/:id/shares/:userId', async (req, res) => {
  const doc = await resolveOwnerOrAdminAccess(req, res, 'revoke share');
  if (!doc) return;

  const targetUserId = parsePositiveInt(req.params.userId);
  if (!targetUserId) {
    return res.status(400).json({ error: 'Valid userId is required.' });
  }

  const { rows } = await query(
    `
      SELECT s.id, s.document_id, s.user_id, u.email, s.permission
      FROM shares s
      JOIN users u ON u.id = s.user_id
      WHERE s.document_id = $1 AND s.user_id = $2
    `,
    [doc.id, targetUserId]
  );
  const existing = rows[0];
  if (!existing) {
    return res.status(404).json({ error: 'Share not found.' });
  }

  await query('DELETE FROM shares WHERE document_id = $1 AND user_id = $2', [
    doc.id,
    targetUserId,
  ]);

  await recordAuditEvent({
    actorUserId: req.user.id,
    actorEmail: req.user.email,
    action: 'share.revoke',
    documentId: doc.id,
    documentName: doc.original_name,
    documentOwnerId: doc.owner_id,
    targetUserId: existing.user_id,
    targetEmail: existing.email,
    details: `revoked permission=${existing.permission}`,
  });

  return res.status(200).json({
    ok: true,
    document_id: doc.id,
    user_id: targetUserId,
  });
});

router.delete('/:id', async (req, res) => {
  const doc = await resolveOwnerOrAdminAccess(req, res, 'delete document');
  if (!doc) return;

  await query('DELETE FROM documents WHERE id = $1', [doc.id]);

  await recordAuditEvent({
    actorUserId: req.user.id,
    actorEmail: req.user.email,
    action: 'document.delete',
    documentId: doc.id,
    documentName: doc.original_name,
    documentOwnerId: doc.owner_id,
  });

  return res.status(200).json({ ok: true, id: doc.id });
});

module.exports = router;
