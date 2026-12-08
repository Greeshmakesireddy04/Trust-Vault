const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const express = require('express');
const multer = require('multer');
const { db, uploadsDir } = require('../db');
const { getDocumentAccess, parsePositiveInt } = require('../access');
const { requireAuth } = require('../middleware/requireAuth');
const { recordAuditEvent } = require('../audit');

const router = express.Router();
router.use(requireAuth);

const MAX_UPLOAD_BYTES =
  Number(process.env.MAX_UPLOAD_BYTES) || 25 * 1024 * 1024;
const UUID_REGEX =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const VIEW_CSP =
  "default-src 'none'; script-src 'none'; style-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'; sandbox";

const storage = multer.diskStorage({
  destination: (_req, _file, cb) => {
    fs.mkdirSync(uploadsDir, { recursive: true });
    cb(null, uploadsDir);
  },
  filename: (_req, _file, cb) => {
    // Never write the user-supplied filename to disk.
    cb(null, crypto.randomUUID());
  },
});

const upload = multer({
  storage,
  limits: { fileSize: MAX_UPLOAD_BYTES },
});

let stmts;
function getStatements() {
  if (!stmts) {
    stmts = {
      insertDocument: db.prepare(`
        INSERT INTO documents (owner_id, original_name, storage_key, mime_type, size_bytes)
        VALUES (?, ?, ?, ?, ?)
      `),
      findDocumentById: db.prepare(`
        SELECT
          d.id,
          d.owner_id,
          owner.email AS owner_email,
          d.original_name,
          d.storage_key,
          d.mime_type,
          d.size_bytes,
          d.created_at
        FROM documents d
        JOIN users owner ON owner.id = d.owner_id
        WHERE d.id = ?
      `),
      listAccessibleDocuments: db.prepare(`
        SELECT
          d.id,
          d.owner_id,
          owner.email AS owner_email,
          d.original_name,
          d.mime_type,
          d.size_bytes,
          d.created_at,
          CASE
            WHEN d.owner_id = ? THEN 'owner'
            ELSE s.permission
          END AS permission
        FROM documents d
        JOIN users owner ON owner.id = d.owner_id
        LEFT JOIN shares s
          ON s.document_id = d.id AND s.user_id = ?
        WHERE d.owner_id = ? OR s.user_id = ?
        ORDER BY d.id DESC
      `),
      listSharesForDocument: db.prepare(`
        SELECT
          s.id,
          s.document_id,
          s.user_id,
          u.email,
          s.permission,
          s.created_at
        FROM shares s
        JOIN users u ON u.id = s.user_id
        WHERE s.document_id = ?
        ORDER BY s.created_at DESC, s.id DESC
      `),
      findUserByEmail: db.prepare('SELECT id, email FROM users WHERE email = ?'),
      findUserById: db.prepare('SELECT id, email FROM users WHERE id = ?'),
      upsertShare: db.prepare(`
        INSERT INTO shares (document_id, user_id, permission)
        VALUES (?, ?, ?)
        ON CONFLICT(document_id, user_id)
        DO UPDATE SET permission = excluded.permission, created_at = datetime('now')
      `),
      findShareForUser: db.prepare(`
        SELECT s.id, s.document_id, s.user_id, u.email, s.permission, s.created_at
        FROM shares s
        JOIN users u ON u.id = s.user_id
        WHERE s.document_id = ? AND s.user_id = ?
      `),
      deleteShare: db.prepare(
        'DELETE FROM shares WHERE document_id = ? AND user_id = ?'
      ),
      deleteDocumentById: db.prepare('DELETE FROM documents WHERE id = ?'),
    };
  }
  return stmts;
}

function toPublicDocument(doc, permission) {
  return {
    id: doc.id,
    owner_id: doc.owner_id,
    owner_email: doc.owner_email,
    original_name: doc.original_name,
    mime_type: doc.mime_type,
    size_bytes: doc.size_bytes,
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

function resolveSafeStoragePath(storageKey) {
  if (typeof storageKey !== 'string' || !UUID_REGEX.test(storageKey)) {
    return null;
  }
  const baseDir = path.resolve(uploadsDir);
  const resolved = path.resolve(baseDir, storageKey);
  if (!resolved.startsWith(baseDir + path.sep)) {
    return null;
  }
  return resolved;
}

function resolveAuthorizedAccess(req, res, { requireDownload = false } = {}) {
  const access = getDocumentAccess(req.user, req.params.id);
  if (!access.exists) {
    res.status(404).json({ error: 'Document not found.' });
    return null;
  }
  if (!access.allowed) {
    recordAuditEvent({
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
    recordAuditEvent({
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
function resolveOwnerOrAdminAccess(req, res, actionName) {
  const docId = parsePositiveInt(req.params.id);
  if (!docId) {
    res.status(404).json({ error: 'Document not found.' });
    return null;
  }
  const doc = getStatements().findDocumentById.get(docId);
  if (!doc) {
    res.status(404).json({ error: 'Document not found.' });
    return null;
  }
  if (doc.owner_id !== req.user.id && req.user.role !== 'admin') {
    recordAuditEvent({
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

async function serveDocumentFile(res, doc, { dispositionType, csp }) {
  const filePath = resolveSafeStoragePath(doc.storage_key);
  if (!filePath) {
    return res.status(404).json({ error: 'Stored file not found.' });
  }

  let stats;
  try {
    stats = await fs.promises.stat(filePath);
  } catch (err) {
    if (err.code === 'ENOENT') {
      return res.status(404).json({ error: 'Stored file not found.' });
    }
    throw err;
  }

  res.setHeader('Cache-Control', 'no-store, private');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Content-Type', doc.mime_type || 'application/octet-stream');
  res.setHeader('Content-Length', String(stats.size));
  res.setHeader(
    'Content-Disposition',
    formatContentDisposition(dispositionType, doc.original_name)
  );
  if (csp) {
    res.setHeader('Content-Security-Policy', csp);
  }

  const stream = fs.createReadStream(filePath);
  res.on('close', () => {
    if (!stream.destroyed) stream.destroy();
  });
  stream.on('error', (err) => {
    console.error(err);
    if (!res.headersSent) {
      res.status(500).json({ error: 'Failed to read file.' });
    } else {
      res.destroy(err);
    }
  });
  stream.pipe(res);
}

router.post('/', upload.single('file'), (req, res) => {
  if (!req.file) {
    return res
      .status(400)
      .json({ error: 'File is required (multipart field "file").' });
  }

  const originalName = sanitizeOriginalName(req.file.originalname);
  const storageKey = req.file.filename;
  const mimeType =
    typeof req.file.mimetype === 'string' && req.file.mimetype
      ? req.file.mimetype
      : 'application/octet-stream';
  const sizeBytes = req.file.size;

  try {
    const result = getStatements().insertDocument.run(
      req.user.id,
      originalName,
      storageKey,
      mimeType,
      sizeBytes
    );
    const created = getStatements().findDocumentById.get(result.lastInsertRowid);
    recordAuditEvent({
      actorUserId: req.user.id,
      actorEmail: req.user.email,
      action: 'document.upload',
      documentId: created.id,
      documentName: created.original_name,
      documentOwnerId: created.owner_id,
      details: `${created.size_bytes} bytes (${created.mime_type})`,
    });
    return res
      .status(201)
      .json({ document: toPublicDocument(created, 'owner') });
  } catch (err) {
    fs.unlink(req.file.path, () => {});
    throw err;
  }
});

router.get('/', (req, res) => {
  const userId = req.user.id;
  const rows = getStatements().listAccessibleDocuments.all(
    userId,
    userId,
    userId,
    userId
  );
  return res.status(200).json({
    documents: rows.map((row) => toPublicDocument(row, row.permission)),
  });
});

router.get('/:id', (req, res) => {
  const access = resolveAuthorizedAccess(req, res);
  if (!access) return;
  return res.status(200).json({
    document: toPublicDocument(access.document, access.permission),
  });
});

router.get('/:id/view', async (req, res) => {
  const access = resolveAuthorizedAccess(req, res);
  if (!access) return;
  recordAuditEvent({
    actorUserId: req.user.id,
    actorEmail: req.user.email,
    action: 'document.view',
    documentId: access.document.id,
    documentName: access.document.original_name,
    documentOwnerId: access.document.owner_id,
    details: `permission=${access.permission}`,
  });
  return serveDocumentFile(res, access.document, {
    dispositionType: 'inline',
    csp: VIEW_CSP,
  });
});

router.get('/:id/download', async (req, res) => {
  const access = resolveAuthorizedAccess(req, res, { requireDownload: true });
  if (!access) return;
  recordAuditEvent({
    actorUserId: req.user.id,
    actorEmail: req.user.email,
    action: 'document.download',
    documentId: access.document.id,
    documentName: access.document.original_name,
    documentOwnerId: access.document.owner_id,
    details: `permission=${access.permission}`,
  });
  return serveDocumentFile(res, access.document, {
    dispositionType: 'attachment',
  });
});

router.get('/:id/shares', (req, res) => {
  const doc = resolveOwnerOrAdminAccess(req, res, 'list shares');
  if (!doc) return;
  const shares = getStatements().listSharesForDocument.all(doc.id);
  return res.status(200).json({ shares });
});

router.post('/:id/shares', (req, res) => {
  const doc = resolveOwnerOrAdminAccess(req, res, 'grant share');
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
    targetUser = getStatements().findUserByEmail.get(normalizedEmail);
  } else if (body.userId !== undefined) {
    const parsedUserId = parsePositiveInt(body.userId);
    if (!parsedUserId) {
      return res.status(400).json({ error: 'Valid userId is required.' });
    }
    targetUser = getStatements().findUserById.get(parsedUserId);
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

  getStatements().upsertShare.run(doc.id, targetUser.id, permission);
  const share = getStatements().findShareForUser.get(doc.id, targetUser.id);

  recordAuditEvent({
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

router.delete('/:id/shares/:userId', (req, res) => {
  const doc = resolveOwnerOrAdminAccess(req, res, 'revoke share');
  if (!doc) return;

  const targetUserId = parsePositiveInt(req.params.userId);
  if (!targetUserId) {
    return res.status(400).json({ error: 'Valid userId is required.' });
  }

  const existing = getStatements().findShareForUser.get(doc.id, targetUserId);
  if (!existing) {
    return res.status(404).json({ error: 'Share not found.' });
  }

  getStatements().deleteShare.run(doc.id, targetUserId);
  recordAuditEvent({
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
  const doc = resolveOwnerOrAdminAccess(req, res, 'delete document');
  if (!doc) return;

  const filePath = resolveSafeStoragePath(doc.storage_key);
  getStatements().deleteDocumentById.run(doc.id);

  if (filePath) {
    try {
      await fs.promises.unlink(filePath);
    } catch (err) {
      if (err.code !== 'ENOENT') {
        console.error('Failed to unlink deleted document file:', err);
      }
    }
  }

  recordAuditEvent({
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
