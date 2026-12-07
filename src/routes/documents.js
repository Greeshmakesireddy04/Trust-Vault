const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const express = require('express');
const multer = require('multer');
const { db, uploadsDir } = require('../db');
const { getDocumentAccess } = require('../access');
const { requireAuth } = require('../middleware/requireAuth');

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
        SELECT id, owner_id, original_name, mime_type, size_bytes, created_at
        FROM documents
        WHERE id = ?
      `),
      listAccessibleDocuments: db.prepare(`
        SELECT
          d.id,
          d.owner_id,
          d.original_name,
          d.mime_type,
          d.size_bytes,
          d.created_at,
          CASE
            WHEN d.owner_id = ? THEN 'owner'
            ELSE s.permission
          END AS permission
        FROM documents d
        LEFT JOIN shares s
          ON s.document_id = d.id AND s.user_id = ?
        WHERE d.owner_id = ? OR s.user_id = ?
        ORDER BY d.id DESC
      `),
    };
  }
  return stmts;
}

function toPublicDocument(doc, permission) {
  return {
    id: doc.id,
    owner_id: doc.owner_id,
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
  const asciiFallback = filename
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
    res.status(403).json({ error: 'Forbidden.' });
    return null;
  }
  if (requireDownload && !access.canDownload) {
    res.status(403).json({ error: 'Download permission required.' });
    return null;
  }
  return access;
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
  return serveDocumentFile(res, access.document, {
    dispositionType: 'inline',
    csp: VIEW_CSP,
  });
});

router.get('/:id/download', async (req, res) => {
  const access = resolveAuthorizedAccess(req, res, { requireDownload: true });
  if (!access) return;
  return serveDocumentFile(res, access.document, {
    dispositionType: 'attachment',
  });
});

module.exports = router;
