const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'trust-vault-docs-'));
const uploadsDir = path.join(tempDir, 'uploads');
process.env.DB_PATH = path.join(tempDir, 'test.db');
process.env.UPLOAD_DIR = uploadsDir;

const { db, runMigrations } = require('../src/db');
const { createApp } = require('../src/app');
const { getDocumentAccess } = require('../src/access');

let server;
let baseUrl;

test.before(async () => {
  runMigrations();
  const app = createApp();
  await new Promise((resolve) => {
    server = app.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      baseUrl = `http://127.0.0.1:${port}`;
      resolve();
    });
  });
});

test.after(async () => {
  if (server) {
    await new Promise((resolve) => server.close(resolve));
  }
  db.close();
  fs.rmSync(tempDir, { recursive: true, force: true });
});

async function signupUser(email, password = 'SuperSecretPassword123') {
  const res = await fetch(`${baseUrl}/api/auth/signup`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, password }),
  });
  assert.equal(res.status, 201);
  const body = await res.json();
  const cookie = res.headers.get('set-cookie').split(';')[0];
  return { user: body.user, cookie };
}

test('private document upload, UUID disk storage, G1/G3 access control, and security headers', async () => {
  const alice = await signupUser('alice@example.com');
  const bob = await signupUser('bob@example.com');

  // 1. Unauthenticated upload/read blocked with 401
  const unauthList = await fetch(`${baseUrl}/api/documents`);
  assert.equal(unauthList.status, 401);

  const unauthForm = new FormData();
  unauthForm.append('file', new Blob(['secret'], { type: 'text/plain' }), 'secret.txt');
  const unauthUpload = await fetch(`${baseUrl}/api/documents`, {
    method: 'POST',
    body: unauthForm,
  });
  assert.equal(unauthUpload.status, 401);

  // 2. Owner uploads a file; stored with random UUID filename on disk
  const payloadContent = 'Confidential vault document contents.';
  const form = new FormData();
  form.append(
    'file',
    new Blob([payloadContent], { type: 'text/plain' }),
    '../../quarterly-report.txt'
  );

  const uploadRes = await fetch(`${baseUrl}/api/documents`, {
    method: 'POST',
    headers: { Cookie: alice.cookie },
    body: form,
  });
  assert.equal(uploadRes.status, 201);
  const uploadBody = await uploadRes.json();
  const doc = uploadBody.document;
  assert.equal(doc.owner_id, alice.user.id);
  assert.equal(doc.original_name, 'quarterly-report.txt');
  assert.equal(doc.mime_type, 'text/plain');
  assert.equal(doc.size_bytes, Buffer.byteLength(payloadContent));
  assert.equal(doc.permission, 'owner');
  assert.equal(doc.storage_key, undefined);

  const dbDoc = db.prepare('SELECT * FROM documents WHERE id = ?').get(doc.id);
  assert.ok(dbDoc);
  assert.match(
    dbDoc.storage_key,
    /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
  );
  assert.notEqual(dbDoc.storage_key, dbDoc.original_name);
  const diskFiles = fs.readdirSync(uploadsDir);
  assert.deepEqual(diskFiles, [dbDoc.storage_key]);

  // 3. Owner can list, inspect metadata, view, and download
  const aliceList = await fetch(`${baseUrl}/api/documents`, {
    headers: { Cookie: alice.cookie },
  });
  assert.equal(aliceList.status, 200);
  const aliceListBody = await aliceList.json();
  assert.equal(aliceListBody.documents.length, 1);
  assert.equal(aliceListBody.documents[0].id, doc.id);

  const aliceView = await fetch(`${baseUrl}/api/documents/${doc.id}/view`, {
    headers: { Cookie: alice.cookie },
  });
  assert.equal(aliceView.status, 200);
  assert.equal(aliceView.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(aliceView.headers.get('cache-control'), 'no-store, private');
  assert.match(aliceView.headers.get('content-security-policy'), /default-src 'none'/);
  assert.match(aliceView.headers.get('content-security-policy'), /script-src 'none'/);
  assert.match(aliceView.headers.get('content-disposition'), /^inline;/);
  assert.equal(await aliceView.text(), payloadContent);

  const aliceDownload = await fetch(`${baseUrl}/api/documents/${doc.id}/download`, {
    headers: { Cookie: alice.cookie },
  });
  assert.equal(aliceDownload.status, 200);
  assert.equal(aliceDownload.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(aliceDownload.headers.get('cache-control'), 'no-store, private');
  assert.match(aliceDownload.headers.get('content-disposition'), /^attachment;/);
  assert.equal(await aliceDownload.text(), payloadContent);

  // 4. Enforce G1: Bob (not owner, not in shares) gets 403 on all endpoints
  const bobList = await fetch(`${baseUrl}/api/documents`, {
    headers: { Cookie: bob.cookie },
  });
  assert.equal(bobList.status, 200);
  assert.deepEqual((await bobList.json()).documents, []);

  for (const suffix of ['', '/view', '/download']) {
    const res = await fetch(`${baseUrl}/api/documents/${doc.id}${suffix}`, {
      headers: { Cookie: bob.cookie },
    });
    assert.equal(res.status, 403, `Expected 403 for unshared user on ${suffix || '/'}`);
  }

  // Direct helper check
  const deniedAccess = getDocumentAccess(bob.user, doc.id);
  assert.equal(deniedAccess.exists, true);
  assert.equal(deniedAccess.allowed, false);
  assert.equal(deniedAccess.canView, false);
  assert.equal(deniedAccess.canDownload, false);

  // 5. Enforce G3: grant 'view' share -> /view works with strict headers, /download gets 403
  db.prepare(
    "INSERT INTO shares (document_id, user_id, permission) VALUES (?, ?, 'view')"
  ).run(doc.id, bob.user.id);

  const bobMeta = await fetch(`${baseUrl}/api/documents/${doc.id}`, {
    headers: { Cookie: bob.cookie },
  });
  assert.equal(bobMeta.status, 200);
  assert.equal((await bobMeta.json()).document.permission, 'view');

  const bobView = await fetch(`${baseUrl}/api/documents/${doc.id}/view`, {
    headers: { Cookie: bob.cookie },
  });
  assert.equal(bobView.status, 200);
  assert.equal(bobView.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(bobView.headers.get('cache-control'), 'no-store, private');
  assert.match(bobView.headers.get('content-security-policy'), /default-src 'none'/);
  assert.equal(await bobView.text(), payloadContent);

  const bobDownloadDenied = await fetch(`${baseUrl}/api/documents/${doc.id}/download`, {
    headers: { Cookie: bob.cookie },
  });
  assert.equal(bobDownloadDenied.status, 403);

  // 6. Live DB permission update: upgrade Bob to 'download', then revoke
  db.prepare(
    "UPDATE shares SET permission = 'download' WHERE document_id = ? AND user_id = ?"
  ).run(doc.id, bob.user.id);

  const bobDownloadAllowed = await fetch(`${baseUrl}/api/documents/${doc.id}/download`, {
    headers: { Cookie: bob.cookie },
  });
  assert.equal(bobDownloadAllowed.status, 200);
  assert.equal(bobDownloadAllowed.headers.get('cache-control'), 'no-store, private');
  assert.equal(await bobDownloadAllowed.text(), payloadContent);

  db.prepare('DELETE FROM shares WHERE document_id = ? AND user_id = ?').run(
    doc.id,
    bob.user.id
  );
  const bobAfterRevoke = await fetch(`${baseUrl}/api/documents/${doc.id}/view`, {
    headers: { Cookie: bob.cookie },
  });
  assert.equal(bobAfterRevoke.status, 403);

  // 7. Non-existent document returns 404
  const missingDoc = await fetch(`${baseUrl}/api/documents/999999`, {
    headers: { Cookie: alice.cookie },
  });
  assert.equal(missingDoc.status, 404);
});
