const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'trust-vault-share-'));
const uploadsDir = path.join(tempDir, 'uploads');
process.env.DB_PATH = path.join(tempDir, 'test.db');
process.env.UPLOAD_DIR = uploadsDir;

const { db, runMigrations } = require('../src/db');
const { createApp } = require('../src/app');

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

async function signup(email, password = 'SuperSecretPassword123') {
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

test('sharing, immediate revocation (G2), owner/admin gate (G4), delete, audit, and static UI', async () => {
  const alice = await signup('alice@example.com');
  const bob = await signup('bob@example.com');
  const charlie = await signup('charlie@example.com');
  const admin = await signup('admin@example.com');
  db.prepare("UPDATE users SET role = 'admin' WHERE id = ?").run(admin.user.id);

  // Verify static UI assets are served cleanly
  const indexRes = await fetch(`${baseUrl}/`);
  assert.equal(indexRes.status, 200);
  assert.match(indexRes.headers.get('content-type'), /text\/html/);
  const cssRes = await fetch(`${baseUrl}/styles.css`);
  assert.equal(cssRes.status, 200);
  const jsRes = await fetch(`${baseUrl}/app.js`);
  assert.equal(jsRes.status, 200);

  // Alice uploads two files
  const uploadForm1 = new FormData();
  uploadForm1.append('file', new Blob(['alpha content'], { type: 'text/plain' }), 'alpha.txt');
  const up1 = await fetch(`${baseUrl}/api/documents`, {
    method: 'POST',
    headers: { Cookie: alice.cookie },
    body: uploadForm1,
  });
  assert.equal(up1.status, 201);
  const doc1 = (await up1.json()).document;

  const uploadForm2 = new FormData();
  uploadForm2.append('file', new Blob(['beta content'], { type: 'text/plain' }), 'beta.txt');
  const up2 = await fetch(`${baseUrl}/api/documents`, {
    method: 'POST',
    headers: { Cookie: alice.cookie },
    body: uploadForm2,
  });
  assert.equal(up2.status, 201);
  const doc2 = (await up2.json()).document;

  // Enforce G4: non-owner non-admin (Charlie / Bob) cannot list/grant/revoke shares or delete doc
  for (const outsider of [bob, charlie]) {
    const getSharesDenied = await fetch(`${baseUrl}/api/documents/${doc1.id}/shares`, {
      headers: { Cookie: outsider.cookie },
    });
    assert.equal(getSharesDenied.status, 403);

    const postShareDenied = await fetch(`${baseUrl}/api/documents/${doc1.id}/shares`, {
      method: 'POST',
      headers: { Cookie: outsider.cookie, 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'charlie@example.com', permission: 'view' }),
    });
    assert.equal(postShareDenied.status, 403);

    const delShareDenied = await fetch(
      `${baseUrl}/api/documents/${doc1.id}/shares/${bob.user.id}`,
      { method: 'DELETE', headers: { Cookie: outsider.cookie } }
    );
    assert.equal(delShareDenied.status, 403);

    const delDocDenied = await fetch(`${baseUrl}/api/documents/${doc1.id}`, {
      method: 'DELETE',
      headers: { Cookie: outsider.cookie },
    });
    assert.equal(delDocDenied.status, 403);
  }

  // Alice grants 'view' share to Bob
  const grantView = await fetch(`${baseUrl}/api/documents/${doc1.id}/shares`, {
    method: 'POST',
    headers: { Cookie: alice.cookie, 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: 'bob@example.com', permission: 'view' }),
  });
  assert.equal(grantView.status, 201);
  const shareBody = await grantView.json();
  assert.equal(shareBody.share.email, 'bob@example.com');
  assert.equal(shareBody.share.permission, 'view');

  // Bob sees doc1 in Shared With Me (GET /api/documents) with owner_email and permission='view'
  const bobList = await fetch(`${baseUrl}/api/documents`, {
    headers: { Cookie: bob.cookie },
  });
  assert.equal(bobList.status, 200);
  const bobDocs = (await bobList.json()).documents;
  assert.equal(bobDocs.length, 1);
  assert.equal(bobDocs[0].owner_email, 'alice@example.com');
  assert.equal(bobDocs[0].permission, 'view');

  // Bob can view, cannot download (G3)
  assert.equal(
    (await fetch(`${baseUrl}/api/documents/${doc1.id}/view`, { headers: { Cookie: bob.cookie } })).status,
    200
  );
  assert.equal(
    (await fetch(`${baseUrl}/api/documents/${doc1.id}/download`, { headers: { Cookie: bob.cookie } })).status,
    403
  );

  // Alice upgrades Bob to 'download'
  const upgradeShare = await fetch(`${baseUrl}/api/documents/${doc1.id}/shares`, {
    method: 'POST',
    headers: { Cookie: alice.cookie, 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: 'bob@example.com', permission: 'download' }),
  });
  assert.equal(upgradeShare.status, 201);
  assert.equal(
    (await fetch(`${baseUrl}/api/documents/${doc1.id}/download`, { headers: { Cookie: bob.cookie } })).status,
    200
  );

  // Even a shared 'download' user still fails G4 when trying to share or delete
  const bobTryShare = await fetch(`${baseUrl}/api/documents/${doc1.id}/shares`, {
    method: 'POST',
    headers: { Cookie: bob.cookie, 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: 'charlie@example.com', permission: 'view' }),
  });
  assert.equal(bobTryShare.status, 403);

  // Enforce G2: Alice revokes Bob's share -> immediate 403 on metadata, /view, and /download
  const revokeRes = await fetch(
    `${baseUrl}/api/documents/${doc1.id}/shares/${bob.user.id}`,
    { method: 'DELETE', headers: { Cookie: alice.cookie } }
  );
  assert.equal(revokeRes.status, 200);

  for (const suffix of ['', '/view', '/download']) {
    const blocked = await fetch(`${baseUrl}/api/documents/${doc1.id}${suffix}`, {
      headers: { Cookie: bob.cookie },
    });
    assert.equal(blocked.status, 403, `Expected immediate 403 after revocation on ${suffix || '/'}`);
  }

  // Enforce G4 admin override: admin can grant/revoke shares and delete Alice's doc2
  const adminShare = await fetch(`${baseUrl}/api/documents/${doc2.id}/shares`, {
    method: 'POST',
    headers: { Cookie: admin.cookie, 'Content-Type': 'application/json' },
    body: JSON.stringify({ userId: bob.user.id, permission: 'view' }),
  });
  assert.equal(adminShare.status, 201);

  const adminRevoke = await fetch(
    `${baseUrl}/api/documents/${doc2.id}/shares/${bob.user.id}`,
    { method: 'DELETE', headers: { Cookie: admin.cookie } }
  );
  assert.equal(adminRevoke.status, 200);

  const adminDelDoc2 = await fetch(`${baseUrl}/api/documents/${doc2.id}`, {
    method: 'DELETE',
    headers: { Cookie: admin.cookie },
  });
  assert.equal(adminDelDoc2.status, 200);

  // Owner deletes doc1 -> removed from DB and disk
  const aliceDelDoc1 = await fetch(`${baseUrl}/api/documents/${doc1.id}`, {
    method: 'DELETE',
    headers: { Cookie: alice.cookie },
  });
  assert.equal(aliceDelDoc1.status, 200);
  assert.deepEqual(fs.readdirSync(uploadsDir), []);
  assert.equal(
    (await fetch(`${baseUrl}/api/documents/${doc1.id}`, { headers: { Cookie: alice.cookie } })).status,
    404
  );

  // Audit logs record actions and denials, scoped cleanly for normal users vs admin
  const aliceAudit = await fetch(`${baseUrl}/api/audit`, {
    headers: { Cookie: alice.cookie },
  });
  assert.equal(aliceAudit.status, 200);
  const aliceLogs = (await aliceAudit.json()).logs;
  assert.ok(aliceLogs.some((l) => l.action === 'document.upload'));
  assert.ok(aliceLogs.some((l) => l.action === 'share.grant'));
  assert.ok(aliceLogs.some((l) => l.action === 'share.revoke'));
  assert.ok(aliceLogs.some((l) => l.action === 'document.delete'));
  assert.ok(aliceLogs.some((l) => l.action === 'access.denied'));
  assert.ok(!aliceLogs.some((l) => l.actor_email === 'charlie@example.com' && l.action === 'auth.signup'));

  const adminAudit = await fetch(`${baseUrl}/api/audit`, {
    headers: { Cookie: admin.cookie },
  });
  assert.equal(adminAudit.status, 200);
  const adminLogs = (await adminAudit.json()).logs;
  assert.ok(adminLogs.some((l) => l.actor_email === 'charlie@example.com' && l.action === 'auth.signup'));
});
