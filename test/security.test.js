const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'trust-vault-security-'));
const uploadsDir = path.join(tempDir, 'uploads');
process.env.DB_PATH = path.join(tempDir, 'security.db');
process.env.UPLOAD_DIR = uploadsDir;

const { db, runMigrations } = require('../src/db');
const { createApp } = require('../src/app');
const { GENESIS_HASH } = require('../src/auditHash');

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
    body: JSON.stringify({ email, password, role: 'admin' }),
  });
  assert.equal(res.status, 201);
  const body = await res.json();
  assert.equal(body.user.role, 'user');
  const cookie = res.headers.get('set-cookie').split(';')[0];
  return { user: body.user, cookie };
}

test('G1–G5 security guarantees: IDOR, immediate revocation, view vs download, owner-only controls, and tamper-evident audit trail', async () => {
  const alice = await signup('alice@example.com');
  const bob = await signup('bob@example.com');
  const charlie = await signup('charlie@example.com');
  const admin = await signup('admin@example.com');
  db.prepare("UPDATE users SET role = 'admin' WHERE id = ?").run(admin.user.id);

  // Unauthenticated checks
  assert.equal((await fetch(`${baseUrl}/api/documents`)).status, 401);
  assert.equal((await fetch(`${baseUrl}/api/audit`)).status, 401);
  assert.equal((await fetch(`${baseUrl}/api/audit/verify`)).status, 401);

  // Upload a private file (also verify UUID disk name and hidden storage_key)
  const payload = 'Top-secret Trust-Vault document.';
  const form = new FormData();
  form.append('file', new Blob([payload], { type: 'text/plain' }), '../../secret.txt');
  const uploadRes = await fetch(`${baseUrl}/api/documents`, {
    method: 'POST',
    headers: { Cookie: alice.cookie },
    body: form,
  });
  assert.equal(uploadRes.status, 201);
  const doc = (await uploadRes.json()).document;
  assert.equal(doc.original_name, 'secret.txt');
  assert.equal(doc.storage_key, undefined);

  const dbDoc = db.prepare('SELECT storage_key FROM documents WHERE id = ?').get(doc.id);
  assert.match(dbDoc.storage_key, /^[0-9a-f-]{36}$/i);
  assert.deepEqual(fs.readdirSync(uploadsDir), [dbDoc.storage_key]);

  // G1: IDOR denied (Bob is neither owner nor in shares)
  for (const suffix of ['', '/view', '/download']) {
    const idorRes = await fetch(`${baseUrl}/api/documents/${doc.id}${suffix}`, {
      headers: { Cookie: bob.cookie },
    });
    assert.equal(idorRes.status, 403);
  }

  // G3: View-only share permits /view with strict headers, blocks /download with 403
  const grantViewRes = await fetch(`${baseUrl}/api/documents/${doc.id}/shares`, {
    method: 'POST',
    headers: { Cookie: alice.cookie, 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: 'bob@example.com', permission: 'view' }),
  });
  assert.equal(grantViewRes.status, 201);

  const bobViewRes = await fetch(`${baseUrl}/api/documents/${doc.id}/view`, {
    headers: { Cookie: bob.cookie },
  });
  assert.equal(bobViewRes.status, 200);
  assert.equal(bobViewRes.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(bobViewRes.headers.get('cache-control'), 'no-store, private');
  assert.match(bobViewRes.headers.get('content-security-policy'), /default-src 'none'/);
  assert.match(bobViewRes.headers.get('content-security-policy'), /script-src 'none'/);
  assert.equal(await bobViewRes.text(), payload);

  const bobDownloadDenied = await fetch(`${baseUrl}/api/documents/${doc.id}/download`, {
    headers: { Cookie: bob.cookie },
  });
  assert.equal(bobDownloadDenied.status, 403);

  // Upgrade to download permission -> /download succeeds with Cache-Control: no-store, private
  const grantDownloadRes = await fetch(`${baseUrl}/api/documents/${doc.id}/shares`, {
    method: 'POST',
    headers: { Cookie: alice.cookie, 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: 'bob@example.com', permission: 'download' }),
  });
  assert.equal(grantDownloadRes.status, 201);

  const bobDownloadRes = await fetch(`${baseUrl}/api/documents/${doc.id}/download`, {
    headers: { Cookie: bob.cookie },
  });
  assert.equal(bobDownloadRes.status, 200);
  assert.equal(bobDownloadRes.headers.get('cache-control'), 'no-store, private');
  assert.equal(bobDownloadRes.headers.get('x-content-type-options'), 'nosniff');
  assert.match(bobDownloadRes.headers.get('content-disposition'), /^attachment;/);
  assert.equal(await bobDownloadRes.text(), payload);

  // G4: Only owner or admin can share, revoke, or delete
  for (const actor of [bob, charlie]) {
    assert.equal(
      (
        await fetch(`${baseUrl}/api/documents/${doc.id}/shares`, {
          method: 'POST',
          headers: { Cookie: actor.cookie, 'Content-Type': 'application/json' },
          body: JSON.stringify({ email: 'charlie@example.com', permission: 'view' }),
        })
      ).status,
      403
    );
    assert.equal(
      (
        await fetch(`${baseUrl}/api/documents/${doc.id}/shares/${bob.user.id}`, {
          method: 'DELETE',
          headers: { Cookie: actor.cookie },
        })
      ).status,
      403
    );
    assert.equal(
      (
        await fetch(`${baseUrl}/api/documents/${doc.id}`, {
          method: 'DELETE',
          headers: { Cookie: actor.cookie },
        })
      ).status,
      403
    );
  }

  // G2: Immediate revocation blocks all future metadata, /view, and /download requests
  const revokeRes = await fetch(`${baseUrl}/api/documents/${doc.id}/shares/${bob.user.id}`, {
    method: 'DELETE',
    headers: { Cookie: alice.cookie },
  });
  assert.equal(revokeRes.status, 200);

  for (const suffix of ['', '/view', '/download']) {
    const blocked = await fetch(`${baseUrl}/api/documents/${doc.id}${suffix}`, {
      headers: { Cookie: bob.cookie },
    });
    assert.equal(blocked.status, 403);
  }

  // Delete document by owner -> file removed, audit history retained (no ON DELETE CASCADE)
  const deleteRes = await fetch(`${baseUrl}/api/documents/${doc.id}`, {
    method: 'DELETE',
    headers: { Cookie: alice.cookie },
  });
  assert.equal(deleteRes.status, 200);
  assert.deepEqual(fs.readdirSync(uploadsDir), []);

  // Logout and Login to complete all audited lifecycle actions
  const logoutRes = await fetch(`${baseUrl}/api/auth/logout`, {
    method: 'POST',
    headers: { Cookie: alice.cookie },
  });
  assert.equal(logoutRes.status, 200);

  const loginRes = await fetch(`${baseUrl}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email: 'alice@example.com',
      password: 'SuperSecretPassword123',
    }),
  });
  assert.equal(loginRes.status, 200);
  const aliceLoginCookie = loginRes.headers.get('set-cookie').split(';')[0];

  // G5a: Audit completeness — exact counts for every action type performed
  const allRows = db.prepare('SELECT * FROM audit_logs ORDER BY id ASC').all();
  const countAction = (action) => allRows.filter((r) => r.action === action).length;
  assert.equal(countAction('auth.signup'), 4);
  assert.equal(countAction('auth.login'), 1);
  assert.equal(countAction('auth.logout'), 1);
  assert.equal(countAction('document.upload'), 1);
  assert.equal(countAction('document.view'), 1);
  assert.equal(countAction('document.download'), 1);
  assert.equal(countAction('share.grant'), 2);
  assert.equal(countAction('share.revoke'), 1);
  assert.equal(countAction('document.delete'), 1);
  // 3 G1 + 1 G3 + 6 G4 + 3 G2 = 13 access.denied events
  assert.equal(countAction('access.denied'), 13);

  // Verify document history stayed intact after document deletion
  const docAuditRows = allRows.filter((r) => r.document_id === doc.id);
  assert.ok(docAuditRows.some((r) => r.action === 'document.upload'));
  assert.ok(docAuditRows.some((r) => r.action === 'document.delete'));

  // G5b: Audit scoping (Alice sees her document logs, not Charlie's signup; admin sees all)
  const aliceAuditRes = await fetch(`${baseUrl}/api/audit`, {
    headers: { Cookie: aliceLoginCookie },
  });
  assert.equal(aliceAuditRes.status, 200);
  const aliceAuditLogs = (await aliceAuditRes.json()).logs;
  assert.ok(!aliceAuditLogs.some((l) => l.actor_email === 'charlie@example.com' && l.action === 'auth.signup'));

  const adminAuditRes = await fetch(`${baseUrl}/api/audit`, {
    headers: { Cookie: admin.cookie },
  });
  assert.equal(adminAuditRes.status, 200);
  const adminAuditLogs = (await adminAuditRes.json()).logs;
  assert.equal(adminAuditLogs.length, allRows.length);

  // G5c: HTTP 405 on PUT/PATCH/DELETE against /api/audit (even as admin)
  for (const method of ['PUT', 'PATCH', 'DELETE']) {
    for (const target of ['/api/audit', '/api/audit/1', '/api/audit/verify']) {
      const res = await fetch(`${baseUrl}${target}`, {
        method,
        headers: { Cookie: admin.cookie },
      });
      assert.equal(res.status, 405, `Expected 405 for ${method} ${target}`);
      assert.equal(res.headers.get('allow'), 'GET');
    }
  }

  // G5d: SQLite triggers block UPDATE and DELETE directly at the DB layer
  assert.throws(
    () => db.prepare("UPDATE audit_logs SET action = 'forged' WHERE id = 1").run(),
    /append-only: updates are forbidden/
  );
  assert.throws(
    () => db.prepare('DELETE FROM audit_logs WHERE id = 1').run(),
    /append-only: deletes are forbidden/
  );

  // G5e: Hash chain starts at GENESIS_HASH and GET /api/audit/verify validates all entries
  assert.equal(allRows[0].prev_hash, GENESIS_HASH);
  for (let i = 1; i < allRows.length; i += 1) {
    assert.equal(allRows[i].prev_hash, allRows[i - 1].entry_hash);
  }

  const verifyOk = await fetch(`${baseUrl}/api/audit/verify`, {
    headers: { Cookie: aliceLoginCookie },
  });
  assert.equal(verifyOk.status, 200);
  const verifyOkBody = await verifyOk.json();
  assert.equal(verifyOkBody.valid, true);
  assert.equal(verifyOkBody.checkedCount, allRows.length);
  assert.equal(verifyOkBody.brokenAtId, null);

  // Simulate out-of-band DB tampering (bypassing trigger via DROP TRIGGER) -> verify catches it
  db.exec('DROP TRIGGER prevent_audit_logs_update;');
  db.prepare("UPDATE audit_logs SET details = 'tampered!' WHERE id = 2").run();
  db.exec(`
    CREATE TRIGGER prevent_audit_logs_update
    BEFORE UPDATE ON audit_logs
    BEGIN
      SELECT RAISE(ABORT, 'audit_logs is append-only: updates are forbidden');
    END;
  `);

  const verifyTampered = await fetch(`${baseUrl}/api/audit/verify`, {
    headers: { Cookie: aliceLoginCookie },
  });
  assert.equal(verifyTampered.status, 200);
  const verifyTamperedBody = await verifyTampered.json();
  assert.equal(verifyTamperedBody.valid, false);
  assert.equal(verifyTamperedBody.brokenAtId, 2);
  assert.equal(verifyTamperedBody.reason, 'entry_hash mismatch');
});
