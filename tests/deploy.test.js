const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'trust-vault-deploy-'));
process.env.NODE_ENV = 'production';
process.env.DATA_DIR = dataDir;

const { db, uploadsDir, runMigrations } = require('../src/db');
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
  fs.rmSync(dataDir, { recursive: true, force: true });
});

test('DATA_DIR stores SQLite & uploads and production proxy sets Secure cookie over HTTPS', async () => {
  assert.equal(fs.existsSync(path.join(dataDir, 'app.db')), true);
  assert.equal(uploadsDir, path.join(dataDir, 'uploads'));
  assert.equal(fs.existsSync(uploadsDir), true);

  const httpsSignup = await fetch(`${baseUrl}/api/auth/signup`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Forwarded-Proto': 'https',
    },
    body: JSON.stringify({
      email: 'proxy@example.com',
      password: 'SuperSecretPassword123',
    }),
  });
  assert.equal(httpsSignup.status, 201);
  const httpsCookie = httpsSignup.headers.get('set-cookie');
  assert.match(httpsCookie, /HttpOnly/i);
  assert.match(httpsCookie, /SameSite=Lax/i);
  assert.match(httpsCookie, /;\s*Secure/i);

  const httpSignup = await fetch(`${baseUrl}/api/auth/signup`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email: 'localhttp@example.com',
      password: 'SuperSecretPassword123',
    }),
  });
  assert.equal(httpSignup.status, 201);
  const httpCookie = httpSignup.headers.get('set-cookie');
  assert.doesNotMatch(httpCookie, /;\s*Secure/i);
});
