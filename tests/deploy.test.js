const test = require('node:test');
const assert = require('node:assert/strict');

process.env.NODE_ENV = 'production';
process.env.USE_PGLITE = '1';

const { runMigrations, closeDb } = require('../src/db');
const { createApp } = require('../src/app');

let server;
let baseUrl;

test.before(async () => {
  await runMigrations();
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
  await closeDb();
});

test('production proxy sets Secure cookie over HTTPS and requires DATABASE_URL without USE_PGLITE', async () => {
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

  // Guard: production without USE_PGLITE and without DATABASE_URL fails loudly
  const savedUsePglite = process.env.USE_PGLITE;
  const savedDbUrl = process.env.DATABASE_URL;
  delete process.env.USE_PGLITE;
  delete process.env.DATABASE_URL;
  try {
    await assert.rejects(
      () => require('../src/db').query('SELECT 1'),
      /DATABASE_URL environment variable is required/
    );
  } finally {
    process.env.USE_PGLITE = savedUsePglite;
    if (savedDbUrl !== undefined) process.env.DATABASE_URL = savedDbUrl;
  }
});
