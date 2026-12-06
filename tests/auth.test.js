const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');

const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'trust-vault-test-'));
process.env.DB_PATH = path.join(tempDir, 'test.db');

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

function extractCookiePair(setCookieHeader) {
  assert.ok(setCookieHeader, 'Expected Set-Cookie header');
  const firstPart = setCookieHeader.split(';')[0];
  return firstPart;
}

test('signup, me, logout, and login flow enforces security rules', async () => {
  // 1. Signup forces role = 'user' even if role = 'admin' is sent
  const signupRes = await fetch(`${baseUrl}/api/auth/signup`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email: 'Alice@Example.com',
      password: 'SuperSecretPassword123',
      role: 'admin',
    }),
  });
  assert.equal(signupRes.status, 201);
  const signupBody = await signupRes.json();
  assert.equal(signupBody.user.email, 'alice@example.com');
  assert.equal(signupBody.user.role, 'user');
  assert.equal(signupBody.user.password_hash, undefined);

  const setCookie = signupRes.headers.get('set-cookie');
  assert.match(setCookie, /HttpOnly/i);
  assert.match(setCookie, /SameSite=Lax/i);
  const cookiePair = extractCookiePair(setCookie);
  const rawToken = cookiePair.split('=')[1];

  // Verify DB stores salted scrypt hash and SHA-256 session token hash
  const dbUser = db.prepare('SELECT * FROM users WHERE email = ?').get('alice@example.com');
  assert.ok(dbUser);
  assert.equal(dbUser.role, 'user');
  assert.notEqual(dbUser.password_hash, 'SuperSecretPassword123');
  assert.match(dbUser.password_hash, /^[0-9a-f]{32}:[0-9a-f]{128}$/);

  const expectedTokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');
  const dbSession = db.prepare('SELECT * FROM sessions WHERE user_id = ?').get(dbUser.id);
  assert.ok(dbSession);
  assert.equal(dbSession.token_hash, expectedTokenHash);

  // 2. Duplicate signup returns 409
  const dupRes = await fetch(`${baseUrl}/api/auth/signup`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email: 'alice@example.com',
      password: 'SuperSecretPassword123',
    }),
  });
  assert.equal(dupRes.status, 409);

  // 3. GET /api/auth/me without cookie returns 401
  const unauthMe = await fetch(`${baseUrl}/api/auth/me`);
  assert.equal(unauthMe.status, 401);

  // 4. GET /api/auth/me with cookie returns user
  const meRes = await fetch(`${baseUrl}/api/auth/me`, {
    headers: { Cookie: cookiePair },
  });
  assert.equal(meRes.status, 200);
  const meBody = await meRes.json();
  assert.equal(meBody.user.email, 'alice@example.com');
  assert.equal(meBody.user.role, 'user');

  // 5. Logout invalidates session
  const logoutRes = await fetch(`${baseUrl}/api/auth/logout`, {
    method: 'POST',
    headers: { Cookie: cookiePair },
  });
  assert.equal(logoutRes.status, 200);

  const meAfterLogout = await fetch(`${baseUrl}/api/auth/me`, {
    headers: { Cookie: cookiePair },
  });
  assert.equal(meAfterLogout.status, 401);

  // 6. Wrong password returns 401
  const badLogin = await fetch(`${baseUrl}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email: 'alice@example.com',
      password: 'WrongPassword123',
    }),
  });
  assert.equal(badLogin.status, 401);

  // 7. Correct login creates new session cookie and works with /me
  const loginRes = await fetch(`${baseUrl}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email: 'alice@example.com',
      password: 'SuperSecretPassword123',
    }),
  });
  assert.equal(loginRes.status, 200);
  const loginCookie = extractCookiePair(loginRes.headers.get('set-cookie'));
  const meAfterLogin = await fetch(`${baseUrl}/api/auth/me`, {
    headers: { Cookie: loginCookie },
  });
  assert.equal(meAfterLogin.status, 200);
});
