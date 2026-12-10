# Engineering Log & Issues Caught (`PROMPTS.md`)

This log documents specific bugs, security gaps, and implementation mistakes caught and fixed while building Trust-Vault across Days 1–5.

---

## 1. Import-Time SQL Preparation Before Migrations (`SqliteError: no such table: users`)
- **Where:** `src/routes/auth.js` (later prevented in `src/access.js`, `src/audit.js`, `src/middleware/requireAuth.js`, `src/routes/documents.js`, `src/routes/audit.js`)
- **What went wrong:** Preparing `db.prepare(...)` statements at module top level caused `require('../src/app')` to fail with `SqliteError: no such table: users` whenever tests or scripts imported the Express app before running `runMigrations()`.
- **Fix:** Moved prepared statements into lazy `getStatements()` helpers initialized on first use after migrations run.

## 2. Express `sendFile` Caching & File-Serving XSS / Path Risks
- **Where:** `src/routes/documents.js` (`serveDocumentFile`, `resolveSafeStoragePath`, `formatContentDisposition`)
- **What went wrong:** Using `res.sendFile()` / `res.download()` sets `Cache-Control: public, max-age=0` by default instead of `no-store, private`. Additionally, trusting client filenames on disk risks path traversal, and serving active MIME types (such as HTML or SVG) inline without strict headers creates stored-XSS risk.
- **Fix:**
  - Stored files strictly under `crypto.randomUUID()` keys (`storage_key`), omitted `storage_key` from public JSON responses (`toPublicDocument`), and validated UUID format + containment inside `uploadsDir` (`resolveSafeStoragePath`).
  - Streamed bytes manually via `fs.promises.stat` + `fs.createReadStream` with explicit `Cache-Control: no-store, private` and `X-Content-Type-Options: nosniff` on `/view` and `/download`.
  - Applied strict `Content-Security-Policy` (`default-src 'none'; script-src 'none'; style-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'; sandbox`) on `/view` and sanitized `Content-Disposition` headers.

## 3. Premature Audit Logging Before Confirming File Existence
- **Where:** `src/routes/documents.js` (`/view` and `/download`)
- **What went wrong:** Recording `document.view` / `document.download` in the route handler before `serveDocumentFile` checked `fs.promises.stat(filePath)` would log a successful view/download even if the underlying disk file were missing (`404 Stored file not found`).
- **Fix:** Moved `recordAuditEvent` inside `serveDocumentFile` immediately after `fs.promises.stat(filePath)` succeeds, ensuring exactly one audit entry is recorded per actual file serve.

## 4. Two-Stage Audit Immutability Migration & Foreign-Key Conflict
- **Where:** `migrations/004_tamper_evident_audit.sql`, `migrations/005_audit_immutability_triggers.sql`, `src/db.js`, `src/audit.js`
- **What went wrong:**
  1. Adding `BEFORE UPDATE` triggers immediately to a table that already held Day 3 rows without `prev_hash`/`entry_hash` would have prevented backfilling those rows and caused `/api/audit/verify` to fail.
  2. `003_audit_logs.sql` defined `ON DELETE SET NULL` foreign keys on `actor_user_id` and `target_user_id`, which would trigger an `UPDATE` on `audit_logs` (violating append-only triggers) if a user were ever deleted.
- **Fix:**
  - `004_tamper_evident_audit.sql` rebuilds `audit_logs` with `prev_hash`/`entry_hash` and no cascading foreign keys (neither `ON DELETE CASCADE` on `document_id` nor `ON DELETE SET NULL`).
  - `runMigrations()` runs `backfillAuditHashes()` to chain pre-existing rows starting from `GENESIS_HASH` (`'0'.repeat(64)`).
  - `005_audit_immutability_triggers.sql` installs `BEFORE UPDATE` and `BEFORE DELETE` triggers (`RAISE(ABORT, ...)`).
  - `src/audit.js` appends live rows inside a `BEGIN IMMEDIATE` transaction (`.immediate()`) so concurrent requests serialize cleanly when computing `prev_hash` and `entry_hash`.

## 5. Browser Download URL Revocation Race & Localhost Helmet CSP
- **Where:** `public/app.js` (`downloadDocument`), `src/app.js`
- **What went wrong:**
  1. Calling `URL.revokeObjectURL(blobUrl)` synchronously on the same tick as `link.click()` can cancel a browser download before the stream is read.
  2. Helmet's default `upgrade-insecure-requests` directive can break plain-HTTP `http://localhost:3000` testing across browsers, and inline scripts/handlers violate `script-src 'self'`.
- **Fix:** Deferred `URL.revokeObjectURL` via `setTimeout(..., 1000)`, disabled `upgradeInsecureRequests` only when `NODE_ENV !== 'production'`, and built all DOM rendering in `public/app.js` using `addEventListener` and `textContent` (avoiding inline scripts and HTML string interpolation).

## 6. Cloud Reverse-Proxy Cookies & Persistent Disk Configuration
- **Where:** `src/db.js`, `src/app.js`, `src/auth.js`, `src/routes/auth.js`, `src/server.js`
- **What went wrong:**
  1. Hardcoding `data/` relative to `src/` makes mounting external cloud disks (`/var/data` on Render, `/data` on Railway/Fly.io) error-prone.
  2. Platform load balancers terminate TLS and forward plain HTTP to Node with `X-Forwarded-Proto: https`; without `app.set('trust proxy', 1)` Express doesn't see `req.secure === true`, while forcing `secure: true` on all `NODE_ENV=production` requests breaks local HTTP Docker tests and `clearCookie` must match the cookie's `secure` flag.
  3. Abrupt container stops during deploys without closing SQLite can leave uncheckpointed WAL state.
- **Fix:** Added `DATA_DIR` support in `src/db.js`, enabled `app.set('trust proxy', 1)` in production in `src/app.js`, passed `req` to `getSessionCookieOptions(req)` for both setting and clearing `tv_session` (with optional `COOKIE_SECURE` override), and added `SIGTERM`/`SIGINT` graceful shutdown (`server.close` + `db.close`) in `src/server.js`.
