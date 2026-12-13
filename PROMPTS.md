# Engineering Log & Issues Caught (`PROMPTS.md`)

This log documents specific bugs, security gaps, and AI/implementation mistakes caught and fixed while building Citadel (Trust-Vault).

---

## 1. Import-Time SQL Preparation Before Migrations (`no such table: users`)
- **Where:** Initial `src/routes/auth.js`
- **What went wrong:** Preparing `db.prepare(...)` statements at module top level caused importing `createApp()` to crash with `no such table: users` whenever tests imported the Express app before running `runMigrations()`.
- **Fix:** Eliminated top-level DB queries during module import; statements and queries execute lazily at request time after `runMigrations()` completes.

## 2. Express `sendFile` Caching & File-Serving XSS / Path Risks
- **Where:** `src/routes/documents.js` (`serveDocumentFile`, `formatContentDisposition`)
- **What went wrong:** Using `res.sendFile()` / `res.download()` sets `Cache-Control: public, max-age=0` by default instead of `no-store, private`. Additionally, trusting client filenames risks path traversal and `Content-Disposition` header injection, and serving active MIME types (such as HTML or SVG) inline without strict headers creates stored-XSS risk.
- **Fix:**
  - Assigned random `crypto.randomUUID()` keys (`storage_key`), omitted `storage_key` from public JSON responses (`toPublicDocument`), and sanitized `original_name` and `Content-Disposition` headers.
  - Served bytes explicitly with `Cache-Control: no-store, private` and `X-Content-Type-Options: nosniff` on `/view` and `/download`.
  - Applied strict `Content-Security-Policy` (`default-src 'none'; script-src 'none'; style-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'; sandbox`) on `/view`.

## 3. Premature Audit Logging Before Confirming Stored Content Exists
- **Where:** `src/routes/documents.js` (`/view` and `/download`)
- **What went wrong:** Recording `document.view` / `document.download` in the route handler before checking whether the document's content existed would log a successful view/download even on a `404 Stored file not found` response.
- **Fix:** Moved `recordAuditEvent` inside `serveDocumentFile` immediately after verifying the stored blob exists, ensuring exactly one audit entry is recorded per actual file serve.

## 4. Audit Immutability Triggers vs. Foreign-Key Side Effects & Concurrent Writers
- **Where:** `migrations/003_audit_logs.sql`, `src/audit.js`, `src/db.js`
- **What went wrong:**
  1. Early `audit_logs` DDL included `ON DELETE SET NULL` foreign keys on user columns; under `BEFORE UPDATE` triggers, deleting a referenced user would have triggered an `UPDATE` and collided with immutability triggers.
  2. Computing `prev_hash` + `entry_hash` outside an exclusive table lock allows concurrent requests to read the same tail hash and fork the SHA-256 chain.
- **Fix:**
  - Kept `audit_logs` free of cascading foreign keys (neither `ON DELETE CASCADE` on `document_id` nor `ON DELETE SET NULL`), and installed PL/pgSQL `BEFORE UPDATE` and `BEFORE DELETE` triggers (`prevent_audit_logs_mutation()`) raising an exception on any mutation.
  - Stored `created_at` as an exact ISO UTC string hashed identically at insert and verification time (avoiding PostgreSQL `TIMESTAMPTZ` precision rounding mismatches in `verifyAuditChain()`).
  - Serialized audit inserts inside a transaction with `LOCK TABLE audit_logs IN EXCLUSIVE MODE`.

## 5. Browser Download URL Revocation Race, Hidden File Validation & UTC Timestamps
- **Where:** `public/app.js`, `public/styles.css`, `src/app.js`
- **What went wrong:**
  1. Calling `URL.revokeObjectURL(blobUrl)` synchronously on the same tick as `link.click()` in `downloadDocument` can cancel browser downloads before reading finishes.
  2. Replacing `<input type="file" required>` with a `display: none` Uiverse dropzone triggers Chrome's *"An invalid form control is not focusable"* block on submit; disabling the submit button on click also immediately blurred `:focus` and aborted the Uiverse SVG upload animation.
  3. Rendering raw database UTC timestamps in the UI made uploads appear 5.5 hours behind local time (`+05:30`), and unscoped Uiverse CSS (`input:hover`, generic `.button`/`.input`) collided with existing inputs and specificity (`input[type="password"]`).
- **Fix:**
  - Deferred `URL.revokeObjectURL` via `setTimeout(..., 1000)`, hid `#upload-file` accessibly without `required` (validating in JS with a toast), and guarded double-uploads via `state.uploading` instead of `disabled = true`.
  - Scoped all Uiverse styles under `.uiverse-auth-*`, `.uiverse-upload-*`, and `.uiverse-dropzone*`.
  - Added `formatLocalTime()` in `public/app.js` to display UTC timestamps in the browser's local timezone without altering stored UTC audit hashes.

## 6. Ephemeral Render Free Disk, `VOLUME` Build Error & PostgreSQL Migration
- **Where:** `Dockerfile`, `render.yaml`, `src/db.js`, `src/routes/documents.js`, `src/auth.js`, `src/server.js`
- **What went wrong:**
  1. Deploying SQLite + local disk `data/uploads/` on Render's **Free** tier loses all data whenever the container sleeps or restarts.
  2. `VOLUME ["/data"]` in `Dockerfile` causes Railway builds to fail, and `pg` v8 logs SSL deprecation warnings on Neon's `?sslmode=require` unless handled.
  3. Calling `app.set('trust proxy', 1)` and passing `req` into `getSessionCookieOptions(req)` is required behind Render's TLS proxy so `Secure` cookies work over HTTPS without breaking local HTTP tests, and `res.clearCookie` must use matching options.
- **Fix:**
  - Migrated from SQLite (`better-sqlite3`) + disk uploads to **PostgreSQL** (`pg` + Neon in production, `@electric-sql/pglite` in offline tests), storing uploaded files in `document_blobs` (`BYTEA`) inside transactions.
  - Updated `render.yaml` to `plan: free` with `DATABASE_URL`, removed `VOLUME` and native C++ build deps from `Dockerfile`, upgraded Neon's `sslmode=require` to `verify-full` in `normalizeConnectionString`, and added `SIGTERM`/`SIGINT` graceful pool shutdown in `src/server.js`.
