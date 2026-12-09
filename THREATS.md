# Trust-Vault Threat Model & Mitigation Matrix

Trust-Vault is a private document vault and sharing service built on Node.js, Express 5, and SQLite. Every security boundary is enforced on the server; client UI controls are treated strictly as convenience hints.

## Core Security Guarantees (G1–G5)

- **G1 — Private by Default (No IDOR):** Only a document's owner or users explicitly listed in `shares` may read document metadata or file bytes; all other authenticated users receive `403 Forbidden`, and unauthenticated callers receive `401 Unauthorized`.
- **G2 — Immediate Revocation:** Deleting a row from `shares` immediately blocks all future metadata, `/view`, and `/download` requests for that user on the very next HTTP call.
- **G3 — View vs. Download Isolation:** Users granted `view` access can stream inline via `/view` (hardened against script execution and caching) but receive `403 Forbidden` on `/download`.
- **G4 — Owner/Admin Governance Only:** Only the document owner (`doc.owner_id === req.user.id`) or an administrator (`req.user.role === 'admin'`) can view share lists, grant or revoke shares, or delete a document.
- **G5 — Tamper-Evident Append-Only Audit Trail:** Every authentication event, document lifecycle action, share change, and authorization denial produces exactly one immutable, SHA-256 hash-chained record in `audit_logs`.

---

## Threat-to-Mitigation Mapping

| Threat | Guarantee | Code Mitigation | Proving Test(s) |
| --- | --- | --- | --- |
| **Privilege Escalation via Signup (`role: 'admin'`)** | Auth | `POST /api/auth/signup` in `src/routes/auth.js` ignores `req.body.role` and inserts hardcoded `role = 'user'`; `users.role` also defaults to `'user'` in `migrations/001_init.sql`. | `tests/auth.test.js` (`signup, me, logout, and login...`); `test/security.test.js` (`signup`) |
| **Credential Theft / Timing Attacks / Session Hijacking** | Auth | `hashPassword` & `verifyPassword` in `src/auth.js` use `crypto.scrypt` + 16-byte random per-user salt + `crypto.timingSafeEqual`. `generateSessionToken` hashes 32-byte random tokens with SHA-256 before storing in `sessions`, and sends `HttpOnly`, `SameSite=Lax` cookies (`tv_session`). `requireAuth` (`src/middleware/requireAuth.js`) checks token hash and expiry in SQLite on every protected route. | `tests/auth.test.js`; `test/security.test.js` (unauthenticated `401` checks) |
| **Insecure Direct Object Reference (IDOR)** | **G1** | `getDocumentAccess(user, docId)` in `src/access.js` performs a live `LEFT JOIN` against `documents` and `shares` for `(user.id, docId)`. `resolveAuthorizedAccess` in `src/routes/documents.js` returns `403 Forbidden` if neither owner nor shared, and `GET /api/documents` filters strictly to `d.owner_id = ? OR s.user_id = ?`. | `test/security.test.js` (`G1: IDOR denied`); `tests/documents.test.js` |
| **Stale Permissions After Share Revocation** | **G2** | Access decisions are never cached in cookies, JWTs, or memory. `getDocumentAccess` (`src/access.js`) queries SQLite live on every request, so `DELETE /api/documents/:id/shares/:userId` (`src/routes/documents.js`) revokes `/api/documents/:id`, `/view`, and `/download` immediately. | `test/security.test.js` (`G2: Immediate revocation`); `tests/sharing.test.js` |
| **Download Bypass by View-Only Share Recipient** | **G3** | Although `public/app.js` hides the Download button when `permission !== 'download'`, `GET /api/documents/:id/download` in `src/routes/documents.js` calls `resolveAuthorizedAccess(req, res, { requireDownload: true })` and returns `403` unless `access.canDownload` (`owner` or `download` share). | `test/security.test.js` (`G3: View-only share...`); `tests/documents.test.js`; `tests/sharing.test.js` |
| **Unauthorized Sharing, Revocation, or Deletion** | **G4** | `resolveOwnerOrAdminAccess` in `src/routes/documents.js` enforces `doc.owner_id === req.user.id \|\| req.user.role === 'admin'` on `GET /:id/shares`, `POST /:id/shares`, `DELETE /:id/shares/:userId`, and `DELETE /:id`, returning `403` otherwise (even for users with `download` shares). | `test/security.test.js` (`G4: Only owner or admin...`); `tests/sharing.test.js` |
| **Path Traversal & Disk Filename Spoofing** | Storage | `multer.diskStorage` in `src/routes/documents.js` saves files to `data/uploads/` using `crypto.randomUUID()` (`storage_key`), never the client filename. `sanitizeOriginalName` strips directories/control chars, `toPublicDocument` omits `storage_key` from API JSON, and `resolveSafeStoragePath` validates UUID format + containment inside `uploadsDir`. | `test/security.test.js` (`../../secret.txt` upload check); `tests/documents.test.js` |
| **Stored XSS / MIME Sniffing / Caching on `/view` & `/download`** | **G3** / Browser | `serveDocumentFile` (`src/routes/documents.js`) sets `Cache-Control: no-store, private` and `X-Content-Type-Options: nosniff` on both `/view` and `/download`. `/view` additionally enforces `Content-Security-Policy: default-src 'none'; script-src 'none'; style-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'; sandbox`. Static UI uses `helmet()` and DOM `textContent` in `public/app.js`. | `test/security.test.js`; `tests/documents.test.js` |
| **Audit Log Forgery, Deletion, or Cascading Wipe** | **G5** | `migrations/004_tamper_evident_audit.sql` removes cascading FKs on `audit_logs` (no `ON DELETE CASCADE` on `document_id`) so deleting a document keeps its audit history. `migrations/005_audit_immutability_triggers.sql` installs `BEFORE UPDATE` (`prevent_audit_logs_update`) and `BEFORE DELETE` (`prevent_audit_logs_delete`) triggers calling `RAISE(ABORT, ...)`. `src/routes/audit.js` returns `405 Method Not Allowed` (`Allow: GET`) on `PUT`, `PATCH`, and `DELETE`. | `test/security.test.js` (`G5c` HTTP `405`, `G5d` SQLite triggers, document deletion retention check) |
| **Concurrent Audit Race / Out-of-Band SQLite File Tampering** | **G5** | `recordAuditEvent` (`src/audit.js`) runs inside a `BEGIN IMMEDIATE` transaction (`.immediate()`), assigning sequential `id`, linking `prev_hash` to the prior row's `entry_hash` (from `GENESIS_HASH` = 64 zeros), and computing deterministic SHA-256 `entry_hash` (`src/auditHash.js`). `GET /api/audit/verify` calls `verifyAuditChain()` to detect any modified or deleted row. | `test/security.test.js` (`G5a` exact action counts, `G5e` hash chain & `DROP TRIGGER` tamper detection) |
| **Cross-Tenant Audit Log Leakage** | **G5** | `GET /api/audit` in `src/routes/audit.js` scopes results to `actor_user_id = ? OR document_owner_id = ? OR target_user_id = ?` for normal users, granting full visibility only when `req.user.role === 'admin'`. | `test/security.test.js` (`G5b: Audit scoping`); `tests/sharing.test.js` |

---

## Verification

Run migrations and the full automated security & functional test suite:

```cmd
npm run migrate
npm test
```

Check live audit log hash-chain integrity while the server is running:

```text
GET /api/audit/verify
```
