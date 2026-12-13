# Citadel (Trust-Vault)

Private document vault and sharing service built with Node.js, Express 5, and PostgreSQL (Neon). Every access check, permission boundary, and tamper-evident audit entry is enforced server-side.

## Security Guarantees

- **G1 — Private by Default (No IDOR):** Only the owner or users listed in `shares` can access a document (`403` otherwise; `401` when unauthenticated). Uploaded file bytes are stored inside PostgreSQL `document_blobs` (`BYTEA`) and identified on disk/records only by random UUID `storage_key`.
- **G2 — Immediate Revocation:** `getDocumentAccess` queries PostgreSQL live on every request; deleting a row in `shares` immediately blocks future metadata, `/view`, and `/download` calls.
- **G3 — View vs. Download Isolation:** `view`-only recipients can stream `/api/documents/:id/view` (`X-Content-Type-Options: nosniff`, `Cache-Control: no-store, private`, strict `Content-Security-Policy` with `sandbox`) and receive `403` on `/api/documents/:id/download`.
- **G4 — Owner/Admin Governance:** Only `doc.owner_id === req.user.id || req.user.role === 'admin'` may list/grant/revoke shares or delete a document (`403` otherwise).
- **G5 — Tamper-Evident Audit Trail:** `audit_logs` has no `ON DELETE CASCADE` on `document_id`, blocks `UPDATE` and `DELETE` via PostgreSQL PL/pgSQL `BEFORE UPDATE` / `BEFORE DELETE` triggers (`RAISE EXCEPTION`), rejects HTTP `PUT`/`PATCH`/`DELETE` with `405`, and links every row in a SHA-256 hash chain serialized via `LOCK TABLE audit_logs IN EXCLUSIVE MODE` (`GET /api/audit/verify`).

See [THREATS.md](./THREATS.md) for the full threat mapping and [PROMPTS.md](./PROMPTS.md) for engineering notes and bugs caught during development.

---

## Local Development

```cmd
npm install
npm run migrate
npm start
```

Create `.env` (gitignored) with `DATABASE_URL=postgresql://...` to connect to PostgreSQL / Neon locally and persist data across restarts. Open `http://localhost:3000`.

Run the automated test suite (uses in-process `@electric-sql/pglite` cleanly offline):

```cmd
npm test
```

### Environment Variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `PORT` | `3000` | HTTP port bound by Express |
| `DATABASE_URL` | *(required in production)* | PostgreSQL / Neon connection string |
| `MAX_UPLOAD_BYTES` | `26214400` (25 MB) | Max multipart upload size |
| `COOKIE_SECURE` | auto (`true` over HTTPS in prod) | Force `Secure` cookie flag (`true`/`false`) |
| `USE_PGLITE` | `0` (`1` in tests) | Force in-process PGlite instead of `DATABASE_URL` |

---

## Deployment (Render Free + Neon PostgreSQL)

Because all accounts, sessions, documents, file blobs (`BYTEA`), shares, and audit logs live in **Neon PostgreSQL**, the web server is completely stateless and persists cleanly on **Render Free ($0/month)**:

1. Create a free PostgreSQL database on [Neon](https://neon.tech) and copy its `DATABASE_URL`.
2. In [Render](https://render.com), connect this **private** GitHub repository (or deploy with [render.yaml](./render.yaml)).
3. Set Environment Variables on Render:
   - `NODE_ENV` = `production`
   - `DATABASE_URL` = *(your Neon PostgreSQL connection string)*
4. On boot, `src/server.js` runs pending migrations automatically before listening on `PORT`.

---

## Live Verification Checklist (Against Public URL)

Replace `https://YOUR_URL` with your deployed URL:

1. **Sign up Alice & Bob** in separate sessions (e.g. `alice.cookies` / `bob.cookies` or Normal + Incognito browser windows):
   ```bash
   curl -i -c alice.cookies -H "Content-Type: application/json" \
     -d '{"email":"alice@example.com","password":"Password123!"}' \
     https://YOUR_URL/api/auth/signup

   curl -i -c bob.cookies -H "Content-Type: application/json" \
     -d '{"email":"bob@example.com","password":"Password123!"}' \
     https://YOUR_URL/api/auth/signup
   ```
2. **Upload as Alice** and note the returned document `id` (e.g. `1`):
   ```bash
   curl -i -b alice.cookies -F "file=@sample.txt" https://YOUR_URL/api/documents
   ```
3. **G1 — IDOR check as Bob (must be `403`):**
   ```bash
   curl -i -b bob.cookies https://YOUR_URL/api/documents/1
   curl -i -b bob.cookies https://YOUR_URL/api/documents/1/view
   curl -i -b bob.cookies https://YOUR_URL/api/documents/1/download
   ```
4. **G3 — Grant `view` share as Alice, verify Bob can `/view` (`200`) but `/download` is `403`:**
   ```bash
   curl -i -b alice.cookies -H "Content-Type: application/json" \
     -d '{"email":"bob@example.com","permission":"view"}' \
     https://YOUR_URL/api/documents/1/shares

   curl -i -b bob.cookies https://YOUR_URL/api/documents/1/view
   curl -i -b bob.cookies https://YOUR_URL/api/documents/1/download
   ```
5. **G2 — Revoke Bob's share as Alice, verify immediate `403` on `/view` and `/download`:**
   ```bash
   curl -i -b alice.cookies -X DELETE https://YOUR_URL/api/documents/1/shares/2
   curl -i -b bob.cookies https://YOUR_URL/api/documents/1/view
   curl -i -b bob.cookies https://YOUR_URL/api/documents/1/download
   ```
6. **G5 — Audit Trail & Hash Chain Verification:**
   ```bash
   curl -i -b alice.cookies https://YOUR_URL/api/audit
   curl -i -b alice.cookies https://YOUR_URL/api/audit/verify
   curl -i -b alice.cookies -X DELETE https://YOUR_URL/api/audit
   ```
   Confirm `GET /api/audit/verify` returns `"valid": true` and `DELETE /api/audit` returns `405`.
