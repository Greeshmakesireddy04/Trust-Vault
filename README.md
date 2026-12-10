# Trust-Vault

Private document vault and sharing service built with Node.js, Express 5, and SQLite. Every access check, permission boundary, and tamper-evident audit entry is enforced server-side.

## Security Guarantees

- **G1 — Private by Default (No IDOR):** Only the owner or users listed in `shares` can access a document (`403` otherwise; `401` when unauthenticated). Uploaded files are stored under random UUID names inside `data/uploads/`.
- **G2 — Immediate Revocation:** `getDocumentAccess` queries SQLite live on every request; deleting a row in `shares` immediately blocks future metadata, `/view`, and `/download` calls.
- **G3 — View vs. Download Isolation:** `view`-only recipients can stream `/api/documents/:id/view` (`X-Content-Type-Options: nosniff`, `Cache-Control: no-store, private`, strict `Content-Security-Policy` with `sandbox`) and receive `403` on `/api/documents/:id/download`.
- **G4 — Owner/Admin Governance:** Only `doc.owner_id === req.user.id || req.user.role === 'admin'` may list/grant/revoke shares or delete a document (`403` otherwise).
- **G5 — Tamper-Evident Audit Trail:** `audit_logs` has no `ON DELETE CASCADE` on `document_id`, blocks `UPDATE` and `DELETE` via SQLite `BEFORE UPDATE` / `BEFORE DELETE` triggers, rejects HTTP `PUT`/`PATCH`/`DELETE` with `405`, and links every row in a SHA-256 hash chain inside `BEGIN IMMEDIATE` transactions (`GET /api/audit/verify`).

See [THREATS.md](./THREATS.md) for the full threat mapping and [PROMPTS.md](./PROMPTS.md) for engineering notes and bugs caught during development.

---

## Local Development

```cmd
npm install
npm run migrate
npm start
```

Open `http://localhost:3000`. Run the automated test suite with:

```cmd
npm test
```

### Environment Variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `PORT` | `3000` | HTTP port bound by Express |
| `DATA_DIR` | `./data` | Directory holding `app.db` and `uploads/` |
| `DB_PATH` | `<DATA_DIR>/app.db` | Override SQLite database path |
| `UPLOAD_DIR` | `<DATA_DIR>/uploads` | Override uploaded UUID file directory |
| `MAX_UPLOAD_BYTES` | `26214400` (25 MB) | Max multipart upload size |
| `COOKIE_SECURE` | auto (`true` over HTTPS in prod) | Force `Secure` cookie flag (`true`/`false`) |

---

## Deployment (Persistent Disk Required)

Because Trust-Vault stores both SQLite (`app.db`) and uploaded files (`uploads/`) on disk, mount a persistent volume so data survives container restarts and redeploys.

### Option A — Render (`render.yaml`)

1. Push this private repository to GitHub.
2. In the Render dashboard, select **New → Blueprint**, connect your private repo, and confirm `render.yaml`.
3. `render.yaml` builds from `Dockerfile`, mounts a 1 GB persistent disk at `/var/data`, sets `DATA_DIR=/var/data`, and checks `/api/health`.

### Option B — Railway or Fly.io (`Dockerfile`)

- **Railway:** Create a service from your private GitHub repo (auto-detects `Dockerfile`), attach a **Volume** mounted at `/data`, and set `NODE_ENV=production` and `DATA_DIR=/data`.
- **Fly.io:** Create an app with `fly launch --no-deploy`, create a persistent volume (`fly volumes create trust_vault_data --size 1`), mount it at `/data` in `fly.toml` (`[mounts] source = "trust_vault_data" destination = "/data"`), and run `fly deploy`.

---

## Live Verification Checklist (Against Public URL)

Replace `https://YOUR_URL` with your deployed URL:

1. **Sign up Alice & Bob** in separate sessions (e.g. `alice.txt` / `bob.txt` cookie jars or Normal + Incognito browser windows):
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
