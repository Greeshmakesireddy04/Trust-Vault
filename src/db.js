const fs = require('node:fs');
const path = require('node:path');
const Database = require('better-sqlite3');
const { GENESIS_HASH, computeAuditEntryHash } = require('./auditHash');

const dataDir = path.resolve(
  process.env.DATA_DIR || path.join(__dirname, '..', 'data')
);
fs.mkdirSync(dataDir, { recursive: true });

const uploadsDir = path.resolve(
  process.env.UPLOAD_DIR || path.join(dataDir, 'uploads')
);
fs.mkdirSync(uploadsDir, { recursive: true });

const dbPath = process.env.DB_PATH || path.join(dataDir, 'app.db');
const db = new Database(dbPath);

db.pragma('foreign_keys = ON');
db.pragma('journal_mode = WAL');

function backfillAuditHashes() {
  const rows = db
    .prepare(
      `SELECT id, actor_user_id, actor_email, action, document_id, document_name,
              document_owner_id, target_user_id, target_email, details, created_at,
              prev_hash, entry_hash
       FROM audit_logs
       ORDER BY id ASC`
    )
    .all();

  if (rows.length === 0) return;

  const updateStmt = db.prepare(
    'UPDATE audit_logs SET prev_hash = ?, entry_hash = ? WHERE id = ?'
  );

  let prevHash = GENESIS_HASH;
  for (const row of rows) {
    const entryHash = computeAuditEntryHash({ ...row, prev_hash: prevHash });
    if (row.prev_hash !== prevHash || row.entry_hash !== entryHash) {
      updateStmt.run(prevHash, entryHash, row.id);
    }
    prevHash = entryHash;
  }
}

/**
 * Apply any pending SQL migration files in migrations/ inside a transaction.
 */
function runMigrations() {
  db.exec(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      name TEXT PRIMARY KEY,
      applied_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
  `);

  const migrationsDir = path.join(__dirname, '..', 'migrations');
  if (!fs.existsSync(migrationsDir)) return;

  const files = fs
    .readdirSync(migrationsDir)
    .filter((file) => file.endsWith('.sql'))
    .sort();

  const isApplied = db.prepare('SELECT 1 FROM schema_migrations WHERE name = ?');
  const markApplied = db.prepare('INSERT INTO schema_migrations (name) VALUES (?)');

  for (const file of files) {
    if (isApplied.get(file)) continue;

    const sql = fs.readFileSync(path.join(migrationsDir, file), 'utf8');
    const apply = db.transaction(() => {
      db.exec(sql);
      if (file === '004_tamper_evident_audit.sql') {
        backfillAuditHashes();
      }
      markApplied.run(file);
    });

    apply();
    console.log(`Applied migration: ${file}`);
  }
}

module.exports = { db, uploadsDir, runMigrations };
