const fs = require('node:fs');
const path = require('node:path');
const { Pool } = require('pg');

let pool;
let pgliteInstance;
let pgliteQueue = Promise.resolve();

function normalizeConnectionString(rawUrl) {
  try {
    const url = new URL(rawUrl);
    if (
      url.searchParams.get('sslmode') === 'require' &&
      !url.searchParams.has('uselibpqcompat')
    ) {
      url.searchParams.set('sslmode', 'verify-full');
    }
    return url.toString();
  } catch (_err) {
    return rawUrl;
  }
}

function shouldUsePglite() {
  if (process.env.USE_PGLITE === '1') return true;
  if (process.env.DATABASE_URL && process.env.DATABASE_URL.trim().length > 0) {
    return false;
  }
  if (process.env.NODE_ENV === 'production') {
    throw new Error(
      'DATABASE_URL environment variable is required when NODE_ENV=production.'
    );
  }
  return true;
}

function getPool() {
  if (!pool) {
    const connectionString = normalizeConnectionString(process.env.DATABASE_URL);
    const isLocal =
      /localhost|127\.0\.0\.1/i.test(connectionString) ||
      /sslmode=disable/i.test(connectionString);
    pool = new Pool({
      connectionString,
      ssl: isLocal ? false : { rejectUnauthorized: true },
    });
  }
  return pool;
}

async function getPglite() {
  if (!pgliteInstance) {
    const { PGlite } = require('@electric-sql/pglite');
    const dataDir = process.env.PGLITE_DATA_DIR;
    pgliteInstance = dataDir ? new PGlite(dataDir) : new PGlite();
    await pgliteInstance.waitReady;
  }
  return pgliteInstance;
}

function enqueuePglite(fn) {
  const run = pgliteQueue.then(fn, fn);
  pgliteQueue = run.catch(() => {});
  return run;
}

async function query(text, params = []) {
  if (shouldUsePglite()) {
    return enqueuePglite(async () => {
      const pgMem = await getPglite();
      return pgMem.query(text, params);
    });
  }
  return getPool().query(text, params);
}

async function exec(sql) {
  if (shouldUsePglite()) {
    return enqueuePglite(async () => {
      const pgMem = await getPglite();
      return pgMem.exec(sql);
    });
  }
  return getPool().query(sql);
}

async function withTransaction(fn) {
  if (shouldUsePglite()) {
    return enqueuePglite(async () => {
      const pgMem = await getPglite();
      await pgMem.query('BEGIN');
      try {
        const txClient = {
          query: (text, params = []) => pgMem.query(text, params),
          exec: (sql) => pgMem.exec(sql),
        };
        const result = await fn(txClient);
        await pgMem.query('COMMIT');
        return result;
      } catch (err) {
        await pgMem.query('ROLLBACK').catch(() => {});
        throw err;
      }
    });
  }

  const client = await getPool().connect();
  try {
    await client.query('BEGIN');
    const txClient = {
      query: (text, params = []) => client.query(text, params),
      exec: (sql) => client.query(sql),
    };
    const result = await fn(txClient);
    await client.query('COMMIT');
    return result;
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    throw err;
  } finally {
    client.release();
  }
}

/**
 * Apply any pending SQL migration files in migrations/ inside a transaction.
 */
async function runMigrations() {
  await exec(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      name TEXT PRIMARY KEY,
      applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);

  const migrationsDir = path.join(__dirname, '..', 'migrations');
  if (!fs.existsSync(migrationsDir)) return;

  const files = fs
    .readdirSync(migrationsDir)
    .filter((file) => file.endsWith('.sql'))
    .sort();

  for (const file of files) {
    const existing = await query(
      'SELECT 1 FROM schema_migrations WHERE name = $1',
      [file]
    );
    if (existing.rows.length > 0) continue;

    const sql = fs.readFileSync(path.join(migrationsDir, file), 'utf8');
    await withTransaction(async (client) => {
      await client.exec(sql);
      await client.query('INSERT INTO schema_migrations (name) VALUES ($1)', [
        file,
      ]);
    });
    console.log(`Applied migration: ${file}`);
  }
}

async function closeDb() {
  if (pool) {
    const current = pool;
    pool = undefined;
    await current.end();
  }
  if (pgliteInstance) {
    const current = pgliteInstance;
    pgliteInstance = undefined;
    pgliteQueue = Promise.resolve();
    await current.close();
  }
}

module.exports = { query, exec, withTransaction, runMigrations, closeDb };
