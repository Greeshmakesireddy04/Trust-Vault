require('dotenv').config();
const { runMigrations, closeDb } = require('./db');

(async () => {
  try {
    await runMigrations();
  } finally {
    await closeDb();
  }
})().catch((err) => {
  console.error('Migration failed:', err);
  process.exit(1);
});
