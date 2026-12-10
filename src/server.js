require('dotenv').config();
const { db, runMigrations } = require('./db');
const { createApp } = require('./app');

runMigrations();

const port = Number(process.env.PORT) || 3000;
const app = createApp();

const server = app.listen(port, () => {
  console.log(`Trust-Vault server listening on http://localhost:${port}`);
});

function shutdown(signal) {
  console.log(`Received ${signal}, shutting down cleanly...`);
  server.close(() => {
    try {
      db.close();
    } catch (err) {
      console.error('Error closing SQLite database:', err);
    }
    process.exit(0);
  });
}

process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));
