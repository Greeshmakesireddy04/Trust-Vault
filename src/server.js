require('dotenv').config();
const { runMigrations, closeDb } = require('./db');
const { createApp } = require('./app');

async function start() {
  await runMigrations();

  const port = Number(process.env.PORT) || 3000;
  const app = createApp();

  const server = app.listen(port, () => {
    console.log(`Citadel server listening on http://localhost:${port}`);
  });

  function shutdown(signal) {
    console.log(`Received ${signal}, shutting down cleanly...`);
    server.close(async () => {
      try {
        await closeDb();
      } catch (err) {
        console.error('Error closing PostgreSQL pool:', err);
      }
      process.exit(0);
    });
  }

  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));
}

start().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
