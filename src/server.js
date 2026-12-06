require('dotenv').config();
const { runMigrations } = require('./db');
const { createApp } = require('./app');

runMigrations();

const port = Number(process.env.PORT) || 3000;
const app = createApp();

app.listen(port, () => {
  console.log(`Trust-Vault server listening on http://localhost:${port}`);
});
