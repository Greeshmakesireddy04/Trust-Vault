require('dotenv').config();
const { runMigrations } = require('./db');

runMigrations();
