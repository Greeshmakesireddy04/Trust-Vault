const path = require('node:path');
const express = require('express');
const helmet = require('helmet');
const cookieParser = require('cookie-parser');
const multer = require('multer');
const authRoutes = require('./routes/auth');
const documentRoutes = require('./routes/documents');
const auditRoutes = require('./routes/audit');

function createApp() {
  const app = express();

  const isProd = process.env.NODE_ENV === 'production';
  if (isProd) {
    // Trust X-Forwarded-Proto / IP headers from Render, Railway, or Fly.io TLS proxies.
    app.set('trust proxy', 1);
  }
  app.use(
    helmet(
      isProd
        ? {}
        : { contentSecurityPolicy: { directives: { upgradeInsecureRequests: null } } }
    )
  );
  app.use(express.json());
  app.use(cookieParser());

  app.get('/api/health', (_req, res) => {
    res.json({ ok: true });
  });

  app.use('/api/auth', authRoutes);
  app.use('/api/documents', documentRoutes);
  app.use('/api/audit', auditRoutes);

  app.use('/api', (_req, res) => {
    res.status(404).json({ error: 'API route not found.' });
  });

  app.use(express.static(path.join(__dirname, '..', 'public')));

  app.use((err, _req, res, _next) => {
    if (err instanceof multer.MulterError) {
      const status = err.code === 'LIMIT_FILE_SIZE' ? 413 : 400;
      return res.status(status).json({ error: err.message });
    }
    console.error(err);
    return res.status(500).json({ error: 'Internal server error.' });
  });

  return app;
}

module.exports = { createApp };
