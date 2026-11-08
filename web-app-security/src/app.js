const express = require('express');
const path = require('node:path');
const { createRegistrationRouter } = require('./registration');
const { createAuthenticationRouter } = require('./authentication');
const { createSessionManager } = require('./sessions');
const { createPreAuthCsrf } = require('./preauth-csrf');
const { rateLimit } = require('express-rate-limit');
const { createVaultRouter } = require('./vault');
const config = require('../config');

function createApp(db, { now } = {}) {
		const app = express();
		app.disable('x-powered-by');
		app.use((req, res, next) => {
				res.set('Content-Security-Policy', config.server.CONTENT_SECURITY_POLICY);
				res.set('X-Content-Type-Options', 'nosniff');
				next();
		});

		app.get('/api/health', (req, res) => {
				res.json({ status: 'ok' });
		});
		const sessions = createSessionManager(db, now);
		const preAuth = createPreAuthCsrf(now);
		app.use('/api/auth', (req, res, next) => {
				res.set('Cache-Control', 'no-store');
				next();
		});
		app.get('/api/auth/csrf', rateLimit({
				windowMs: config.server.RATE_LIMIT_WINDOW_MS, limit: config.server.CSRF_TOKEN_REQUESTS,
				standardHeaders: 'draft-8', legacyHeaders: false,
				message: { error: 'Too many authentication requests. Try again later.' },
		}), preAuth.issue);
		app.use('/api/auth', createRegistrationRouter(db, preAuth));
		app.use('/api/auth', createAuthenticationRouter(db, sessions, preAuth));
		app.use('/api/vault', createVaultRouter(db, sessions));

		// Serve browser settings as ESM, without exposing server-only configuration.
		app.get('/config.js', (req, res) => {
				res.set('Cache-Control', 'no-store').type('application/javascript')
						.send(`export default ${JSON.stringify({ public: config.public, protocol: config.protocol })};`);
		});

		// Expose this bundle only, not the rest of node_modules.
		app.get('/vendor/argon2-bundled.min.js', (req, res) => {
				res.sendFile(require.resolve('argon2-browser/dist/argon2-bundled.min.js'));
		});
		app.use(express.static(path.join(__dirname, '../public')));
		// Express's default HTML 404 replaces CSP with its own policy; keep ours consistent.
		app.use((req, res) => res.status(404).json({ error: 'Not found.' }));

		app.use((error, req, res, next) => {
				if (res.headersSent) return next(error);
				if (error.type === 'entity.too.large') {
						return res.status(413).json({ error: 'Request body is too large.' });
				}
				if (error.type === 'entity.parse.failed') {
						return res.status(400).json({ error: 'Invalid JSON.' });
				}
				// Do not log request bodies, secrets, or database error details.
				console.error('Request failed.');
				res.status(500).json({ error: 'Unable to process the request.' });
		});

		return app;
}

module.exports = { createApp };
