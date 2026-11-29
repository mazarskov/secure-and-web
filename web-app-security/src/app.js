const express = require('express');
const path = require('node:path');
const { createRegistrationRouter } = require('./registration');
const { createAuthenticationRouter } = require('./authentication');
const { createSessionManager } = require('./sessions');
const { createPreAuthCsrf } = require('./preauth-csrf');
const { rateLimit } = require('express-rate-limit');
const { createVaultRouter } = require('./vault');
const config = require('../config');
const { createSecurityAudit, auditOperation, setSecurityContext } = require('./security-log');

function createApp(db, { now, writeSecurityLog } = {}) {
		const app = express();
		app.disable('x-powered-by');
		app.use(createSecurityAudit(writeSecurityLog));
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
		app.get('/api/auth/csrf', auditOperation('auth.csrf'), rateLimit({
				windowMs: config.server.RATE_LIMIT_WINDOW_MS, limit: config.server.CSRF_TOKEN_REQUESTS,
				standardHeaders: 'draft-8', legacyHeaders: false,
				message: { error: 'Too many authentication requests. Try again later.' },
		}), preAuth.issue);
		app.use('/api/auth', createRegistrationRouter(db, preAuth));
		app.use('/api/auth', createAuthenticationRouter(db, sessions, preAuth, now));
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
				const clientErrors = {
						'entity.too.large': [413, 'Request body is too large.', 'body_too_large'],
						'entity.parse.failed': [400, 'Invalid JSON.', 'malformed_json'],
						'encoding.unsupported': [415, 'Unsupported request encoding.', 'unsupported_encoding'],
						'charset.unsupported': [415, 'Unsupported request encoding.', 'unsupported_encoding'],
						'request.size.invalid': [400, 'Invalid request.', 'invalid_input'],
						'request.aborted': [400, 'Invalid request.', 'request_aborted'],
				};
				const clientError = Object.hasOwn(clientErrors, error?.type) ? clientErrors[error.type]
						: error?.status === 400 && ['Z_DATA_ERROR', 'Z_BUF_ERROR'].includes(error.code)
								? [400, 'Invalid request body.', 'invalid_input'] : null;
				const [status, message, reason] = clientError ?? (error instanceof URIError
						? [400, 'Invalid request path.', 'invalid_path']
						: [500, 'Unable to process the request.', 'internal_error']);
				setSecurityContext(req, { reason });
				// Do not delegate raw errors to Express's default stack-printing handler.
				if (res.headersSent || res.destroyed) return res.destroy();
				res.status(status).json({ error: message });
		});

		return app;
}

module.exports = { createApp };
