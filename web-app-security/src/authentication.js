const express = require('express');
const argon2 = require('argon2');
const { randomBytes, createHmac } = require('node:crypto');
const { rateLimit } = require('express-rate-limit');
const { normalizeEmail, decodeBase64, sameOriginJson } = require('./auth-input');
const { auditOperation, setSecurityContext } = require('./security-log');

const { server: settings, protocol: { KDF_PARAMETERS } } = require('../config');

// Prepare one dummy verifier at the configured cost; await it for both known and unknown users.
const dummyVerifier = argon2.hash(Buffer.alloc(32), { type: argon2.argon2id, ...settings.AUTH_HASH_OPTIONS })
		.then(value => ({ value }), error => ({ error }));

function createAuthenticationRouter(db, sessions, preAuth) {
		const router = express.Router();
		const decoyKey = randomBytes(32);
		let activeVerifications = 0;
		const findUser = db.prepare('SELECT id, email, auth_verifier FROM users WHERE email = ?');
		const findParameters = db.prepare(`
				SELECT kdf_salt, kdf_parameters FROM vault_keys
				JOIN users ON users.id = vault_keys.user_id WHERE email = ?
		`);
		const limiter = limit => rateLimit({
				windowMs: settings.RATE_LIMIT_WINDOW_MS, limit, standardHeaders: 'draft-8', legacyHeaders: false,
				message: { error: 'Too many authentication requests. Try again later.' },
		});

		router.get('/parameters', auditOperation('auth.parameters'), limiter(settings.PARAMETER_REQUESTS), async (req, res) => {
				let email;
				try {
						email = normalizeEmail(req.query.email);
				} catch {
						return res.status(400).json({ error: 'Invalid email.' });
				}
				const stored = findParameters.get(email);
				// Stable within this server run; response shape does not announce account existence.
				const salt = stored?.kdf_salt ?? createHmac('sha256', decoyKey).update(email).digest().subarray(0, 16);
				res.json({ kdfSalt: salt.toString('base64'), kdfParameters: stored ? JSON.parse(stored.kdf_parameters) : KDF_PARAMETERS });
		});

		router.post('/login', auditOperation('auth.login'), limiter(settings.LOGIN_ATTEMPTS), sameOriginJson, preAuth.requireToken, express.json({ limit: settings.AUTH_BODY_LIMIT_BYTES }), async (req, res, next) => {
				let email;
				let secret;
				try {
						if (!req.body || Object.keys(req.body).length !== 2 || !Object.hasOwn(req.body, 'authenticationSecret')) {
								throw new TypeError('Invalid login fields.');
						}
						email = normalizeEmail(req.body.email);
						secret = decodeBase64(req.body.authenticationSecret, 32);
				} catch {
						return res.status(400).json({ error: 'Invalid login data.' });
				} finally {
						if (req.body && typeof req.body === 'object') delete req.body.authenticationSecret;
				}
				if (activeVerifications >= settings.MAX_LOGIN_VERIFICATIONS) {
						secret.fill(0);
						return res.set('Retry-After', String(settings.BUSY_RETRY_SECONDS)).status(503).json({ error: 'Authentication is busy. Try again shortly.' });
				}
				activeVerifications += 1;
				try {
						const user = findUser.get(email);
						setSecurityContext(req, { accountId: user?.id ?? null });
						const dummy = await dummyVerifier;
						if (dummy.error) throw dummy.error;
						const verified = await argon2.verify(user?.auth_verifier ?? dummy.value, secret);
						if (!user || !verified) {
								setSecurityContext(req, { reason: 'credentials_invalid' });
								return res.status(401).json({ error: 'Invalid email or master password.' });
						}
						// Recheck after asynchronous verification in case the account was removed meanwhile.
						const current = findUser.get(email);
						if (!current || current.id !== user.id || current.auth_verifier !== user.auth_verifier) {
								setSecurityContext(req, { reason: 'credentials_invalid' });
								return res.status(401).json({ error: 'Invalid email or master password.' });
						}
						// Verification yields while another login can consume the token or it can expire.
						return preAuth.requireToken(req, res, () => {
								const result = sessions.issue(req, res, user);
								preAuth.consume(req, res);
								res.json(result);
						});
				} catch (error) {
						next(error);
				} finally {
						activeVerifications -= 1;
						secret.fill(0);
				}
		});

		router.get('/me', auditOperation('auth.session'), sessions.requireSession, (req, res) => {
				res.json({ user: req.auth.user, csrfToken: req.auth.csrfToken });
		});
		router.post('/logout', auditOperation('auth.logout'), sameOriginJson, sessions.requireSession, sessions.requireCsrf, sessions.logout);

		return router;
}

module.exports = { createAuthenticationRouter };
