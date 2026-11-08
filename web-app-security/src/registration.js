const express = require('express');
const { getStorage } = require('./db');
const argon2 = require('argon2');
const { randomUUID } = require('node:crypto');
const { rateLimit } = require('express-rate-limit');
const { server: settings, protocol: { KDF_PARAMETERS } } = require('../config');

const { decodeBase64, normalizeEmail, sameOriginJson } = require('./auth-input');
const { auditOperation, setSecurityContext } = require('./security-log');

function validateRegistration(body) {
		const fields = ['email', 'authenticationSecret', 'kdfSalt', 'kdfParameters', 'wrappedDek', 'wrappingNonce', 'cryptoVersion'];
		if (!body || typeof body !== 'object' || Array.isArray(body) ||
				Object.keys(body).length !== fields.length || fields.some(field => !Object.hasOwn(body, field))) {
				throw new TypeError('Invalid registration fields.');
		}
		const email = normalizeEmail(body.email);

		const parameters = body.kdfParameters;
		if (!parameters || Object.keys(parameters).length !== Object.keys(KDF_PARAMETERS).length ||
				Object.entries(KDF_PARAMETERS).some(([key, value]) => parameters[key] !== value) || body.cryptoVersion !== 1) {
				throw new TypeError('Unsupported crypto format.');
		}

		// Validate public fields first so no decoded authentication buffer is left on failure.
		return {
				email,
				kdfSalt: decodeBase64(body.kdfSalt, 16),
				kdfParameters: JSON.stringify(KDF_PARAMETERS),
				wrappedDek: decodeBase64(body.wrappedDek, 48),
				wrappingNonce: decodeBase64(body.wrappingNonce, 12),
				authenticationSecret: decodeBase64(body.authenticationSecret, 32),
		};
}

function createRegistrationRouter(db, preAuth) {
		const router = express.Router();
		const storage = getStorage(db);
		let activeHashes = 0;
		const insertUser = db.prepare('INSERT INTO users (id, email, auth_verifier) VALUES (?, ?, ?)');
		const insertVaultKey = db.prepare(`
				INSERT INTO vault_keys
				(user_id, kdf_salt, kdf_parameters, wrapped_dek, wrapping_nonce, crypto_version)
				VALUES (?, ?, ?, ?, ?, 1)
		`);
		const saveAccount = db.transaction((id, data, verifier) => {
				insertUser.run(id, data.email, verifier);
				insertVaultKey.run(id, data.kdfSalt, data.kdfParameters, storage.sealVaultKey(id, data.wrappedDek, data.wrappingNonce), data.wrappingNonce);
		});

		router.post('/register', auditOperation('auth.register'), rateLimit({
				windowMs: settings.RATE_LIMIT_WINDOW_MS,
				limit: settings.REGISTRATION_ATTEMPTS,
				standardHeaders: 'draft-8',
				legacyHeaders: false,
				message: { error: 'Too many registration attempts. Try again later.' },
		}), sameOriginJson, preAuth.requireToken, express.json({ limit: settings.AUTH_BODY_LIMIT_BYTES }), async (req, res, next) => {
				let data;
				try {
						data = validateRegistration(req.body);
				} catch {
						return res.status(400).json({ error: 'Invalid registration data.' });
				} finally {
						// The parsed request contains a password-equivalent Base64 string.
						if (req.body && typeof req.body === 'object') delete req.body.authenticationSecret;
				}

				if (activeHashes >= settings.MAX_REGISTRATION_HASHES) {
						data.authenticationSecret.fill(0);
						return res.set('Retry-After', String(settings.BUSY_RETRY_SECONDS)).status(503).json({ error: 'Registration is busy. Try again shortly.' });
				}
				activeHashes += 1;
				try {
						// This independent random salt is embedded in the encoded Argon2 verifier.
						const verifier = await argon2.hash(data.authenticationSecret, {
								type: argon2.argon2id,
								...settings.AUTH_HASH_OPTIONS,
						});
						const id = randomUUID();
						saveAccount(id, data, verifier);
						setSecurityContext(req, { accountId: id });
						res.status(201).json({ user: { id, email: data.email } });
				} catch (error) {
						if (error.code === 'SQLITE_CONSTRAINT_UNIQUE' || error.code === 'SQLITE_CONSTRAINT_PRIMARYKEY') {
								return res.status(409).json({ error: 'Unable to create an account with these details.' });
						}
						next(error);
				} finally {
						activeHashes -= 1;
						data.authenticationSecret.fill(0);
				}
		});

		return router;
}

module.exports = { createRegistrationRouter };
