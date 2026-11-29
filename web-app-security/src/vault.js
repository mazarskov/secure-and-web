const express = require('express');
const { getStorage } = require('./db');
const { createHash } = require('node:crypto');
const { server: settings, public: { MAX_ENTRY_BYTES } } = require('../config');
const MAX_CIPHERTEXT_BYTES = MAX_ENTRY_BYTES + 16;
const MAX_BASE64_CHARACTERS = 4 * Math.ceil(MAX_CIPHERTEXT_BYTES / 3);
const { decodeBase64, sameOriginJson } = require('./auth-input');
const { auditOperation } = require('./security-log');

function createVaultRouter(db, sessions) {
		const router = express.Router();
		const storage = getStorage(db);
		router.use((req, res, next) => {
				res.set('Cache-Control', 'no-store');
				next();
		});
		function authenticate(req, res, next) {
				sessions.requireSession(req, res, () => {
						res.set('X-Vault-User-Id', req.auth.user.id);
						next();
				});
		}
		const findKey = db.prepare('SELECT * FROM vault_keys WHERE user_id = ?');

		router.get('/key', auditOperation('vault.key.read'), authenticate, (req, res) => {
				// Ownership comes from the verified session, never from a query parameter.
				const key = findKey.get(req.auth.user.id);
				if (!key) return res.status(404).json({ error: 'Vault key not found.' });
				res.json({
						userId: req.auth.user.id,
						kdfSalt: key.kdf_salt.toString('base64'),
						kdfParameters: JSON.parse(key.kdf_parameters),
						wrappedDek: storage.openVaultKey(key).toString('base64'),
						wrappingNonce: key.wrapping_nonce.toString('base64'),
						cryptoVersion: key.crypto_version,
				});
		});

		const findItem = db.prepare('SELECT * FROM vault_items WHERE id = ? AND user_id = ?');
		const listItems = db.prepare('SELECT * FROM vault_items WHERE user_id = ? ORDER BY created_at, id');
		const nonceUsed = db.prepare('SELECT 1 FROM vault_items WHERE user_id = ? AND nonce = ?');
		const insert = db.prepare('INSERT INTO vault_items (id, user_id, ciphertext, nonce, crypto_version) VALUES (?, ?, ?, ?, 1)');
		const update = db.prepare('UPDATE vault_items SET ciphertext = ?, nonce = ?, updated_at = unixepoch() WHERE id = ? AND user_id = ?');
		const remove = db.prepare('DELETE FROM vault_items WHERE id = ? AND user_id = ?');
		const validId = id => typeof id === 'string' && /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(id);
		// Revisions identify browser ciphertext, independently of the outer storage envelope.
		const etag = (row, ciphertext = storage.openItem(row)) => `"${createHash('sha256').update(row.id).update(String(row.crypto_version)).update(row.nonce).update(ciphertext).digest('hex')}"`;
		const serialize = row => {
				const ciphertext = storage.openItem(row);
				return {
						id: row.id, ciphertext: ciphertext.toString('base64'), nonce: row.nonce.toString('base64'),
						cryptoVersion: row.crypto_version, createdAt: row.created_at, updatedAt: row.updated_at, etag: etag(row, ciphertext),
				};
		};

		function validateBody(body) {
				if (!body || Object.keys(body).sort().join(',') !== 'ciphertext,cryptoVersion,id,nonce' ||
						!validId(body.id) || body.cryptoVersion !== 1 || typeof body.ciphertext !== 'string' || body.ciphertext.length > MAX_BASE64_CHARACTERS) {
						throw new TypeError('Invalid encrypted entry.');
				}
				const ciphertext = Buffer.from(body.ciphertext, 'base64');
				if (ciphertext.length < 17 || ciphertext.length > MAX_CIPHERTEXT_BYTES || ciphertext.toString('base64') !== body.ciphertext) {
						throw new TypeError('Invalid ciphertext.');
				}
				return { id: body.id, ciphertext, nonce: decodeBase64(body.nonce, 12) };
		}

		router.get('/items', auditOperation('vault.items.list'), authenticate, (req, res) => {
				res.json({ userId: req.auth.user.id, items: listItems.all(req.auth.user.id).map(serialize) });
		});

		// Parse bounded bodies first, then check the session again before synchronous mutations.
		const mutation = [sameOriginJson, express.json({ limit: settings.VAULT_BODY_LIMIT_BYTES }), authenticate, sessions.requireCsrf];
		const createItem = db.transaction((owner, item) => {
				const existing = findItem.get(item.id, owner);
				if (existing) {
						if (existing.crypto_version === 1 && existing.nonce.equals(item.nonce) && storage.openItem(existing).equals(item.ciphertext)) {
								return {status:200, row:existing};
						}
						return {status:409, error:'Entry ID is unavailable.'};
				}
				if (nonceUsed.get(owner, item.nonce)) return {status:409, error:'Use a fresh encryption nonce.'};
				insert.run(item.id, owner, storage.sealItem(owner, item.id, item.ciphertext, item.nonce), item.nonce);
				return {status:201, row:findItem.get(item.id, owner)};
		}).immediate;
		router.post('/items', auditOperation('vault.item.create'), ...mutation, (req, res, next) => {
				let item;
				try { item = validateBody(req.body); }
				catch { return res.status(400).json({ error: 'Invalid encrypted entry.' }); }
				try {
						const result = createItem(req.auth.user.id, item);
						if (result.error) return res.status(result.status).json({ error: result.error });
						const saved = serialize(result.row);
						res.set('ETag', saved.etag).status(result.status).json({ userId: req.auth.user.id, item: saved });
				} catch (error) {
						if (error.code === 'SQLITE_CONSTRAINT_PRIMARYKEY') return res.status(409).json({ error: 'Entry ID is unavailable.' });
						next(error);
				}
		});

		const changeItem = db.transaction((owner, id, expected, item) => {
				const current = findItem.get(id, owner);
				if (!current) return 404;
				if (etag(current) !== expected) return 412;
				if (item) {
						if (nonceUsed.get(owner, item.nonce)) return 409;
						update.run(storage.sealItem(owner, id, item.ciphertext, item.nonce), item.nonce, id, owner);
				} else remove.run(id, owner);
				return 200;
		});
		for (const method of ['put', 'delete']) {
				router[method]('/items/:id', auditOperation(`vault.item.${method === 'put' ? 'update' : 'delete'}`), ...mutation, (req, res) => {
						if (!validId(req.params.id)) return res.status(400).json({ error: 'Invalid entry ID.' });
						const expected = req.get('If-Match');
						if (!expected) return res.status(428).json({ error: 'An If-Match revision is required.' });
						if (!/^"[a-f0-9]{64}"$/.test(expected)) return res.status(400).json({ error: 'Invalid entry revision.' });
						let item;
						if (method === 'put') {
								try { item = validateBody(req.body); }
								catch { return res.status(400).json({ error: 'Invalid encrypted entry.' }); }
								if (item.id !== req.params.id) return res.status(400).json({ error: 'Entry IDs must match.' });
						} else if (req.body && Object.keys(req.body).length) {
								return res.status(400).json({ error: 'Delete does not accept entry fields.' });
						}
						const result = changeItem(req.auth.user.id, req.params.id, expected, item);
						const errors = {404:'Entry not found.', 412:'Entry changed. Reload entries before trying again.', 409:'Use a fresh encryption nonce.'};
						if (result !== 200) return res.status(result).json({ error: errors[result] });
						if (method === 'delete') return res.status(204).end();
						const saved = serialize(findItem.get(req.params.id, req.auth.user.id));
						res.set('ETag', saved.etag).json({ userId: req.auth.user.id, item: saved });
				});
		}

		return router;
}

module.exports = { createVaultRouter };
