const { test, before, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { randomBytes, randomUUID, createHash, webcrypto } = require('node:crypto');
const argon2 = require('argon2');
const { openTestDatabase } = require('../test-support/database');
const { getStorage } = require('../src/db');
const { createApp } = require('../src/app');
const { normalizeEmail } = require('../src/auth-input');
const { preAuthHeaders } = require('../test-support/preauth');
const { server: settings, protocol: { KDF_PARAMETERS } } = require('../config');

let db;
let server;
let directory;
let origin;
let actors;
let preAuth;
let encryptEntry;
let decryptEntry;
let verifiers;
const time = 1800000000;
const identities = [
		{ name: 'owner', id: '11111111-1111-4111-8111-111111111111', email: 'owner@example.com', secret: Buffer.alloc(32, 7).toString('base64') },
		{ name: 'other', id: '22222222-2222-4222-8222-222222222222', email: 'other@example.com', secret: Buffer.alloc(32, 9).toString('base64') },
];
const entry = { title: 'Existing entry', url: 'https://example.com', username: 'fixture-user', password: 'fixture-password', notes: '' };
const emailAttacks = [
		"owner@example.com'OR'1'='1'--",
		"missing@example.com';DELETE/**/FROM/**/users;--",
];

before(async () => {
		({ encryptEntry, decryptEntry } = await import('../public/entry-crypto.mjs'));
		verifiers = await Promise.all(identities.map(actor => argon2.hash(Buffer.from(actor.secret, 'base64'), {
				type: argon2.argon2id, ...settings.AUTH_HASH_OPTIONS,
		})));
});

beforeEach(async () => {
		directory = fs.mkdtempSync(path.join(os.tmpdir(), 'sql-injection-'));
		db = openTestDatabase(directory);
		const storage = getStorage(db);
		actors = {};
		for (const [index, identity] of identities.entries()) {
				const actor = { ...identity };
				actors[actor.name] = actor;
				db.prepare('INSERT INTO users (id, email, auth_verifier) VALUES (?, ?, ?)').run(actor.id, actor.email, verifiers[index]);
				actor.salt = Buffer.alloc(16, index + 3);
				actor.wrappedKey = randomBytes(48);
				const wrappingNonce = randomBytes(12);
				// Wrapped-key format fixtures; the API cannot open the browser's inner layer.
				db.prepare('INSERT INTO vault_keys VALUES (?, ?, ?, ?, ?, ?)').run(
						actor.id, actor.salt, JSON.stringify(KDF_PARAMETERS),
						storage.sealVaultKey(actor.id, actor.wrappedKey, wrappingNonce), wrappingNonce, 1,
				);
				actor.key = await webcrypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
				const encrypted = await encryptEntry(actor.key, actor.id, randomUUID(), entry);
				const nonce = Buffer.from(encrypted.nonce, 'base64');
				db.prepare('INSERT INTO vault_items (id, user_id, ciphertext, nonce, crypto_version) VALUES (?, ?, ?, ?, 1)').run(
						encrypted.id, actor.id, storage.sealItem(actor.id, encrypted.id, Buffer.from(encrypted.ciphertext, 'base64'), nonce), nonce,
				);
				const token = randomBytes(32).toString('base64url');
				actor.cookie = `__Host-session=${token}`;
				db.prepare('INSERT INTO sessions VALUES (?, ?, ?, ?, ?)')
						.run(createHash('sha256').update(token).digest('hex'), actor.id, time, time, time + settings.SESSION_ABSOLUTE_SECONDS);
		}
		server = createApp(db, { now: () => time, writeSecurityLog: () => {} }).listen(0, '127.0.0.1');
		await new Promise(resolve => server.once('listening', resolve));
		origin = `http://127.0.0.1:${server.address().port}`;
		preAuth = await preAuthHeaders(origin);
		for (const actor of Object.values(actors)) {
				actor.csrf = (await (await call('/api/auth/me', { actor: actor.name })).json()).csrfToken;
				actor.item = (await (await call('/api/vault/items', { actor: actor.name })).json()).items[0];
		}
});

afterEach(async () => {
		server.closeAllConnections();
		await new Promise(resolve => server.close(resolve));
		db.close();
		fs.rmSync(directory, { recursive: true, force: true });
});

function call(route, { method = 'GET', actor, body, headers = {} } = {}) {
		const account = actors[actor];
		return fetch(`${origin}${route}`, {
				method,
				headers: {
						...(account ? { Cookie: account.cookie, 'X-CSRF-Token': account.csrf ?? '' } : {}),
						...(method === 'GET' ? {} : { Origin: origin, 'Content-Type': 'application/json' }),
						...headers,
				},
				...(body === undefined ? {} : { body: JSON.stringify(body) }),
		});
}

function login(email, authenticationSecret = actors.owner.secret) {
		return call('/api/auth/login', { method: 'POST', headers: preAuth, body: { email, authenticationSecret } });
}

function registration(email) {
		return {
				email, authenticationSecret: actors.other.secret, kdfSalt: randomBytes(16).toString('base64'),
				kdfParameters: KDF_PARAMETERS, wrappedDek: randomBytes(48).toString('base64'),
				wrappingNonce: randomBytes(12).toString('base64'), cryptoVersion: 1,
		};
}

function register(body) {
		return call('/api/auth/register', { method: 'POST', headers: preAuth, body });
}

function snapshot() {
		return {
				schema: db.prepare("SELECT type, name, tbl_name, sql FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name").all(),
				users: db.prepare('SELECT * FROM users ORDER BY id').all(),
				keys: db.prepare('SELECT * FROM vault_keys ORDER BY user_id').all(),
				items: db.prepare('SELECT * FROM vault_items ORDER BY id').all(),
				sessions: db.prepare('SELECT * FROM sessions ORDER BY session_id_hash').all(),
		};
}

function assertUnchanged(expected) {
		assert.deepEqual(snapshot(), expected);
		assert.equal(db.pragma('integrity_check', { simple: true }), 'ok');
		assert.deepEqual(db.pragma('foreign_key_check'), []);
}

test('SQLi: malformed email/password-equivalent payloads are rejected without database changes', async () => {
		const before = snapshot();
		for (const attack of ["' OR 1=1 --", "owner@example.com' OR '1'='1'--", "'; DROP TABLE users; --"]) {
				assert.equal((await login(attack)).status, 400);
				assert.equal((await call(`/api/auth/parameters?email=${encodeURIComponent(attack)}`)).status, 400);
				assert.equal((await register(registration(attack))).status, 400);
		}
		const secretAttack = "' OR '1'='1'--";
		assert.equal((await login(actors.owner.email, secretAttack)).status, 400);
		assert.equal((await register({ ...registration('new@example.com'), authenticationSecret: secretAttack })).status, 400);
		assertUnchanged(before);
});

test('SQLi: email-shaped tautology and stacked statements reach bound lookups without bypass or disclosure', async () => {
		const before = snapshot();
		for (const attack of emailAttacks) {
				// These pass validation: 401 rather than 400 demonstrates lookup/verifier handling.
				assert.equal(normalizeEmail(attack), attack.toLowerCase());
				const response = await login(attack);
				assert.equal(response.status, 401);
				assert.deepEqual(await response.json(), { error: 'Invalid email or master password.' });
				assert.equal(response.headers.get('set-cookie'), null);
				const metadata = await call(`/api/auth/parameters?email=${encodeURIComponent(attack)}`);
				assert.equal(metadata.status, 200);
				const result = await metadata.json();
				assert.deepEqual(Object.keys(result).sort(), ['kdfParameters', 'kdfSalt']);
				assert.deepEqual(result.kdfParameters, KDF_PARAMETERS);
				for (const actor of Object.values(actors)) assert.notEqual(result.kdfSalt, actor.salt.toString('base64'));
		}
		assertUnchanged(before);
		const positive = await login(actors.owner.email);
		assert.equal(positive.status, 200);
		assert.equal((await positive.json()).user.id, actors.owner.id);
});

test('SQLi: an email-shaped UNION cannot substitute another account verifier to create a victim session', async () => {
		const before = snapshot();
		// If concatenated, this would pair the victim ID with the other account's verifier.
		const attack = `missing@example.com'/**/UNION/**/SELECT/**/'${actors.owner.id}',email,auth_verifier/**/FROM/**/users/**/WHERE/**/id='${actors.other.id}'--`;
		assert.equal(normalizeEmail(attack), attack.toLowerCase());
		assert.notEqual(actors.other.secret, actors.owner.secret);
		const response = await login(attack, actors.other.secret);
		assert.equal(response.status, 401);
		assert.deepEqual(await response.json(), { error: 'Invalid email or master password.' });
		assert.equal(response.headers.get('set-cookie'), null);
		assert.equal((await call(`/api/auth/parameters?email=${encodeURIComponent(attack)}`)).status, 200);
		assertUnchanged(before);
		const positive = await login(actors.other.email, actors.other.secret);
		assert.equal(positive.status, 200);
		assert.equal((await positive.json()).user.id, actors.other.id);
});

test('SQLi: registration stores SQL-shaped emails literally and preserves existing accounts and schema', async () => {
		const before = snapshot();
		const added = new Set();
		for (const email of [...emailAttacks, "O'Connor@example.com"]) {
				assert.equal(normalizeEmail(email), email.toLowerCase());
				const response = await register(registration(email));
				assert.equal(response.status, 201);
				assert.equal(response.headers.get('set-cookie'), null);
				const { user } = await response.json();
				added.add(user.id);
				assert.equal(user.email, email.toLowerCase());
				const stored = db.prepare('SELECT * FROM users WHERE id = ?').get(user.id);
				assert.equal(stored.email, email.toLowerCase());
				assert.equal(await argon2.verify(stored.auth_verifier, Buffer.from(actors.other.secret, 'base64')), true);
				assert.ok(db.prepare('SELECT 1 FROM vault_keys WHERE user_id = ?').get(user.id));
		}
		const after = snapshot();
		assert.equal(after.users.length, before.users.length + added.size);
		assert.equal(after.keys.length, before.keys.length + added.size);
		after.users = after.users.filter(row => !added.has(row.id));
		after.keys = after.keys.filter(row => !added.has(row.user_id));
		assert.deepEqual(after, before);
		const duplicateBaseline = snapshot();
		assert.equal((await register(registration(emailAttacks[0].toUpperCase()))).status, 409);
		assertUnchanged(duplicateBaseline);
		const literalId = db.prepare('SELECT id FROM users WHERE email = ?').get(emailAttacks[0].toLowerCase()).id;
		const positive = await login(emailAttacks[0], actors.other.secret);
		assert.equal(positive.status, 200);
		assert.equal((await positive.json()).user.id, literalId);
});

test('SQLi: path/body entry IDs cannot broaden updates/deletes or execute stacked statements', async () => {
		const before = snapshot();
		const actor = actors.owner;
		const body = await encryptEntry(actor.key, actor.id, actor.item.id, entry);
		for (const suffix of ["' OR '1'='1'--", "'; DROP TABLE vault_items;--", "' UNION SELECT id FROM vault_items--"]) {
				const attack = actor.item.id + suffix;
				const route = `/api/vault/items/${encodeURIComponent(attack)}`;
				const headers = { 'If-Match': actor.item.etag };
				assert.equal((await call('/api/vault/items', { method: 'POST', actor: 'owner', body: { ...body, id: attack } })).status, 400);
				assert.equal((await call(route, { method: 'PUT', actor: 'owner', headers, body })).status, 400);
				assert.equal((await call(route, { method: 'DELETE', actor: 'owner', headers, body: {} })).status, 400);
				assert.equal((await call(`/api/vault/items/${actor.item.id}`, { method: 'PUT', actor: 'owner', headers, body: { ...body, id: attack } })).status, 400);
		}
		assertUnchanged(before);
});

test('SQLi: revisions and encrypted-field syntax reject SQL payloads without mutating entries', async () => {
		const before = snapshot();
		const actor = actors.owner;
		const body = await encryptEntry(actor.key, actor.id, actor.item.id, entry);
		const route = `/api/vault/items/${actor.item.id}`;
		for (const attack of ["' OR 1=1 --", `${actor.item.etag}; DROP TABLE users;--`]) {
				for (const method of ['PUT', 'DELETE']) {
						assert.equal((await call(route, { method, actor: 'owner', headers: { 'If-Match': attack }, body: method === 'PUT' ? body : {} })).status, 400);
				}
		}
		for (const override of [{ nonce: "';DELETE FROM vault_items;--" }, { ciphertext: "' OR 1=1 --" }, { cryptoVersion: '1; DROP TABLE users;--' }]) {
				assert.equal((await call('/api/vault/items', { method: 'POST', actor: 'owner', body: { ...body, ...override } })).status, 400);
		}
		assertUnchanged(before);
});

test('SQLi: cookie and CSRF-header payloads cannot authenticate or modify sessions and vaults', async () => {
		const before = snapshot();
		for (const attack of ["' OR '1'='1'--", "'; DELETE FROM sessions;--"]) {
				for (const route of ['/api/auth/me', '/api/vault/items', '/api/vault/key']) {
						const response = await call(route, { headers: { Cookie: `__Host-session=${attack}` } });
						assert.equal(response.status, 401);
						assert.deepEqual(await response.json(), { error: 'Authentication required.' });
				}
				assert.equal((await call(`/api/vault/items/${actors.owner.item.id}`, {
						method: 'DELETE', actor: 'owner', body: {}, headers: { 'If-Match': actors.owner.item.etag, 'X-CSRF-Token': attack },
				})).status, 403);
		}
		assertUnchanged(before);
});

test('SQLi: injected owner/sort selectors cannot change the session scope or expose another vault', async () => {
		const before = snapshot();
		for (const attack of [actors.other.id, "' OR '1'='1'--", "id; DROP TABLE users;--"]) {
				const query = new URLSearchParams({ user_id: attack, id: attack, sort: attack, order: attack });
				const list = await call(`/api/vault/items?${query}`, { actor: 'owner' });
				assert.equal(list.status, 200);
				const result = await list.json();
				assert.equal(result.userId, actors.owner.id);
				assert.deepEqual(result.items, [actors.owner.item]);
				const key = await call(`/api/vault/key?${query}`, { actor: 'owner' });
				assert.equal(key.status, 200);
				const metadata = await key.json();
				assert.equal(metadata.userId, actors.owner.id);
				assert.equal(metadata.wrappedDek, actors.owner.wrappedKey.toString('base64'));
		}
		const foreign = actors.other.item;
		const body = await encryptEntry(actors.owner.key, actors.owner.id, foreign.id, entry);
		for (const method of ['PUT', 'DELETE']) {
				assert.equal((await call(`/api/vault/items/${foreign.id}`, {
						method, actor: 'owner', headers: { 'If-Match': foreign.etag }, body: method === 'PUT' ? body : {},
				})).status, 404);
		}
		assertUnchanged(before);
});

test('SQLi: SQL text inside encrypted credentials round-trips through CRUD without executing or changing other data', async () => {
		const before = snapshot();
		const actor = actors.owner;
		const text = "'); DROP TABLE users; --";
		const content = { title: text, url: `https://example.com/?q=${encodeURIComponent(text)}`, username: "' OR 1=1 --", password: text, notes: 'UNION SELECT auth_verifier FROM users; --' };
		const id = randomUUID();
		const response = await call('/api/vault/items', { method: 'POST', actor: 'owner', body: await encryptEntry(actor.key, actor.id, id, content) });
		assert.equal(response.status, 201);
		const created = (await response.json()).item;
		const stored = db.prepare('SELECT * FROM vault_items WHERE id = ?').get(id);
		assert.deepEqual(getStorage(db).openItem(stored), Buffer.from(created.ciphertext, 'base64'));
		assert.equal(stored.ciphertext.includes(Buffer.from(text)), false);
		const listed = (await (await call('/api/vault/items', { actor: 'owner' })).json()).items.find(item => item.id === id);
		assert.deepEqual(await decryptEntry(actor.key, actor.id, listed), content);
		const changed = { ...content, notes: "'; DELETE FROM vault_items; --" };
		const edited = await call(`/api/vault/items/${id}`, {
				method: 'PUT', actor: 'owner', headers: { 'If-Match': created.etag }, body: await encryptEntry(actor.key, actor.id, id, changed),
		});
		assert.equal(edited.status, 200);
		const current = (await edited.json()).item;
		assert.deepEqual(await decryptEntry(actor.key, actor.id, current), changed);
		const during = snapshot();
		assert.equal(during.items.length, before.items.length + 1);
		during.items = during.items.filter(item => item.id !== id);
		assert.deepEqual(during, before);
		assert.equal((await call(`/api/vault/items/${id}`, {
				method: 'DELETE', actor: 'owner', headers: { 'If-Match': current.etag }, body: {},
		})).status, 204);
		assertUnchanged(before);
});
