const { test, before, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const vm = require('node:vm');
const { randomBytes, randomUUID } = require('node:crypto');
const { openDatabase } = require('../src/db');
const { createApp } = require('../src/app');
const { preAuthHeaders } = require('../test-support/preauth');
const { server: settings } = require('../config');

let cryptoHelpers;
let encryptEntry;
let decryptEntry;
let fixtures;
let db;
let server;
let directory;
let origin;
let time;
let accounts;
const pairs = [['a', 'b'], ['b', 'a']];

before(async () => {
		// Use the same bundled Argon2 JS/WASM and Web Crypto helpers as the browser.
		const context = vm.createContext({ TextEncoder, Uint8Array, ArrayBuffer, WebAssembly, atob, console });
		context.self = context;
		vm.runInContext(fs.readFileSync(require.resolve('argon2-browser/dist/argon2-bundled.min.js'), 'utf8'), context);
		globalThis.argon2 = context.argon2;
		cryptoHelpers = await import('../public/crypto.mjs');
		({ encryptEntry, decryptEntry } = await import('../public/entry-crypto.mjs'));
		fixtures = {};
		for (const name of ['a', 'b']) {
				const password = `Access-control test master password ${name}!`;
				const payload = await cryptoHelpers.createRegistrationPayload(`${name}@example.com`, password);
				fixtures[name] = {
						password, payload,
						key: await cryptoHelpers.unwrapVaultKey(password, payload),
						entry: { title: `Account ${name} private entry`, url: 'https://example.com', username: `user-${name}`, password: `secret-${name}`, notes: `Private notes for ${name}` },
				};
		}
});

beforeEach(async () => {
		directory = fs.mkdtempSync(path.join(os.tmpdir(), 'vault-access-control-'));
		db = openDatabase(path.join(directory, 'test.sqlite'));
		time = 1800000000;
		accounts = {};
		server = createApp(db, { now: () => time, writeSecurityLog: () => {} }).listen(0, '127.0.0.1');
		await new Promise(resolve => server.once('listening', resolve));
		origin = `http://127.0.0.1:${server.address().port}`;
		for (const name of ['a', 'b']) {
				const fixture = fixtures[name];
				const headers = await preAuthHeaders(origin);
				const registration = await call('/api/auth/register', { method: 'POST', headers, body: fixture.payload });
				assert.equal(registration.status, 201);
				const user = (await registration.json()).user;
				accounts[name] = { id: user.id, key: fixture.key };
				await signIn(name, headers);
				accounts[name].item = await createEntry(name);
		}
		assert.notEqual(accounts.a.cookie, accounts.b.cookie);
		assert.notEqual(accounts.a.csrf, accounts.b.csrf);
		assert.notEqual(fixtures.a.payload.wrappedDek, fixtures.b.payload.wrappedDek);
});

afterEach(async () => {
		server.closeAllConnections();
		await new Promise(resolve => server.close(resolve));
		db.close();
		fs.rmSync(directory, { recursive: true, force: true });
});

function call(route, { method = 'GET', actor, body, headers = {} } = {}) {
		const account = accounts[actor];
		return fetch(`${origin}${route}`, {
				method,
				headers: {
						...(account ? { Cookie: account.cookie, 'X-CSRF-Token': account.csrf } : {}),
						...(method === 'GET' ? {} : { Origin: origin, 'Content-Type': 'application/json' }),
						...headers,
				},
				...(body === undefined ? {} : { body: JSON.stringify(body) }),
		});
}

async function signIn(name, headers) {
		const payload = fixtures[name].payload;
		const response = await call('/api/auth/login', {
				method: 'POST', headers: headers ?? await preAuthHeaders(origin),
				body: { email: payload.email, authenticationSecret: payload.authenticationSecret },
		});
		assert.equal(response.status, 200);
		const result = await response.json();
		assert.equal(result.user.id, accounts[name].id);
		accounts[name].cookie = response.headers.getSetCookie().find(value => value.startsWith('__Host-session=')).split(';')[0];
		accounts[name].csrf = result.csrfToken;
}

function encrypted(name, id = randomUUID(), entry = fixtures[name].entry) {
		return encryptEntry(accounts[name].key, accounts[name].id, id, entry);
}

async function createEntry(name, query = '') {
		const response = await call(`/api/vault/items${query}`, { method: 'POST', actor: name, body: await encrypted(name) });
		assert.equal(response.status, 201);
		const result = await response.json();
		assert.equal(result.userId, accounts[name].id);
		assert.deepEqual(await decryptEntry(accounts[name].key, accounts[name].id, result.item), fixtures[name].entry);
		return result.item;
}

function protectedData() {
		// Session activity/expiry cleanup can change legitimately; vault data cannot.
		return {
				schema: db.prepare("SELECT type, name, tbl_name, sql FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name").all(),
				users: db.prepare('SELECT * FROM users ORDER BY id').all(),
				keys: db.prepare('SELECT * FROM vault_keys ORDER BY user_id').all(),
				items: db.prepare('SELECT * FROM vault_items ORDER BY id').all(),
		};
}

async function ownList(name) {
		const response = await call('/api/vault/items', { actor: name });
		assert.equal(response.status, 200);
		const result = await response.json();
		assert.equal(result.userId, accounts[name].id);
		return result.items;
}

test('ACL: foreign owner selectors cannot expose entries or wrapped keys in either direction', async () => {
		const before = protectedData();
		for (const [name, other] of pairs) {
				const owner = accounts[name];
				const victim = accounts[other];
				const query = new URLSearchParams({ user_id: victim.id, userId: victim.id, ownerId: victim.id, id: victim.item.id });
				const headers = { 'X-User-Id': victim.id, 'X-Vault-User-Id': victim.id };
				const me = await call(`/api/auth/me?${query}`, { actor: name, headers });
				assert.equal(me.status, 200);
				assert.deepEqual(await me.json(), {
						user: { id: owner.id, email: fixtures[name].payload.email }, csrfToken: owner.csrf,
				});
				const list = await call(`/api/vault/items?${query}`, { actor: name, headers });
				assert.equal(list.status, 200);
				assert.equal(list.headers.get('X-Vault-User-Id'), owner.id);
				assert.equal(list.headers.get('cache-control'), 'no-store');
				const result = await list.json();
				assert.deepEqual(result, { userId: owner.id, items: [owner.item] });
				assert.equal(JSON.stringify(result).includes(victim.item.ciphertext), false);
				const keyResponse = await call(`/api/vault/key?${query}`, { actor: name, headers });
				assert.equal(keyResponse.status, 200);
				assert.equal(keyResponse.headers.get('X-Vault-User-Id'), owner.id);
				const record = await keyResponse.json();
				const { payload, password } = fixtures[name];
				assert.deepEqual(record, {
						userId: owner.id, kdfSalt: payload.kdfSalt, kdfParameters: payload.kdfParameters,
						wrappedDek: payload.wrappedDek, wrappingNonce: payload.wrappingNonce, cryptoVersion: 1,
				});
				assert.notEqual(record.wrappedDek, fixtures[other].payload.wrappedDek);
				const ownKey = await cryptoHelpers.unwrapVaultKey(password, record);
				assert.deepEqual(await decryptEntry(ownKey, owner.id, result.items[0]), fixtures[name].entry);
				// Independent keys provide an additional barrier if ciphertext is obtained elsewhere.
				await assert.rejects(decryptEntry(ownKey, victim.id, victim.item));
		}
		assert.deepEqual(protectedData(), before);
});

test('ACL: known foreign IDs and genuine revisions cannot authorize edits/deletes; owners still can', async () => {
		const before = protectedData();
		for (const [name, other] of pairs) {
				const victim = accounts[other].item;
				const body = await encrypted(name, victim.id, { ...fixtures[name].entry, notes: 'Attempted foreign overwrite' });
				for (const method of ['PUT', 'DELETE']) {
						const response = await call(`/api/vault/items/${victim.id}`, {
								method, actor: name, headers: { 'If-Match': victim.etag }, body: method === 'PUT' ? body : {},
						});
						assert.equal(response.status, 404);
						const error = await response.json();
						assert.deepEqual(error, { error: 'Entry not found.' });
						const absentId = randomUUID();
						const absent = await call(`/api/vault/items/${absentId}`, {
								method, actor: name, headers: { 'If-Match': victim.etag },
								body: method === 'PUT' ? await encrypted(name, absentId) : {},
						});
						assert.equal(absent.status, 404);
						assert.deepEqual(await absent.json(), error);
						assert.deepEqual(protectedData(), before);
				}
		}
		for (const name of ['a', 'b']) {
				const owner = accounts[name];
				const changed = { ...fixtures[name].entry, notes: 'Authorized owner update' };
				const response = await call(`/api/vault/items/${owner.item.id}`, {
						method: 'PUT', actor: name, headers: { 'If-Match': owner.item.etag }, body: await encrypted(name, owner.item.id, changed),
				});
				assert.equal(response.status, 200);
				const current = (await response.json()).item;
				assert.deepEqual(await decryptEntry(owner.key, owner.id, current), changed);
				assert.deepEqual(await ownList(name), [current]);
				assert.equal((await call(`/api/vault/items/${current.id}`, {
						method: 'DELETE', actor: name, headers: { 'If-Match': current.etag }, body: {},
				})).status, 204);
				assert.deepEqual(await ownList(name), []);
		}
		assert.deepEqual(protectedData(), { ...before, items: [] });
});

test('ACL: owner fields in mutation bodies cannot assign or transfer an entry to another account', async () => {
		const before = protectedData();
		for (const [name, other] of pairs) {
				const own = accounts[name].item;
				for (const field of ['user_id', 'userId', 'ownerId']) {
						for (const method of ['POST', 'PUT', 'DELETE']) {
								const body = method === 'DELETE' ? {} : await encrypted(name, method === 'PUT' ? own.id : randomUUID());
								const response = await call(method === 'POST' ? '/api/vault/items' : `/api/vault/items/${own.id}`, {
										method, actor: name, headers: { 'If-Match': own.etag }, body: { ...body, [field]: accounts[other].id },
								});
								assert.equal(response.status, 400);
								assert.deepEqual(protectedData(), before);
						}
				}
		}
});

test('ACL: creation cannot overwrite a foreign ID and query parameters cannot choose the stored owner', async () => {
		const before = protectedData();
		for (const [name, other] of pairs) {
				const response = await call('/api/vault/items', {
						method: 'POST', actor: name, body: await encrypted(name, accounts[other].item.id),
				});
				assert.equal(response.status, 409);
				assert.deepEqual(await response.json(), { error: 'Entry ID is unavailable.' });
				assert.deepEqual(protectedData(), before);
		}
		const added = new Set();
		for (const [name, other] of pairs) {
				const query = new URLSearchParams({ user_id: accounts[other].id, userId: accounts[other].id });
				const item = await createEntry(name, `?${query}`);
				added.add(item.id);
				const row = db.prepare('SELECT * FROM vault_items WHERE id = ?').get(item.id);
				assert.equal(row.user_id, accounts[name].id);
				assert.equal((await ownList(other)).some(entry => entry.id === item.id), false);
		}
		const after = protectedData();
		assert.equal(after.items.length, before.items.length + 2);
		after.items = after.items.filter(item => !added.has(item.id));
		assert.deepEqual(after, before);
});

test('ACL: mixing a session cookie with the other account CSRF token cannot authorize any mutation', async () => {
		const before = protectedData();
		for (const [name, other] of pairs) {
				const own = accounts[name].item;
				for (const method of ['POST', 'PUT', 'DELETE']) {
						const body = method === 'DELETE' ? {} : await encrypted(name, method === 'PUT' ? own.id : randomUUID());
						const response = await call(method === 'POST' ? '/api/vault/items' : `/api/vault/items/${own.id}`, {
								method, actor: name, body, headers: { 'X-CSRF-Token': accounts[other].csrf, 'If-Match': own.etag },
						});
						assert.equal(response.status, 403);
						assert.deepEqual(await response.json(), { error: 'Invalid CSRF token.' });
						assert.deepEqual(protectedData(), before);
				}
		}
});

test('ACL: missing, forged, expired, and revoked sessions cannot access vault routes; re-login restores only the owner', async () => {
		const before = protectedData();
		async function denied(actor, headers = {}) {
				const item = accounts.a.item;
				for (const [method, route] of [
						['GET', '/api/vault/key'], ['GET', '/api/vault/items'], ['POST', '/api/vault/items'],
						['PUT', `/api/vault/items/${item.id}`], ['DELETE', `/api/vault/items/${item.id}`],
				]) {
						const response = await call(route, {
								method, actor, headers: { 'If-Match': item.etag, ...headers },
								...(method === 'GET' ? {} : { body: method === 'DELETE' ? {} : await encrypted('a', item.id) }),
						});
						assert.equal(response.status, 401);
						assert.deepEqual(await response.json(), { error: 'Authentication required.' });
						assert.deepEqual(protectedData(), before);
				}
		}
		await denied(undefined);
		await denied(undefined, { Cookie: `__Host-session=${randomBytes(32).toString('base64url')}`, 'X-CSRF-Token': accounts.a.csrf });
		time += settings.SESSION_IDLE_SECONDS - 1;
		assert.deepEqual(await ownList('b'), [accounts.b.item]);
		time += 1;
		await denied('a');
		assert.deepEqual(await ownList('b'), [accounts.b.item]);
		const oldCookie = accounts.b.cookie;
		assert.equal((await call('/api/auth/logout', { method: 'POST', actor: 'b', body: {} })).status, 204);
		await denied('b');
		await signIn('b');
		assert.notEqual(accounts.b.cookie, oldCookie);
		const items = await ownList('b');
		assert.deepEqual(items, [accounts.b.item]);
		assert.deepEqual(await decryptEntry(accounts.b.key, accounts.b.id, items[0]), fixtures.b.entry);
		assert.deepEqual(protectedData(), before);
});
