const { test, before, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const vm = require('node:vm');
const { EventEmitter } = require('node:events');
const { randomBytes, randomUUID, createHash } = require('node:crypto');
const argon2 = require('argon2');
const { openTestDatabase } = require('../test-support/database');
const { getStorage } = require('../src/db');
const { createApp } = require('../src/app');
const { createSecurityAudit } = require('../src/security-log');
const { preAuthHeaders } = require('../test-support/preauth');
const config = require('../config');

let directory;
let db;
let server;
let origin;
let time;
let accounts;
let lines;
let recordEvents;
let verifier;
let failWriter;
const secret = Buffer.from('AUTH-SECRET-CANARY-123456789012345').subarray(0, 32).toString('base64');
const canary = 'PRIVATE-CANARY-DO-NOT-LOG';
const databaseCanary = 'SQL-ERROR-CANARY /private/database/path';

before(async () => {
		assert.equal(Buffer.from(secret, 'base64').length, 32);
		verifier = await argon2.hash(Buffer.from(secret, 'base64'), { type: argon2.argon2id, ...config.server.AUTH_HASH_OPTIONS });
});

beforeEach(async () => {
		directory = fs.mkdtempSync(path.join(os.tmpdir(), 'security-logging-'));
		db = openTestDatabase(directory);
		time = 1800000000;
		accounts = {};
		lines = [];
		recordEvents = new EventEmitter();
		failWriter = false;
		for (const name of ['a', 'b']) {
				const id = `log-user-${name}`;
				const email = `do-not-log-${name}@example.com`;
				const raw = randomBytes(32).toString('base64url');
				const nonce = randomBytes(12);
				const wrapped = randomBytes(48);
				accounts[name] = { id, email, cookie: `__Host-session=${raw}`, raw, wrapped: wrapped.toString('base64') };
				db.prepare('INSERT INTO users (id, email, auth_verifier) VALUES (?, ?, ?)').run(id, email, verifier);
				db.prepare('INSERT INTO vault_keys VALUES (?, ?, ?, ?, ?, ?)').run(
						id, randomBytes(16), JSON.stringify(config.protocol.KDF_PARAMETERS), getStorage(db).sealVaultKey(id, wrapped, nonce), nonce, 1,
				);
				db.prepare('INSERT INTO sessions VALUES (?, ?, ?, ?, ?)').run(
						createHash('sha256').update(raw).digest('hex'), id, time, time, time + config.server.SESSION_ABSOLUTE_SECONDS,
				);
		}
		server = createApp(db, {
				now: () => time,
				writeSecurityLog: line => {
						lines.push(line);
						recordEvents.emit('record', JSON.parse(line));
						if (failWriter) throw new Error(canary);
				},
		}).listen(0, '127.0.0.1');
		await new Promise(resolve => server.once('listening', resolve));
		origin = `http://127.0.0.1:${server.address().port}`;
		for (const name of ['a', 'b']) accounts[name].csrf = (await call('/api/auth/me', { actor: name })).body.csrfToken;
		lines.length = 0;
});

afterEach(async () => {
		server.closeAllConnections();
		await new Promise(resolve => server.close(resolve));
		db.close();
		fs.rmSync(directory, { recursive: true, force: true });
});

async function call(route, { method = 'GET', actor, headers = {}, body, rawBody } = {}) {
		const account = accounts[actor];
		const response = await fetch(origin + route, {
				method,
				headers: {
						...(method === 'GET' ? {} : { Origin: origin, 'Content-Type': 'application/json' }),
						...(account ? { Cookie: account.cookie, 'X-CSRF-Token': account.csrf } : {}), ...headers,
				},
				...(rawBody !== undefined ? { body: rawBody } : body === undefined ? {} : { body: JSON.stringify(body) }),
		});
		const text = await response.text();
		const requestId = response.headers.get('X-Request-Id');
		const events = lines.map(line => JSON.parse(line)).filter(event => event.requestId === requestId);
		if (route !== '/api/health') assert.equal(events.length, 1);
		return { status: response.status, headers: response.headers, body: text ? JSON.parse(text) : null, event: events[0] };
}

function encrypted(id = randomUUID()) {
		// Opaque inner-ciphertext fixture: decryption is covered in the crypto suites.
		return { id, ciphertext: Buffer.from(`${canary}-${randomBytes(16).toString('hex')}`).toString('base64'), nonce: randomBytes(12).toString('base64'), cryptoVersion: 1 };
}

function registration(email) {
		return { email, authenticationSecret: secret, kdfSalt: randomBytes(16).toString('base64'), kdfParameters: config.protocol.KDF_PARAMETERS,
				wrappedDek: randomBytes(48).toString('base64'), wrappingNonce: randomBytes(12).toString('base64'), cryptoVersion: 1 };
}

function assertSafe() {
		const serialized = lines.join('\n');
		const forbidden = [canary, databaseCanary, secret, verifier, ...Object.values(accounts).flatMap(account => [account.email, account.raw, account.csrf, account.wrapped])];
		for (const value of forbidden) if (value) assert.equal(serialized.includes(value), false);
		for (const line of lines) {
				assert.equal(line.includes('\n') || line.includes('\r'), false);
				const event = JSON.parse(line);
				assert.deepEqual(Object.keys(event).sort(), ['accountId', 'event', 'method', 'outcome', 'reason', 'requestId', 'sourceAddress', 'status', 'timestamp']);
				assert.match(event.requestId, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
				assert.ok(Number.isFinite(Date.parse(event.timestamp)));
		}
		assert.equal(new Set(lines.map(line => JSON.parse(line).requestId)).size, lines.length);
}

test('logs: fixed JSON fields correlate with server-generated request IDs and resist forged headers/URLs', async () => {
		const response = await call(`/api/vault/key?password=${canary}`, { actor: 'a', headers: {
				'X-Request-Id': canary, 'X-Forwarded-For': '203.0.113.99', 'X-User-Id': 'log-user-b', 'User-Agent': canary,
		} });
		assert.equal(response.status, 200);
		assert.deepEqual(response.event, { ...response.event, event: 'vault.key.read', outcome: 'success', status: 200, method: 'GET',
				sourceAddress: '127.0.0.1', accountId: accounts.a.id, reason: 'completed', requestId: response.headers.get('X-Request-Id') });
		const count = lines.length;
		assert.equal((await call('/api/health')).status, 200);
		assert.equal(lines.length, count);
		const missing = await call(`/missing/${encodeURIComponent(canary + '\nforged event')}?secret=${canary}`);
		assert.equal(missing.status, 404);
		assert.equal(missing.event.event, 'http.request');
		assertSafe();
});

test('logs: registration, correct/incorrect login, and logout have safe outcomes and known account IDs', async () => {
		let headers = await preAuthHeaders(origin);
		const registered = await call('/api/auth/register', { method: 'POST', headers, body: registration('new-canary@example.com') });
		assert.equal(registered.status, 201);
		assert.equal(registered.event.event, 'auth.register');
		assert.equal(registered.event.accountId, registered.body.user.id);
		for (const email of [accounts.a.email, 'missing-canary@example.com']) {
				const wrong = await call('/api/auth/login', { method: 'POST', headers, body: { email, authenticationSecret: Buffer.alloc(32).toString('base64') } });
				assert.equal(wrong.status, 401);
				assert.equal(wrong.event.reason, 'credentials_invalid');
				assert.equal(wrong.event.accountId, email === accounts.a.email ? accounts.a.id : null);
		}
		const login = await call('/api/auth/login', { method: 'POST', headers, body: { email: accounts.a.email, authenticationSecret: secret } });
		assert.equal(login.status, 200);
		assert.equal(login.event.event, 'auth.login');
		assert.equal(login.event.accountId, accounts.a.id);
		const cookie = login.headers.getSetCookie().find(value => value.startsWith('__Host-session=')).split(';')[0];
		const logout = await call('/api/auth/logout', { method: 'POST', headers: { Cookie: cookie, 'X-CSRF-Token': login.body.csrfToken }, body: {} });
		assert.equal(logout.status, 204);
		assert.equal(logout.event.event, 'auth.logout');
		assert.equal(logout.event.accountId, accounts.a.id);
		assertSafe();
		assert.equal(lines.join('\n').includes('new-canary@example.com'), false);
		assert.equal(lines.join('\n').includes(login.body.csrfToken), false);
		assert.equal(lines.join('\n').includes(cookie.split('=')[1]), false);
});

test('logs: vault CRUD, denied foreign changes, and edit conflicts record the caller without credential data', async () => {
		const payload = encrypted();
		const created = await call('/api/vault/items', { method: 'POST', actor: 'a', body: payload });
		assert.equal(created.status, 201);
		assert.equal(created.event.event, 'vault.item.create');
		const item = created.body.item;
		const foreign = await call(`/api/vault/items/${item.id}`, { method: 'DELETE', actor: 'b', headers: { 'If-Match': item.etag }, body: {} });
		assert.equal(foreign.status, 404);
		assert.equal(foreign.event.accountId, accounts.b.id);
		assert.equal(foreign.event.outcome, 'denied');
		assert.equal(foreign.event.reason, 'not_found');
		assert.equal((await call('/api/vault/items', { actor: 'a' })).event.event, 'vault.items.list');
		const updated = await call(`/api/vault/items/${item.id}`, { method: 'PUT', actor: 'a', headers: { 'If-Match': item.etag }, body: encrypted(item.id) });
		assert.equal(updated.status, 200);
		assert.equal(updated.event.event, 'vault.item.update');
		const stale = await call(`/api/vault/items/${item.id}`, { method: 'DELETE', actor: 'a', headers: { 'If-Match': item.etag }, body: {} });
		assert.equal(stale.status, 412);
		assert.equal(stale.event.reason, 'revision_conflict');
		const deleted = await call(`/api/vault/items/${item.id}`, { method: 'DELETE', actor: 'a', headers: { 'If-Match': updated.body.item.etag }, body: {} });
		assert.equal(deleted.status, 204);
		assert.equal(deleted.event.event, 'vault.item.delete');
		assertSafe();
		assert.equal(lines.join('\n').includes(payload.ciphertext), false);
		assert.equal(lines.join('\n').includes(payload.nonce), false);
		assert.equal(lines.join('\n').includes(item.id), false);
});

test('logs: Origin/JSON/CSRF guards and session expiry have fixed reasons rather than raw request data', async () => {
		for (const [headers, status, reason] of [
				[{ Origin: `https://${canary}.example` }, 403, 'origin_rejected'],
				[{ 'Content-Type': 'text/plain' }, 415, 'content_type_rejected'],
				[{ 'X-CSRF-Token': canary }, 403, 'csrf_rejected'],
		]) {
				const response = await call('/api/vault/items', { method: 'POST', actor: 'a', headers, body: encrypted() });
				assert.equal(response.status, status);
				assert.equal(response.event.reason, reason);
		}
		const preAuth = await call('/api/auth/login', { method: 'POST', body: { masterPassword: canary } });
		assert.equal(preAuth.status, 403);
		assert.equal(preAuth.event.reason, 'csrf_rejected');
		time += config.server.SESSION_IDLE_SECONDS;
		const expired = await call('/api/vault/items', { actor: 'a' });
		assert.equal(expired.status, 401);
		assert.equal(expired.event.reason, 'session_expired');
		assert.equal(expired.event.accountId, accounts.a.id);
		assertSafe();
});

test('logs: rate limiting and concurrent hashing capacity are recorded without changing retry responses', async () => {
		const headers = await preAuthHeaders(origin);
		for (let i = 0; i < config.server.LOGIN_ATTEMPTS; i += 1) {
				assert.equal((await call('/api/auth/login', { method: 'POST', headers, body: {} })).status, 400);
		}
		const limited = await call('/api/auth/login', { method: 'POST', headers, body: {} });
		assert.equal(limited.status, 429);
		assert.equal(limited.event.event, 'auth.login');
		assert.equal(limited.event.reason, 'rate_limited');
		assert.ok(limited.headers.get('Retry-After'));
		const registrations = await Promise.all([0, 1, 2].map(index => call('/api/auth/register', {
				method: 'POST', headers, body: registration(`capacity-${index}@example.com`),
		})));
		assert.deepEqual(registrations.map(result => result.status).sort(), [201, 201, 503]);
		const busy = registrations.find(result => result.status === 503);
		assert.equal(busy.event.reason, 'capacity_limited');
		assert.ok(busy.headers.get('Retry-After'));
		assertSafe();
});

test('errors: malformed JSON, oversized bodies, bad encodings, and invalid paths return controlled 4xx JSON', async () => {
		for (const [rawBody, headers, status, reason] of [
				[`{"masterPassword":"${canary}"`, {}, 400, 'malformed_json'],
				[JSON.stringify({ secret: canary, padding: 'x'.repeat(25000) }), {}, 413, 'body_too_large'],
				['{}', { 'Content-Type': 'application/json; charset=iso-8859-1' }, 415, 'unsupported_encoding'],
				['{}', { 'Content-Encoding': 'compress' }, 415, 'unsupported_encoding'],
				[canary, { 'Content-Encoding': 'gzip' }, 400, 'invalid_input'],
		]) {
				const response = await call('/api/vault/items', { method: 'POST', actor: 'a', rawBody, headers });
				assert.equal(response.status, status);
				assert.equal(response.event.reason, reason);
				assert.deepEqual(Object.keys(response.body), ['error']);
				assert.equal(JSON.stringify(response.body).includes(canary), false);
				assert.equal(response.headers.get('Content-Security-Policy'), config.server.CONTENT_SECURITY_POLICY);
		}
		const badPath = await call('/api/vault/items/%E0%A4%A', { method: 'PUT', actor: 'a', body: {} });
		assert.equal(badPath.status, 400);
		assert.deepEqual(badPath.body, { error: 'Invalid request path.' });
		assert.equal(badPath.event.reason, 'invalid_path');
		assertSafe();
});

test('errors: synchronous and asynchronous database failures stay generic in responses and structured logs', async () => {
		db.exec("CREATE TRIGGER fail_item BEFORE INSERT ON vault_items BEGIN SELECT RAISE(ABORT, 'SQL-ERROR-CANARY /private/database/path'); END;");
		const failed = await call('/api/vault/items', { method: 'POST', actor: 'a', body: encrypted() });
		assert.equal(failed.status, 500);
		assert.deepEqual(failed.body, { error: 'Unable to process the request.' });
		assert.equal(failed.event.reason, 'internal_error');
		assert.equal(failed.event.accountId, accounts.a.id);
		assert.equal(failed.event.outcome, 'error');
		assert.equal(db.prepare('SELECT count(*) AS count FROM vault_items').get().count, 0);
		db.exec("CREATE TRIGGER fail_key BEFORE INSERT ON vault_keys BEGIN SELECT RAISE(ABORT, 'SQL-ERROR-CANARY /private/database/path'); END;");
		const asyncFailed = await call('/api/auth/register', {
				method: 'POST', headers: await preAuthHeaders(origin), body: registration('failure-canary@example.com'),
		});
		assert.equal(asyncFailed.status, 500);
		assert.deepEqual(asyncFailed.body, failed.body);
		assert.equal(asyncFailed.event.reason, 'internal_error');
		assert.equal(db.prepare('SELECT count(*) AS count FROM users').get().count, 2);
		assertSafe();
		db.exec('DROP TRIGGER fail_item; DROP TRIGGER fail_key;');
		assert.equal((await call('/api/vault/items', { method: 'POST', actor: 'a', body: encrypted() })).status, 201);
});

test('logs: aborted uploads produce one safe failure event without performing the mutation', { timeout: 10000 }, async () => {
		const recorded = new Promise(resolve => recordEvents.once('record', resolve));
		const received = new Promise(resolve => server.once('request', resolve));
		const client = http.request(`${origin}/api/vault/items`, { method: 'POST', headers: {
				Origin: origin, 'Content-Type': 'application/json', 'Content-Length': 1000,
				Cookie: accounts.a.cookie, 'X-CSRF-Token': accounts.a.csrf,
		} });
		client.on('error', () => {});
		client.write(`{"password":"${canary}`);
		await received;
		client.destroy();
		const event = await recorded;
		assert.equal(event.status, 499);
		assert.equal(event.reason, 'request_aborted');
		assert.equal(event.outcome, 'error');
		assert.equal(event.event, 'vault.item.create');
		assert.equal(db.prepare('SELECT count(*) AS count FROM vault_items').get().count, 0);
		assertSafe();
});

test('logs: unknown context fields cannot leak data and a throwing sink cannot change the HTTP result', async () => {
		const captured = [];
		const response = new EventEmitter();
		response.statusCode = 500;
		response.set = () => {};
		response.writableFinished = true;
		const req = { method: canary, socket: { remoteAddress: canary }, body: { password: canary } };
		createSecurityAudit(line => captured.push(line))(req, response, () => {});
		req.security.event = canary;
		req.security.reason = canary;
		req.security.accountId = canary + '\n';
		req.security.error = new Error(canary);
		response.emit('finish');
		response.emit('close');
		assert.equal(captured.length, 1);
		assert.equal(captured[0].includes(canary), false);
		assert.equal(JSON.parse(captured[0]).event, 'http.request');
		assert.equal(JSON.parse(captured[0]).reason, 'internal_error');
		failWriter = true;
		const result = await call('/api/vault/items', { actor: 'a' });
		assert.equal(result.status, 200);
		assert.deepEqual(result.body, { userId: accounts.a.id, items: [] });
		assertSafe();
});

test('errors: startup failures use fixed messages rather than raw filesystem/database exceptions', () => {
		const source = fs.readFileSync(path.join(__dirname, '../src/server.js'), 'utf8');
		for (const stage of ['database', 'certificate', 'listen']) {
				const output = [];
				const exits = [];
				const stop = {};
				const failure = new Error(canary);
				let onError;
				const fakeServer = { on(event, callback) { if (event === 'error') onError = callback; return this; }, listen() {} };
				const fakeDb = { open: true, close() {} };
				const context = {
						__dirname: path.join(__dirname, '../src'),
						console: { log: value => output.push(value), error: value => output.push(value) },
						process: { platform: process.platform, on() {}, exit(code) { exits.push(code); throw stop; } },
						require(name) {
								if (name === 'node:path') return path;
								if (name === 'node:fs') return { readFileSync() { if (stage === 'certificate') throw failure; return Buffer.alloc(0); } };
								if (name === 'node:https') return { createServer: () => fakeServer };
								if (name === './db') return { openDatabase() { if (stage === 'database') throw failure; return fakeDb; } };
								if (name === './app') return { createApp: () => ({}) };
								if (name === './audit-files') return { createAuditLog: () => ({ write() {}, close() {} }) };
								if (name === '../config') return config;
								throw new Error('Unexpected test module.');
						},
				};
				try {
						vm.runInNewContext(source, context);
						if (stage === 'listen') onError(failure);
				} catch (error) { assert.equal(error, stop); }
				assert.deepEqual(exits, [1]);
				assert.ok(output.length > 0);
				assert.equal(output.join('\n').includes(canary), false);
				assert.equal(output.join('\n').includes('Error:'), false);
		}
});
