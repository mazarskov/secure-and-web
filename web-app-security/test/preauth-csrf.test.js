const { test, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const argon2 = require('argon2');
const { openDatabase } = require('../src/db');
const { createApp } = require('../src/app');
const { createPreAuthCsrf } = require('../src/preauth-csrf');
const { server: settings, protocol: { KDF_PARAMETERS } } = require('../config');
const { preAuthHeaders } = require('../test-support/preauth');

let db;
let server;
let directory;
let origin;
let time;
const secret = Buffer.alloc(32, 7).toString('base64');
const loginBody = { email: 'student@example.com', authenticationSecret: secret };

async function start() {
		server = createApp(db, { now: () => time, writeSecurityLog: () => {} }).listen(0, '127.0.0.1');
		await new Promise(resolve => server.once('listening', resolve));
		origin = `http://127.0.0.1:${server.address().port}`;
}

async function stop() {
		server.closeAllConnections();
		await new Promise(resolve => server.close(resolve));
}

beforeEach(async () => {
		directory = fs.mkdtempSync(path.join(os.tmpdir(), 'preauth-csrf-'));
		db = openDatabase(path.join(directory, 'test.sqlite'));
		time = 1800000000;
		const verifier = await argon2.hash(Buffer.from(secret, 'base64'), { type: argon2.argon2id, ...settings.AUTH_HASH_OPTIONS });
		db.prepare('INSERT INTO users (id, email, auth_verifier) VALUES (?, ?, ?)').run('user-1', 'student@example.com', verifier);
		await start();
});

afterEach(async () => {
		await stop();
		db.close();
		fs.rmSync(directory, { recursive: true, force: true });
});

function post(route, headers = {}, body = '{}') {
		return fetch(`${origin}/api/auth/${route}`, {
				method: 'POST', headers: { Origin: origin, 'Content-Type': 'application/json', ...headers }, body,
		});
}

test('pre-login token uses a private secure cookie, is not cached, and grants no account access', async () => {
		const response = await fetch(`${origin}/api/auth/csrf`);
		assert.equal(response.status, 200);
		assert.equal(response.headers.get('cache-control'), 'no-store');
		const header = response.headers.get('set-cookie');
		assert.match(header, /^__Host-preauth=[A-Za-z0-9_-]{43};/);
		for (const flag of ['HttpOnly', 'Secure', 'SameSite=Strict', 'Path=/', `Max-Age=${settings.PREAUTH_TTL_SECONDS}`]) {
				assert.ok(header.includes(flag));
		}
		assert.doesNotMatch(header, /Domain=/i);
		const result = await response.json();
		assert.deepEqual(Object.keys(result), ['csrfToken']);
		assert.match(result.csrfToken, /^[a-f0-9]{64}$/);
		assert.notEqual(result.csrfToken, header.split('=')[1].split(';')[0]);
		const cookie = header.split(';')[0];
		const again = await fetch(`${origin}/api/auth/csrf`, { headers: { Cookie: cookie } });
		assert.deepEqual(await again.json(), result);
		assert.equal(again.headers.get('set-cookie'), null);
		assert.equal((await fetch(`${origin}/api/auth/me`, { headers: { Cookie: cookie } })).status, 401);
		assert.equal(db.prepare('SELECT count(*) AS count FROM sessions').get().count, 0);
});

for (const [name, alter] of [
		['missing token', pair => ({ Cookie: pair.Cookie })],
		['missing cookie', pair => ({ 'X-CSRF-Token': pair['X-CSRF-Token'] })],
		['forged token', pair => ({ ...pair, 'X-CSRF-Token': '0'.repeat(64) })],
		['malformed token', pair => ({ ...pair, 'X-CSRF-Token': 'invalid' })],
		['duplicated cookies', pair => ({ ...pair, Cookie: `${pair.Cookie}; ${pair.Cookie}` })],
		['unissued cookie', pair => ({ ...pair, Cookie: `__Host-preauth=${'x'.repeat(43)}` })],
]) {
		test(`both forms reject ${name} before parsing the body or changing accounts/sessions`, async () => {
				const pair = await preAuthHeaders(origin);
				for (const route of ['login', 'register']) {
						const response = await post(route, alter(pair), '{bad-json');
						assert.equal(response.status, 403);
						assert.deepEqual(await response.json(), { error: 'Invalid CSRF token. Please try again.' });
						assert.equal(response.headers.get('set-cookie'), null);
				}
				assert.equal(db.prepare('SELECT count(*) AS count FROM users').get().count, 1);
				assert.equal(db.prepare('SELECT count(*) AS count FROM vault_keys').get().count, 0);
				assert.equal(db.prepare('SELECT count(*) AS count FROM sessions').get().count, 0);
		});
}

test('tokens are bound to their pre-login browser session on both forms', async () => {
		const first = await preAuthHeaders(origin);
		const second = await preAuthHeaders(origin);
		assert.notEqual(first['X-CSRF-Token'], second['X-CSRF-Token']);
		for (const route of ['login', 'register']) {
				assert.equal((await post(route, { ...second, 'X-CSRF-Token': first['X-CSRF-Token'] })).status, 403);
				// A valid pair reaches ordinary input validation.
				assert.equal((await post(route, second)).status, 400);
		}
});

test('foreign origins cannot fetch tokens or submit either form even with a valid token', async () => {
		const pair = await preAuthHeaders(origin);
		for (const headers of [{ Origin: 'https://attacker.example' }, { 'Sec-Fetch-Site': 'cross-site' }]) {
				const response = await fetch(`${origin}/api/auth/csrf`, { headers: { ...headers, Cookie: pair.Cookie } });
				assert.equal(response.status, 403);
				assert.equal(response.headers.get('set-cookie'), null);
				assert.equal(response.headers.get('access-control-allow-origin'), null);
		}
		for (const route of ['login', 'register']) {
				assert.equal((await post(route, { ...pair, Origin: 'https://attacker.example' })).status, 403);
		}
});

test('expired pairs fail on both forms and fetching again recovers with a new pair', async () => {
		const old = await preAuthHeaders(origin);
		time += settings.PREAUTH_TTL_SECONDS;
		for (const route of ['login', 'register']) assert.equal((await post(route, old)).status, 403);
		const fresh = await preAuthHeaders(origin, old.Cookie);
		assert.notEqual(fresh['X-CSRF-Token'], old['X-CSRF-Token']);
		assert.equal((await post('login', fresh, JSON.stringify(loginBody))).status, 200);
});

test('registration keeps the pre-login pair; successful login destroys it and issues a distinct session token', async () => {
		const pair = await preAuthHeaders(origin);
		const registration = {
				email: 'new@example.com', authenticationSecret: secret, kdfSalt: Buffer.alloc(16, 3).toString('base64'),
				kdfParameters: KDF_PARAMETERS, wrappedDek: Buffer.alloc(48, 4).toString('base64'),
				wrappingNonce: Buffer.alloc(12, 5).toString('base64'), cryptoVersion: 1,
		};
		assert.equal((await post('register', pair, JSON.stringify(registration))).status, 201);
		const response = await post('login', pair, JSON.stringify({ ...loginBody, email: 'new@example.com' }));
		assert.equal(response.status, 200);
		const cookies = response.headers.getSetCookie();
		const authenticated = cookies.find(value => value.startsWith('__Host-session=')).split(';')[0];
		assert.match(cookies.find(value => value.startsWith('__Host-preauth=')), /Expires=Thu, 01 Jan 1970/);
		const result = await response.json();
		assert.notEqual(result.csrfToken, pair['X-CSRF-Token']);
		assert.equal((await fetch(`${origin}/api/auth/me`, { headers: { Cookie: authenticated } })).status, 200);
		for (const route of ['login', 'register']) assert.equal((await post(route, pair)).status, 403);
		assert.equal((await post('logout', { Cookie: authenticated, 'X-CSRF-Token': pair['X-CSRF-Token'] })).status, 403);
		assert.equal((await post('logout', { Cookie: authenticated, 'X-CSRF-Token': result.csrfToken })).status, 204);
});

test('failed authentication permits a legitimate retry with the same pre-login token', async () => {
		const pair = await preAuthHeaders(origin);
		assert.equal((await post('login', pair, JSON.stringify({ ...loginBody, authenticationSecret: Buffer.alloc(32).toString('base64') }))).status, 401);
		assert.equal((await post('login', pair, JSON.stringify(loginBody))).status, 200);
});

test('overlapping logins with one pre-login token issue only one session', async (t) => {
		const pair = await preAuthHeaders(origin);
		const bothVerifying = Promise.withResolvers();
		const finishVerification = Promise.withResolvers();
		const verify = argon2.verify;
		let started = 0;
		t.mock.method(argon2, 'verify', async (...args) => {
				started += 1;
				if (started === 2) bothVerifying.resolve();
				await finishVerification.promise;
				return verify(...args);
		});

		const body = JSON.stringify(loginBody);
		const attempts = [post('login', pair, body), post('login', pair, body)];
		const firstResponse = Promise.race(attempts).then(() => false);
		let reachedVerification;
		try {
				reachedVerification = await Promise.race([bothVerifying.promise.then(() => true), firstResponse]);
		} finally {
				finishVerification.resolve();
		}
		const responses = await Promise.all(attempts);
		assert.equal(reachedVerification, true, 'both requests reach verification before either issues a session');
		assert.deepEqual(responses.map(response => response.status).sort(), [200, 403]);
		const accepted = responses.find(response => response.status === 200);
		assert.ok(accepted.headers.getSetCookie().some(cookie => cookie.startsWith('__Host-session=')));
		const denied = responses.find(response => response.status === 403);
		assert.deepEqual(await denied.json(), { error: 'Invalid CSRF token. Please try again.' });
		assert.equal(denied.headers.get('set-cookie'), null);
		assert.equal(db.prepare('SELECT count(*) AS count FROM sessions').get().count, 1);
});

test('a server restart invalidates temporary pairs and a fresh token restores login', async () => {
		const old = await preAuthHeaders(origin);
		await stop();
		await start();
		assert.equal((await post('login', old, JSON.stringify(loginBody))).status, 403);
		const fresh = await preAuthHeaders(origin);
		assert.equal((await post('login', fresh, JSON.stringify(loginBody))).status, 200);
});

test('token issuance is rate limited without granting account sessions', async () => {
		for (let i = 0; i < settings.CSRF_TOKEN_REQUESTS; i += 1) {
				assert.equal((await fetch(`${origin}/api/auth/csrf`)).status, 200);
		}
		const response = await fetch(`${origin}/api/auth/csrf`);
		assert.equal(response.status, 429);
		assert.ok(response.headers.get('retry-after'));
		assert.equal(db.prepare('SELECT count(*) AS count FROM sessions').get().count, 0);
});

test('temporary-session storage is bounded, preserves existing clients at capacity, and reclaims expired entries', () => {
		const csrf = createPreAuthCsrf(() => time);
		function issue(cookie) {
				const response = {
						statusCode: 200, vary() {}, set() { return this; },
						cookie(name, value) { this.cookieValue = `${name}=${value}`; },
						status(value) { this.statusCode = value; return this; },
						json(value) { this.body = value; return this; },
				};
				csrf.issue({ headers: { cookie }, get() {} }, response);
				return response;
		}
		const first = issue();
		for (let i = 1; i < settings.MAX_PREAUTH_SESSIONS; i += 1) assert.equal(issue().statusCode, 200);
		assert.equal(issue().statusCode, 503);
		assert.deepEqual(issue(first.cookieValue).body, first.body);
		time += settings.PREAUTH_TTL_SECONDS;
		assert.equal(issue().statusCode, 200);
});
