const { test, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createHash } = require('node:crypto');
const argon2 = require('argon2');
const { openTestDatabase } = require('../test-support/database');
const { getStorage } = require('../src/db');
const { createApp } = require('../src/app');
const { createLoginThrottle } = require('../src/login-throttle');
const { server: settings } = require('../config');
const { preAuthHeaders } = require('../test-support/preauth');

let db;
let server;
let app;
let directory;
let origin;
let time;
let parameters;
const secret = Buffer.alloc(32, 7).toString('base64');

async function start() {
		app = createApp(db, { now: () => time, writeSecurityLog: () => {} });
		server = app.listen(0, '127.0.0.1');
		await new Promise(resolve => server.once('listening', resolve));
		origin = `http://127.0.0.1:${server.address().port}`;
}

async function stop() {
		server.closeAllConnections();
		await new Promise(resolve => server.close(resolve));
}

beforeEach(async () => {
		({ KDF_PARAMETERS: parameters } = await import('../public/crypto.mjs'));
		directory = fs.mkdtempSync(path.join(os.tmpdir(), 'password-manager-auth-'));
		db = openTestDatabase(directory);
		time = 1800000000;
		const verifier = await argon2.hash(Buffer.from(secret, 'base64'), {
				type: argon2.argon2id, memoryCost: 65536, timeCost: 3, parallelism: 1, hashLength: 32,
		});
		db.prepare('INSERT INTO users (id, email, auth_verifier) VALUES (?, ?, ?)').run('user-1', 'student@example.com', verifier);
		db.prepare(`INSERT INTO vault_keys VALUES (?, ?, ?, ?, ?, ?)`)
				.run('user-1', Buffer.alloc(16, 3), JSON.stringify(parameters), getStorage(db).sealVaultKey('user-1', Buffer.alloc(48), Buffer.alloc(12)), Buffer.alloc(12), 1);
		await start();
});

afterEach(async () => {
		await stop();
		db.close();
		fs.rmSync(directory, { recursive: true, force: true });
});

async function call(route, { method = 'GET', body, cookie, headers = {} } = {}) {
		const preAuth = route === '/login' && method === 'POST' ? await preAuthHeaders(origin, cookie) : {};
		return fetch(`${origin}/api/auth${route}`, {
				method,
				headers: {
						...(method === 'POST' ? { Origin: origin, 'Content-Type': 'application/json' } : {}),
						...(cookie ? { Cookie: cookie } : {}), ...preAuth, ...headers,
				},
				...(body === undefined ? {} : { body: JSON.stringify(body) }),
		});
}

async function login(cookie) {
		const response = await call('/login', {
				method: 'POST', cookie, body: { email: ' STUDENT@example.com ', authenticationSecret: secret },
		});
		assert.equal(response.status, 200);
		return { cookie: response.headers.get('set-cookie').split(';')[0], result: await response.json(), response };
}

test('returns public KDF metadata and stable same-shaped decoys for unknown accounts', async () => {
		const known = await call('/parameters?email=STUDENT%40example.com');
		assert.equal(known.status, 200);
		assert.equal(known.headers.get('cache-control'), 'no-store');
		const metadata = await known.json();
		assert.equal(metadata.kdfSalt, Buffer.alloc(16, 3).toString('base64'));
		assert.deepEqual(metadata.kdfParameters, parameters);
		const unknown = await (await call('/parameters?email=missing%40example.com')).json();
		assert.deepEqual(Object.keys(unknown), Object.keys(metadata));
		assert.equal(Buffer.from(unknown.kdfSalt, 'base64').length, 16);
		assert.deepEqual(unknown, await (await call('/parameters?email=missing%40example.com')).json());
		assert.equal((await call('/parameters?email=bad')).status, 400);
});

test('issues a secure session cookie, stores only its hash, and protects account information', async () => {
		assert.equal((await call('/me')).status, 401);
		const session = await login();
		const header = session.response.headers.getSetCookie().find(value => value.startsWith('__Host-session='));
		assert.match(header, /^__Host-session=[A-Za-z0-9_-]{43};/);
		for (const flag of ['HttpOnly', 'Secure', 'SameSite=Strict', 'Path=/']) assert.ok(header.includes(flag));
		assert.doesNotMatch(header, /Domain=|Max-Age=|Expires=/i);
		const rawId = session.cookie.split('=')[1];
		const stored = db.prepare('SELECT * FROM sessions').get();
		assert.equal(stored.session_id_hash, createHash('sha256').update(rawId).digest('hex'));
		assert.notEqual(stored.session_id_hash, rawId);
		assert.equal(stored.absolute_expiry - stored.created_at, 8 * 60 * 60);
		assert.deepEqual(session.result.user, {id:'user-1', email:'student@example.com'});
		assert.deepEqual(Object.keys(session.result).sort(), ['csrfToken', 'user']);
		const me = await call('/me', {cookie:session.cookie});
		assert.equal(me.status, 200);
		assert.deepEqual(await me.json(), session.result);
});

test('unknown accounts and wrong secrets fail with the same generic error', async () => {
		const wrong = await call('/login', {method:'POST', body:{email:'student@example.com', authenticationSecret:Buffer.alloc(32).toString('base64')}});
		// The dummy hash matches this zero secret, but an unknown account must still fail.
		const unknown = await call('/login', {method:'POST', body:{email:'missing@example.com', authenticationSecret:Buffer.alloc(32).toString('base64')}});
		assert.equal(wrong.status, 401);
		assert.equal(unknown.status, 401);
		assert.deepEqual(await wrong.json(), await unknown.json());
		assert.equal(wrong.headers.get('set-cookie'), null);
		assert.equal(db.prepare('SELECT count(*) AS count FROM sessions').get().count, 0);
});

test('successful reauthentication rotates the ID and invalidates the prior cookie and CSRF token', async () => {
		const first = await login();
		const second = await login(first.cookie);
		assert.notEqual(first.cookie, second.cookie);
		assert.notEqual(first.result.csrfToken, second.result.csrfToken);
		assert.equal((await call('/me', {cookie:first.cookie})).status, 401);
		assert.equal((await call('/me', {cookie:second.cookie})).status, 200);
		assert.equal(db.prepare('SELECT count(*) AS count FROM sessions').get().count, 1);
		const logout = await call('/logout', {method:'POST',cookie:second.cookie,headers:{'X-CSRF-Token':first.result.csrfToken}});
		assert.equal(logout.status, 403);
});

test('disaster recovery of a pre-logout snapshot requires a fresh login and preserves the wrapped key', async () => {
		const old = await login();
		const { encryptEntry, decryptEntry } = await import('../public/entry-crypto.mjs');
		const key = await crypto.subtle.generateKey({name:'AES-GCM',length:256}, false, ['encrypt','decrypt']);
		const entry = {title:'Recovery example',url:'',username:'',password:'test-only',notes:''};
		const encrypted = await encryptEntry(key, old.result.user.id, crypto.randomUUID(), entry);
		const created = await fetch(origin + '/api/vault/items', {method:'POST', headers:{
				Origin:origin, Cookie:old.cookie, 'Content-Type':'application/json', 'X-CSRF-Token':old.result.csrfToken,
		}, body:JSON.stringify(encrypted)});
		assert.equal(created.status, 201);
		const snapshot = path.join(directory, 'pre-logout.sqlite');
		await db.backup(snapshot);
		const logout = await call('/logout', {method:'POST',cookie:old.cookie,headers:{'X-CSRF-Token':old.result.csrfToken}});
		assert.equal(logout.status, 204);
		assert.equal((await call('/me', {cookie:old.cookie})).status, 401);
		const filename = db.name;
		await stop();
		db.close();
		fs.renameSync(filename, path.join(directory, 'post-logout.sqlite'));
		fs.copyFileSync(snapshot, filename, fs.constants.COPYFILE_EXCL);
		db = openTestDatabase(directory);
		await start();
		assert.equal((await call('/me', {cookie:old.cookie})).status, 401);
		const fresh = await login();
		assert.equal((await call('/me', {cookie:fresh.cookie})).status, 200);
		assert.deepEqual(getStorage(db).openVaultKey(db.prepare('SELECT * FROM vault_keys').get()), Buffer.alloc(48));
		const list = await fetch(origin + '/api/vault/items', {headers:{Cookie:fresh.cookie}});
		assert.equal(list.status, 200);
		const {items} = await list.json();
		assert.equal(items.length, 1);
		assert.deepEqual(await decryptEntry(key, fresh.result.user.id, items[0]), entry);
});

test('idle sessions expire at 15 minutes and their rows are removed', async () => {
		const session = await login();
		time += 15 * 60;
		const response = await call('/me', {cookie:session.cookie});
		assert.equal(response.status, 401);
		assert.match(response.headers.get('set-cookie'), /Expires=/);
		assert.equal(db.prepare('SELECT count(*) AS count FROM sessions').get().count, 0);
});

test('authenticated activity refreshes idle time but never extends the absolute lifetime', async () => {
		const session = await login();
		const started = time;
		for (time = started + 14 * 60; time < started + 8 * 60 * 60; time += 14 * 60) {
				assert.equal((await call('/me', {cookie:session.cookie})).status, 200);
		}
		time = started + 8 * 60 * 60;
		assert.equal((await call('/me', {cookie:session.cookie})).status, 401);
});

test('logout requires same-origin JSON and the session-bound CSRF token, then revokes the cookie', async () => {
		const session = await login();
		assert.equal((await call('/logout', {method:'POST',cookie:session.cookie})).status, 403);
		assert.equal((await call('/logout', {method:'POST',cookie:session.cookie,headers:{'X-CSRF-Token':'a'.repeat(64)}})).status, 403);
		assert.equal((await call('/logout', {method:'POST',cookie:session.cookie,headers:{Origin:'https://attacker.example','X-CSRF-Token':session.result.csrfToken}})).status, 403);
		assert.equal((await call('/me', {cookie:session.cookie})).status, 200);
		const response = await call('/logout', {method:'POST',cookie:session.cookie,headers:{'X-CSRF-Token':session.result.csrfToken}});
		assert.equal(response.status, 204);
		assert.match(response.headers.get('set-cookie'), /Expires=/);
		assert.equal((await call('/me', {cookie:session.cookie})).status, 401);
});

test('CSRF tokens cannot be reused with a separate session', async () => {
		const first = await login();
		const second = await login();
		const response = await call('/logout', {method:'POST',cookie:second.cookie,headers:{'X-CSRF-Token':first.result.csrfToken}});
		assert.equal(response.status, 403);
});

test('sessions and their CSRF tokens survive restarting the app against the same database', async () => {
		const session = await login();
		await stop();
		db.close();
		db = openTestDatabase(directory);
		await start();
		const response = await call('/me', {cookie:session.cookie});
		assert.equal(response.status, 200);
		assert.deepEqual(await response.json(), session.result);
});

test('forged, malformed, duplicated, and deleted-account cookies cannot authenticate', async () => {
		const session = await login();
		for (const cookie of ['__Host-session=invalid', `__Host-session=${'x'.repeat(43)}`, `${session.cookie}; ${session.cookie}`]) {
				assert.equal((await call('/me', {cookie})).status, 401);
		}
		db.prepare('DELETE FROM users WHERE id = ?').run('user-1');
		assert.equal((await call('/me', {cookie:session.cookie})).status, 401);
});

test('login rejects missing Origin, non-JSON input, malformed secrets, and extra plaintext fields', async () => {
		const body = {email:'student@example.com',authenticationSecret:secret};
		assert.equal((await call('/login', {method:'POST',body,headers:{Origin:''}})).status, 403);
		assert.equal((await call('/login', {method:'POST',body,headers:{'Content-Type':'text/plain'}})).status, 415);
		assert.equal((await call('/login', {method:'POST',body:{...body,authenticationSecret:'invalid'}})).status, 400);
		assert.equal((await call('/login', {method:'POST',body:{...body,masterPassword:'never send this'}})).status, 400);
});

test('rate-limits repeated login attempts', async () => {
		for (let i = 0; i < 10; i += 1) assert.equal((await call('/login', {method:'POST',body:{}})).status, 400);
		const response = await call('/login', {method:'POST',body:{}});
		assert.equal(response.status, 429);
		assert.ok(response.headers.get('retry-after'));
});

test('bounds expensive login verifications to two concurrent requests', async () => {
		const responses = await Promise.all([0, 1, 2].map(() => call('/login', {method:'POST',body:{email:'student@example.com',authenticationSecret:secret}})));
		assert.deepEqual(responses.map(response => response.status).sort(), [200, 200, 503]);
});

const invalidSecret = Buffer.alloc(32).toString('base64');
function tryLogin(email, authenticationSecret = invalidSecret) {
		return call('/login', {method:'POST', body:{email, authenticationSecret}});
}

test('account cooldown spans client addresses, survives restart and expires at its original deadline', async () => {
		const email = 'student@example.com';
		const unknown = 'unregistered@example.com';
		let peer;
		// Supply simulated peers at the server boundary. Each stays below the IP limit.
		Object.defineProperty(app.request, 'ip', { get: () => peer });
		for (let i = 0; i < settings.ACCOUNT_LOGIN_FAILURES; i++) {
				peer = '192.0.2.' + (1 + i % 4);
				const knownResponse = await tryLogin(i % 2 ? email : ' STUDENT@Example.com ');
				const unknownResponse = await tryLogin(unknown);
				const expected = i + 1 === settings.ACCOUNT_LOGIN_FAILURES ? 429 : 401;
				assert.equal(knownResponse.status, expected);
				assert.equal(unknownResponse.status, expected);
				assert.deepEqual(await knownResponse.json(), await unknownResponse.json());
				assert.equal(knownResponse.headers.get('retry-after'), unknownResponse.headers.get('retry-after'));
		}
		await stop();
		db.close();
		db = openTestDatabase(directory);
		await start();
		db.prepare('INSERT INTO users (id, email, auth_verifier) SELECT ?, ?, auth_verifier FROM users WHERE id = ?')
				.run('other', 'other@example.com', 'user-1');
		assert.equal((await tryLogin('other@example.com', secret)).status, 200);
		const blocked = await tryLogin(email, secret);
		assert.equal(blocked.status, 429);
		assert.equal(blocked.headers.get('retry-after'), String(settings.ACCOUNT_LOGIN_COOLDOWN_SECONDS));
		time += settings.ACCOUNT_LOGIN_COOLDOWN_SECONDS - 1;
		const lastSecond = await tryLogin(email, secret);
		assert.equal(lastSecond.status, 429);
		assert.equal(lastSecond.headers.get('retry-after'), '1');
		time++;
		assert.equal((await tryLogin(email, secret)).status, 200);
});

test('expired failures leave the rolling window and a successful login clears the remaining failures', async () => {
		const email = 'student@example.com';
		const account = getStorage(db).loginAccountKey(email);
		const throttle = createLoginThrottle(db);
		for (let i = 0; i < settings.ACCOUNT_LOGIN_FAILURES - 2; i++) throttle.recordFailure(account, time);
		time++;
		throttle.recordFailure(account, time);
		time += settings.ACCOUNT_LOGIN_WINDOW_SECONDS - 1;
		assert.equal((await tryLogin(email)).status, 401);
		assert.equal(db.prepare('SELECT count(*) AS n FROM login_throttle').get().n, 2);
		assert.equal((await tryLogin(email, secret)).status, 200);
		assert.equal(db.prepare('SELECT count(*) AS n FROM login_throttle').get().n, 0);
});

test('a correct verification already in flight cannot issue a session during a new cooldown', async t => {
		const email = 'student@example.com';
		const account = getStorage(db).loginAccountKey(email);
		const throttle = createLoginThrottle(db);
		for (let i = 1; i < settings.ACCOUNT_LOGIN_FAILURES; i++) throttle.recordFailure(account, time);
		const started = Promise.withResolvers();
		const release = Promise.withResolvers();
		const verify = argon2.verify;
		t.mock.method(argon2, 'verify', async (hash, bytes) => {
				if (bytes.toString('base64') === secret) {
						started.resolve();
						await release.promise;
				}
				return verify(hash, bytes);
		});
		const pending = tryLogin(email, secret);
		await started.promise;
		try {
				assert.equal((await tryLogin(email)).status, 429);
		} finally { release.resolve(); }
		assert.equal((await pending).status, 429);
		assert.equal(db.prepare('SELECT count(*) AS n FROM sessions').get().n, 0);
});


test('vault key retrieval is authenticated and ignores requested owner IDs', async () => {
		assert.equal((await fetch(`${origin}/api/vault/key`)).status, 401);
		db.prepare('INSERT INTO users (id, email, auth_verifier) SELECT ?, ?, auth_verifier FROM users WHERE id = ?')
				.run('user-2', 'other@example.com', 'user-1');
		db.prepare('INSERT INTO vault_keys VALUES (?, ?, ?, ?, ?, ?)')
				.run('user-2', Buffer.alloc(16, 9), JSON.stringify(parameters), getStorage(db).sealVaultKey('user-2', Buffer.alloc(48, 9), Buffer.alloc(12, 9)), Buffer.alloc(12, 9), 1);
		const session = await login();
		const response = await fetch(`${origin}/api/vault/key?user_id=user-2`, {headers:{Cookie:session.cookie}});
		assert.equal(response.status, 200);
		assert.equal(response.headers.get('cache-control'), 'no-store');
		assert.equal(Number(response.headers.get('X-Session-Expires-At')), time + 15 * 60);
		const record = await response.json();
		assert.deepEqual(record, {
				userId:'user-1', kdfSalt:Buffer.alloc(16, 3).toString('base64'), kdfParameters:parameters,
				wrappedDek:Buffer.alloc(48).toString('base64'), wrappingNonce:Buffer.alloc(12).toString('base64'), cryptoVersion:1,
		});
		time += 15 * 60;
		assert.equal((await fetch(`${origin}/api/vault/key`, {headers:{Cookie:session.cookie}})).status, 401);
});

test('session expiry hints are capped by the absolute deadline', async () => {
		const session = await login();
		assert.equal(Number(session.response.headers.get('X-Session-Expires-At')), time + 15 * 60);
		const absolute = time + 100;
		db.prepare('UPDATE sessions SET absolute_expiry = ?').run(absolute);
		const response = await call('/me', {cookie:session.cookie});
		assert.equal(Number(response.headers.get('X-Session-Expires-At')), absolute);
});
