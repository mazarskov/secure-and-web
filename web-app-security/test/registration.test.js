const { test, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const argon2 = require('argon2');
const { openTestDatabase } = require('../test-support/database');
const { getStorage } = require('../src/db');
const { createApp } = require('../src/app');
const { preAuthHeaders } = require('../test-support/preauth');

let db;
let server;
let directory;
let origin;
let parameters;

async function start() {
		db = openTestDatabase(directory);
		server = createApp(db, { writeSecurityLog: () => {} }).listen(0, '127.0.0.1');
		await new Promise(resolve => server.once('listening', resolve));
		origin = `http://127.0.0.1:${server.address().port}`;
}

async function stop() {
		server.closeAllConnections();
		await new Promise(resolve => server.close(resolve));
		db.close();
}

beforeEach(async () => {
		({ KDF_PARAMETERS: parameters } = await import('../public/crypto.mjs'));
		directory = fs.mkdtempSync(path.join(os.tmpdir(), 'password-manager-registration-'));
		await start();
});
afterEach(async () => {
		await stop();
		fs.rmSync(directory, { recursive: true, force: true });
});

// Storage fixtures only; actual browser wrapping is tested separately.
function payload(email = 'student@example.com') {
		return {
				email,
				authenticationSecret: Buffer.alloc(32, 7).toString('base64'),
				kdfSalt: Buffer.alloc(16, 3).toString('base64'),
				kdfParameters: { ...parameters },
				wrappedDek: Buffer.alloc(48, 4).toString('base64'),
				wrappingNonce: Buffer.alloc(12, 5).toString('base64'),
				cryptoVersion: 1,
		};
}

async function register(body, headers = {}) {
		const preAuth = await preAuthHeaders(origin);
		return fetch(`${origin}/api/auth/register`, {
				method: 'POST',
				headers: { 'Content-Type': 'application/json', Origin: origin, ...preAuth, ...headers },
				body: typeof body === 'string' ? body : JSON.stringify(body),
		});
}

test('registration stores a verifiable hash and encrypted vault key, without issuing a session', async () => {
		const request = payload(' Student@Example.com ');
		const response = await register(request);
		assert.equal(response.status, 201);
		assert.equal(response.headers.get('set-cookie'), null);
		assert.equal(response.headers.get('cache-control'), 'no-store');
		const result = await response.json();
		assert.deepEqual(Object.keys(result), ['user']);
		assert.deepEqual(Object.keys(result.user).sort(), ['email', 'id']);
		assert.equal(result.user.email, 'student@example.com');
		const user = db.prepare('SELECT * FROM users').get();
		assert.equal(user.id, result.user.id);
		assert.match(user.auth_verifier, /^\$argon2id\$v=19\$m=65536,t=3,p=1\$/);
		assert.equal(await argon2.verify(user.auth_verifier, Buffer.from(request.authenticationSecret, 'base64')), true);
		assert.notEqual(user.auth_verifier, request.authenticationSecret);
		const key = db.prepare('SELECT * FROM vault_keys').get();
		assert.equal(key.user_id, user.id);
		assert.notDeepEqual(key.wrapped_dek, Buffer.from(request.wrappedDek, 'base64'));
		assert.deepEqual(getStorage(db).openVaultKey(key), Buffer.from(request.wrappedDek, 'base64'));
		assert.deepEqual(key.kdf_salt, Buffer.from(request.kdfSalt, 'base64'));
		assert.deepEqual(key.wrapping_nonce, Buffer.from(request.wrappingNonce, 'base64'));
		assert.deepEqual(JSON.parse(key.kdf_parameters), parameters);
		assert.equal(db.prepare('SELECT count(*) AS count FROM sessions').get().count, 0);
		const reopened = openTestDatabase(directory);
		try {
				assert.equal(reopened.prepare('SELECT id FROM users').get().id, user.id);
		} finally {
				reopened.close();
		}
});

test('case-insensitive duplicate registration leaves one complete account', async () => {
		assert.equal((await register(payload())).status, 201);
		const duplicate = await register(payload('STUDENT@example.com'));
		assert.equal(duplicate.status, 409);
		assert.deepEqual(await duplicate.json(), {error:'Unable to create an account with these details.'});
		assert.equal(db.prepare('SELECT count(*) AS count FROM users').get().count, 1);
		assert.equal(db.prepare('SELECT count(*) AS count FROM vault_keys').get().count, 1);
});

test('independent account verifiers use different salts even for the same authentication secret', async () => {
		assert.equal((await register(payload())).status, 201);
		assert.equal((await register(payload('other@example.com'))).status, 201);
		const users = db.prepare('SELECT auth_verifier FROM users').all();
		assert.notEqual(users[0].auth_verifier, users[1].auth_verifier);
});

test('rejects malformed binary data, unsupported KDF settings, bad email, and unexpected plaintext fields', async () => {
		for (const override of [
				{authenticationSecret:'not-base64'},
				{kdfParameters:{...parameters, memoryKiB:1}},
				{email:'not-an-email'},
				{masterPassword:'must never be accepted'},
				{wrappedDek:Buffer.alloc(32).toString('base64')},
		]) {
				assert.equal((await register({...payload(), ...override})).status, 400);
		}
		assert.equal(db.prepare('SELECT count(*) AS count FROM users').get().count, 0);
});

test('rejects foreign or missing Origin headers and non-JSON requests', async () => {
		assert.equal((await register(payload(), {Origin:'https://attacker.example'})).status, 403);
		assert.equal((await register(payload(), {Origin:''})).status, 403);
		assert.equal((await register(payload(), {'Content-Type':'text/plain'})).status, 415);
});

test('returns controlled JSON errors for malformed and oversized bodies', async () => {
		const malformed = await register('{bad-json');
		assert.equal(malformed.status, 400);
		assert.deepEqual(await malformed.json(), {error:'Invalid JSON.'});
		const oversized = await register({padding:'x'.repeat(5000)});
		assert.equal(oversized.status, 413);
		assert.deepEqual(await oversized.json(), {error:'Request body is too large.'});
});

test('rolls back the user when writing the vault key fails', async () => {
		db.exec("CREATE TRIGGER fail_key BEFORE INSERT ON vault_keys BEGIN SELECT RAISE(ABORT, 'test failure'); END;");
		const response = await register(payload());
		assert.equal(response.status, 500);
		assert.deepEqual(await response.json(), {error:'Unable to process the request.'});
		assert.equal(db.prepare('SELECT count(*) AS count FROM users').get().count, 0);
		assert.equal(db.prepare('SELECT count(*) AS count FROM vault_keys').get().count, 0);
});

test('limits registration attempts per IP and supplies a retry hint', async () => {
		for (let i = 0; i < 5; i += 1) assert.equal((await register({})).status, 400);
		const response = await register({});
		assert.equal(response.status, 429);
		assert.ok(response.headers.get('retry-after'));
});

test('SQLite page exhaustion during key insertion rolls back registration across restart', async () => {
		const existing = payload('existing@example.com');
		assert.equal((await register(existing)).status, 201);
		let userWasInserted;
		db.function('mark_registration', count => { userWasInserted = count; return 0; });
		db.exec(`CREATE TABLE space_probe (padding BLOB);
				CREATE TEMP TRIGGER exhaust_pages BEFORE INSERT ON vault_keys BEGIN
					SELECT mark_registration((SELECT count(*) FROM users WHERE id = NEW.user_id));
					INSERT INTO space_probe VALUES (zeroblob(262144));
				END;`);
		const pages = db.pragma('page_count', {simple:true});
		db.pragma('max_page_count = ' + pages);
		assert.throws(() => db.exec('INSERT INTO space_probe VALUES (zeroblob(262144))'), {code:'SQLITE_FULL'});
		const response = await register(payload());
		assert.equal(response.status, 500);
		assert.deepEqual(await response.json(), {error:'Unable to process the request.'});
		assert.equal(userWasInserted, 1);
		await stop();
		await start();
		assert.equal(db.prepare('SELECT count(*) AS n FROM users').get().n, 1);
		assert.equal(db.prepare('SELECT count(*) AS n FROM vault_keys').get().n, 1);
		const login = await fetch(origin + '/api/auth/login', {method:'POST',
				headers:{Origin:origin,'Content-Type':'application/json', ...await preAuthHeaders(origin)},
				body:JSON.stringify({email:existing.email, authenticationSecret:existing.authenticationSecret})});
		assert.equal(login.status, 200);
		const cookie = login.headers.getSetCookie().find(value => value.startsWith('__Host-session=')).split(';')[0];
		const key = await fetch(origin + '/api/vault/key', {headers:{Cookie:cookie}});
		assert.equal(key.status, 200);
		assert.equal((await key.json()).wrappedDek, existing.wrappedDek);
		assert.equal((await register(payload())).status, 201);
});

test('bounds concurrent expensive hashes to two without partially creating the third account', async () => {
		const responses = await Promise.all([0, 1, 2].map(i => register(payload(`user${i}@example.com`))));
		assert.deepEqual(responses.map(response => response.status).sort(), [201, 201, 503]);
		assert.equal(db.prepare('SELECT count(*) AS count FROM users').get().count, 2);
		assert.equal(db.prepare('SELECT count(*) AS count FROM vault_keys').get().count, 2);
});
