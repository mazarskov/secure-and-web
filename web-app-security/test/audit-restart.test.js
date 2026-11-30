const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const https = require('node:https');
const { once } = require('node:events');
const { spawn, spawnSync } = require('node:child_process');
const { randomBytes } = require('node:crypto');
const { openDatabase, getStorage } = require('../src/db');

const project = path.join(__dirname, '..');
const ca = fs.readFileSync(path.join(project, 'certs/dev/localhost.pem'));

function demo(t) {
		const root = fs.mkdtempSync(path.join(os.tmpdir(), 'audit-https-'));
		t.after(() => fs.rmSync(root, { recursive: true, force: true }));
		const app = path.join(root, 'web-app-security');
		fs.mkdirSync(app);
		for (const name of ['src', 'config.js', 'certs/dev', 'scripts/database.cjs']) {
				fs.cpSync(path.join(project, name), path.join(app, name), { recursive: true });
		}
		const runtime = path.join(root, '.runtime', 'web-app-security');
		const key = path.join(root, 'original.key');
		fs.writeFileSync(key, randomBytes(32), { flag: 'wx', mode: 0o600 });
		const filename = path.join(runtime, 'database', 'password-manager.sqlite');
		const db = openDatabase(filename, { storageKeyFile: key, initialize: true });
		try {
				const nonce = Buffer.alloc(12);
				const envelope = getStorage(db).sealItem('owner', 'entry', Buffer.alloc(32, 6), nonce);
				db.prepare('INSERT INTO users (id,email,auth_verifier) VALUES (?,?,?)').run('owner', 'demo@example.com', 'fixture');
				db.prepare('INSERT INTO vault_items (id,user_id,ciphertext,nonce,crypto_version) VALUES (?,?,?,?,1)')
						.run('entry', 'owner', envelope, nonce);
		} finally { db.close(); }
		return { app, key, filename, directory: path.join(runtime, 'logs/audit') };
}

// Use the real HTTPS entry point, isolated paths, a small rotation threshold,
// and an OS-assigned port. IPC also allows graceful shutdown on Windows.
const bootstrap = `
const https = require('node:https');
const config = require('./config');
require.cache[require.resolve('./config')].exports = {
	...config, server: { ...config.server, AUDIT_LOG_MAX_BYTES: 640 },
};
const listen = https.Server.prototype.listen;
https.Server.prototype.listen = function (_port, host, ready) {
	this.once('listening', () => process.send(this.address().port));
	return listen.call(this, 0, host, ready);
};
process.on('message', () => process.emit('SIGTERM'));
process.channel.unref();
require('./src/server');
`;

async function runServer(demo, visit) {
		const child = spawn(process.execPath, ['-e', bootstrap], {
				cwd: demo.app, stdio: ['ignore', 'pipe', 'pipe', 'ipc'],
				env: { ...process.env, NODE_PATH: path.join(project, 'node_modules'), STORAGE_KEY_FILE: demo.key },
		});
		let output = '';
		for (const stream of [child.stdout, child.stderr]) stream.on('data', bytes => { output += bytes.toString(); });
		const closed = once(child, 'close');
		const deadline = setTimeout(() => child.kill('SIGKILL'), 12000);
		try {
				const port = await Promise.race([once(child, 'message').then(([port]) => port), closed.then(() => null)]);
				if (port !== null) {
						if (visit) await visit(port);
						child.send('stop');
				}
				const [code] = await closed;
				return { code, port, output };
		} finally {
				clearTimeout(deadline);
				if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
				await closed;
		}
}

function deniedRequest(port) {
		return new Promise((resolve, reject) => {
				const req = https.get({ host: '127.0.0.1', port, path: '/api/vault/items?private=PRIVATE-CANARY', ca, agent: false }, res => {
						res.resume();
						res.on('error', reject);
						res.on('end', () => resolve({ status: res.statusCode, id: res.headers['x-request-id'] }));
				});
				req.on('error', reject);
		});
}
function snapshot(directory) {
		return Object.fromEntries(fs.readdirSync(directory).sort().map(name => [name, fs.readFileSync(path.join(directory, name), 'utf8')]));
}

test('an absent database volume with the original key never starts an empty HTTPS deployment', async t => {
		const fixture = demo(t);
		const data = path.dirname(fixture.filename);
		const detached = path.join(path.dirname(fixture.app), 'detached-data');
		fs.renameSync(data, detached);
		const missing = await runServer(fixture);
		assert.equal(missing.port, null, 'server listened without its established database');
		assert.equal(missing.code, 1);
		assert.equal(fs.existsSync(data), false);
		fs.renameSync(detached, data);
		const healthy = await runServer(fixture, async port => assert.equal((await deniedRequest(port)).status, 401));
		assert.equal(healthy.code, 0);
		const reopened = openDatabase(fixture.filename, {storageKeyFile:fixture.key});
		try { assert.deepEqual(getStorage(reopened).openItem(reopened.prepare('SELECT * FROM vault_items').get()), Buffer.alloc(32, 6)); }
		finally { reopened.close(); }
});

test('operator commands initialize explicitly and publish recovery copies without sessions or overwriting files', async t => {
		const fixture = demo(t);
		const root = path.dirname(fixture.app);
		const saved = path.join(root, 'backups', 'good.sqlite');
		const operate = (...args) => spawnSync(process.execPath, ['scripts/database.cjs', ...args], {
				cwd:fixture.app, encoding:'utf8', timeout:10000,
				env:{...process.env, NODE_PATH:path.join(project,'node_modules'), STORAGE_KEY_FILE:fixture.key},
		}).status;
		const db = openDatabase(fixture.filename, {storageKeyFile:fixture.key});
		try {
				db.prepare('INSERT INTO sessions VALUES (?,?,?,?,?)').run('0'.repeat(64), 'owner', 100, 100, 200);
				const publicDir = path.join(fixture.app, 'public');
				fs.mkdirSync(publicDir);
				assert.equal(operate('backup', path.join(publicDir, 'snapshot.sqlite')), 1);
				assert.deepEqual(fs.readdirSync(publicDir), []);
				assert.equal(operate('backup', saved), 0);
				assert.equal(db.prepare('SELECT count(*) AS n FROM sessions').get().n, 1);
		} finally { db.close(); }
		const backup = openDatabase(saved, {storageKeyFile:fixture.key});
		try { assert.equal(backup.prepare('SELECT count(*) AS n FROM sessions').get().n, 0); }
		finally { backup.close(); }
		assert.equal(operate('backup', saved), 1);
		assert.equal(operate('restore', saved), 1);
		assert.equal(operate('init'), 1);
		const legacy = path.join(root, 'backups', 'legacy.sqlite');
		fs.renameSync(fixture.filename, legacy);
		fs.writeFileSync(fixture.filename + '-wal', 'orphan', {flag:'wx'});
		assert.equal(operate('restore', legacy), 1);
		assert.equal(fs.existsSync(fixture.filename), false);
		fs.unlinkSync(fixture.filename + '-wal');
		assert.equal(operate('restore', legacy), 0);
		const restored = openDatabase(fixture.filename, {storageKeyFile:fixture.key});
		try {
				assert.equal(restored.prepare('SELECT count(*) AS n FROM sessions').get().n, 0);
				assert.deepEqual(getStorage(restored).openItem(restored.prepare('SELECT * FROM vault_items').get()), Buffer.alloc(32, 6));
		} finally { restored.close(); }
		fs.renameSync(fixture.filename, path.join(root, 'restored.sqlite'));
		fs.writeFileSync(fixture.filename, '', {flag:'wx'});
		const empty = await runServer(fixture);
		assert.equal(empty.port, null);
		assert.equal(empty.code, 1);
		fs.unlinkSync(fixture.filename);
		assert.equal(operate('init'), 0);
		const fresh = await runServer(fixture, async port => assert.equal((await deniedRequest(port)).status, 401));
		assert.equal(fresh.code, 0);
});

test('concurrent HTTPS denials across rotation yield each request ID exactly once in files and stdout', async t => {
		const fixture = demo(t);
		let responses;
		const run = await runServer(fixture, async port => {
				responses = await Promise.all(Array.from({length:16}, () => deniedRequest(port)));
		});
		assert.equal(run.code, 0, run.output);
		assert.ok(responses.every(res => res.status === 401));
		const ids = responses.map(res => res.id).sort();
		assert.equal(new Set(ids).size, 16);
		const files = Object.values(snapshot(fixture.directory));
		assert.ok(files.length > 1 && files.length <= 10);
		assert.ok(files.every(text => Buffer.byteLength(text) <= 640 && text.endsWith('\n')));
		const saved = files.flatMap(text => text.trimEnd().split('\n'));
		const printed = run.output.split(/\r?\n/).filter(line => line.startsWith('{'));
		assert.deepEqual([...saved].sort(), printed.sort());
		assert.deepEqual(saved.map(line => JSON.parse(line).requestId).sort(), ids);
		assert.ok(!run.output.includes('PRIVATE-CANARY'));
});

test('deleted active log and missing vault key have distinct effects on real HTTPS restarts', async t => {
		const fixture = demo(t);
		const first = await runServer(fixture, async port => {
				for (let i = 0; i < 5; i++) assert.equal((await deniedRequest(port)).status, 401);
		});
		assert.equal(first.code, 0, first.output);
		const archives = snapshot(fixture.directory);
		assert.ok(Object.keys(archives).length >= 2);
		const active = Object.keys(archives).at(-1);
		fs.unlinkSync(path.join(fixture.directory, active));
		delete archives[active];
		let id;
		const restart = await runServer(fixture, async port => {
				const response = await deniedRequest(port);
				assert.equal(response.status, 401);
				id = response.id;
		});
		assert.equal(restart.code, 0, restart.output);
		const recovered = snapshot(fixture.directory);
		assert.equal(Object.keys(recovered).length, Object.keys(archives).length + 1);
		for (const [name, contents] of Object.entries(archives)) assert.equal(recovered[name], contents);
		assert.equal(JSON.parse(Object.values(recovered).at(-1)).requestId, id);

		const original = fs.readFileSync(fixture.key);
		fs.unlinkSync(fixture.key);
		const failed = await runServer(fixture);
		assert.equal(failed.code, 1);
		assert.equal(failed.port, null);
		assert.match(failed.output, /Unable to initialize application/);
		assert.equal(fs.existsSync(fixture.key), false);
		assert.deepEqual(snapshot(fixture.directory), recovered);
		fs.writeFileSync(fixture.key, original, { flag: 'wx', mode: 0o600 });
		const restored = await runServer(fixture, async port => assert.equal((await deniedRequest(port)).status, 401));
		assert.equal(restored.code, 0, restored.output);
		const db = openDatabase(fixture.filename, {storageKeyFile:fixture.key});
		try {
				assert.deepEqual(getStorage(db).openItem(db.prepare('SELECT * FROM vault_items').get()), Buffer.alloc(32, 6));
		} finally { db.close(); }
});
