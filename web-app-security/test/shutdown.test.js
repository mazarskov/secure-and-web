const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const https = require('node:https');
const { once } = require('node:events');
const { spawn } = require('node:child_process');
const { openTestDatabase } = require('../test-support/database');

const root = path.join(__dirname, '..');
const ca = fs.readFileSync(path.join(root, 'certs/dev/localhost.pem'));

// Exercise the actual server entry point with an isolated database and a paused health request.
const fixture = String.raw`
const fs = require('node:fs');
const path = require('node:path');
const https = require('node:https');
const directory = process.argv[1];
const auditFiles = require('./src/audit-files');
const createAuditLog = auditFiles.createAuditLog;
auditFiles.createAuditLog = () => createAuditLog(directory);
const dbModule = require('./src/db');
const { openTestDatabase } = require('./test-support/database');
dbModule.openDatabase = () => {
	const db = openTestDatabase(directory);
	const close = db.close.bind(db);
	db.close = () => {
		close();
		fs.writeFileSync(path.join(directory, 'sqlite-closed'), 'closed');
	};
	return db;
};

const appModule = require('./src/app');
const createApp = appModule.createApp;
let releaseRequest;
appModule.createApp = db => {
	const app = createApp(db, { writeSecurityLog: () => {} });
	return (req, res) => {
		if (req.url === '/api/health' && req.headers['x-test-pause'] === '1') {
			releaseRequest = () => app(req, res);
			process.send('request-started');
		} else app(req, res);
	};
};

const createServer = https.createServer;
https.createServer = (...args) => {
	const server = createServer(...args);
	const listen = server.listen.bind(server);
	server.listen = (_port, host, callback) => listen(0, host, () => {
		callback();
		process.send(server.address().port);
	});
	const close = server.close.bind(server);
	server.close = callback => {
		close(callback);
		process.send('listener-closing');
		return server;
	};
	return server;
};

// IPC delivers the notification without Windows' forceful subprocess.kill() semantics.
process.on('message', message => {
	if (message === 'release') releaseRequest();
	else for (const signal of message) process.emit(signal);
});
process.channel.unref();
require('./src/server');
`;

async function startServer(t) {
		const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'vault-shutdown-test-'));
		const child = spawn(process.execPath, ['-e', fixture, directory], {
				cwd: root, stdio: ['ignore', 'pipe', 'pipe', 'ipc'],
		});
		const exit = once(child, 'close');
		const agent = new https.Agent({ keepAlive: true, ca });
		let output = '';
		for (const stream of [child.stdout, child.stderr]) stream.on('data', chunk => { output += chunk.toString(); });
		t.after(async () => {
				agent.destroy();
				if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
				try { await exit; }
				finally { fs.rmSync(directory, { recursive: true, force: true }); }
		});
		const message = async () => {
				const signal = AbortSignal.any([t.signal, AbortSignal.timeout(8000)]);
				const [value] = await once(child, 'message', { signal });
				return value;
		};
		const port = await message();
		assert.ok(Number.isInteger(port) && port > 0);

		const request = ({ headers, reuse = true } = {}) => new Promise((resolve, reject) => {
				const client = https.get({ host: '127.0.0.1', port, path: '/api/health', ca,
															headers, agent: reuse ? agent : false }, response => {
						let body = '';
						response.setEncoding('utf8');
						response.on('data', chunk => { body += chunk; });
						response.on('end', () => resolve({ status: response.statusCode, body }));
						response.on('error', reject);
				});
				client.setTimeout(12000, () => client.destroy(new Error('Test request timed out.')));
				client.on('error', reject);
		});
		return { child, directory, exit, message, request, output: () => output };
}

test('shutdown drains an active HTTPS request and closes SQLite', { timeout: 20000 }, async t => {
		const server = await startServer(t);
		const requestStarted = server.message();
		const response = server.request({ headers: { 'x-test-pause': '1' } });
		response.catch(() => {});
		assert.equal(await requestStarted, 'request-started');
		const closing = server.message();
		server.child.send(['SIGINT', 'SIGHUP']);
		assert.equal(await closing, 'listener-closing');
		await assert.rejects(server.request({ reuse: false }), { code: 'ECONNREFUSED' });
		assert.equal(fs.existsSync(path.join(server.directory, 'sqlite-closed')), false);
		server.child.send('release');
		assert.deepEqual(await response, { status: 200, body: '{"status":"ok"}' });
		assert.deepEqual(await server.exit, [0, null]);
		assert.match(server.output(), /Received SIGINT\. Shutting down\./);
		assert.match(server.output(), /Server stopped\./);
		assert.equal(fs.readFileSync(path.join(server.directory, 'sqlite-closed'), 'utf8'), 'closed');
		const db = openTestDatabase(server.directory);
		try { assert.equal(db.pragma('integrity_check', { simple: true }), 'ok'); }
		finally { db.close(); }
});

test('shutdown cuts off a stalled request after the grace period', { timeout: 20000 }, async t => {
		const server = await startServer(t);
		const requestStarted = server.message();
		const response = assert.rejects(server.request({ headers: { 'x-test-pause': '1' } }), { code: 'ECONNRESET' });
		response.catch(() => {});
		assert.equal(await requestStarted, 'request-started');
		const start = performance.now();
		server.child.send([process.platform === 'win32' ? 'SIGBREAK' : 'SIGTERM']);
		await response;
		assert.ok(performance.now() - start >= 4800);
		assert.deepEqual(await server.exit, [1, null]);
		assert.match(server.output(), /Shutdown timed out\. Closing remaining connections\./);
		assert.equal(fs.readFileSync(path.join(server.directory, 'sqlite-closed'), 'utf8'), 'closed');
});
