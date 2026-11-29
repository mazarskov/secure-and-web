const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { once } = require('node:events');
const { createAuditLog } = require('../src/audit-files');
const { createApp } = require('../src/app');
const { openTestDatabase } = require('../test-support/database');

function workspace(t) {
		const root = fs.mkdtempSync(path.join(os.tmpdir(), 'audit-files-'));
		t.after(() => fs.rmSync(root, { recursive: true, force: true }));
		return root;
}
function segments(root) {
		const directory = path.join(root, 'logs', 'audit');
		return fs.readdirSync(directory).filter(name => /^audit-.*\.jsonl$/.test(name)).sort().map(name => path.join(directory, name));
}
function records(root) {
		return segments(root).flatMap(file => {
				const contents = fs.readFileSync(file, 'utf8');
				if (!contents) return [];
				assert.ok(contents.endsWith('\n'));
				return contents.trimEnd().split('\n').map(line => JSON.parse(line));
		});
}
function capture(t, root, options = {}) {
		const consoleLines = [];
		const warnings = [];
		const log = createAuditLog(root, { stdout: line => consoleLines.push(line), warn: line => warnings.push(line), ...options });
		t.after(() => log.close());
		return { ...log, consoleLines, warnings };
}

test('rotates on a byte boundary, includes the active file in the cap, and recovers from active-file deletion', t => {
		const root = workspace(t);
		const line = JSON.stringify({ value: 'õ' });
		const maxBytes = Buffer.byteLength(line + '\n');
		const log = capture(t, root, { maxBytes });
		for (let i = 0; i < 12; i++) log.write(line);
		const files = segments(root);
		assert.equal(files.length, 10);
		assert.ok(files[0].endsWith('00000003.jsonl'));
		assert.ok(files.every(file => fs.statSync(file).size === maxBytes));
		fs.unlinkSync(files.pop());
		const archived = files.map(file => fs.readFileSync(file, 'utf8'));
		log.write(line);
		assert.deepEqual(files.map(file => fs.readFileSync(file, 'utf8')), archived);
		assert.equal(segments(root).length, 10);
		assert.equal(log.warnings.length, 0);
});

test('UTC midnight rotates under the size limit and seven-day expiry runs while idle', t => {
		const root = workspace(t);
		const day = 86400000;
		t.mock.timers.enable({ apis: ['Date', 'setTimeout'], now: Date.UTC(2026, 0, 1, 23, 59, 59) });
		const log = capture(t, root, { monotonic: Date.now });
		log.write('{"id":1}');
		const directory = path.dirname(segments(root)[0]);
		const unrelated = path.join(directory, 'operator-notes.jsonl');
		fs.writeFileSync(unrelated, 'keep');
		t.mock.timers.tick(1000);
		log.write('{"id":2}');
		assert.equal(segments(root).length, 2);
		t.mock.timers.tick(5 * day);
		assert.deepEqual(records(root), [{id:1}, {id:2}]);
		t.mock.timers.tick(day);
		assert.deepEqual(records(root), [{id:2}]);
		t.mock.timers.tick(day);
		assert.deepEqual(segments(root), []);
		assert.equal(fs.readFileSync(unrelated, 'utf8'), 'keep');
});

test('repeated normal restarts continue the active file and preserve its previous records', t => {
		const root = workspace(t);
		for (let id = 0; id < 12; id++) {
				const log = capture(t, root);
				log.write(JSON.stringify({ id }));
				log.close();
		}
		assert.equal(segments(root).length, 1);
		assert.deepEqual(records(root).map(row => row.id), Array.from({length:12}, (_, i) => i));
});

test('a transient month-forward wall clock preserves archives and a real month of downtime expires them', t => {
		const root = workspace(t);
		const start = Date.UTC(2026, 0, 1);
		const month = 31 * 86400000;
		let wall = start;
		let elapsed = 0;
		const clocks = { now: () => wall, monotonic: () => elapsed };
		const log = capture(t, root, clocks);
		log.write('{"id":1}');
		wall += month;
		elapsed += 1000;
		log.write('{"id":2}');
		log.write('{"id":3}');
		assert.deepEqual(records(root).map(row => row.id), [1, 2, 3]);
		assert.equal(log.warnings.length, 1);
		assert.match(log.warnings[0], /clock/i);
		wall = start + 2000;
		elapsed = 2000;
		log.write('{"id":4}');
		assert.deepEqual(records(root).map(row => row.id), [1, 2, 3, 4]);
		log.close();
		wall += month;
		const restarted = capture(t, root, clocks);
		restarted.write('{"id":5}');
		assert.deepEqual(records(root), [{id:5}]);
});

// Exit from inside the write, before the writer can return, close or run cleanup.
const interruptedWrite = `
const fs = require('node:fs');
const { createAuditLog } = require('./src/audit-files');
const [directory, point] = process.argv.slice(1);
const log = createAuditLog(directory, { maxBytes: ['rotation', 'rename'].includes(point) ? 9 : 128, stdout() {} });
log.write('{"id":1}');
if (point === 'rename') {
	const rename = fs.renameSync;
	fs.renameSync = (...args) => {
		rename(...args);
		fs.writeSync(1, 'interrupted');
		process.exit(87);
	};
}
fs.writeFileSync = (fd, bytes) => {
	if (point === 'partial') fs.writeSync(fd, bytes.subarray(0, 4));
	if (point === 'newline') fs.writeSync(fd, bytes.subarray(0, -1));
	fs.writeSync(1, 'interrupted');
	process.exit(87);
};
log.write('{"id":2}');
`;
for (const point of ['rename', 'rotation', 'partial', 'newline']) {
		test('restarts after a child process exits at the ' + point + ' write boundary', t => {
				const root = workspace(t);
				const child = spawnSync(process.execPath, ['-e', interruptedWrite, root, point], {
						cwd: path.join(__dirname, '..'), encoding: 'utf8', timeout: 8000,
				});
				assert.equal(child.status, 87, child.stderr);
				assert.equal(child.stdout, 'interrupted');
				if (point === 'rename') assert.ok(segments(root).every(name => !name.endsWith('current.jsonl')));
				if (point === 'rotation') assert.equal(fs.statSync(segments(root).at(-1)).size, 0);
				const log = capture(t, root);
				log.write('{"id":3}');
				const expected = point === 'newline' ? [1, 2, 3] : [1, 3];
				assert.deepEqual(records(root).map(row => row.id), expected);
				assert.deepEqual(log.warnings, []);
		});
}

test('disk-full failures preserve authorization and stdout, warn once per outage and recover after a short write', async t => {
		const root = workspace(t);
		const db = openTestDatabase(root);
		const log = capture(t, root);
		const server = createApp(db, { writeSecurityLog: log.write }).listen(0, '127.0.0.1');
		try {
				await once(server, 'listening');
				const url = 'http://127.0.0.1:' + server.address().port + '/api/vault/items?token=PRIVATE-CANARY';
				const request = async () => {
						const response = await fetch(url);
						assert.equal(response.status, 401);
						assert.deepEqual(await response.json(), { error: 'Authentication required.' });
						return response.headers.get('x-request-id');
				};
				const before = await request();
				let full = true;
				const write = fs.writeFileSync;
				t.mock.method(fs, 'writeFileSync', (fd, bytes, ...args) => {
						if (full && typeof fd === 'number' && Buffer.isBuffer(bytes)) {
								fs.writeSync(fd, bytes.subarray(0, 10));
								throw Object.assign(new Error('PRIVATE-CANARY'), { code: 'ENOSPC' });
						}
						return write(fd, bytes, ...args);
				});
				const missing = [await request(), await request(), await request()];
				assert.equal(log.warnings.length, 1);
				full = false;
				const restored = await request();
				full = true;
				missing.push(await request());
				assert.equal(log.warnings.length, 2);
				full = false;
				const last = await request();
				const persisted = records(root);
				assert.deepEqual(persisted.map(row => row.requestId), [before, restored, last]);
				const consoleEvents = log.consoleLines.map(line => JSON.parse(line));
				assert.deepEqual(consoleEvents.map(row => row.requestId).sort(), [before, restored, last, ...missing].sort());
				for (const row of persisted) assert.deepEqual(row, consoleEvents.find(event => event.requestId === row.requestId));
				assert.ok(!JSON.stringify([persisted, consoleEvents, log.warnings]).includes('PRIVATE-CANARY'));
		} finally {
				server.closeAllConnections();
				await new Promise(resolve => server.close(resolve));
				db.close();
		}
});

test('a directory link cannot redirect audit files or cleanup into another directory', t => {
		const root = workspace(t);
		const target = path.join(root, 'public');
		fs.mkdirSync(target);
		fs.mkdirSync(path.join(root, 'logs'));
		const alias = path.join(root, 'logs', 'audit');
		fs.symlinkSync(target, alias, process.platform === 'win32' ? 'junction' : 'dir');
		const other = path.join(target, 'audit-2000-01-01-00000001.jsonl');
		fs.writeFileSync(other, 'untouched');
		const log = capture(t, root);
		log.write('{"id":1}');
		assert.deepEqual(fs.readdirSync(target), [path.basename(other)]);
		assert.equal(fs.readFileSync(other, 'utf8'), 'untouched');
		assert.equal(log.warnings.length, 1);
		assert.deepEqual(log.consoleLines, ['{"id":1}\n']);
});
