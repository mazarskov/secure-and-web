const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const http = require('node:http');
const { createHash } = require('node:crypto');
const { execFile, execFileSync } = require('node:child_process');

const root = path.resolve(__dirname, '..');
const hash = value => createHash('sha256').update(value).digest('hex');

function sourceSnapshot(directory = root) {
		const files = [];
		function include(relative) {
				const filename = path.join(directory, relative);
				const stat = fs.lstatSync(filename);
				if (stat.isSymbolicLink()) throw new Error('Source symlinks are not supported.');
				if (stat.isDirectory()) {
						for (const name of fs.readdirSync(filename).sort()) include(`${relative}/${name}`);
				} else if (stat.isFile()) files.push({ path: relative, sha256: hash(fs.readFileSync(filename)) });
		}
		// Explicit roots exclude application data, private storage keys, dependencies, and output.
		for (const relative of ['src', 'public', 'test', 'test-support', 'browser-tests', 'scripts', 'config.js', 'package.json', 'package-lock.json',
				'certs/dev/localhost.pem', 'certs/dev/localhost-key.pem']) include(relative);
		files.sort((left, right) => left.path.localeCompare(right.path, 'en'));
		return { sha256: hash(JSON.stringify(files)), files };
}

function summarizeTap(output, exitCode) {
		const counts = {};
		for (const name of ['tests', 'pass', 'fail', 'cancelled', 'skipped', 'todo']) {
				const matches = [...output.matchAll(new RegExp(`^# ${name} (\\d+)\\r?$`, 'gm'))];
				counts[name] = matches.length === 1 ? Number(matches[0][1]) : null;
		}
		const passed = exitCode === 0 && Number.isSafeInteger(counts.tests) && counts.tests > 0 && counts.pass === counts.tests &&
				['fail', 'cancelled', 'skipped', 'todo'].every(name => counts[name] === 0);
		return { passed, counts };
}

function dependencyVersions() {
		const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
		const lock = JSON.parse(fs.readFileSync(path.join(root, 'package-lock.json'), 'utf8'));
		return Object.keys({ ...pkg.dependencies, ...pkg.devDependencies }).sort().map(name => {
				let installed = null;
				try { installed = JSON.parse(fs.readFileSync(path.join(root, 'node_modules', name, 'package.json'), 'utf8')).version; } catch {}
				const locked = lock.packages[`node_modules/${name}`]?.version ?? null;
				return { name, installed, locked, matches: typeof locked === 'string' && installed === locked };
		});
}

function runSuite(suite, files) {
		console.log(`Running ${suite} security checks...`);
		const args = ['--test', '--test-reporter=tap', ...files];
		const started = Date.now();
		return new Promise(resolve => {
				execFile(process.execPath, args, {
						cwd: root, timeout: 180000, maxBuffer: 4 * 1024 * 1024,
						env: { ...process.env, NODE_DISABLE_COLORS: '1' },
				}, (error, stdout) => {
						const exitCode = error ? Number.isInteger(error.code) ? error.code : 1 : 0;
						const result = { suite, command: ['node', ...args], exitCode, durationMs: Date.now() - started,
								...summarizeTap(stdout, exitCode) };
						if (suite === 'browser') result.browserVersion = stdout.match(/Browser security checks: Chromium (\d+(?:\.\d+){1,3})\./)?.[1] ?? null;
						// Raw stdout/stderr can contain failing-assertion secrets; retain only checked summaries.
						console.log(`${suite}: ${result.counts.pass ?? 0}/${result.counts.tests ?? 0} passed; ${result.passed ? 'PASS' : 'FAIL'}.`);
						resolve(result);
				});
		});
}

async function safeSmokeProbe() {
		const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'security-evidence-'));
		let db;
		let server;
		try {
				const { openDatabase } = require('../src/db');
				const { createApp } = require('../src/app');
				const config = require('../config');
				const records = [];
				db = openDatabase(path.join(directory, 'test.sqlite'));
				server = http.createServer(createApp(db, { writeSecurityLog: line => records.push(JSON.parse(line)) })).listen(0, '127.0.0.1');
				await new Promise((resolve, reject) => { server.once('listening', resolve); server.once('error', reject); });
				const origin = `http://127.0.0.1:${server.address().port}`;
				const health = await fetch(`${origin}/api/health`, { signal: AbortSignal.timeout(10000) });
				const healthy = health.status === 200 && JSON.stringify(await health.json()) === '{"status":"ok"}';
				const response = await fetch(`${origin}/api/vault/items`, { signal: AbortSignal.timeout(10000) });
				const body = await response.json();
				const event = records[0];
				const requestId = response.headers.get('X-Request-Id');
				const policy = response.headers.get('Content-Security-Policy');
				const expected = { event: 'vault.items.list', outcome: 'denied', status: 401, method: 'GET',
						sourceAddress: '127.0.0.1', accountId: null, reason: 'authentication_required' };
				const passed = healthy && response.status === 401 && JSON.stringify(body) === '{"error":"Authentication required."}' &&
						policy === config.server.CONTENT_SECURITY_POLICY && response.headers.get('Cache-Control') === 'no-store' &&
						/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(requestId ?? '') &&
						records.length === 1 && event.requestId === requestId && Number.isFinite(Date.parse(event.timestamp)) &&
						JSON.stringify(Object.keys(event).sort()) === JSON.stringify(['accountId', 'event', 'method', 'outcome', 'reason', 'requestId', 'sourceAddress', 'status', 'timestamp']) &&
						Object.entries(expected).every(([name, value]) => event[name] === value);
				// Persist only a fully validated anonymous probe; never save an unexpected body/log.
				return passed ? { passed, transport: 'loopback HTTP', healthStatus: 200, unauthorizedStatus: 401,
						response: body, headers: { contentSecurityPolicy: policy, cacheControl: 'no-store', requestId }, event }
						: { passed: false, reason: 'unexpected_probe_result' };
		} catch {
				return { passed: false, reason: 'probe_failed' };
		} finally {
				if (server?.listening) {
						server.closeAllConnections();
						await new Promise(resolve => server.close(resolve));
				}
				if (db?.open) db.close();
				fs.rmSync(directory, { recursive: true, force: true });
		}
}

async function main() {
		const report = { schemaVersion: 1, startedAt: new Date().toISOString(), passed: false,
				environment: { node: process.versions.node, platform: process.platform, architecture: process.arch,
						npm: process.env.npm_config_user_agent?.match(/\bnpm\/(\d+\.\d+\.\d+)/)?.[1] ?? null },
				source: null, dependencies: [], runs: [], smoke: null,
				checks: { installedDirectDependenciesMatchLock: false, sourceUnchanged: false } };
		try {
				report.source = sourceSnapshot();
				try {
						const commit = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: root, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
						report.source.baselineCommit = /^[0-9a-f]{40,64}$/.test(commit) ? commit : null;
				} catch { report.source.baselineCommit = null; }
				report.dependencies = dependencyVersions();
				report.checks.installedDirectDependenciesMatchLock = report.dependencies.length > 0 && report.dependencies.every(item => item.matches);
				if (!report.checks.installedDirectDependenciesMatchLock) throw new Error('Dependency installation mismatch.');
				const files = fs.readdirSync(path.join(root, 'test')).filter(name => /\.test\.[cm]?js$/.test(name)).sort().map(name => `test/${name}`);
				if (!files.length) throw new Error('No Node tests found.');
				report.runs.push(await runSuite('node', files));
				report.runs.push(await runSuite('browser', ['browser-tests/security.cjs']));
				report.smoke = await safeSmokeProbe();
				report.checks.sourceUnchanged = report.source.sha256 === sourceSnapshot().sha256;
				report.passed = report.runs.every(result => result.passed) && report.smoke.passed && report.checks.sourceUnchanged;
		} catch {
				report.issue = 'verification_incomplete';
		}
		report.finishedAt = new Date().toISOString();
		const destination = path.join(root, 'docs/evidence/latest.json');
		fs.mkdirSync(path.dirname(destination), { recursive: true });
		const temporary = `${destination}.${process.pid}.tmp`;
		try {
				fs.writeFileSync(temporary, JSON.stringify(report, null, 2) + '\n', { flag: 'wx' });
				fs.renameSync(temporary, destination);
		} finally {
				if (fs.existsSync(temporary)) fs.unlinkSync(temporary);
		}
		console.log(`Security evidence: ${report.passed ? 'PASS' : 'FAIL'}; saved docs/evidence/latest.json.`);
		if (!report.passed) console.error('Verification did not pass. Check dependencies/browser setup, then rerun individual test commands for local diagnostics.');
		process.exitCode = report.passed ? 0 : 1;
}

if (require.main === module) main().catch(() => {
		console.error('Unable to write security evidence; do not treat an older report as a result for this run.');
		process.exitCode = 1;
});

module.exports = { summarizeTap, sourceSnapshot };
