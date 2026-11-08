const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const vm = require('node:vm');
const config = require('../config');
const { openDatabase } = require('../src/db');
const { createApp } = require('../src/app');

test('browser configuration exposes public policy and crypto metadata without server settings', async () => {
		const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'config-test-'));
		const db = openDatabase(path.join(directory, 'test.sqlite'));
		const server = createApp(db, { writeSecurityLog: () => {} }).listen(0, '127.0.0.1');
		await new Promise(resolve => server.once('listening', resolve));
		try {
				const response = await fetch(`http://127.0.0.1:${server.address().port}/config.js`);
				assert.equal(response.status, 200);
				assert.match(response.headers.get('content-type'), /javascript/);
				assert.equal(response.headers.get('cache-control'), 'no-store');
				const source = await response.text();
				const browser = (await import(`data:text/javascript;base64,${Buffer.from(source).toString('base64')}`)).default;
				assert.deepEqual(Object.keys(browser).sort(), ['protocol', 'public']);
				assert.equal(browser.server, undefined);
				assert.doesNotMatch(source, /DATABASE_FILE|PRIVATE_KEY_FILE|AUTH_HASH_OPTIONS/);
				assert.deepEqual(browser.public, config.public);
				const settings = await import('../public/settings.mjs');
				assert.deepEqual(settings.ENTRY_LIMITS, browser.public.ENTRY_LIMITS);
				assert.equal(settings.VAULT_IDLE_MS, browser.public.VAULT_IDLE_MS);
		} finally {
				server.closeAllConnections();
				await new Promise(resolve => server.close(resolve));
				db.close();
				fs.rmSync(directory, {recursive:true,force:true});
		}
});

test('invalid timers, body caps, and unsupported protocol formats fail during configuration loading', () => {
		const source = fs.readFileSync(path.join(__dirname, '../config.js'), 'utf8');
		for (const [before, after, message] of [
				['VAULT_IDLE_MS: 5 * 60 * 1000', 'VAULT_IDLE_MS: 0', /positive integer/],
				['VAULT_IDLE_MS: 5 * 60 * 1000', "VAULT_IDLE_MS: '1000'", /positive integer/],
				['VAULT_IDLE_MS: 5 * 60 * 1000', 'VAULT_IDLE_MS: 2147483648', /timeout/],
				['VAULT_BODY_LIMIT_BYTES: 24 * 1024', 'VAULT_BODY_LIMIT_BYTES: 1024', /too small/],
				["MIN_TLS_VERSION: 'TLSv1.2'", "MIN_TLS_VERSION: 'TLSv1.1'", /TLS 1.2/],
				['formatVersion: 1', 'formatVersion: 2', /format v1/],
		]) {
				assert.notEqual(source.replace(before, after), source);
				assert.throws(() => vm.runInNewContext(source.replace(before, after), {module:{exports:{}}}), message);
		}
});
