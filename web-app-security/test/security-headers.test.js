const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { openDatabase } = require('../src/db');
const { createApp } = require('../src/app');
const { preAuthHeaders } = require('../test-support/preauth');
const { server: settings } = require('../config');

test('CSP is enforced on HTML, scripts, APIs, errors, and missing routes without enabling inline JS or eval', async () => {
		const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'security-headers-'));
		const db = openDatabase(path.join(directory, 'test.sqlite'));
		const server = createApp(db, { writeSecurityLog: () => {} }).listen(0, '127.0.0.1');
		await new Promise(resolve => server.once('listening', resolve));
		const origin = `http://127.0.0.1:${server.address().port}`;
		try {
				for (const [route, status] of [['/', 200], ['/app.js', 200], ['/config.js', 200], ['/vendor/argon2-bundled.min.js', 200], ['/api/health', 200], ['/api/vault/items', 401], ['/missing', 404], ['/__security_probe__/driver.js', 404]]) {
						const response = await fetch(origin + route);
						assert.equal(response.status, status);
						assert.equal(response.headers.get('content-security-policy'), settings.CONTENT_SECURITY_POLICY);
						assert.equal(response.headers.get('content-security-policy-report-only'), null);
						assert.equal(response.headers.get('x-content-type-options'), 'nosniff');
						await response.arrayBuffer();
				}
				const headers = await preAuthHeaders(origin);
				const malformed = await fetch(`${origin}/api/auth/register`, {
						method: 'POST', headers: { ...headers, Origin: origin, 'Content-Type': 'application/json' }, body: '{bad-json',
				});
				assert.equal(malformed.status, 400);
				assert.equal(malformed.headers.get('content-security-policy'), settings.CONTENT_SECURITY_POLICY);
				const directives = new Map(settings.CONTENT_SECURITY_POLICY.split('; ').map(value => {
						const [name, ...sources] = value.split(' ');
						return [name, sources];
				}));
				assert.deepEqual(directives.get('default-src'), ["'none'"]);
				assert.deepEqual(directives.get('script-src'), ["'self'", "'wasm-unsafe-eval'"]);
				for (const name of ['script-src-attr', 'base-uri', 'object-src', 'frame-ancestors', 'worker-src']) {
						assert.deepEqual(directives.get(name), ["'none'"]);
				}
				assert.deepEqual(directives.get('connect-src'), ["'self'"]);
				assert.deepEqual(directives.get('form-action'), ["'self'"]);
				assert.doesNotMatch(settings.CONTENT_SECURITY_POLICY, /'unsafe-inline'|'unsafe-eval'|\*|data:|blob:/);
		} finally {
				server.closeAllConnections();
				await new Promise(resolve => server.close(resolve));
				db.close();
				fs.rmSync(directory, { recursive: true, force: true });
		}
});
