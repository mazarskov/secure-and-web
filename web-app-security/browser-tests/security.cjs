const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const https = require('node:https');
const { chromium } = require('playwright');
const { openTestDatabase } = require('../test-support/database');
const { createApp } = require('../src/app');
const { server: settings } = require('../config');

let browser;
const masterPassword = 'Browser test master password 123!';
const payload = {
		title: '<img src="/__xss_probe__" onerror="window.__xssExecuted.push(\'img\')">',
		url: 'https://example.com/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E',
		username: '"><svg onload="window.__xssExecuted.push(\'svg\')">',
		password: '"><img src=x onerror="window.__xssExecuted.push(\'password\')">',
		notes: '<script>window.__xssExecuted.push("script")</script><a href="javascript:window.__xssExecuted.push(\'link\')">click</a>',
};

before(async () => {
		// Prefer Playwright's installed Chromium; also support an existing Google Chrome.
		const channel = process.env.BROWSER_CHANNEL || (fs.existsSync(chromium.executablePath()) ? undefined : 'chrome');
		try {
				browser = await chromium.launch({ headless: true, ...(channel ? { channel } : {}) });
		} catch (error) {
				throw new Error('Browser unavailable. Run npx playwright install chromium, or use an installed Chrome via BROWSER_CHANNEL=chrome.', { cause: error });
		}
		console.log(`Browser security checks: Chromium ${browser.version()}.`);
});

after(async () => { await browser?.close(); });

async function withApp({ bypassCSP = false } = {}, work) {
		const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'vault-browser-security-'));
		let db;
		let server;
		let context;
		try {
				db = openTestDatabase(directory);
				const app = createApp(db, { writeSecurityLog: () => {} });
				const externalHits = [];
				const certificateDirectory = path.resolve(__dirname, '..', settings.CERTIFICATE_DIRECTORY);
				server = https.createServer({
						key: fs.readFileSync(path.join(certificateDirectory, settings.PRIVATE_KEY_FILE)),
						cert: fs.readFileSync(path.join(certificateDirectory, settings.CERTIFICATE_FILE)),
						minVersion: settings.MIN_TLS_VERSION,
				}, (req, res) => {
						// These probe routes exist only in this temporary test server.
						if (req.url.startsWith('/__security_probe__/driver.js')) {
								res.setHeader('Content-Type', 'application/javascript');
								res.end(fs.readFileSync(path.join(__dirname, 'policy-probes.js')));
						} else if (req.url.startsWith('/__security_probe__/')) {
								externalHits.push(req.url);
								res.setHeader('Access-Control-Allow-Origin', '*');
								res.setHeader('Content-Type', 'application/javascript');
								res.end('window.__xssExecuted.push("external")');
						} else app(req, res);
				}).listen(0, '127.0.0.1');
				await new Promise((resolve, reject) => { server.once('listening', resolve); server.once('error', reject); });
				const origin = `https://127.0.0.1:${server.address().port}`;
				context = await browser.newContext({ ignoreHTTPSErrors: true, bypassCSP });
				await context.addInitScript(() => {
						window.__xssExecuted = [];
						window.__cspViolations = [];
						document.addEventListener('securitypolicyviolation', event => {
								window.__cspViolations.push({ directive: event.effectiveDirective, blocked: event.blockedURI });
						});
				});
				const page = await context.newPage();
				page.setDefaultTimeout(10000);
				const errors = [];
				page.on('pageerror', error => errors.push(error.message));
				const response = await page.goto(origin);
				assert.equal(response.headers()['content-security-policy'], settings.CONTENT_SECURITY_POLICY);
				await work({ page, context, origin, db, externalHits });
				assert.deepEqual(errors, []);
		} finally {
				await context?.close();
				if (server?.listening) {
						server.closeAllConnections();
						await new Promise(resolve => server.close(resolve));
				}
				db?.close();
				fs.rmSync(directory, { recursive: true, force: true });
		}
}

async function submit(page, button, route, status, method = 'POST') {
		const responsePromise = page.waitForResponse(response => new URL(response.url()).pathname === route && response.request().method() === method);
		await page.locator(button).click();
		const response = await responsePromise;
		assert.equal(response.status(), status);
		return response;
}

async function unlock(page) {
		await page.locator('#unlock-password').fill(masterPassword);
		await page.locator('#unlock-button').click();
		await page.waitForFunction(() => !document.querySelector('#entry-fields').disabled);
}

async function registerAndUnlock(page) {
		await page.locator('#login-view').waitFor();
		assert.equal(await page.locator('#registration-view').isVisible(), false);
		assert.equal(await page.locator('#vault-view').isVisible(), false);
		await page.getByRole('link', { name: 'Create an account' }).click();
		await page.locator('#registration-view').waitFor();
		assert.equal(await page.locator('#login-view').isVisible(), false);
		await page.locator('#registration-email').fill('browser-security@example.com');
		await page.locator('#registration-password').fill(masterPassword);
		await page.locator('#registration-confirmation').fill(masterPassword);
		await submit(page, '#registration-button', '/api/auth/register', 201);
		await page.getByRole('link', { name: 'Sign in', exact: true }).click();
		await page.locator('#login-email').fill('browser-security@example.com');
		await page.locator('#login-password').fill(masterPassword);
		await submit(page, '#login-button', '/api/auth/login', 200);
		await page.waitForFunction(() => document.querySelector('#session-status').textContent.startsWith('Signed in as'));
		await page.locator('#unlock-form').waitFor();
		assert.equal(await page.locator('#login-view').isVisible(), false);
		assert.equal(await page.locator('#registration-view').isVisible(), false);
		assert.equal(await page.locator('#entries-section').isVisible(), false);
		await unlock(page);
		assert.equal(await page.locator('#unlock-form').isVisible(), false);
}

async function fillEntry(page, entry) {
		for (const [field, value] of Object.entries(entry)) await page.locator(`#entry-${field}`).fill(value);
}

async function retrySave(disconnectAfterCommit) {
		await withApp({}, async ({ page, db }) => {
				await registerAndUnlock(page);
				const entry = {title:'Lost receipt', url:'', username:'fixture', password:'fixture password', notes:'one save'};
				await fillEntry(page, entry);
				const bodies = [];
				await page.route('**/api/vault/items', async route => {
						if (route.request().method() !== 'POST') return route.continue();
						bodies.push(route.request().postData());
						if (bodies.length > 1) return route.continue();
						if (disconnectAfterCommit) assert.equal((await route.fetch()).status(), 201);
						await route.abort('connectionreset');
				});
				await page.locator('#save-entry').click();
				await page.waitForFunction(() => !document.querySelector('#entry-fields').disabled);
				assert.equal(bodies.length, 1);
				assert.equal(db.prepare('SELECT count(*) AS n FROM vault_items').get().n, disconnectAfterCommit ? 1 : 0);
				if (!disconnectAfterCommit) {
						entry.notes = 'edited while offline';
						await page.locator('#entry-notes').fill(entry.notes);
				}
				await page.locator('#save-entry').click();
				await page.waitForFunction(() => !document.querySelector('#entry-fields').disabled);
				assert.equal(db.prepare('SELECT count(*) AS n FROM vault_items').get().n, 1);
				assert.equal(bodies.length, 2);
				assert.equal(bodies[0], bodies[1]);
				assert.match(await page.locator('#entry-status').textContent(), disconnectAfterCommit ? /previous save was confirmed/i : /saved on retry/i);
				await page.reload();
				await unlock(page);
				await assertLiteralRow(page, entry);
		});
}

test('retrying Save after a lost committed response yields one decryptable entry', {timeout:40000}, () => retrySave(true));
test('retrying a disconnected create applies an edited draft to one entry', {timeout:40000}, () => retrySave(false));

async function assertLiteralRow(page, entry) {
		await page.waitForFunction(title => document.querySelector('#entry-list h3')?.textContent === title, entry.title);
		assert.equal(await page.locator('#entry-list li').count(), 1);
		assert.equal(await page.locator('#entry-list img, #entry-list svg, #entry-list script, #entry-list a, #entry-list iframe').count(), 0);
		const text = await page.locator('#entry-list').textContent();
		for (const field of ['url', 'username', 'notes']) assert.ok(text.includes(entry[field]));
		assert.equal(await page.locator('#entry-list input').inputValue(), entry.password);
		assert.equal(await page.locator('#entry-list input').getAttribute('aria-label'), `Password for ${entry.title}`);
		assert.deepEqual(await page.evaluate(() => window.__xssExecuted), []);
}

async function storedPayloadLifecycle({ page, db }) {
		const imageRequests = [];
		page.on('request', request => { if (request.url().includes('/__xss_probe__')) imageRequests.push(request.url()); });
		await registerAndUnlock(page);
		await fillEntry(page, payload);
		const response = await submit(page, '#save-entry', '/api/vault/items', 201);
		const body = response.request().postDataJSON();
		assert.deepEqual(Object.keys(body).sort(), ['ciphertext', 'cryptoVersion', 'id', 'nonce']);
		for (const value of Object.values(payload)) assert.equal(response.request().postData().includes(value), false);
		assert.equal(db.prepare('SELECT count(*) AS count FROM vault_items').get().count, 1);
		await page.waitForFunction(() => document.querySelector('#entry-status').textContent === 'Entry saved.');
		await assertLiteralRow(page, payload);
		await page.reload();
		await page.waitForFunction(() => document.querySelector('#session-status').textContent.startsWith('Signed in as'));
		assert.equal(await page.locator('#entries-section').isVisible(), false);
		await unlock(page);
		await assertLiteralRow(page, payload);
		await page.getByRole('button', { name: 'Show password', exact: true }).click();
		assert.equal(await page.locator('#entry-list input').getAttribute('type'), 'text');
		assert.equal(await page.locator('#entry-list input').inputValue(), payload.password);
		await page.getByRole('button', { name: 'Edit', exact: true }).click();
		for (const [field, value] of Object.entries(payload)) assert.equal(await page.locator(`#entry-${field}`).inputValue(), value);
		const edited = { ...payload, notes: '<iframe srcdoc="<script>parent.__xssExecuted.push(1)</script>"></iframe>' };
		await fillEntry(page, edited);
		await submit(page, '#save-entry', `/api/vault/items/${body.id}`, 200, 'PUT');
		await page.waitForFunction(() => document.querySelector('#entry-status').textContent === 'Entry saved.');
		await assertLiteralRow(page, edited);
		await page.locator('#lock-button').click();
		assert.equal(await page.locator('#entry-list li').count(), 0);
		assert.equal(await page.locator('#entry-password').inputValue(), '');
		assert.equal(await page.locator('#entries-section').isVisible(), false);
		await unlock(page);
		await assertLiteralRow(page, edited);
		page.once('dialog', dialog => dialog.accept());
		const deleted = page.waitForResponse(response => response.request().method() === 'DELETE');
		await page.getByRole('button', { name: 'Delete', exact: true }).click();
		assert.equal((await deleted).status(), 204);
		await page.waitForFunction(() => document.querySelector('#entry-status').textContent === 'Entry deleted.');
		assert.equal(db.prepare('SELECT count(*) AS count FROM vault_items').get().count, 0);
		await submit(page, '#logout-button', '/api/auth/logout', 204);
		await page.locator('#login-view').waitFor();
		assert.equal(await page.locator('#vault-view').isVisible(), false);
		assert.equal(await page.locator('#registration-view').isVisible(), false);
		assert.deepEqual(imageRequests, []);
		assert.deepEqual(await page.evaluate(() => window.__cspViolations), []);
}

test('stored XSS payloads stay literal through encrypted CRUD, reload, edit, reveal, and locking under CSP', { timeout: 60000 }, async () => {
		await withApp({}, storedPayloadLifecycle);
});

test('safe DOM rendering prevents stored XSS even when the test browser bypasses CSP', { timeout: 60000 }, async () => {
		await withApp({ bypassCSP: true }, async harness => {
				await storedPayloadLifecycle(harness);
				// Positive control: this payload really executes if inserted as unsafe HTML.
				await harness.page.evaluate(html => {
						const probe = document.createElement('div');
						probe.id = 'test-only-unsafe-sink';
						probe.innerHTML = html;
						document.body.append(probe);
				}, payload.title);
				await harness.page.waitForFunction(() => window.__xssExecuted.includes('img'));
				await harness.page.locator('#test-only-unsafe-sink').evaluate(element => element.remove());
		});
});

test('enforced CSP blocks inline code, handlers, JavaScript eval, foreign scripts/connections, and base changes', { timeout: 30000 }, async () => {
		await withApp({}, async ({ page, origin, externalHits }) => {
				const foreign = origin.replace('127.0.0.1', 'localhost');
				// Use a real same-origin script: DevTools evaluation can bypass eval restrictions.
				await page.evaluate(url => new Promise((resolve, reject) => {
						const script = document.createElement('script');
						script.src = url;
						script.onload = () => resolve();
						script.onerror = () => reject(new Error('Unable to load test-only policy probes.'));
						document.head.append(script);
				}), `${origin}/__security_probe__/driver.js?foreign=${encodeURIComponent(foreign)}`);
				assert.deepEqual(await page.evaluate(() => window.__policyProbe), {
						evalBlocked: true, baseBlocked: true, fetchBlocked: true, externalBlocked: true,
				});
				await page.waitForFunction(() => ['script-src-elem', 'script-src-attr', 'script-src', 'connect-src', 'base-uri']
						.every(name => window.__cspViolations.some(event => event.directive === name)));
				assert.deepEqual(await page.evaluate(() => window.__xssExecuted), []);
				assert.deepEqual(externalHits, []);
				// Prove the local foreign endpoint is reachable when the test bypasses CSP.
				const control = await browser.newContext({ ignoreHTTPSErrors: true, bypassCSP: true });
				try {
						const controlPage = await control.newPage();
						await controlPage.goto(origin);
						await controlPage.evaluate(url => fetch(url).then(response => response.text()), `${foreign}/__security_probe__/data`);
						assert.deepEqual(externalHits, ['/__security_probe__/data']);
				} finally {
						await control.close();
				}
		});
});

test('javascript, data, and vbscript entry URLs are rejected before any encrypted write', { timeout: 60000 }, async () => {
		await withApp({}, async ({ page, db }) => {
				await registerAndUnlock(page);
				const writes = [];
				page.on('request', request => { if (request.method() === 'POST' && request.url().endsWith('/api/vault/items')) writes.push(request.url()); });
				// Exercise our validator rather than relying on native form URL validation.
				await page.locator('#entry-form').evaluate(form => { form.noValidate = true; });
				for (const url of ["javascript:window.__xssExecuted.push('url')", 'data:text/html,<script>alert(1)</script>', 'vbscript:msgbox(1)']) {
						await fillEntry(page, { ...payload, url });
						await page.locator('#save-entry').click();
						await page.waitForFunction(() => document.querySelector('#entry-status').textContent === 'Use an HTTP or HTTPS URL.');
				}
				assert.deepEqual(writes, []);
				assert.equal(db.prepare('SELECT count(*) AS count FROM vault_items').get().count, 0);
				assert.deepEqual(await page.evaluate(() => window.__xssExecuted), []);
		});
});
