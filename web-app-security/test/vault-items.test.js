const { test, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const { randomBytes, createHash, webcrypto } = require('node:crypto');
const { openTestDatabase } = require('../test-support/database');
const { getStorage } = require('../src/db');
const { createApp } = require('../src/app');

let db;
let server;
let directory;
let origin;
let time;
let encryptEntry;
let decryptEntry;
let key;
let accounts;
const plaintext = {title:'Secret service',url:'https://example.com',username:'private-user',password:'private-password',notes:'private notes'};

beforeEach(async () => {
		({encryptEntry, decryptEntry} = await import('../public/entry-crypto.mjs'));
		key = await webcrypto.subtle.generateKey({name:'AES-GCM',length:256}, false, ['encrypt', 'decrypt']);
		directory = fs.mkdtempSync(path.join(os.tmpdir(), 'vault-items-'));
		db = openTestDatabase(directory);
		time = 1800000000;
		accounts = {};
		for (const owner of ['a', 'b']) {
				const id = `user-${owner}`;
				const token = randomBytes(32).toString('base64url');
				db.prepare('INSERT INTO users (id, email, auth_verifier) VALUES (?, ?, ?)').run(id, `${owner}@example.com`, 'test-fixture');
				db.prepare('INSERT INTO sessions VALUES (?, ?, ?, ?, ?)').run(createHash('sha256').update(token).digest('hex'), id, time, time, time + 28800);
				accounts[owner] = {id, cookie:`__Host-session=${token}`};
		}
		server = createApp(db, {now:()=>time, writeSecurityLog:()=>{}}).listen(0, '127.0.0.1');
		await new Promise(resolve=>server.once('listening',resolve));
		origin = `http://127.0.0.1:${server.address().port}`;
		for (const account of Object.values(accounts)) {
				const me = await fetch(`${origin}/api/auth/me`, {headers:{Cookie:account.cookie}});
				account.csrf = (await me.json()).csrfToken;
		}
});

afterEach(async () => {
		server.closeAllConnections();
		await new Promise(resolve=>server.close(resolve));
		db.close();
		fs.rmSync(directory, {recursive:true,force:true});
});

function call(route = '/items', {method='GET',owner='a',body,headers={}} = {}) {
		const account = accounts[owner];
		return fetch(`${origin}/api/vault${route}`, {
				method,
				headers:{...(account ? {Cookie:account.cookie} : {}), ...(method === 'GET' ? {} : {
						Origin:origin,'Content-Type':'application/json','X-CSRF-Token':account?.csrf ?? '',
				}), ...headers},
				...(body === undefined ? {} : {body:JSON.stringify(body)}),
		});
}

function makeItem(entry = plaintext, id = webcrypto.randomUUID(), owner = 'a') {
		return encryptEntry(key, accounts[owner].id, id, entry);
}

async function create() {
		const response = await call('/items', {method:'POST',body:await makeItem()});
		assert.equal(response.status, 201);
		return (await response.json()).item;
}

test('encrypted create/read/update/delete persists ciphertext and preserves stable identity', async () => {
		const item = await create();
		const row = db.prepare('SELECT * FROM vault_items').get();
		assert.notDeepEqual(row.ciphertext, Buffer.from(item.ciphertext, 'base64'));
		assert.deepEqual(getStorage(db).openItem(row), Buffer.from(item.ciphertext, 'base64'));
		for (const secret of Object.values(plaintext)) assert.equal(row.ciphertext.includes(Buffer.from(secret)), false);
		const first = await (await call()).json();
		assert.equal(first.userId, 'user-a');
		assert.equal(first.items.length, 1);
		assert.deepEqual(await decryptEntry(key, 'user-a', first.items[0]), plaintext);
		const edited = {...plaintext,password:'updated private password'};
		const response = await call(`/items/${item.id}`, {method:'PUT',body:await makeItem(edited,item.id),headers:{'If-Match':item.etag}});
		assert.equal(response.status, 200);
		const saved = (await response.json()).item;
		assert.equal(saved.id, item.id);
		assert.equal(saved.createdAt, item.createdAt);
		assert.ok(saved.updatedAt >= item.updatedAt);
		assert.notEqual(saved.etag, item.etag);
		assert.equal(response.headers.get('etag'), saved.etag);
		const reopened = openTestDatabase(directory);
		try { assert.deepEqual(getStorage(reopened).openItem(reopened.prepare('SELECT * FROM vault_items').get()), Buffer.from(saved.ciphertext, 'base64')); }
		finally { reopened.close(); }
		assert.deepEqual(await decryptEntry(key, 'user-a', saved), edited);
		assert.equal((await call(`/items/${item.id}`, {method:'DELETE',body:{},headers:{'If-Match':saved.etag}})).status, 204);
		assert.equal((await (await call()).json()).items.length, 0);
});

test('scopes lists and mutations to the session owner even when another ID or owner is supplied', async () => {
		const item = await create();
		assert.deepEqual((await (await call('/items?user_id=user-a', {owner:'b'})).json()).items, []);
		const otherCiphertext = await makeItem(plaintext,item.id,'b');
		assert.equal((await call(`/items/${item.id}`, {method:'PUT',owner:'b',body:otherCiphertext,headers:{'If-Match':item.etag}})).status, 404);
		assert.equal((await call(`/items/${item.id}`, {method:'DELETE',owner:'b',body:{},headers:{'If-Match':item.etag}})).status, 404);
		assert.equal((await call('/items', {method:'POST',body:{...await makeItem(),userId:'user-b'}})).status, 400);
		assert.equal((await call('/items', {method:'POST',owner:'b',body:otherCiphertext})).status, 409);
		assert.equal(db.prepare('SELECT count(*) AS count FROM vault_items').get().count, 1);
});

test('requires authentication on every entry route', async () => {
		const body = await makeItem();
		for (const [method,route] of [['GET','/items'],['POST','/items'],['PUT',`/items/${body.id}`],['DELETE',`/items/${body.id}`]]) {
				assert.equal((await call(route, {method,owner:null,...(method==='GET'?{}:{body})})).status, 401);
		}
});

test('enforces Origin, JSON content type, and session-bound CSRF for all mutations', async () => {
		const item = await create();
		for (const method of ['POST','PUT','DELETE']) {
				const route = method==='POST'?'/items':`/items/${item.id}`;
				const body = method==='DELETE'?{}:await makeItem(plaintext,item.id);
				for (const [headers,status] of [[{'X-CSRF-Token':''},403],[{Origin:'https://attacker.example'},403],[{'Content-Type':'text/plain'},415],[{'X-CSRF-Token':accounts.b.csrf},403]]) {
						assert.equal((await call(route, {method,body,headers:{'If-Match':item.etag,...headers}})).status, status);
				}
		}
		assert.equal(db.prepare('SELECT count(*) AS count FROM vault_items').get().count, 1);
});

test('rejects stale edits/deletes and missing revisions without changing the current item', async () => {
		const old = await create();
		const route = `/items/${old.id}`;
		const body = await makeItem({...plaintext,notes:'newer notes'},old.id);
		assert.equal((await call(route, {method:'PUT',body})).status, 428);
		assert.equal((await call(route, {method:'PUT',body,headers:{'If-Match':'*'}})).status, 400);
		const current = (await (await call(route, {method:'PUT',body,headers:{'If-Match':old.etag}})).json()).item;
		assert.equal((await call(route, {method:'PUT',body:await makeItem(plaintext,old.id),headers:{'If-Match':old.etag}})).status, 412);
		assert.equal((await call(route, {method:'DELETE',body:{},headers:{'If-Match':old.etag}})).status, 412);
		assert.equal((await (await call()).json()).items[0].etag, current.etag);
});

test('rejects nonce reuse and duplicate IDs', async () => {
		const item = await create();
		assert.equal((await call('/items', {method:'POST',body:await makeItem(plaintext,item.id)})).status, 409);
		assert.equal((await call('/items', {method:'POST',body:{...await makeItem(),nonce:item.nonce}})).status, 409);
		assert.equal((await call(`/items/${item.id}`, {method:'PUT',body:{...await makeItem(plaintext,item.id),nonce:item.nonce},headers:{'If-Match':item.etag}})).status, 409);
});

test('exact concurrent create retries share one receipt, scoped to the owner and original revision', async () => {
		const item = await makeItem();
		const send = owner => call('/items', {method:'POST',owner,body:item});
		const replies = await Promise.all([send('a'), send('a')]);
		assert.deepEqual(replies.map(r => r.status).sort(), [200,201]);
		const receipts = await Promise.all(replies.map(r => r.json()));
		assert.deepEqual(receipts[0], receipts[1]);
		assert.equal(db.prepare('SELECT count(*) AS n FROM vault_items').get().n, 1);
		assert.equal((await send('b')).status, 409);
		const updated = await makeItem({...plaintext,title:'Later edit'}, item.id);
		assert.equal((await call('/items/' + item.id, {method:'PUT',body:updated,headers:{'If-Match':receipts[0].item.etag}})).status, 200);
		assert.equal((await send('a')).status, 409);
		assert.equal((await (await call()).json()).items[0].ciphertext, updated.ciphertext);
});

test('rejects plaintext/unknown fields, malformed crypto metadata, oversized bodies, and mismatched IDs', async () => {
		const item = await makeItem();
		for (const override of [{title:'must be encrypted'}, {cryptoVersion:2}, {nonce:'invalid'}, {ciphertext:Buffer.alloc(16).toString('base64')}, {ciphertext:item.ciphertext+'\n'}]) {
				assert.equal((await call('/items', {method:'POST',body:{...item,...override}})).status, 400);
		}
		assert.equal((await call('/items', {method:'POST',body:{padding:'x'.repeat(25000)}})).status, 413);
		const saved = await create();
		assert.equal((await call(`/items/${saved.id}`, {method:'PUT',body:item,headers:{'If-Match':saved.etag}})).status, 400);
});

test('expired sessions cannot list or mutate entries', async () => {
		const item = await create();
		time += 901;
		assert.equal((await call()).status, 401);
		assert.equal((await call('/items', {method:'POST',body:await makeItem()})).status, 401);
		assert.equal((await call(`/items/${item.id}`, {method:'DELETE',body:{},headers:{'If-Match':item.etag}})).status, 401);
		assert.equal(db.prepare('SELECT count(*) AS count FROM vault_items').get().count, 1);
});

test('revocation during body upload prevents a mutation from using a previously valid session', async () => {
		const body = JSON.stringify(await makeItem());
		let req;
		const result = new Promise((resolve,reject) => {
				req = http.request(`${origin}/api/vault/items`, {method:'POST',headers:{
						Origin:origin,'Content-Type':'application/json','Content-Length':Buffer.byteLength(body),Cookie:accounts.a.cookie,'X-CSRF-Token':accounts.a.csrf,
				}}, res => { res.resume(); res.on('end',()=>resolve(res.statusCode)); });
				req.on('error',reject);
				req.write(body.slice(0,20));
		});
		await new Promise(resolve=>setTimeout(resolve,20));
		const logout = await fetch(`${origin}/api/auth/logout`, {method:'POST',headers:{Origin:origin,'Content-Type':'application/json',Cookie:accounts.a.cookie,'X-CSRF-Token':accounts.a.csrf}});
		assert.equal(logout.status, 204);
		req.end(body.slice(20));
		assert.equal(await result, 401);
		assert.equal(db.prepare('SELECT count(*) AS count FROM vault_items').get().count, 0);
});
