import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createCipheriv } from 'node:crypto';
import { encryptEntry, decryptEntry } from '../public/entry-crypto.mjs';

const raw = new Uint8Array(32).fill(7);
const key = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
const owner = 'user-a';
const entry = {title:'Test service',url:'https://example.com/login',username:'student@example.com',password:'sensitive test password',notes:'Private notes, including Unicode: õäöü'};

test('encrypts all fields and matches independent native AES-GCM with account/item/version AAD', async () => {
		const id = crypto.randomUUID();
		const record = await encryptEntry(key, owner, id, entry);
		assert.deepEqual(Object.keys(record).sort(), ['ciphertext', 'cryptoVersion', 'id', 'nonce']);
		assert.deepEqual(await decryptEntry(key, owner, record), entry);
		const cipher = createCipheriv('aes-256-gcm', raw, Buffer.from(record.nonce, 'base64'));
		cipher.setAAD(Buffer.from(JSON.stringify(['vault-item', 1, owner, id])));
		const expected = Buffer.concat([cipher.update(JSON.stringify(entry)), cipher.final(), cipher.getAuthTag()]);
		assert.deepEqual(Buffer.from(record.ciphertext, 'base64'), expected);
});

test('fresh encryption of the same entry changes the nonce and ciphertext', async () => {
		const id = crypto.randomUUID();
		const first = await encryptEntry(key, owner, id, entry);
		const second = await encryptEntry(key, owner, id, entry);
		assert.notEqual(first.nonce, second.nonce);
		assert.notEqual(first.ciphertext, second.ciphertext);
});

test('rejects ciphertext/nonce tampering, record swaps, another account, and wrong keys', async () => {
		const record = await encryptEntry(key, owner, crypto.randomUUID(), entry);
		for (const field of ['ciphertext', 'nonce']) {
				const altered = Buffer.from(record[field], 'base64');
				altered[0] ^= 1;
				await assert.rejects(decryptEntry(key, owner, {...record, [field]:altered.toString('base64')}));
		}
		await assert.rejects(decryptEntry(key, 'user-b', record));
		await assert.rejects(decryptEntry(key, owner, {...record,id:crypto.randomUUID()}));
		await assert.rejects(decryptEntry(key, owner, {...record,cryptoVersion:2}));
		const wrongKey = await crypto.subtle.generateKey({name:'AES-GCM',length:256}, false, ['encrypt', 'decrypt']);
		await assert.rejects(decryptEntry(wrongKey, owner, record));
});

test('rejects invalid entry fields, unsafe URLs, and excessive UTF-8 size', async () => {
		for (const changed of [{title:''}, {password:''}, {url:'javascript:alert(1)'}, {extra:'plaintext'}, {notes:'x'.repeat(4097)}]) {
				await assert.rejects(encryptEntry(key, owner, crypto.randomUUID(), {...entry, ...changed}));
		}
		await assert.rejects(encryptEntry(key, owner, crypto.randomUUID(), {
				title:'文'.repeat(200),url:'',username:'文'.repeat(320),password:'文'.repeat(1024),notes:'文'.repeat(4096),
		}), /16 KiB/);
});
