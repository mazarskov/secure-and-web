const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { randomUUID, webcrypto } = require('node:crypto');
const { openTestDatabase } = require('../test-support/database');
const { openDatabase, getStorage } = require('../src/db');
const { copyVaultSnapshot } = require('../scripts/database.cjs');

test('online backup restores a committed WAL entry and coherent, decryptable edits made during backup', async t => {
		const {encryptEntry, decryptEntry} = await import('../public/entry-crypto.mjs');
		const root = fs.mkdtempSync(path.join(os.tmpdir(), 'vault-online-backup-'));
		t.after(() => fs.rmSync(root, {recursive:true, force:true}));
		const db = openTestDatabase(root);
		const key = await webcrypto.subtle.generateKey({name:'AES-GCM', length:256}, false, ['encrypt','decrypt']);
		const owner = 'backup-owner';
		const fields = title => ({title, url:'', username:'', password:'fixture-only', notes:''});
		const ids = [randomUUID(), randomUUID(), randomUUID()];
		const before = await Promise.all(ids.map((id, i) => encryptEntry(key, owner, id, fields(i ? 'old' : 'confirmed'))));
		const after = await Promise.all(ids.slice(1).map(id => encryptEntry(key, owner, id, fields('new'))));
		const directory = path.join(root, 'backup');
		fs.mkdirSync(directory);
		const snapshot = path.join(directory, 'snapshot.sqlite');
		let editedDuringBackup = false;
		try {
				assert.equal(db.pragma('journal_mode', {simple:true}), 'wal');
				db.pragma('wal_autocheckpoint = 0');
				db.pragma('wal_checkpoint(TRUNCATE)');
				db.prepare('INSERT INTO users(id,email,auth_verifier) VALUES (?,?,?)').run(owner, 'demo@example.com', 'fixture');
				const save = db.prepare(`INSERT INTO vault_items(id,user_id,nonce,ciphertext,crypto_version) VALUES (?,?,?,?,1)
						ON CONFLICT(id) DO UPDATE SET nonce=excluded.nonce, ciphertext=excluded.ciphertext`);
				const write = db.transaction(items => {
						for (const item of items) {
								const nonce = Buffer.from(item.nonce, 'base64');
								save.run(item.id, owner, nonce, getStorage(db).sealItem(owner, item.id, Buffer.from(item.ciphertext,'base64'), nonce));
						}
				});
				write(before);
				assert.ok(fs.statSync(db.name + '-wal').size > 0);
				await copyVaultSnapshot(db.name, snapshot, {storageKeyFile:path.join(root,'test-storage.key'), progress({remainingPages,totalPages}) {
						if (!editedDuringBackup && remainingPages < totalPages && remainingPages > 0) {
								write(after);
								editedDuringBackup = true;
						}
						return 1;
				}});
		} finally { db.close(); }
		assert.ok(editedDuringBackup);
		const restored = openDatabase(snapshot, {storageKeyFile:path.join(root,'test-storage.key')});
		try {
				assert.equal(restored.pragma('integrity_check', {simple:true}), 'ok');
				assert.deepEqual(restored.pragma('foreign_key_check'), []);
				const titles = [];
				for (const id of ids) {
						const row = restored.prepare('SELECT * FROM vault_items WHERE id=?').get(id);
						const item = {id, nonce:row.nonce.toString('base64'), cryptoVersion:1,
								ciphertext:getStorage(restored).openItem(row).toString('base64')};
						titles.push((await decryptEntry(key, owner, item)).title);
				}
				assert.equal(titles[0], 'confirmed');
				assert.ok(['old','new'].includes(titles[1]));
				assert.equal(titles[1], titles[2]);
		} finally { restored.close(); }
});
