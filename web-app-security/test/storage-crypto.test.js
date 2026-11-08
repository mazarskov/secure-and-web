const { test, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { randomBytes, randomUUID } = require('node:crypto');
const Database = require('better-sqlite3');
const { openDatabase, getStorage } = require('../src/db');
const { loadStorageEncryption } = require('../src/storage-crypto');

let directory;
let filename;
let keyFile;

beforeEach(() => {
		directory = fs.mkdtempSync(path.join(os.tmpdir(), 'server-storage-'));
		filename = path.join(directory, 'vault.sqlite');
		keyFile = path.join(directory, 'private', 'storage.key');
});

afterEach(() => fs.rmSync(directory, {recursive:true,force:true}));

function seedCurrent() {
		const db = openDatabase(filename, {storageKeyFile:keyFile});
		const storage = getStorage(db);
		db.prepare('INSERT INTO users (id,email,auth_verifier) VALUES (?,?,?)').run('owner', 'student@example.com', 'test-verifier');
		db.prepare('INSERT INTO vault_keys VALUES (?,?,?,?,?,?)').run('owner', Buffer.alloc(16, 1), '{}', storage.sealVaultKey('owner', Buffer.alloc(48, 2), Buffer.alloc(12, 3)), Buffer.alloc(12, 3), 1);
		db.prepare('INSERT INTO vault_items (id,user_id,ciphertext,nonce,crypto_version) VALUES (?,?,?,?,?)').run('entry', 'owner', storage.sealItem('owner', 'entry', Buffer.alloc(32, 4), Buffer.alloc(12, 5)), Buffer.alloc(12, 5), 1);
		db.close();
}

test('creates current encrypted storage directly and preserves client ciphertext on restart', () => {
		seedCurrent();
		let db = openDatabase(filename, {storageKeyFile:keyFile});
		const key = db.prepare('SELECT * FROM vault_keys').get();
		const item = db.prepare('SELECT * FROM vault_items').get();
		assert.equal(key.wrapped_dek.length, 80);
		assert.notDeepEqual(key.wrapped_dek, Buffer.alloc(48, 2));
		assert.notDeepEqual(item.ciphertext, Buffer.alloc(32, 4));
		assert.deepEqual(getStorage(db).openVaultKey(key), Buffer.alloc(48, 2));
		assert.deepEqual(getStorage(db).openItem(item), Buffer.alloc(32, 4));
		assert.equal(db.pragma('user_version', {simple:true}), 1);
		assert.deepEqual(db.pragma('foreign_key_check'), []);
		assert.equal(fs.readdirSync(directory).some(name => name.endsWith('.bak')), false);
		db.close();
		db = openDatabase(filename, {storageKeyFile:keyFile});
		assert.deepEqual(db.prepare('SELECT ciphertext FROM vault_items').get().ciphertext, item.ciphertext);
		assert.deepEqual(getStorage(db).openItem(db.prepare('SELECT * FROM vault_items').get()), Buffer.alloc(32, 4));
		db.close();
});

test('rejects an existing unversioned schema without rewriting its data or creating a key', () => {
		const original = new Database(filename);
		original.exec("CREATE TABLE users (id TEXT PRIMARY KEY); INSERT INTO users VALUES ('existing-owner');");
		original.close();
		assert.throws(() => openDatabase(filename, {storageKeyFile:keyFile}), /Unsupported database storage version/);
		const unchanged = new Database(filename, {readonly:true});
		try {
				assert.equal(unchanged.pragma('user_version', {simple:true}), 0);
				assert.deepEqual(unchanged.prepare('SELECT * FROM users').all(), [{id:'existing-owner'}]);
				assert.deepEqual(unchanged.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all(), [{name:'users'}]);
		} finally { unchanged.close(); }
		assert.equal(fs.existsSync(keyFile), false);
		assert.equal(fs.readdirSync(directory).some(name => name.endsWith('.bak')), false);
});

test('missing or wrong keys fail closed without replacing an encrypted database key', () => {
		seedCurrent();
		const original = fs.readFileSync(keyFile);
		fs.unlinkSync(keyFile);
		assert.throws(() => openDatabase(filename, {storageKeyFile:keyFile}), /storage key missing/);
		assert.equal(fs.existsSync(keyFile), false);
		fs.writeFileSync(keyFile, randomBytes(32));
		assert.throws(() => openDatabase(filename, {storageKeyFile:keyFile}), /could not be authenticated/);
		fs.writeFileSync(keyFile, original);
		const restored = openDatabase(filename, {storageKeyFile:keyFile});
		assert.deepEqual(getStorage(restored).openItem(restored.prepare('SELECT * FROM vault_items').get()), Buffer.alloc(32, 4));
		restored.close();
});

test('outer encryption uses fresh nonces and authenticates record identity, kind, and inner crypto metadata', () => {
		const storage = loadStorageEncryption(keyFile, false);
		const nonce = Buffer.alloc(12, 5);
		const payload = Buffer.alloc(32, 7); // Opaque browser ciphertext, never plaintext credentials.
		const ciphertext = storage.sealItem('owner', 'entry', payload, nonce);
		assert.notDeepEqual(ciphertext, storage.sealItem('owner', 'entry', payload, nonce));
		const row = {id:'entry',user_id:'owner',nonce,crypto_version:1,ciphertext};
		assert.deepEqual(storage.openItem(row), payload);
		for (const change of [{id:'other-entry'}, {user_id:'other-user'}, {nonce:Buffer.alloc(12, 9)}, {crypto_version:2}]) {
				assert.throws(() => storage.openItem({...row,...change}), /authenticated/);
		}
		assert.throws(() => storage.openVaultKey({user_id:'owner',wrapping_nonce:nonce,crypto_version:1,wrapped_dek:ciphertext}), /authenticated/);
});

test('tampered envelopes and attempts to bypass the outer layer are rejected', () => {
		const storage = loadStorageEncryption(keyFile, false);
		const row = {id:'entry',user_id:'owner',nonce:Buffer.alloc(12),crypto_version:1};
		const ciphertext = storage.sealItem('owner', 'entry', Buffer.alloc(32, 7), row.nonce);
		for (const position of [0, 5, 18, ciphertext.length - 1]) {
				const changed = Buffer.from(ciphertext); changed[position] ^= 1;
				assert.throws(() => storage.openItem({...row,ciphertext:changed}), /authenticated/);
		}
		assert.throws(() => storage.openItem({...row,ciphertext:Buffer.alloc(32)}), /authenticated/);
});

test('startup rejects modified encrypted records and future database versions', () => {
		seedCurrent();
		const db = new Database(filename);
		const changed = db.prepare('SELECT ciphertext FROM vault_items').get().ciphertext;
		changed[changed.length - 1] ^= 1;
		db.prepare('UPDATE vault_items SET ciphertext = ?').run(changed);
		db.close();
		assert.throws(() => openDatabase(filename, {storageKeyFile:keyFile}), /authenticated/);
		const future = new Database(filename); future.pragma('user_version = 2'); future.close();
		assert.throws(() => openDatabase(filename, {storageKeyFile:keyFile}), /Unsupported database/);
});

test('rejects malformed keys and refuses a key location exposed through public/', () => {
		fs.mkdirSync(path.dirname(keyFile), {recursive:true}); fs.writeFileSync(keyFile, Buffer.alloc(31));
		assert.throws(() => loadStorageEncryption(keyFile, false), /Invalid server storage key/);
		const publicFile = path.join(__dirname, '../public', `.test-key-${randomUUID()}`);
		assert.throws(() => loadStorageEncryption(publicFile, false), /outside public/);
		assert.equal(fs.existsSync(publicFile), false);
});
