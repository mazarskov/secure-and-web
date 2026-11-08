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

function seedLegacy({ failUpdate = false } = {}) {
		const db = new Database(filename);
		db.exec(`
				CREATE TABLE users (id TEXT PRIMARY KEY NOT NULL, email TEXT NOT NULL UNIQUE, auth_verifier TEXT NOT NULL, created_at INTEGER NOT NULL DEFAULT (unixepoch())) STRICT;
				CREATE TABLE vault_keys (
						user_id TEXT PRIMARY KEY NOT NULL REFERENCES users(id) ON DELETE CASCADE,
						kdf_salt BLOB NOT NULL, kdf_parameters TEXT NOT NULL,
						wrapped_dek BLOB NOT NULL CHECK(length(wrapped_dek)=48), wrapping_nonce BLOB NOT NULL, crypto_version INTEGER NOT NULL
				) STRICT;
				CREATE TABLE vault_items (
						id TEXT PRIMARY KEY NOT NULL, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
						ciphertext BLOB NOT NULL, nonce BLOB NOT NULL, crypto_version INTEGER NOT NULL,
						created_at INTEGER NOT NULL DEFAULT (unixepoch()), updated_at INTEGER NOT NULL DEFAULT (unixepoch())
				) STRICT;
		`);
		db.prepare('INSERT INTO users (id,email,auth_verifier) VALUES (?,?,?)').run('owner', 'student@example.com', 'test-verifier');
		db.prepare('INSERT INTO vault_keys VALUES (?,?,?,?,?,?)').run('owner', Buffer.alloc(16, 1), '{}', Buffer.alloc(48, 2), Buffer.alloc(12, 3), 1);
		db.prepare('INSERT INTO vault_items (id,user_id,ciphertext,nonce,crypto_version) VALUES (?,?,?,?,?)').run('entry', 'owner', Buffer.alloc(32, 4), Buffer.alloc(12, 5), 1);
		if (failUpdate) db.exec("CREATE TRIGGER fail_migration BEFORE UPDATE ON vault_items BEGIN SELECT RAISE(ABORT, 'test migration failure'); END;");
		db.close();
}

test('migrates legacy rows with a consistent backup and preserves the exact client ciphertext on restart', () => {
		seedLegacy();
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
		const backups = fs.readdirSync(directory).filter(name => name.endsWith('.bak'));
		assert.equal(backups.length, 1);
		const backup = new Database(path.join(directory, backups[0]), {readonly:true});
		assert.deepEqual(backup.prepare('SELECT wrapped_dek FROM vault_keys').get().wrapped_dek, Buffer.alloc(48, 2));
		assert.equal(backup.pragma('user_version', {simple:true}), 0);
		backup.close();
		db.close();
		db = openDatabase(filename, {storageKeyFile:keyFile});
		assert.deepEqual(db.prepare('SELECT ciphertext FROM vault_items').get().ciphertext, item.ciphertext);
		assert.equal(fs.readdirSync(directory).filter(name => name.endsWith('.bak')).length, 1);
		db.close();
});

test('failed migration rolls back schema and rows; the original backup remains usable', () => {
		seedLegacy({failUpdate:true});
		assert.throws(() => openDatabase(filename, {storageKeyFile:keyFile}), /test migration failure/);
		const db = new Database(filename);
		assert.equal(db.pragma('user_version', {simple:true}), 0);
		assert.deepEqual(db.prepare('SELECT wrapped_dek FROM vault_keys').get().wrapped_dek, Buffer.alloc(48, 2));
		assert.deepEqual(db.prepare('SELECT ciphertext FROM vault_items').get().ciphertext, Buffer.alloc(32, 4));
		assert.equal(db.prepare("SELECT count(*) AS count FROM sqlite_master WHERE name='vault_keys_migration'").get().count, 0);
		db.exec('DROP TRIGGER fail_migration');
		db.close();
		const migrated = openDatabase(filename, {storageKeyFile:keyFile});
		assert.equal(migrated.pragma('user_version', {simple:true}), 1);
		migrated.close();
});

test('missing or wrong keys fail closed without replacing an encrypted database key', () => {
		seedLegacy();
		openDatabase(filename, {storageKeyFile:keyFile}).close();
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
		seedLegacy();
		openDatabase(filename, {storageKeyFile:keyFile}).close();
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
