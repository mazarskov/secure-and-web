const Database = require('better-sqlite3');
const fs = require('node:fs');
const path = require('node:path');
const { server: settings } = require('../config');
const { randomUUID } = require('node:crypto');
const { loadStorageEncryption } = require('./storage-crypto');
const storageByDatabase = new WeakMap();

const defaultDatabasePath = path.resolve(__dirname, '..', settings.DATABASE_FILE);

function openDatabase(filename = defaultDatabasePath, { storageKeyFile } = {}) {
		fs.mkdirSync(path.dirname(filename), { recursive: true });
		const db = new Database(filename);

		try {
				// Enable ownership relationships on every connection, not just at creation.
				db.pragma('foreign_keys = ON');
				db.pragma('secure_delete = ON');
				db.pragma('journal_mode = WAL');
				const version = db.pragma('user_version', { simple: true });
				if (![0, 1].includes(version)) throw new Error('Unsupported database storage version.');
				const existed = name => Boolean(db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?").get(name));
				const hadKeys = existed('vault_keys');
				const hadItems = existed('vault_items');
				const hasRecords = (hadKeys && db.prepare('SELECT 1 FROM vault_keys LIMIT 1').get()) ||
						(hadItems && db.prepare('SELECT 1 FROM vault_items LIMIT 1').get());
				const keyFile = storageKeyFile ?? (path.resolve(filename) === defaultDatabasePath
						? path.resolve(__dirname, '..', settings.STORAGE_KEY_FILE)
						: path.join(path.dirname(path.resolve(filename)), '.server-storage.key'));
				const storage = loadStorageEncryption(keyFile, version === 1 && Boolean(hasRecords));
				if (version === 0 && hasRecords) {
						// SQLite creates a consistent backup, including any committed WAL data.
						const backup = `${filename}.before-server-encryption-${randomUUID()}.bak`;
						db.prepare('VACUUM INTO ?').run(backup);
				}

				// All tables are created together. Reopening an existing database preserves data.
				db.transaction(() => {
						db.exec(`
								CREATE TABLE IF NOT EXISTS users (
										id TEXT PRIMARY KEY NOT NULL,
										email TEXT NOT NULL COLLATE NOCASE UNIQUE,
										auth_verifier TEXT NOT NULL,
										created_at INTEGER NOT NULL DEFAULT (unixepoch())
								) STRICT;

								CREATE TABLE IF NOT EXISTS vault_keys (
										user_id TEXT PRIMARY KEY NOT NULL REFERENCES users(id) ON DELETE CASCADE,
										kdf_salt BLOB NOT NULL CHECK (length(kdf_salt) >= 16),
										kdf_parameters TEXT NOT NULL CHECK (json_valid(kdf_parameters)),
										wrapped_dek BLOB NOT NULL CHECK (length(wrapped_dek) = 80),
										wrapping_nonce BLOB NOT NULL CHECK (length(wrapping_nonce) = 12),
										crypto_version INTEGER NOT NULL CHECK (crypto_version > 0)
								) STRICT;

								CREATE TABLE IF NOT EXISTS vault_items (
										id TEXT PRIMARY KEY NOT NULL,
										user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
										ciphertext BLOB NOT NULL CHECK (length(ciphertext) >= 16),
										nonce BLOB NOT NULL CHECK (length(nonce) = 12),
										crypto_version INTEGER NOT NULL CHECK (crypto_version > 0),
										created_at INTEGER NOT NULL DEFAULT (unixepoch()),
										updated_at INTEGER NOT NULL DEFAULT (unixepoch())
								) STRICT;

								CREATE TABLE IF NOT EXISTS sessions (
										session_id_hash TEXT PRIMARY KEY NOT NULL CHECK (length(session_id_hash) = 64),
										user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
										created_at INTEGER NOT NULL DEFAULT (unixepoch()),
										last_activity_at INTEGER NOT NULL DEFAULT (unixepoch()),
										absolute_expiry INTEGER NOT NULL,
										CHECK (last_activity_at >= created_at),
										CHECK (absolute_expiry > created_at)
								) STRICT;

								CREATE INDEX IF NOT EXISTS vault_items_user_id ON vault_items(user_id);
								CREATE INDEX IF NOT EXISTS sessions_user_id ON sessions(user_id);
								CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions(absolute_expiry);
						`);
						if (version === 0) {
								if (hadKeys) {
										const rows = db.prepare('SELECT * FROM vault_keys').all();
										const triggers = db.prepare("SELECT sql FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'vault_keys'").all();
										db.exec(`CREATE TABLE vault_keys_migration (
												user_id TEXT PRIMARY KEY NOT NULL REFERENCES users(id) ON DELETE CASCADE,
												kdf_salt BLOB NOT NULL CHECK (length(kdf_salt) >= 16),
												kdf_parameters TEXT NOT NULL CHECK (json_valid(kdf_parameters)),
												wrapped_dek BLOB NOT NULL CHECK (length(wrapped_dek) = 80),
												wrapping_nonce BLOB NOT NULL CHECK (length(wrapping_nonce) = 12),
												crypto_version INTEGER NOT NULL CHECK (crypto_version > 0)
										) STRICT;`);
										const insert = db.prepare('INSERT INTO vault_keys_migration VALUES (?, ?, ?, ?, ?, ?)');
										for (const row of rows) {
												insert.run(row.user_id, row.kdf_salt, row.kdf_parameters, storage.sealVaultKey(row.user_id, row.wrapped_dek, row.wrapping_nonce, row.crypto_version), row.wrapping_nonce, row.crypto_version);
										}
										db.exec('DROP TABLE vault_keys; ALTER TABLE vault_keys_migration RENAME TO vault_keys;');
										// Restore trusted pre-existing schema definitions, never SQL from account/entry fields.
										for (const trigger of triggers) db.exec(trigger.sql);
								}
								const update = db.prepare('UPDATE vault_items SET ciphertext = ? WHERE id = ?');
								for (const row of db.prepare('SELECT * FROM vault_items').all()) {
										update.run(storage.sealItem(row.user_id, row.id, row.ciphertext, row.nonce, row.crypto_version), row.id);
								}
								db.pragma('user_version = 1');
						}
						// Authenticate stored envelopes before accepting requests, including on restart.
						for (const row of db.prepare('SELECT * FROM vault_keys').iterate()) storage.openVaultKey(row);
						for (const row of db.prepare('SELECT * FROM vault_items').iterate()) storage.openItem(row);
				})();
				if (version === 0 && hasRecords) db.pragma('wal_checkpoint(TRUNCATE)');
				storageByDatabase.set(db, storage);

				return db;
		} catch (error) {
				db.close();
				throw error;
		}
}

function getStorage(db) {
		const storage = storageByDatabase.get(db);
		if (!storage) throw new Error('Database storage encryption has not been initialized.');
		return storage;
}

module.exports = { openDatabase, getStorage };
