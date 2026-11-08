const Database = require('better-sqlite3');
const fs = require('node:fs');
const path = require('node:path');
const { server: settings } = require('../config');
const { loadStorageEncryption } = require('./storage-crypto');
const storageByDatabase = new WeakMap();

const defaultDatabasePath = path.resolve(__dirname, '..', settings.DATABASE_FILE);

function openDatabase(filename = defaultDatabasePath, { storageKeyFile } = {}) {
		fs.mkdirSync(path.dirname(filename), { recursive: true });
		const db = new Database(filename);

		try {
				const version = db.pragma('user_version', { simple: true });
				const hasTables = db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name NOT GLOB 'sqlite_*' LIMIT 1").get();
				// Version 0 is accepted only for an empty database, never an existing schema.
				if (![0, 1].includes(version) || (version === 0 && hasTables)) throw new Error('Unsupported database storage version.');
				// Enable ownership relationships on every connection, not just at creation.
				db.pragma('foreign_keys = ON');
				db.pragma('secure_delete = ON');
				db.pragma('journal_mode = WAL');
				const hasRecords = version === 1 && (db.prepare('SELECT 1 FROM vault_keys LIMIT 1').get() ||
						db.prepare('SELECT 1 FROM vault_items LIMIT 1').get());
				const keyFile = storageKeyFile ?? (path.resolve(filename) === defaultDatabasePath
						? path.resolve(__dirname, '..', settings.STORAGE_KEY_FILE)
						: path.join(path.dirname(path.resolve(filename)), '.server-storage.key'));
				const storage = loadStorageEncryption(keyFile, Boolean(hasRecords));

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
						if (version === 0) db.pragma('user_version = 1');
						// Authenticate stored envelopes before accepting requests, including on restart.
						for (const row of db.prepare('SELECT * FROM vault_keys').iterate()) storage.openVaultKey(row);
						for (const row of db.prepare('SELECT * FROM vault_items').iterate()) storage.openItem(row);
				})();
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
