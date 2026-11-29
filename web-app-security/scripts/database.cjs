const fs = require('node:fs');
const path = require('node:path');
const Database = require('better-sqlite3');
const { openDatabase, defaultDatabasePath, demoKeyPath } = require('../src/db');
const { loadStorageEncryption } = require('../src/storage-crypto');

function requireUnusedDestination(filename) {
		for (const suffix of ['', '-wal', '-shm', '-journal']) {
				if (fs.lstatSync(filename + suffix, { throwIfNoEntry: false })) {
						throw new Error('Destination or SQLite sidecar already exists.');
				}
		}
}

function prepareDestination(destination, storageKeyFile) {
		requireUnusedDestination(destination);
		const parent = path.dirname(destination);
		fs.mkdirSync(parent, { recursive: true, mode: 0o700 });
		const publicPath = path.join(__dirname, '../public');
		if (fs.existsSync(publicPath)) {
				const relative = path.relative(fs.realpathSync.native(publicPath), fs.realpathSync.native(parent));
				const outsidePublic = relative === '..' || relative.startsWith('..' + path.sep) || path.isAbsolute(relative);
				if (!outsidePublic) throw new Error('Keep vault snapshots outside public/.');
		}
		if (!path.isAbsolute(storageKeyFile)) throw new Error('Use an absolute storage key path.');
		loadStorageEncryption(storageKeyFile, destination);
		return parent;
}

async function copyOnlineDatabase(source, snapshot, progress) {
		fs.closeSync(fs.openSync(snapshot, 'wx', 0o600));
		const reader = new Database(source, { readonly: true, fileMustExist: true });
		try {
				await reader.backup(snapshot, { progress });
		} finally {
				reader.close();
		}
}

function finalizeSnapshot(snapshot, storageKeyFile) {
		const db = openDatabase(snapshot, { storageKeyFile });
		try {
				db.prepare('DELETE FROM sessions').run();
				const integrity = db.pragma('integrity_check', { simple: true });
				if (integrity !== 'ok' || db.pragma('foreign_key_check').length > 0) {
						throw new Error('Snapshot failed integrity checks.');
				}
				const journalMode = db.pragma('journal_mode = DELETE', { simple: true });
				if (journalMode !== 'delete') throw new Error('Snapshot still requires WAL.');
		} finally {
				db.close();
		}
}

async function copyVaultSnapshot(source, destination, {
		storageKeyFile = process.env.STORAGE_KEY_FILE ?? demoKeyPath, progress,
} = {}) {
		source = path.resolve(source);
		destination = path.resolve(destination);
		const parent = prepareDestination(destination, storageKeyFile);
		const staging = fs.mkdtempSync(path.join(parent, '.vault-snapshot-'));
		const snapshot = path.join(staging, 'vault.sqlite');
		try {
				await copyOnlineDatabase(source, snapshot, progress);
				finalizeSnapshot(snapshot, storageKeyFile);
				// A concurrent backup may have claimed the destination while SQLite was copying.
				requireUnusedDestination(destination);
				fs.linkSync(snapshot, destination);
		} finally {
				fs.rmSync(staging, { recursive: true, force: true });
		}
}

async function main([operation, ...args]) {
		if (operation === 'init' && !args.length) {
				openDatabase(defaultDatabasePath, { initialize:true }).close();
				console.log('Initialized a new vault database.');
		} else if (operation === 'backup' && args.length === 1) {
				await copyVaultSnapshot(defaultDatabasePath, args[0]);
				console.log('Verified backup complete.');
		} else if (operation === 'restore' && args.length === 1) {
				await copyVaultSnapshot(args[0], defaultDatabasePath);
				console.log('Verified restore complete. Sign in again.');
		} else throw new Error('Expected init, backup <new-file>, or restore <snapshot>.');
}

if (require.main === module) main(process.argv.slice(2)).catch(() => {
		console.error('Database operation failed. Check the arguments, original key, source, free space, and unused destination. See docs/OPERATIONS.md.');
		process.exitCode = 1;
});

module.exports = { copyVaultSnapshot };
