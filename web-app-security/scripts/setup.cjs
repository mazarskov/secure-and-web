const fs = require('node:fs');
const path = require('node:path');
const { randomBytes } = require('node:crypto');
const { openDatabase, defaultDatabasePath, demoKeyPath } = require('../src/db');

function provisionDemoKey(storageKeyFile) {
		if (fs.existsSync(storageKeyFile)) return false;
		fs.mkdirSync(path.dirname(storageKeyFile), { recursive: true, mode: 0o700 });
		fs.writeFileSync(storageKeyFile, randomBytes(32), { flag: 'wx', mode: 0o600 });
		return true;
}

function main() {
		const storageKeyFile = process.env.STORAGE_KEY_FILE ?? demoKeyPath;
		if (!path.isAbsolute(storageKeyFile)) throw new Error('The storage key path must be absolute.');
		const databaseExists = fs.existsSync(defaultDatabasePath);
		if (databaseExists && !fs.existsSync(storageKeyFile)) {
				throw new Error('The existing database requires its original storage key.');
		}
		const keyCreated = provisionDemoKey(storageKeyFile);

		try {
				openDatabase(defaultDatabasePath, { storageKeyFile, initialize: !databaseExists }).close();
		} catch (error) {
				if (keyCreated && !databaseExists) {
						try { fs.unlinkSync(storageKeyFile); } catch {}
				}
				throw error;
		}

		if (databaseExists) console.log('Demo runtime is already initialized and readable.');
		else console.log('Created the demo storage key and initialized a new vault database.');
}

try {
		main();
} catch {
		console.error('Demo setup failed. Preserve an existing key/database pair; see docs/OPERATIONS.md.');
		process.exitCode = 1;
}
