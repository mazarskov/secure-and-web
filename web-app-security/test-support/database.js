const fs = require('node:fs');
const path = require('node:path');
const { randomBytes } = require('node:crypto');
const { openDatabase } = require('../src/db');
const { attachSessionAuthority } = require('../src/session-authority');

function openTestDatabase(directory) {
		const filename = path.join(directory, 'data', 'test.sqlite');
		const storageKeyFile = path.join(directory, 'test-storage.key');
		if (!fs.existsSync(filename) && !fs.existsSync(storageKeyFile)) {
				fs.writeFileSync(storageKeyFile, randomBytes(32), { flag: 'wx', mode: 0o600 });
		}
		const db = openDatabase(filename, { storageKeyFile, initialize: !fs.existsSync(filename) });
		try {
				attachSessionAuthority(db, directory);
				return db;
		} catch (error) { db.close(); throw error; }
}

module.exports = { openTestDatabase };
