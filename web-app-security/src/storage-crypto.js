const fs = require('node:fs');
const path = require('node:path');
const { randomBytes, createSecretKey, createHmac, createCipheriv, createDecipheriv } = require('node:crypto');

const MAGIC = Buffer.from('SW01');
const OVERHEAD_BYTES = 4 + 12 + 16;

function contains(directory, filename) {
		const relative = path.relative(directory, filename);
		return relative !== '..' && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative);
}

function loadStorageEncryption(filename, databaseFile) {
		const excluded = [fs.realpathSync.native(path.join(__dirname, '..')), fs.realpathSync.native(path.dirname(path.resolve(databaseFile)))];
		if (fs.existsSync(databaseFile)) excluded.push(path.dirname(fs.realpathSync.native(databaseFile)));
		function checkLocation(location) {
				if (excluded.some(dir => contains(dir, location))) {
						throw new Error('The server storage key must stay outside the application and database directories.');
				}
		}
		checkLocation(filename);
		const stat = fs.lstatSync(filename, { throwIfNoEntry: false });
		if (!stat) throw new Error('Server storage key missing. Supply the original external key for an existing vault.');
		if (!stat.isFile()) throw new Error('Invalid server storage key file. Expected a regular file.');
		const resolved = fs.realpathSync.native(filename);
		checkLocation(resolved);
		const fd = fs.openSync(resolved, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0));
		let key;
		try {
				const opened = fs.fstatSync(fd);
				if (!opened.isFile() || opened.nlink !== 1 || opened.size !== 32 || opened.dev !== stat.dev || opened.ino !== stat.ino) {
						throw new Error('Invalid server storage key file. Expected a private 32-byte file with a single link.');
				}
				const bytes = fs.readFileSync(fd);
				try {
						if (bytes.length !== 32) throw new Error('Invalid server storage key length.');
						key = createSecretKey(bytes);
				} finally { bytes.fill(0); }
		} finally { fs.closeSync(fd); }

		// Domain-separated key for indexing login failures without storing submitted emails.
		const throttleKey = createHmac('sha256', key).update('login-throttle/v1').digest();

		function aad(kind, owner, id, nonce, version) {
				return Buffer.from(JSON.stringify(['server-storage', 1, kind, owner, id, version, nonce.toString('base64')]));
		}

		function seal(kind, owner, id, nonce, version, payload) {
				const outerNonce = randomBytes(12);
				const cipher = createCipheriv('aes-256-gcm', key, outerNonce);
				cipher.setAAD(aad(kind, owner, id, nonce, version));
				const ciphertext = Buffer.concat([cipher.update(payload), cipher.final()]);
				return Buffer.concat([MAGIC, outerNonce, ciphertext, cipher.getAuthTag()]);
		}

		function open(kind, owner, id, nonce, version, envelope) {
				try {
						if (!Buffer.isBuffer(envelope) || envelope.length <= OVERHEAD_BYTES || !envelope.subarray(0, 4).equals(MAGIC)) {
								throw new Error('Invalid envelope.');
						}
						const decipher = createDecipheriv('aes-256-gcm', key, envelope.subarray(4, 16));
						decipher.setAAD(aad(kind, owner, id, nonce, version));
						decipher.setAuthTag(envelope.subarray(-16));
						return Buffer.concat([decipher.update(envelope.subarray(16, -16)), decipher.final()]);
				} catch {
						throw new Error('Stored vault data could not be authenticated. Check the original server key and database integrity.');
				}
		}

		return Object.freeze({
				loginAccountKey: email => createHmac('sha256', throttleKey).update(email).digest(),
				sealVaultKey: (owner, wrapped, nonce, version = 1) => seal('vault-key', owner, owner, nonce, version, wrapped),
				openVaultKey: row => open('vault-key', row.user_id, row.user_id, row.wrapping_nonce, row.crypto_version, row.wrapped_dek),
				sealItem: (owner, id, ciphertext, nonce, version = 1) => seal('entry', owner, id, nonce, version, ciphertext),
				openItem: row => open('entry', row.user_id, row.id, row.nonce, row.crypto_version, row.ciphertext),
		});
}

module.exports = { loadStorageEncryption, OVERHEAD_BYTES };
