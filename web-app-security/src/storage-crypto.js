const fs = require('node:fs');
const path = require('node:path');
const { randomBytes, createSecretKey, createCipheriv, createDecipheriv } = require('node:crypto');

const MAGIC = Buffer.from('SW01');
const OVERHEAD_BYTES = 4 + 12 + 16;

function loadStorageEncryption(filename, encryptedDataExists) {
		const directory = path.dirname(filename);
		fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
		const publicDirectory = fs.realpathSync(path.join(__dirname, '../public'));
		const relative = path.relative(publicDirectory, fs.realpathSync(directory));
		if (!relative || (!relative.startsWith(`..${path.sep}`) && relative !== '..' && !path.isAbsolute(relative))) {
				throw new Error('The server storage key must stay outside public/.');
		}
		if (!fs.existsSync(filename)) {
				if (encryptedDataExists) throw new Error('Server storage key missing. Restore the original key file; a replacement cannot decrypt this database.');
				const bytes = randomBytes(32);
				try {
						const fd = fs.openSync(filename, 'wx', 0o600);
						try {
								fs.writeFileSync(fd, bytes);
								fs.fsyncSync(fd);
						} finally {
								fs.closeSync(fd);
						}
				} catch (error) {
						if (error.code !== 'EEXIST') throw error;
				} finally {
						bytes.fill(0);
				}
		}
		const stat = fs.lstatSync(filename);
		if (!stat.isFile() || stat.isSymbolicLink() || stat.size !== 32) throw new Error('Invalid server storage key file. Restore the original 32-byte key.');
		const bytes = fs.readFileSync(filename);
		const key = createSecretKey(bytes);
		bytes.fill(0);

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
				sealVaultKey: (owner, wrapped, nonce, version = 1) => seal('vault-key', owner, owner, nonce, version, wrapped),
				openVaultKey: row => open('vault-key', row.user_id, row.user_id, row.wrapping_nonce, row.crypto_version, row.wrapped_dek),
				sealItem: (owner, id, ciphertext, nonce, version = 1) => seal('entry', owner, id, nonce, version, ciphertext),
				openItem: row => open('entry', row.user_id, row.id, row.nonce, row.crypto_version, row.ciphertext),
		});
}

module.exports = { loadStorageEncryption, OVERHEAD_BYTES };
