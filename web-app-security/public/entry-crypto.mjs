import { ENTRY_LIMITS, MAX_ENTRY_BYTES } from './settings.mjs';
export { ENTRY_LIMITS, MAX_ENTRY_BYTES } from './settings.mjs';
const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const encode = bytes => btoa(String.fromCharCode(...bytes));

export function validateEntry(entry) {
		const fields = Object.keys(ENTRY_LIMITS);
		if (!entry || Object.keys(entry).length !== fields.length || fields.some(field =>
				typeof entry[field] !== 'string' || entry[field].length > ENTRY_LIMITS[field])) {
				throw new TypeError('Entry fields are invalid or too long.');
		}
		if (!entry.title.trim() || !entry.password) throw new TypeError('Title and password are required.');
		if (entry.url) {
				const url = new URL(entry.url);
				if (!['https:', 'http:'].includes(url.protocol)) throw new TypeError('Use an HTTP or HTTPS URL.');
		}
		return Object.fromEntries(fields.map(field => [field, entry[field]]));
}

function additionalData(userId, id) {
		if (typeof userId !== 'string' || !userId || userId.length > 64 || !uuid.test(id)) {
				throw new TypeError('Invalid entry identity.');
		}
		return encoder.encode(JSON.stringify(['vault-item', 1, userId, id]));
}

function decode(value, min, max = min) {
		if (typeof value !== 'string' || value.length > 4 * Math.ceil(max / 3)) throw new TypeError('Invalid encrypted entry.');
		const bytes = Uint8Array.from(atob(value), char => char.charCodeAt(0));
		if (bytes.length < min || bytes.length > max || encode(bytes) !== value) throw new TypeError('Invalid encrypted entry.');
		return bytes;
}

export async function encryptEntry(key, userId, id, entry) {
		const plaintext = encoder.encode(JSON.stringify(validateEntry(entry)));
		try {
				if (plaintext.length > MAX_ENTRY_BYTES) throw new TypeError(`Entry exceeds ${MAX_ENTRY_BYTES / 1024} KiB when encoded.`);
				const nonce = crypto.getRandomValues(new Uint8Array(12));
				const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce, additionalData: additionalData(userId, id) }, key, plaintext);
				return { id, ciphertext: encode(new Uint8Array(ciphertext)), nonce: encode(nonce), cryptoVersion: 1 };
		} finally {
				plaintext.fill(0);
		}
}

export async function decryptEntry(key, userId, record) {
		if (record.cryptoVersion !== 1) throw new TypeError('Unsupported entry format.');
		const nonce = decode(record.nonce, 12);
		const ciphertext = decode(record.ciphertext, 17, MAX_ENTRY_BYTES + 16);
		const plaintext = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: nonce, additionalData: additionalData(userId, record.id) }, key, ciphertext));
		try {
				return validateEntry(JSON.parse(decoder.decode(plaintext)));
		} finally {
				plaintext.fill(0);
		}
}
