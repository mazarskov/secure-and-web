// Change app policy here, then restart the server and reload the browser.
const config = {
		// Sent to the browser: keep this group free of secrets.
		public: {
				VAULT_IDLE_MS: 5 * 60 * 1000,
				MASTER_PASSWORD_MIN_CHARACTERS: 12,
				MASTER_PASSWORD_MAX_BYTES: 1024,
				EMAIL_MAX_CHARACTERS: 254,
				ENTRY_LIMITS: { title: 200, url: 2048, username: 320, password: 1024, notes: 4096 },
				MAX_ENTRY_BYTES: 16 * 1024,
		},
		server: {
				HOST: '127.0.0.1',
				PORT: 3000,
				MIN_TLS_VERSION: 'TLSv1.2',
				CONTENT_SECURITY_POLICY: [
						"default-src 'none'",
						"script-src 'self' 'wasm-unsafe-eval'",
						"script-src-attr 'none'",
						"connect-src 'self'",
						"style-src 'self'",
						"img-src 'self'",
						"base-uri 'none'",
						"object-src 'none'",
						"frame-ancestors 'none'",
						"form-action 'self'",
						"worker-src 'none'",
				].join('; '),
				RUNTIME_DIRECTORY: '../.runtime/web-app-security',
				DATABASE_FILE: 'database/password-manager.sqlite',
				AUDIT_LOG_MAX_BYTES: 1024 * 1024,
				AUDIT_LOG_MAX_FILES: 10,
				AUDIT_LOG_RETENTION_DAYS: 7,
				CERTIFICATE_DIRECTORY: 'certs/dev',
				CERTIFICATE_FILE: 'localhost.pem',
				PRIVATE_KEY_FILE: 'localhost-key.pem',
				SESSION_IDLE_SECONDS: 15 * 60,
				SESSION_ABSOLUTE_SECONDS: 8 * 60 * 60,
				RATE_LIMIT_WINDOW_MS: 15 * 60 * 1000,
				REGISTRATION_ATTEMPTS: 5,
				LOGIN_ATTEMPTS: 10,
				ACCOUNT_LOGIN_FAILURES: 10,
				ACCOUNT_LOGIN_WINDOW_SECONDS: 15 * 60,
				ACCOUNT_LOGIN_COOLDOWN_SECONDS: 60,
				PARAMETER_REQUESTS: 30,
				CSRF_TOKEN_REQUESTS: 60,
				PREAUTH_TTL_SECONDS: 15 * 60,
				MAX_PREAUTH_SESSIONS: 1000,
				MAX_REGISTRATION_HASHES: 2,
				MAX_LOGIN_VERIFICATIONS: 2,
				BUSY_RETRY_SECONDS: 1,
				AUTH_BODY_LIMIT_BYTES: 4 * 1024,
				VAULT_BODY_LIMIT_BYTES: 24 * 1024,
				AUTH_HASH_OPTIONS: { memoryCost: 65536, timeCost: 3, parallelism: 1, hashLength: 32 },
		},
		protocol: {
				// DANGER ZONE
				KDF_PARAMETERS: {
						algorithm: 'argon2id', version: 19, memoryKiB: 65536, iterations: 3,
						parallelism: 1, hashLength: 32, formatVersion: 1,
				},
		},
};

const textSettings = new Set(['HOST', 'MIN_TLS_VERSION', 'CONTENT_SECURITY_POLICY', 'RUNTIME_DIRECTORY', 'DATABASE_FILE', 'CERTIFICATE_DIRECTORY', 'CERTIFICATE_FILE', 'PRIVATE_KEY_FILE', 'algorithm']);
const nestedSettings = new Set(['ENTRY_LIMITS', 'AUTH_HASH_OPTIONS']);
for (const group of [config.public, config.server, config.public.ENTRY_LIMITS, config.server.AUTH_HASH_OPTIONS, config.protocol.KDF_PARAMETERS]) {
		for (const [name, value] of Object.entries(group)) {
				if (nestedSettings.has(name)) continue;
				if (textSettings.has(name)) {
						if (typeof value !== 'string' || !value) throw new TypeError(`Configuration ${name} must be a nonempty string.`);
				} else if (!Number.isSafeInteger(value) || value <= 0) {
						throw new TypeError(`Configuration ${name} must be a positive integer.`);
				}
		}
}
if (config.public.VAULT_IDLE_MS > 2147483647 || config.server.RATE_LIMIT_WINDOW_MS > 2147483647) {
		throw new TypeError('Configured timers must fit a JavaScript timeout.');
}
if (config.server.PORT > 65535 || !['TLSv1.2', 'TLSv1.3'].includes(config.server.MIN_TLS_VERSION)) {
		throw new TypeError('Use a valid TCP port and TLS 1.2 or newer.');
}
if (config.protocol.KDF_PARAMETERS.algorithm !== 'argon2id' || config.protocol.KDF_PARAMETERS.version !== 19 ||
		config.protocol.KDF_PARAMETERS.hashLength !== 32 || config.protocol.KDF_PARAMETERS.formatVersion !== 1) {
		throw new TypeError('Only the existing Argon2id format v1 is supported.');
}
const maxCiphertextBytes = config.public.MAX_ENTRY_BYTES + 16; // AES-GCM format v1 tag.
if (config.server.VAULT_BODY_LIMIT_BYTES < 4 * Math.ceil(maxCiphertextBytes / 3) + 256) {
		throw new TypeError('VAULT_BODY_LIMIT_BYTES is too small for MAX_ENTRY_BYTES.');
}

function freeze(value) {
		for (const child of Object.values(value)) {
				if (child && typeof child === 'object') freeze(child);
		}
		return Object.freeze(value);
}

module.exports = freeze(config);
