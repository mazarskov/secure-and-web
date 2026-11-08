const { randomUUID } = require('node:crypto');
const { isIP } = require('node:net');

const EVENTS = new Set([
		'auth.register', 'auth.login', 'auth.logout', 'auth.parameters', 'auth.session', 'auth.csrf',
		'vault.key.read', 'vault.items.list', 'vault.item.create', 'vault.item.update', 'vault.item.delete',
]);
const STATUS_REASONS = {
		400: 'invalid_input', 401: 'authentication_required', 403: 'forbidden', 404: 'not_found',
		409: 'conflict', 412: 'revision_conflict', 413: 'body_too_large', 415: 'content_type_rejected',
		428: 'revision_required', 429: 'rate_limited', 503: 'capacity_limited',
};
const REASONS = new Set([
		...Object.values(STATUS_REASONS), 'completed', 'internal_error', 'credentials_invalid',
		'origin_rejected', 'csrf_rejected', 'session_expired', 'malformed_json',
		'unsupported_encoding', 'invalid_path', 'request_aborted',
]);

function setSecurityContext(req, { reason, accountId } = {}) {
		if (!req.security) return;
		if (REASONS.has(reason)) req.security.reason = reason;
		if (accountId !== undefined) req.security.accountId = accountId;
}

function auditOperation(event) {
		if (!EVENTS.has(event)) throw new TypeError('Unknown security event.');
		return (req, res, next) => {
				req.security.event = event;
				next();
		};
}

function createSecurityAudit(write = line => process.stdout.write(`${line}\n`)) {
		if (typeof write !== 'function') throw new TypeError('Security log writer must be a function.');
		let warned = false;
		return (req, res, next) => {
				const requestId = randomUUID();
				const state = { event: null, reason: null, accountId: null };
				req.security = state;
				res.set('X-Request-Id', requestId);
				let logged = false;
				function finish(status, overrideReason) {
						if (logged) return;
						logged = true;
						if (!state.event && status < 400) return;
						const accountId = req.auth?.user?.id ?? state.accountId;
						const address = req.socket?.remoteAddress;
						const reason = overrideReason ?? state.reason;
						// Explicit field projection: never serialize req/res, body, headers, URLs, or errors.
						const record = {
								timestamp: new Date().toISOString(), requestId,
								event: EVENTS.has(state.event) ? state.event : 'http.request',
								outcome: status >= 500 || status === 499 ? 'error' : status >= 400 ? 'denied' : 'success',
								status,
								method: ['GET', 'POST', 'PUT', 'DELETE', 'HEAD', 'OPTIONS'].includes(req.method) ? req.method : 'OTHER',
								sourceAddress: typeof address === 'string' && isIP(address) ? address : null,
								accountId: typeof accountId === 'string' && /^[A-Za-z0-9_-]{1,64}$/.test(accountId) ? accountId : null,
								reason: REASONS.has(reason) ? reason : STATUS_REASONS[status] ?? (status >= 500 ? 'internal_error' : 'completed'),
						};
						try {
								write(JSON.stringify(record));
						} catch {
								// A failed sink must not alter authorization or expose its error details.
								if (!warned) {
										warned = true;
										try { process.stderr.write('Security log output failed.\n'); } catch {}
								}
						}
				}
				res.once('finish', () => finish(res.statusCode));
				res.once('close', () => {
						if (!res.writableFinished) finish(499, state.reason ?? 'request_aborted');
				});
				next();
		};
}

module.exports = { createSecurityAudit, auditOperation, setSecurityContext };
