const { randomBytes, createHash, createHmac, timingSafeEqual } = require('node:crypto');
const { server: settings } = require('../config');
const { setSecurityContext } = require('./security-log');

const COOKIE_NAME = '__Host-preauth';
const COOKIE_OPTIONS = { secure: true, httpOnly: true, sameSite: 'strict', path: '/' };
const hashId = value => createHash('sha256').update(value).digest('hex');
const tokenFor = value => createHmac('sha256', value).update('preauth-csrf/v1').digest('hex');

function readId(req) {
		const matches = (req.headers.cookie ?? '').split(';').map(value => value.trim())
				.filter(value => value.startsWith(`${COOKIE_NAME}=`));
		if (matches.length !== 1) return null;
		const value = matches[0].slice(COOKIE_NAME.length + 1);
		return /^[A-Za-z0-9_-]{43}$/.test(value) ? value : null;
}

function createPreAuthCsrf(now = () => Math.floor(Date.now() / 1000)) {
		// Store only ID hashes and deadlines. These sessions never authenticate a user.
		const sessions = new Map();

		function prune(time) {
				for (const [id, expiry] of sessions) {
						if (expiry <= time) sessions.delete(id);
				}
		}

		function issue(req, res) {
				res.vary('Origin');
				res.vary('Sec-Fetch-Site');
				if (req.get('sec-fetch-site') === 'cross-site' ||
						(req.get('origin') !== undefined && req.get('origin') !== `${req.protocol}://${req.get('host')}`)) {
						setSecurityContext(req, { reason: 'origin_rejected' });
						return res.status(403).json({ error: 'Same-origin requests are required.' });
				}
				const time = now();
				prune(time);
				let id = readId(req);
				if (!id || !sessions.has(hashId(id))) {
						if (sessions.size >= settings.MAX_PREAUTH_SESSIONS) {
								return res.set('Retry-After', String(settings.BUSY_RETRY_SECONDS)).status(503)
										.json({ error: 'Authentication is busy. Try again shortly.' });
						}
						id = randomBytes(32).toString('base64url');
						sessions.set(hashId(id), time + settings.PREAUTH_TTL_SECONDS);
						res.cookie(COOKIE_NAME, id, { ...COOKIE_OPTIONS, maxAge: settings.PREAUTH_TTL_SECONDS * 1000 });
				}
				res.json({ csrfToken: tokenFor(id) });
		}

		function requireToken(req, res, next) {
				prune(now());
				const id = readId(req);
				const token = req.get('X-CSRF-Token');
				if (!id || !sessions.has(hashId(id)) || typeof token !== 'string' ||
						!/^[a-f0-9]{64}$/.test(token) ||
						!timingSafeEqual(Buffer.from(token, 'hex'), Buffer.from(tokenFor(id), 'hex'))) {
						setSecurityContext(req, { reason: 'csrf_rejected' });
						return res.status(403).json({ error: 'Invalid CSRF token. Please try again.' });
				}
				req.preAuthIdHash = hashId(id);
				next();
		}

		function consume(req, res) {
				sessions.delete(req.preAuthIdHash);
				res.clearCookie(COOKIE_NAME, COOKIE_OPTIONS);
		}

		return { issue, requireToken, consume };
}

module.exports = { createPreAuthCsrf };
