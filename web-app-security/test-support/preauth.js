const assert = require('node:assert/strict');

async function preAuthHeaders(origin, cookie) {
		const response = await fetch(`${origin}/api/auth/csrf`, { headers: cookie ? { Cookie: cookie } : {} });
		assert.equal(response.status, 200);
		const preAuthCookie = response.headers.getSetCookie().find(value => value.startsWith('__Host-preauth='))?.split(';')[0];
		const existing = (cookie ?? '').split('; ').filter(value => value && (!preAuthCookie || !value.startsWith('__Host-preauth=')));
		return {
				Cookie: [...existing, preAuthCookie].filter(Boolean).join('; '),
				'X-CSRF-Token': (await response.json()).csrfToken,
		};
}

module.exports = { preAuthHeaders };
