let pending;

export async function getPreAuthCsrfToken() {
		// Share simultaneous requests in this tab, but fetch again on each new submission.
		if (pending) return pending;
		pending = (async () => {
				const response = await fetch('/api/auth/csrf', { credentials: 'same-origin', cache: 'no-store' });
				const result = await response.json();
				if (!response.ok || !/^[a-f0-9]{64}$/.test(result.csrfToken)) {
						throw new Error('Unable to prepare the authentication request. Try again.');
				}
				return result.csrfToken;
		})();
		try {
				return await pending;
		} finally {
				pending = null;
		}
}
