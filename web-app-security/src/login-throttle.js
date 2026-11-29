const { server: settings } = require('../config');

function createLoginThrottle(db) {
		const blocked = db.prepare('SELECT expires_at FROM login_throttle WHERE account_key = ? AND is_cooldown = 1 AND expires_at > ?');
		const count = db.prepare('SELECT count(*) AS total FROM login_throttle WHERE account_key = ? AND is_cooldown = 0 AND expires_at > ?');
		const insert = db.prepare('INSERT INTO login_throttle (account_key, expires_at, is_cooldown) VALUES (?, ?, ?)');
		const remove = db.prepare('DELETE FROM login_throttle WHERE account_key = ?');
		const prune = db.prepare('DELETE FROM login_throttle WHERE expires_at <= ?');

		function retryAfter(account, time) {
				const row = blocked.get(account, time);
				return row ? row.expires_at - time : 0;
		}

		const recordFailure = db.transaction((account, time) => {
				prune.run(time);
				const remaining = retryAfter(account, time);
				if (remaining) return remaining;
				if (count.get(account, time).total + 1 < settings.ACCOUNT_LOGIN_FAILURES) {
						insert.run(account, time + settings.ACCOUNT_LOGIN_WINDOW_SECONDS, 0);
						return 0;
				}
				remove.run(account);
				insert.run(account, time + settings.ACCOUNT_LOGIN_COOLDOWN_SECONDS, 1);
				return settings.ACCOUNT_LOGIN_COOLDOWN_SECONDS;
		}).immediate;

		return { retryAfter, recordFailure, clear: account => remove.run(account) };
}

module.exports = { createLoginThrottle };
