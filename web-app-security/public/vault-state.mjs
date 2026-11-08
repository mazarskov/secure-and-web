import { VAULT_IDLE_MS } from './settings.mjs';
export { VAULT_IDLE_MS } from './settings.mjs';

// This state owns the live key. Timers and pending work are invalidated on every lock.
export function createVaultState({ now = Date.now, schedule = setTimeout, cancel = clearTimeout, onChange = () => {} } = {}) {
		let accountId = null;
		let sessionDeadline = 0;
		let idleDeadline = 0;
		let key = null;
		let phase = 'locked';
		let reason = 'Sign in to unlock your vault.';
		let revision = 0;
		let timer;
		let timerRevision = 0;
		const getStatus = () => ({ accountId, phase, reason });
		const notify = () => onChange(getStatus());

		function stopTimer() {
				timerRevision += 1;
				if (timer !== undefined) cancel(timer);
				timer = undefined;
		}

		function lock(message = 'Vault locked.') {
				revision += 1;
				key = null;
				phase = 'locked';
				reason = message;
				idleDeadline = 0;
				stopTimer();
				notify();
		}

		function checkExpiry() {
				if (phase === 'locked') return false;
				if (now() >= sessionDeadline) {
						lock('Vault locked: session expired. Sign in again or check the session.');
						return true;
				}
				if (now() >= idleDeadline) {
						lock('Vault locked after inactivity.');
						return true;
				}
				return false;
		}

		function armTimer() {
				stopTimer();
				if (phase === 'locked') return;
				const token = timerRevision;
				timer = schedule(() => {
						if (token !== timerRevision) return;
						timer = undefined;
						if (!checkExpiry()) armTimer();
				}, Math.max(0, Math.min(idleDeadline, sessionDeadline) - now()));
		}

		function setSession(id, deadline) {
				const changed = id !== accountId;
				accountId = id;
				sessionDeadline = Number.isFinite(deadline) ? deadline : 0;
				if (changed || !id) lock(id ? 'Vault locked.' : 'Sign in to unlock your vault.');
				else if (!checkExpiry()) armTimer();
		}

		async function unlock(loadKey) {
				if (!accountId || now() >= sessionDeadline) {
						lock(accountId ? 'Vault locked: session expired. Sign in again or check the session.' : 'Sign in to unlock your vault.');
						throw new Error('A valid session is required.');
				}
				lock();
				const token = revision;
				const owner = accountId;
				phase = 'unlocking';
				reason = 'Unlocking vault…';
				idleDeadline = now() + VAULT_IDLE_MS;
				armTimer();
				notify();
				try {
						const candidate = await loadKey(owner, () => token === revision && owner === accountId);
						if (token !== revision || owner !== accountId || checkExpiry()) return false;
						if (candidate?.type !== 'secret' || candidate.extractable !== false ||
								candidate.algorithm?.name !== 'AES-GCM' || candidate.algorithm.length !== 256 ||
								!candidate.usages.includes('encrypt') || !candidate.usages.includes('decrypt')) {
								throw new TypeError('Invalid vault key.');
						}
						key = candidate;
						phase = 'unlocked';
						reason = 'Vault unlocked.';
						idleDeadline = now() + VAULT_IDLE_MS;
						armTimer();
						notify();
						return true;
				} catch (error) {
						if (token !== revision) return false;
						lock('Unable to unlock. Check your master password and try again.');
						throw error;
				}
		}

		function touch() {
				if (checkExpiry() || phase !== 'unlocked') return;
				idleDeadline = now() + VAULT_IDLE_MS;
				armTimer();
		}

		function getKey() {
				checkExpiry();
				return key;
		}

		return { setSession, unlock, lock, touch, checkExpiry, getKey, getStatus };
}
