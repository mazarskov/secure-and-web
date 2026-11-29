import { EMAIL_MAX_CHARACTERS, VAULT_IDLE_MS } from './settings.mjs';
import { createLoginPayload, unwrapVaultKey } from './crypto.mjs';
import { createVaultState } from './vault-state.mjs';
import { createEntriesUI } from './entries.mjs';
import { getPreAuthCsrfToken } from './csrf.mjs';

const form = document.querySelector('#login-form');
const loginEmail = document.querySelector('#login-email');
const passwordInput = document.querySelector('#login-password');
const loginButton = document.querySelector('#login-button');
const logoutButton = document.querySelector('#logout-button');
const checkButton = document.querySelector('#session-button');
const status = document.querySelector('#session-status');
const loginStatus = document.querySelector('#login-status');
const startupStatus = document.querySelector('#startup-status');
const shell = document.querySelector('.app-shell');
const loginView = document.querySelector('#login-view');
const registrationView = document.querySelector('#registration-view');
const vaultView = document.querySelector('#vault-view');
let activeView;
let csrfToken = null;
let revision = 0;
const unlockForm = document.querySelector('#unlock-form');
const unlockPassword = document.querySelector('#unlock-password');
const unlockButton = document.querySelector('#unlock-button');
const lockButton = document.querySelector('#lock-button');
const vaultStatus = document.querySelector('#vault-status');
const entriesHeading = document.querySelector('#entries-heading');
let entriesUI;

function renderView() {
		const hash = location.hash;
		const view = csrfToken ? vaultView : hash === '#register' ? registrationView : loginView;
		if (csrfToken && hash !== '#vault') history.replaceState(null, '', '#vault');
		if (!csrfToken && hash === '#vault') history.replaceState(null, '', '#sign-in');
		if (view === activeView) return;
		startupStatus.hidden = true;
		if (activeView) {
				activeView.hidden = true;
				for (const input of activeView.querySelectorAll('input[type="password"]')) input.value = '';
		}
		shell.classList.toggle('vault-layout', view === vaultView);
		view.hidden = false;
		if (activeView) view.querySelector('h2').focus();
		activeView = view;
}

function renderVault(state) {
		const disabled = !state.accountId || state.phase !== 'locked' || loginButton.disabled;
		unlockPassword.disabled = disabled;
		unlockButton.disabled = disabled;
		unlockForm.hidden = state.phase === 'unlocked';
		lockButton.disabled = state.phase === 'locked';
		lockButton.hidden = lockButton.disabled;
		vaultStatus.textContent = state.reason;
		if (state.phase === 'locked') unlockPassword.value = '';
		entriesUI?.onVaultChange(state);
}

const vault = createVaultState({ onChange: renderVault });
entriesUI = createEntriesUI({
		vault,
		getCsrfToken: () => csrfToken,
		onUnauthorized: () => showSession(null),
		onSessionChanged: () => checkSession(),
});
let channel;
function openChannel() {
		if (!globalThis.BroadcastChannel || channel) return;
		channel = new BroadcastChannel('password-manager-session');
		channel.onmessage = (event) => {
				if (!['lock', 'session-change'].includes(event.data?.type)) return;
				vault.lock('Vault locked: session activity in another tab.');
				if (event.data.type === 'session-change' && !loginButton.disabled) checkSession();
		};
}
const announce = type => channel?.postMessage({ type });
const sessionDeadline = response => Number(response?.headers.get('X-Session-Expires-At')) * 1000;
openChannel();

function showSession(result, response) {
		const wasSignedIn = Boolean(csrfToken);
		if (csrfToken && csrfToken !== result?.csrfToken) vault.lock('Vault locked: session changed.');
		vault.setSession(result?.user.id ?? null, sessionDeadline(response));
		csrfToken = result?.csrfToken ?? null;
		logoutButton.disabled = !csrfToken || loginButton.disabled;
		status.textContent = result ? `Signed in as ${result.user.email}.` : '';
		if (result) loginStatus.textContent = '';
		else if (wasSignedIn) loginStatus.textContent = 'Your session ended. Sign in again.';
		renderView();
}

async function checkSession() {
		const requestRevision = ++revision;
		try {
				const response = await fetch('/api/auth/me');
				const result = await response.json();
				if (requestRevision !== revision) return;
				if (response.ok) showSession(result, response);
				else if (response.status === 401) showSession(null);
				else (csrfToken ? status : loginStatus).textContent = 'Unable to check the session. Try again.';
		} catch {
				if (requestRevision === revision) (csrfToken ? status : loginStatus).textContent = 'Unable to check the session. Check the connection.';
		} finally {
				if (requestRevision === revision) renderView();
		}
}

loginEmail.maxLength = EMAIL_MAX_CHARACTERS;
const idleSeconds = VAULT_IDLE_MS / 1000;
const idleDuration = idleSeconds % 60 === 0 ? `${idleSeconds / 60} minute${idleSeconds === 60 ? '' : 's'}` : `${idleSeconds} second${idleSeconds === 1 ? '' : 's'}`;
document.querySelector('#vault-policy').textContent = `The vault locks after ${idleDuration} of inactivity and clears displayed entries.`;
loginButton.disabled = false;
checkButton.disabled = false;
checkButton.addEventListener('click', checkSession);
window.addEventListener('hashchange', () => {
		if (activeView) renderView();
});
checkSession();

form.addEventListener('submit', async (event) => {
		event.preventDefault();
		if (loginButton.disabled) return;
		const requestRevision = ++revision;
		loginButton.disabled = true;
		checkButton.disabled = true;
		logoutButton.disabled = true;
		vault.lock('Vault locked while signing in.');
		loginStatus.textContent = 'Signing in…';
		const email = loginEmail.value.trim().toLowerCase();
		const password = passwordInput.value;
		passwordInput.value = '';
		let payload;
		try {
				const parametersResponse = await fetch(`/api/auth/parameters?email=${encodeURIComponent(email)}`);
				const metadata = await parametersResponse.json();
				if (!parametersResponse.ok) {
						loginStatus.textContent = metadata.error;
						return;
				}
				payload = await createLoginPayload(email, password, metadata);
				const preAuthToken = await getPreAuthCsrfToken();
				const response = await fetch('/api/auth/login', {
						method: 'POST', headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': preAuthToken }, body: JSON.stringify(payload),
				});
				const result = await response.json();
				if (requestRevision !== revision) return;
				if (response.ok) {
						showSession(result, response);
						announce('session-change');
				} else loginStatus.textContent = result.error;
		} catch {
				loginStatus.textContent = 'Login failed. Check the connection and browser crypto support, then try again.';
		} finally {
				if (payload) payload.authenticationSecret = '';
				payload = null;
				loginButton.disabled = false;
				checkButton.disabled = false;
				logoutButton.disabled = !csrfToken;
				renderVault(vault.getStatus());
		}
});

logoutButton.addEventListener('click', async () => {
		if (!csrfToken || logoutButton.disabled) return;
		++revision;
		vault.lock('Vault locked while logging out.');
		announce('lock');
		logoutButton.disabled = true;
		loginButton.disabled = true;
		checkButton.disabled = true;
		try {
				const response = await fetch('/api/auth/logout', {
						method: 'POST', headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken }, body: '{}',
				});
				if (response.ok || response.status === 401) {
						showSession(null);
						loginStatus.textContent = 'Signed out.';
						announce('session-change');
				}
				else status.textContent = 'Logout failed. Check the session and try again.';
		} catch {
				status.textContent = 'Logout could not be confirmed. Check the connection and try again.';
		} finally {
				loginButton.disabled = false;
				checkButton.disabled = false;
				logoutButton.disabled = !csrfToken;
				renderVault(vault.getStatus());
		}
});


unlockForm.addEventListener('submit', async (event) => {
		event.preventDefault();
		if (unlockButton.disabled) return;
		const password = unlockPassword.value;
		unlockPassword.value = '';
		try {
				const unlocked = await vault.unlock(async (owner, isCurrent) => {
						const response = await fetch('/api/vault/key');
						if (!isCurrent()) throw new Error('Unlock cancelled.');
						if (response.status === 401) {
								showSession(null);
								throw new Error('Session expired.');
						}
						if (!response.ok) throw new Error('Unable to retrieve the vault key.');
						const record = await response.json();
						if (!isCurrent()) throw new Error('Unlock cancelled.');
						if (record.userId !== owner) {
								vault.lock('Account changed. Check the session and try again.');
								await checkSession();
								throw new Error('Account changed.');
						}
						vault.setSession(owner, sessionDeadline(response));
						if (!isCurrent()) throw new Error('Unlock cancelled.');
						return unwrapVaultKey(password, record);
				});
				if (unlocked) entriesHeading.focus();
		} catch {
				// The state already reports a generic error; never display crypto internals.
		}
});

lockButton.addEventListener('click', () => {
		vault.lock();
		unlockPassword.focus();
});
for (const type of ['pointerdown', 'pointermove', 'keydown', 'input', 'scroll']) {
		document.addEventListener(type, (event) => {
				if (event.isTrusted) vault.touch();
		}, { capture: true, passive: true });
}
document.addEventListener('visibilitychange', () => vault.checkExpiry());
window.addEventListener('focus', () => {
		vault.checkExpiry();
		if (!loginButton.disabled) checkSession();
});
window.addEventListener('pagehide', () => {
		vault.lock('Vault locked on leaving the page.');
		channel?.close();
		channel = null;
});
window.addEventListener('pageshow', (event) => {
		openChannel();
		vault.checkExpiry();
		if (event.persisted) checkSession();
});
renderVault(vault.getStatus());
