import { MASTER_PASSWORD_MIN_CHARACTERS, MASTER_PASSWORD_MAX_BYTES, EMAIL_MAX_CHARACTERS } from './settings.mjs';
import { createKdfMetadata, deriveSecrets, createRegistrationPayload } from './crypto.mjs';
import { getPreAuthCsrfToken } from './csrf.mjs';

const form = document.querySelector('#derivation-form');
const passwordInput = document.querySelector('#master-password');
const button = document.querySelector('#derive-button');
const status = document.querySelector('#derivation-status');

button.disabled = false;

form.addEventListener('submit', async (event) => {
		event.preventDefault();
		if (button.disabled) return;
		button.disabled = true;
		status.textContent = 'Deriving secrets…';
		const password = passwordInput.value;
		passwordInput.value = '';
		let derived;

		try {
				if (new TextEncoder().encode(password).length > MASTER_PASSWORD_MAX_BYTES) {
						status.textContent = 'Your password is too long.';
						return;
				}
				const metadata = createKdfMetadata();
				// This learning demo computes and discards secrets; it does not register an account.
				derived = await deriveSecrets(password, metadata.salt, metadata.parameters);
				status.textContent = 'Derived a 32-byte authentication secret and a non-exportable AES-256 wrapping key. Demo secrets discarded.';
		} catch {
				status.textContent = 'Derivation failed. Enter a password and use a browser with Web Crypto and WebAssembly enabled.';
		} finally {
				derived?.authenticationSecret.fill(0);
				derived = null;
				button.disabled = false;
		}
});

const registrationForm = document.querySelector('#registration-form');
const registrationPassword = document.querySelector('#registration-password');
const confirmation = document.querySelector('#registration-confirmation');
const registrationButton = document.querySelector('#registration-button');
const registrationStatus = document.querySelector('#registration-status');

document.querySelector('#registration-email').maxLength = EMAIL_MAX_CHARACTERS;
document.querySelector('#password-policy').textContent = `Choose a master password of at least ${MASTER_PASSWORD_MIN_CHARACTERS} characters.`;
registrationButton.disabled = false;

registrationForm.addEventListener('submit', async (event) => {
		event.preventDefault();
		if (registrationButton.disabled) return;
		registrationButton.disabled = true;
		registrationStatus.textContent = 'Preparing your encrypted vault…';
		const password = registrationPassword.value;
		const matches = password === confirmation.value;
		const validationError = !matches ? 'Passwords do not match.'
				: [...password].length < MASTER_PASSWORD_MIN_CHARACTERS ? `Use at least ${MASTER_PASSWORD_MIN_CHARACTERS} characters.`
						: new TextEncoder().encode(password).length > MASTER_PASSWORD_MAX_BYTES ? 'Your password is too long.' : null;
		registrationPassword.value = '';
		confirmation.value = '';
		let payload;

		try {
				if (validationError) throw new Error(validationError);
				payload = await createRegistrationPayload(document.querySelector('#registration-email').value, password);
				const csrfToken = await getPreAuthCsrfToken();
				const response = await fetch('/api/auth/register', {
						method: 'POST',
						headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken },
						body: JSON.stringify(payload),
				});
				const result = await response.json();
				registrationStatus.textContent = response.ok
						? `Account created for ${result.user.email}. You can now sign in.`
						: result.error;
		} catch {
				registrationStatus.textContent = validationError
						?? 'Registration failed. Check the connection and browser crypto support, then try again.';
		} finally {
				if (payload) payload.authenticationSecret = '';
				payload = null;
				registrationButton.disabled = false;
		}
});
