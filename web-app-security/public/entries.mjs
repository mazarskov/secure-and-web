import { encryptEntry, decryptEntry, ENTRY_LIMITS } from './entry-crypto.mjs';

export function createEntriesUI({ vault, getCsrfToken, onUnauthorized, onSessionChanged }) {
		const section = document.querySelector('#entries-section');
		const form = document.querySelector('#entry-form');
		const fieldset = document.querySelector('#entry-fields');
		const list = document.querySelector('#entry-list');
		const status = document.querySelector('#entry-status');
		const refresh = document.querySelector('#refresh-entries');
		const cancelEdit = document.querySelector('#cancel-entry-edit');
		const save = document.querySelector('#save-entry');
		const inputs = Object.fromEntries(Object.keys(ENTRY_LIMITS).map(field => [field, document.querySelector(`#entry-${field}`)]));
		for (const [field, input] of Object.entries(inputs)) input.maxLength = ENTRY_LIMITS[field];
		const rows = new Map();
		const requests = new Set();
		let generation = 0;
		let active = false;
		let busy = false;
		let editing = null;

		function setBusy(value) {
				busy = value;
				fieldset.disabled = value || !active;
				refresh.disabled = value || !active;
				cancelEdit.disabled = value || !editing;
				for (const button of list.querySelectorAll('button')) button.disabled = value;
		}

		function resetForm() {
				form.reset();
				editing = null;
				save.textContent = 'Create entry';
				cancelEdit.disabled = true;
		}

		function clearList() {
				for (const input of list.querySelectorAll('input')) input.value = '';
				list.replaceChildren();
				rows.clear();
		}

		function clear() {
				generation += 1;
				active = false;
				for (const controller of requests) controller.abort();
				requests.clear();
				clearList();
				resetForm();
				status.textContent = '';
				section.hidden = true;
				setBusy(false);
		}

		function context() {
				const key = vault.getKey();
				if (!key) throw new Error('Unlock the vault first.');
				return { key, owner: vault.getStatus().accountId, generation, csrfToken: getCsrfToken() };
		}

		function isCurrent(ctx) {
				return ctx.generation === generation && vault.getKey() === ctx.key && vault.getStatus().accountId === ctx.owner;
		}

		async function request(ctx, path, options = {}) {
				if (!isCurrent(ctx)) throw new Error('Operation cancelled.');
				const controller = new AbortController();
				requests.add(controller);
				try {
						const response = await fetch(path, { ...options, signal: controller.signal });
						if (!isCurrent(ctx)) throw new Error('Operation cancelled.');
						if (response.status === 401) {
								onUnauthorized();
								throw new Error('Session expired.');
						}
						if (response.status === 403 || response.headers.get('X-Vault-User-Id') !== ctx.owner) {
								vault.lock('Vault locked: session changed. Check the session and unlock again.');
								onSessionChanged();
								throw new Error('Session changed.');
						}
						vault.setSession(ctx.owner, Number(response.headers.get('X-Session-Expires-At')) * 1000);
						if (!isCurrent(ctx)) throw new Error('Operation cancelled.');
						const result = response.status === 204 ? null : await response.json();
						if (!isCurrent(ctx)) throw new Error('Operation cancelled.');
						if (!response.ok) throw new Error(result.error || 'Entry request failed.');
						if (result && result.userId !== ctx.owner) throw new Error('Unexpected entry owner.');
						return result;
				} finally {
						requests.delete(controller);
				}
		}

		function mutation(ctx, method, body, etag) {
				return {
						method,
						headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': ctx.csrfToken, ...(etag ? {'If-Match':etag} : {}) },
						body: JSON.stringify(body),
				};
		}

		async function run(work) {
				if (busy) return;
				let ctx;
				try {
						ctx = context();
						setBusy(true);
						await work(ctx);
				} catch (error) {
						if (ctx && isCurrent(ctx)) status.textContent = error.message || 'Unable to process entries.';
				} finally {
						if (ctx && isCurrent(ctx)) setBusy(false);
				}
		}

		function edit(id) {
				if (busy || !vault.getKey()) return;
				const row = rows.get(id);
				if (!row) return;
				editing = { id, etag: row.record.etag };
				for (const [field, input] of Object.entries(inputs)) input.value = row.entry[field];
				save.textContent = 'Save changes';
				cancelEdit.disabled = false;
				status.textContent = 'Editing entry. Save changes or cancel.';
		}

		function remove(id) {
				if (busy || !vault.getKey()) return;
				const row = rows.get(id);
				if (!row || !confirm(`Delete the entry "${row.entry.title}"?`)) return;
				run(async ctx => {
						status.textContent = 'Deleting entry…';
						await request(ctx, `/api/vault/items/${id}`, mutation(ctx, 'DELETE', {}, row.record.etag));
						if (!isCurrent(ctx)) return;
						resetForm();
						await load(ctx);
						if (isCurrent(ctx)) status.textContent = 'Entry deleted.';
				});
		}

		function renderRow(record, entry) {
				const item = document.createElement('li');
				item.dataset.entryId = record.id;
				const title = document.createElement('h3');
				title.textContent = entry.title;
				item.append(title);
				for (const field of ['url', 'username', 'notes']) {
						const text = document.createElement('p');
						text.textContent = `${field}: ${entry[field]}`;
						item.append(text);
				}
				const password = document.createElement('input');
				password.type = 'password';
				password.readOnly = true;
				password.autocomplete = 'off';
				password.setAttribute('aria-label', `Password for ${entry.title}`);
				password.value = entry.password;
				item.append(password);
				for (const [label, action] of [
						['Show password', event => {
								if (!vault.getKey()) return;
								password.type = password.type === 'password' ? 'text' : 'password';
								event.target.textContent = password.type === 'password' ? 'Show password' : 'Hide password';
						}],
						['Edit', () => edit(record.id)], ['Delete', () => remove(record.id)],
				]) {
						const button = document.createElement('button');
						button.type = 'button';
						button.textContent = label;
						button.addEventListener('click', action);
						item.append(button);
				}
				return item;
		}

		async function load(ctx) {
				clearList();
				status.textContent = 'Loading encrypted entries…';
				const result = await request(ctx, '/api/vault/items');
				if (!Array.isArray(result.items)) throw new Error('Invalid entry response.');
				const pending = new Map();
				const fragment = document.createDocumentFragment();
				for (const record of result.items) {
						let entry;
						try { entry = await decryptEntry(ctx.key, ctx.owner, record); }
						catch { throw new Error('Could not authenticate vault entries. Reload or check the stored data.'); }
						if (!isCurrent(ctx)) return;
						pending.set(record.id, { record, entry });
						fragment.append(renderRow(record, entry));
				}
				if (!isCurrent(ctx)) return;
				for (const [id, row] of pending) rows.set(id, row);
				list.replaceChildren(fragment);
				status.textContent = rows.size ? `${rows.size} entries loaded.` : 'Your vault is empty. Create your first entry.';
		}

		form.addEventListener('submit', event => {
				event.preventDefault();
				run(async ctx => {
						const current = editing;
						const id = current?.id ?? crypto.randomUUID();
						let draft = Object.fromEntries(Object.entries(inputs).map(([field, input]) => [field, input.value]));
						status.textContent = 'Encrypting entry…';
						let encrypted;
						try { encrypted = await encryptEntry(ctx.key, ctx.owner, id, draft); }
						finally { draft = null; }
						if (!isCurrent(ctx)) return;
						await request(ctx, current ? `/api/vault/items/${id}` : '/api/vault/items', mutation(ctx, current ? 'PUT' : 'POST', encrypted, current?.etag));
						if (!isCurrent(ctx)) return;
						resetForm();
						await load(ctx);
						if (isCurrent(ctx)) status.textContent = 'Entry saved.';
				});
		});
		cancelEdit.addEventListener('click', () => { resetForm(); status.textContent = 'Edit cancelled.'; });
		refresh.addEventListener('click', () => {
				resetForm();
				run(load);
		});
		clear();

		return {
				onVaultChange(state) {
						if (state.phase !== 'unlocked') { clear(); return; }
						if (active) return;
						active = true;
						section.hidden = false;
						run(load);
				},
		};
}
