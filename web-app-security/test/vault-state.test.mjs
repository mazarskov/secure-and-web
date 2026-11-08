import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createVaultState, VAULT_IDLE_MS } from '../public/vault-state.mjs';

const key = await crypto.subtle.generateKey({name:'AES-GCM',length:256}, false, ['encrypt','decrypt']);

function fixture() {
		let time = 1000000;
		let nextTimer = 0;
		const callbacks = new Map();
		const changes = [];
		const vault = createVaultState({
				now: () => time,
				schedule: callback => { callbacks.set(++nextTimer, callback); return nextTimer; },
				cancel: id => callbacks.delete(id),
				onChange: state => changes.push(state),
		});
		vault.setSession('user-1', time + 60 * 60 * 1000);
		return {vault, callbacks, changes, advance: ms => { time += ms; }, now: () => time};
}

function deferred() {
		let resolve;
		const promise = new Promise(done => { resolve = done; });
		return {promise, resolve};
}

test('manual lock clears the key while preserving the account session', async () => {
		const {vault, changes, callbacks} = fixture();
		await vault.unlock(async () => key);
		assert.equal(vault.getKey(), key);
		assert.equal(vault.getStatus().phase, 'unlocked');
		assert.ok(changes.every(change => !Object.hasOwn(change, 'key')));
		vault.lock();
		assert.equal(vault.getKey(), null);
		assert.equal(vault.getStatus().accountId, 'user-1');
		assert.equal(callbacks.size, 0);
});

test('locks at the five-minute deadline even when the timer callback is delayed', async () => {
		const {vault, advance} = fixture();
		await vault.unlock(async () => key);
		advance(VAULT_IDLE_MS);
		assert.equal(vault.getKey(), null);
		assert.match(vault.getStatus().reason, /inactivity/);
		vault.touch();
		assert.equal(vault.getKey(), null);
});

test('trusted activity can refresh idle time but not revive an expired key', async () => {
		const {vault, advance} = fixture();
		await vault.unlock(async () => key);
		advance(VAULT_IDLE_MS - 1);
		vault.touch();
		advance(VAULT_IDLE_MS - 1);
		assert.equal(vault.getKey(), key);
		advance(1);
		vault.touch();
		assert.equal(vault.getKey(), null);
});

test('session expiry locks an active vault independently of vault inactivity', async () => {
		const {vault, advance, now} = fixture();
		vault.setSession('user-1', now() + 1000);
		await vault.unlock(async () => key);
		advance(999);
		vault.touch();
		advance(1);
		vault.checkExpiry();
		assert.equal(vault.getKey(), null);
		assert.match(vault.getStatus().reason, /session expired/);
});

test('session checks do not extend the vault inactivity deadline', async () => {
		const {vault, advance, now} = fixture();
		await vault.unlock(async () => key);
		advance(VAULT_IDLE_MS - 1);
		vault.setSession('user-1', now() + 60 * 60 * 1000);
		advance(1);
		assert.equal(vault.getKey(), null);
});

test('logout and account changes drop the live key', async () => {
		const {vault, now} = fixture();
		await vault.unlock(async () => key);
		vault.setSession('user-2', now() + 100000);
		assert.equal(vault.getKey(), null);
		await vault.unlock(async () => key);
		vault.setSession(null, 0);
		assert.equal(vault.getKey(), null);
		assert.equal(vault.getStatus().accountId, null);
});

test('locking during an asynchronous unlock prevents the late result from restoring the key', async () => {
		const {vault} = fixture();
		const work = deferred();
		let isCurrent;
		const pending = vault.unlock(async (owner, current) => {
				assert.equal(owner, 'user-1');
				isCurrent = current;
				return work.promise;
		});
		assert.equal(isCurrent(), true);
		vault.lock();
		assert.equal(isCurrent(), false);
		work.resolve(key);
		assert.equal(await pending, false);
		assert.equal(vault.getKey(), null);
});

test('an old account unlock cannot change the new account or its key', async () => {
		const {vault, now} = fixture();
		const old = deferred();
		const pending = vault.unlock(() => old.promise);
		vault.setSession('user-2', now() + 100000);
		await vault.unlock(async () => key);
		old.resolve(key);
		assert.equal(await pending, false);
		assert.equal(vault.getStatus().accountId, 'user-2');
		assert.equal(vault.getKey(), key);
		vault.lock();
});

test('session expiry or suspension during key derivation cancels the result', async () => {
		const {vault, advance} = fixture();
		const work = deferred();
		const pending = vault.unlock(() => work.promise);
		advance(VAULT_IDLE_MS);
		work.resolve(key);
		assert.equal(await pending, false);
		assert.equal(vault.getKey(), null);
});

test('timer callback locks automatically and rejects exportable keys', async () => {
		const {vault, advance, callbacks} = fixture();
		await vault.unlock(async () => key);
		const callback = [...callbacks.values()][0];
		advance(VAULT_IDLE_MS);
		callback();
		assert.equal(vault.getKey(), null);
		const exportable = await crypto.subtle.generateKey({name:'AES-GCM',length:256}, true, ['encrypt','decrypt']);
		await assert.rejects(vault.unlock(async () => exportable), /Invalid vault key/);
		assert.equal(vault.getKey(), null);
});


test('a new unlock with an expired session fails before loading any key and explains the failure', async () => {
		const {vault, advance} = fixture();
		advance(60 * 60 * 1000);
		let loaded = false;
		await assert.rejects(vault.unlock(async () => { loaded = true; return key; }), /valid session/);
		assert.equal(loaded, false);
		assert.equal(vault.getKey(), null);
		assert.match(vault.getStatus().reason, /session expired/);
});
