# Checkpoint 2 progress

Verified: 8 November 2026.

The password manager implements registration, login/logout, vault unlocking and
locking, and encrypted credential creation, viewing, editing, and deletion.
Credentials are encrypted/decrypted in the browser; the server stores ciphertext
and verifies an independently salted Argon2id hash of the authentication secret.

| Checkpoint requirement | Current result |
| --- | --- |
| Working core web interface | Registration, login, unlock/lock, encrypted entry CRUD, errors, and stale-edit handling work. |
| Encryption/decryption | Browser-side AES-256-GCM with account/item/version binding; the server stores wrapped vault keys and encrypted entries. See scope clarification below. |
| Authentication and sessions | Argon2id verifiers; hashed opaque session IDs; Secure/HttpOnly/SameSite cookies; rotation, idle/absolute expiry, CSRF, and logout revocation. |
| Development TLS | HTTPS with TLS 1.2 minimum and a bundled development-only self-signed certificate. Browser warning expected. |
| Run instructions and progress | README prerequisites/setup verified in a clean source copy; this note records progress. Commit status is described below. |

## Verification

A clean copy of the current working tree, including pending source files, was
created without `node_modules`, application data, or Git metadata. Installation
used an empty npm cache. `npm ci` succeeded, all **63 tests** passed, and npm's
audit reported zero known vulnerabilities at verification time.

Both `npm start` and `npm run dev` started the app. Chrome exercised two-account
registration/login, local unlocking, encrypted CRUD, masking, locking, CSRF, and
account isolation. Accounts, encrypted entries, and a session remained usable
after restarting the server. Logout revoked the saved session cookie. Entry
requests/database rows contained encrypted fields; runtime data and the private
source/certificate paths were inaccessible over HTTP. TLS 1.2/1.3 worked; TLS 1.1
and plain HTTP were rejected.

Environment: Windows Node.js 24.21.0, npm 11.19.0, Chrome 156.0.8078.81, invoked
through WSL. Other operating systems were not exercised. Browser automation
accepted the self-signed certificate explicitly; normal certificate verification
correctly rejects it unless the bundled certificate is explicitly trusted.
Test accounts and cookies stayed in the temporary copy, which was removed.


Configuration follow-up: tunable settings now live in `config.js`. The updated
regression suite passes **65 tests** with default settings. A separate isolated
copy with only that file changed passed Chrome checks for adjusted password/entry
limits, timeout, session lifetime, rate limit, hash cost, port, and database path.
Browser configuration omits server-only settings. Default application policies
and stored crypto format are unchanged.
