# Secure Password Manager — Design document

This document describes the target design. HTTPS, SQLite storage, registration/login, sessions, vault unlocking/locking, encrypted entry CRUD, independent server storage encryption, and enforced CSP are implemented. See README.MD for current progress and run instructions.

Request formats and errors: [API.md](API.md). Configuration and data recovery:
[OPERATIONS.md](OPERATIONS.md).

## 1. Scope and assets

A web application for a user to register, log in, create/view/edit/delete their own encrypted credential records, and generate passwords. The user enters **one master password** for account authentication and vault unlocking.

Protected assets: plaintext vault records, master password, vault encryption key, account authentication secret, and authenticated session. Threat actors: unauthenticated internet user, malicious authenticated user, database thief, attacker controlling an external web page, and attacker who compromises the application's delivered JavaScript.

## 2. System architecture diagram

```mermaid
flowchart TD
  subgraph B[User's browser UNTRUSTED]
    UI[Browser UI: master password entered here]
    CR[Argon2id + HKDF; AES-256-GCM encryption/decryption]
    UI <--> CR
  end
  subgraph S[Application server TRUSTED]
    API[Authenticate, authorize, manage sessions]
    STORE[Independent AES-256-GCM server storage layer]
    API <--> STORE
  end
  subgraph D[Database TRUSTED]
    DB[(Password-derived auth verifier,\nencrypted DEK, ciphertext, metadata, sessions)]
  end
  B <-->|HTTPS: authentication secret, session cookie,\nciphertext| S
  STORE <-->|parameterized SQL; outer ciphertext| DB
```

**Encryption boundary:** Credentials are encrypted/decrypted in the browser, *before* upload and *after* download. The server encrypts browser ciphertext again for SQLite storage, then removes only that outer layer on reads. It never unwraps the user DEK or decrypts plaintext credentials. TLS encrypts browser–server traffic.

**Limitations:** A compromised application server can deliver malicious JavaScript and capture secrets when a user unlocks their vault. A compromised device, browser extension, or XSS can also read unlocked contents. The database still reveals account IDs, item counts, sizes, and timestamps.

## 3. Tech stack

| Chosen tech | Justification |
| --- | --- |
| Vanilla HTML, CSS, JS | Vanilla approach allows the frontend to be lightweight and avoide unnecessary dependencies. |
| Node.js with Express | Handles HTTP, seesions, api routing, serves static files |
| SQLite | Lightweight databse that doesn't require it's own serevr, convinient for the scale |
| Web Crypto API and argon2-browser | Client-side, in-browser crytpography. Web crypto API is native to most modern browsers, argon2-browser is the implementation of Argon2id for browsers. |
| argon2 Node.js package | Allows the backend to hash and verify the password-derived authentication secret using Argon2id. |

## 4. Cryptographic design

**Final architecture decision:** keep hybrid encryption. The browser protects
credentials with the per-user DEK and wraps that DEK with the password-derived
KEK. The server independently encrypts both the client ciphertext and the
already-wrapped DEK with its private storage key. On reads it removes only this
outer layer. No server-only conversion or key-location change is pending.

1. **Registration:** The browser generates a unique random salt (at least 16 bytes), uses Argon2id(master password, salt, recorded parameters) to produce a 32-byte root key, and derives two distinct 32-byte values using HKDF-SHA-256 with separate context labels: `auth/v1` and `vault-wrap/v1`. The first is a password-equivalent **authentication secret**; the second is the key-encryption key (KEK). Neither the master password, root key, nor KEK is sent to the server.
2. **Vault key:** The browser generates a random 32-byte data-encryption key (DEK) and encrypts/wraps it with the KEK using AES-256-GCM and a fresh 12-byte nonce. The backend stores only the encrypted DEK, nonce, KDF salt and parameters, and crypto format version.
3. **Authentication:** The browser sends the authentication secret through HTTPS. The server stores an independently salted **Argon2id hash** of that secret for subsequent verification.
4. **Vault records:** The browser encrypts each entire entry (title, URL, username, password, notes) using the DEK and AES-256-GCM with a fresh unique 12-byte nonce. Bind user ID, entry ID and crypto version using authenticated additional data (AAD); keep the same AAD on decryption. The API never receives plaintext entries.
5. **Unlock:** After account login, the browser fetches the session owner's KDF parameters and encrypted DEK, derives the KEK from the supplied master password, and unwraps the DEK locally. Hold the DEK and plaintext records only in non-persistent browser memory while unlocked; clear application references at lock/logout. Unlock does not submit the master password or unwrapped DEK to the server.

**Database storage:** `users(id, email, auth_verifier, created_at)`; `vault_keys(user_id, kdf_salt, kdf_parameters, wrapped_dek, wrapping_nonce, crypto_version)`; `vault_items(id, user_id, ciphertext, nonce, crypto_version, created_at, updated_at)`; `sessions(session_id_hash, user_id, created_at, last_activity_at, absolute_expiry)`.

**Implemented derivation format v1:** Argon2id v19 uses 65,536 KiB memory, 3 iterations,
parallelism 1, a 16-byte random salt, and a 32-byte root. HKDF-SHA-256 uses the same
salt with the labels above. The authentication output is a 32-byte array; the
wrapping key is a non-exportable AES-GCM `CryptoKey` with `wrapKey`/`unwrapKey`
usages. Only this parameter set is accepted for v1. Browser inputs use exact
UTF-8 without trimming or normalization, with a 1024-byte maximum. The
registration form generates a random DEK, wraps it with AES-GCM and a fresh
12-byte nonce, and submits the encrypted key plus public metadata and the
password-equivalent authentication secret. The server independently hashes that
secret with Argon2id (64 MiB, 3 iterations, parallelism 1, random salt) and saves
both account records in one transaction. Binary API fields use Base64. No login
session is created by registration.

## 5. Authentication and session plan

The HTTPS app requires matching session ID hashes in the vault database and a
separate live grant database. Revoked grants stay revoked when a vault-only
snapshot is restored. The supported restore command also discards every session
row before publishing the restored vault. [Recovery procedure](OPERATIONS.md#database-and-server-key-recovery)

- **Login:** Request the account's public KDF metadata; derive keys locally; submit the authentication secret over HTTPS; backend verifies its stored salted hash and issues a **new**, unpredictable, opaque server-side session ID. Generic errors, rate limiting, and consistent handling of nonexistent accounts reduce enumeration and brute-force attacks.
- **Cookies (HTTPS deployment):** `__Host-session` with `Secure`, `HttpOnly`, `SameSite=Strict`, `Path=/`, no `Domain`, no persistent client-side token storage.
- **Expiry and fixation:** Enforce an illustrative 15-minute idle and 8-hour absolute session timeout **on the server**, rotate the session ID after login or privilege change and invalidate the previous ID; revoke on logout. Keep the vault locked after 5 minutes of inactivity, independently of the account session.
- **CSRF:** SameSite is defense in depth; additionally verify Origin and use CSRF tokens for state-changing requests. Apply authorization checks on every protected route.
- **Optional MFA (later):** TOTP verification after password-equivalent authentication and before session issuance, with separate protected recovery-code handling. MFA protects login but does not prevent offline guesses against stolen vault ciphertext.

**Implemented session behavior:** Login rotates a random 32-byte session ID and stores
only its SHA-256 hash. `__Host-session` is a Secure, HttpOnly, SameSite=Strict,
host-only session cookie. SQLite tracks 15-minute idle and 8-hour absolute expiry;
protected requests enforce both. `/api/auth/me` returns account data and a CSRF
token derived with HMAC-SHA-256 (key: raw session ID, context: `csrf/v1`). Logout
requires same-origin JSON plus that token and revokes the row and cookie.
Login and registration require same-origin JSON and a pre-login CSRF token before
body parsing or expensive authentication work. `GET /api/auth/csrf` creates or
reuses a short-lived `__Host-preauth` cookie (Secure, HttpOnly, SameSite=Strict,
Path=/, no Domain). The server stores its ID hash/deadline in a bounded in-memory
registry and verifies an HMAC token using the separate `preauth-csrf/v1` context.
Login rechecks the temporary session after asynchronous password verification.
Account session issuance and consumption of the temporary session run together
without a pause. The browser fetches a token before each submission. Registration
and failed login retain the temporary session for retry. Public
KDF metadata uses decoys for unknown accounts; unknown and incorrect logins use
same-cost Argon2 verification and generic errors. These measures reduce obvious
enumeration differences but do not guarantee email privacy. The browser discards the wrapping key after login. A separate unlock form
retrieves the session owner's wrapped key, re-derives the wrapping key, and unwraps
a non-exportable AES-GCM key locally. Vault state drops its key reference on
manual lock, five-minute inactivity, session expiry, logout, account change, or
page exit. Generation checks discard late unlock results. Session responses carry
`X-Session-Expires-At` so the client can cap key retention without keep-alive polling;
the server still enforces authorization independently. Cross-tab session changes
trigger locking via BroadcastChannel. Vault-entry operations are implemented. Each complete entry is encrypted with
AES-GCM, a fresh 12-byte random nonce, and UTF-8 JSON AAD
`["vault-item", 1, userId, entryId]`. Client-generated entry IDs are UUID v4.
Only encrypted records reach the API; ownership is scoped by the verified session.
State-changing routes require Origin, JSON, and CSRF checks. Updates/deletes use
ciphertext-derived ETags and transactional If-Match comparisons to reject stale
edits, without changing the SQLite schema. The decrypted list and edit drafts are
cleared on lock, and pending async results cannot repopulate them after a key or
account change.

Each tab otherwise holds its own vault key and manual lock state. Reload/page
exit drops the key; restored account sessions start locked. Trusted pointer,
keyboard, input, and scroll activity refreshes only the local vault deadline,
without session keep-alive requests. Timestamp checks on key access, activity,
focus, and visibility prevent delayed background timers from reviving expired
keys. Pending work is checked against the current key/account before rendering.
An encrypted write already accepted by the server may complete after a local
abort; unlocking/reloading reads the persisted result. JavaScript reference
cleanup cannot guarantee physical erasure of strings or library/key copies.

The pinned Argon2/WASM bundle is served from
`/vendor/argon2-bundled.min.js`; no CDN or frontend build is required. Only that
bundle is exposed from `node_modules`. Crypto reference tests compare native
Argon2id/HKDF/AES-GCM output with the browser implementation.

## 6. Threat model

Threats taken from **OWASP Top 10:2025** in descending order.

| ID / OWASP category | Intended mitigation |
| --- | --- |
| T01 / A01 Broken Access Control | Server-side authentication and ownership-scoped queries on **every** route; deny by default. |
| T02 / A02 Security Misconfiguration | Production configuration baseline, same-origin frontend/API, private DB, HTTPS and secure headers. |
| T03 / A03 Software Supply Chain Failures | NO auto-update, minimal third-party scripts, CI/CD pipeline for checks |
| T04 / A04 Cryptographic Failures | Client-side Argon2id/HKDF key separation, random DEK, AES-GCM unique nonce per key. |
| T05 / A05 Injection | Parameterized SQL, input validation, contextual output encoding/safe rendering, restrictive CSP. |
| T06 / A06 Insecure Design | Account authentication and vault decryption remain separate: the server authenticates the user, while the vault is unlocked locally in the browser. |
| T07 / A07 Authentication Failures | Login throttling, generic errors, server-enforced timeouts, session-ID rotation, cookie flags. |
| T08 / A08 Software or Data Integrity Failures | AES-GCM authentication + AAD; revision checks; protect application build/deployment. |
| T09 / A09 Security Logging and Alerting Failures | Structured security events with allowlisted metadata and no secret payloads; automated alerts remain future work. |
| T10 / A10 Mishandling of Exceptional Conditions | Fail closed, uniform API errors, no stack traces to users. |

## Browser content policy and XSS controls

`server.CONTENT_SECURITY_POLICY` in `config.js` is served as an enforced response
header before routes/static files, alongside `X-Content-Type-Options: nosniff`.
The default-deny policy allows same-origin scripts/connections/styles/images and
WebAssembly compilation for Argon2 (`'wasm-unsafe-eval'`). It does not enable
JavaScript eval, inline scripts, or inline handlers. Base changes, plugins,
workers, and framing of the app are blocked; form actions are same-origin.
Missing routes return generic JSON while retaining the configured policy.

Untrusted credential text is assigned through `textContent`, input `.value`, and
fixed attribute names; it never becomes HTML. HTTP/HTTPS URLs remain plain text.
CSP is additional protection, not an HTML sanitizer. The browser suite verifies
safe rendering both with and without CSP enforcement in the isolated test
context, plus actual policy violations and working browser cryptography. It uses
temporary HTTPS fixtures; test probe scripts/routes are not served by the app.

See [SECURITY-TESTS.md](SECURITY-TESTS.md) for reproducible cases and limitations.

## References

- [OWASP Logging Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html)
- SQL query audit and attack evidence: [SECURITY-TESTS.md](SECURITY-TESTS.md).
- [OWASP SQL Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)
- [OWASP XSS Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html)
- [CSP script-src and WebAssembly compilation](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy/script-src)
- [OWASP Top 10:2025](https://top10.owasp.org/2025/)
- [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
- [OWASP Cryptographic Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html)
- [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)
- [OWASP Cross-Site Request Forgery Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)
- [Web Crypto API docs](https://developer.mozilla.org/en-US/docs/Web/API/Web_Crypto_API)
- [Mermaid Cheat Sheet](https://jojozhuang.github.io/tutorial/mermaid-cheat-sheet/)


## Configuration

`config.js` is the shared source for configurable timeouts, input/payload limits,
server paths, request throttling, and server Argon2 cost. `public/settings.mjs`
bridges Node imports and the browser ESM projection at `/config.js`; that response
excludes the `server` group. Password hints and form attributes derive from the
same public settings. Format-v1 KDF metadata is grouped separately under
`protocol`; changing it for existing accounts requires migration. Fixed crypto
sizes, cookie security flags, and schema constraints are not ordinary tuning knobs.


## Server storage encryption

Hybrid encryption retains the existing client DEK/KEK design. A third independent
32-byte server storage key protects the already-wrapped DEK and encrypted entry
blobs with AES-GCM. The outer envelope is `SW01 | nonce(12) | ciphertext | tag(16)`;
AAD binds record kind, owner, record ID, client nonce, and client format version.
API responses contain the inner browser ciphertext after server-layer decryption.
A client-wrapped DEK remains 48 bytes on the API and becomes 80 bytes at rest.

The demo reads its pre-provisioned key from the repository's ignored
`.runtime/web-app-security/secrets/` directory. An absolute `STORAGE_KEY_FILE`
path selects another location, including a read-only secret mount. The file
must reside outside the application and database directories, including
resolved paths. Startup
refuses missing/wrong keys for encrypted databases. Database and key backups
must be restored together; replacing a key file is not a rotation procedure.
New databases are initialized directly at storage version 1. Existing version-0
schemas are rejected; legacy migration and automatic migration backups are no
longer supported. Current databases preserve records across restart. Server-key
rotation is a future maintenance workflow, not currently automated.

## Security logging and errors

`src/security-log.js` assigns server-generated request IDs and writes allowlisted
JSON request security events. The HTTPS server writes the same line to stdout
and a rotating file under `.runtime/web-app-security/logs/audit/`. Route labels and fixed reasons describe
auth/vault outcomes without raw URLs, bodies, headers, secrets, or exceptions.
The direct socket supplies the source address; account IDs come from server
resolution. Successful static/health requests are omitted. Tests inject writers
to inspect records without changing the default production output.

The shared error handler returns fixed 4xx parser/path errors and generic 500s,
retaining CSP and request IDs. It closes already-started responses instead of
delegating raw errors to Express. Startup failures are also fixed messages.
See [OPERATIONS.md](OPERATIONS.md#security-logs) for output/collection behavior and
[SECURITY-TESTS.md](SECURITY-TESTS.md#structured-logging-and-error-handling) for evidence.
