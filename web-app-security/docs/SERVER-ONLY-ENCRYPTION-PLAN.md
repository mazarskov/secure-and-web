# Archived alternative: server-only encryption

Status: **not selected**. The final decision is to retain the implemented hybrid
design: browser encryption plus independent server storage encryption. No part of
this server-only migration was implemented, and none of its steps are pending.
See [DESIGN.md](DESIGN.md) and [CHECKPOINT-3-PROGRESS.md](CHECKPOINT-3-PROGRESS.md) for the
active architecture and work plan. The original comparison below is retained
only as a historical record of the alternative considered.

## Proposed architecture

The browser submits the master password and credential fields over HTTPS. The
server performs password derivation, vault-key wrapping/unwrapping, and entry
encryption/decryption. The browser displays plaintext entries returned by the
server while the vault is unlocked; it receives no encryption keys.

HTTPS protects transport when the server identity is correctly verified. The
application server necessarily sees plaintext in this design. HTTPS does not
protect that plaintext from the server itself.

Keep the current key hierarchy for the initial change:

| Material | Purpose | Proposed location/lifetime |
| --- | --- | --- |
| Master password | Derive authentication and wrapping material | Browser input and temporary server request/derivation memory; never stored |
| Authentication verifier | Verify the derived authentication secret with Argon2id | Database, as today |
| Password-derived wrapping key | Encrypt/decrypt the user's random vault key | Temporary server derivation memory |
| Random per-user vault key | AES-256-GCM encryption/decryption of entries | Server memory only while that session's vault is unlocked |
| Independent server storage key | Protect the existing outer storage envelopes | Current private key file, as today |

The master password remains **hashed/derived for authentication, not reversibly
encrypted and saved**. The vault key and entries are the things encrypted.
There is no need to retain the master password after a request completes.

Moving encryption to the server does not require replacing per-user keys with
one global key. Keeping password-wrapped per-user keys preserves the requirement
to supply the master password before an otherwise locked vault can be decrypted.
In this proposed design, the database plus the outer storage key alone still
does not directly reveal entries without obtaining or guessing the user's
password-derived wrapping key or obtaining an unlocked vault key.

## User flows

1. Registration sends email and master password. The server enforces password
   policy, generates the existing salt and per-user vault key, derives separate
   authentication/wrapping material, hashes the authentication secret, wraps the
   vault key, and stores records through the current outer encryption layer.
   Discard temporary secret material. Registration does not automatically unlock.
2. Login sends email and master password. The server reproduces the existing
   derivation and checks the existing verifier, then creates the current secure
   session. Keep login and vault unlock separate for the first implementation.
3. Unlock sends the master password through an authenticated, CSRF-protected
   request. The server opens the outer key envelope, derives the wrapping key,
   unwraps the vault key, and associates it with that session in memory.
4. Create/update sends ordinary credential fields. The server validates them,
   encrypts their serialized representation using the session's vault key and a
   fresh nonce, and applies the current outer storage encryption before SQLite.
5. Read checks the session, ownership, and vault unlock deadline, then opens the
   outer envelope and decrypts entries. Only an unlocked owner receives plaintext.
6. Lock removes the session's in-memory vault key and clears the browser's entry
   data/forms. Logout also revokes the session. Expiry and session rotation clear
   keys too. A restart locks every vault because keys are never persisted unlocked.

## Incremental implementation plan

Each increment should include focused tests and a short progress note. Preserve
the working application until the coordinated API/frontend switch is ready.

1. **Port the existing crypto format to the backend.** Add a server crypto module
   using native Argon2id and Node crypto. Preserve exact UTF-8 input handling,
   stored KDF parameters, HKDF salts/labels (`auth/v1`, `vault-wrap/v1`), AES-GCM
   tag/nonce formats, and entry AAD binding user ID, entry ID, and version.
   Prove interoperability using fixtures produced by the current browser code.
2. **Move registration and authentication derivation.** Change their input to
   email plus master password. Retain the existing verifier algorithm initially,
   so existing accounts need no password reset or verifier migration. Remove the
   browser-facing parameters endpoint once unused. Enforce password rules on the
   server and account for JSON escaping when setting request-size limits.
   Bound expensive derivations with rate limits and a shared concurrency budget;
   preserve generic authentication failures and unknown-user protections.
3. **Add server-managed vault unlock/lock.** Add an in-memory key registry indexed
   by session hash, with expiry timers, deadline checks on every operation, and
   cleanup on logout, rotation, revocation, and shutdown. Add unlock, lock, and
   status endpoints. Never put an unlocked key into the sessions table, cookies,
   browser storage, logs, or responses. Buffer clearing is best effort; JavaScript
   and native-library copies cannot promise complete memory erasure.
4. **Move credential encryption/decryption.** Accept plaintext fields and return
   plaintext fields only after session/owner/unlocked checks. Validate field
   types, lengths, serialized size, and allowed URLs server-side. Preserve
   authenticated encryption, owner binding, edit-conflict checks, and fresh
   nonces. The server can generate IDs for new entries; existing IDs stay valid.
   Keep the current independent outer storage encryption in this increment.
5. **Simplify the browser.** Replace local derivation/encryption calls with the
   new API. Remove browser CryptoKey handling, the Argon2 WASM bundle/dependency,
   and the key-derivation demo or turn it into a plain explanation. Stop exposing
   the wrapped-key endpoint. Keep safe DOM rendering, masked passwords, form
   clearing, request cancellation, and generation checks that stop late plaintext
   responses from repopulating a locked UI.
6. **Complete controls for the new trust boundary.** Protect unlock/lock/activity
   mutations with the existing session-bound CSRF scheme. Retain the now-implemented
   pre-login CSRF coverage for registration/login. Retain the implemented CSP,
   removing its WebAssembly permission once browser Argon2 is removed. Send `no-store`
   for sensitive responses and prevent request/response bodies, passwords, entry
   fields, keys, and tokens from entering logs or error reports.
7. **Verify migration and update documentation.** Test existing accounts and
   entries, restart behavior, cross-user access, locked API calls, expiration,
   rate limits, tampering, edit conflicts, and lock/request races. Update the
   README, architecture, configuration descriptions, checkpoint plans, and
   security evidence to describe server-side decryption honestly. Remove obsolete
   browser-crypto dependencies and refresh package-lock.json together.

## Locking and browser lifecycle decisions

Use the current five-minute vault inactivity setting, enforced by the server,
in addition to the account session's idle and absolute expiry. Sensitive vault
routes should return a consistent locked response (for example HTTP 423) when
the vault key is absent or expired, even if the account session remains valid.
Check for lock/revocation again after asynchronous work before returning secrets.

For the first version, unlock state should be shared by tabs using the same
session cookie. Locking in one tab locks that session's vault for all tabs;
broadcast events clear their screens promptly. Independent per-tab unlock would
require a separate per-tab vault capability and more state management.

Unlike the current browser-memory key, a server-memory key does not disappear
when a tab closes or reloads. Proposed policy: closing a tab clears its UI and
attempts a lock request; reloading queries authoritative server status and can
remain unlocked until the deadline. Close/unload delivery is unreliable, so
server expiry is mandatory. If retaining the current always-locked-on-reload
experience is preferred, the initial page request can explicitly lock the shared
session, which also locks other tabs.

To preserve inactivity based on actual browser interaction rather than only API
calls, send throttled CSRF-protected activity notifications while unlocked.
Do not use unconditional polling to keep keys alive. The server controls the
deadline; it cannot establish human presence from a client activity message.

For the current single-process app, an in-memory registry is sufficient. Multiple
workers would need deliberate session routing or coordinated ephemeral key
management and revocation; persisting plaintext keys is not a scaling shortcut.

## Existing data and deployment

The smallest migration changes where existing cryptography executes rather than
the database representation. Native server code should open current browser-made
wrapped keys and ciphertext once the correct master password is supplied. Existing
salts, verifiers, IDs, ciphertext, outer envelopes, and schema can remain intact.
This compatibility must be demonstrated with fixtures before switching routes.

Back up the database and the original private server storage key. Deploy the new
frontend and API together, rejecting obsolete payload shapes. No bulk plaintext
export or password reset should be necessary under this plan.

Removing the outer layer later would be a separate migration: open its envelopes
with the original server key, preserve the inner encrypted records, update schema
constraints/versioning, and retain the original key for old backups. Do not delete
that key just because browser crypto is removed.

## Benefits and drawbacks

Benefits:

- Directly matches the project's requirement for server-side credential
  encryption/decryption without relying on interpretation of an outer layer.
- Less frontend crypto/dependency/state-management code and a simpler CSP.
- The server can validate actual entry contents instead of opaque ciphertext.
- Existing database format, per-user keys, sessions, ownership, and revisions can
  be reused; the browser does less expensive password-derivation work.

Drawbacks:

- The server now receives the master password and plaintext credentials. Runtime
  compromise, memory disclosure, debugging, logging, and TLS-terminating
  infrastructure become additional places secrets can be exposed.
- A stolen session while its vault is unlocked can request plaintext directly.
  In the current hybrid implementation that cookie alone does not provide the
  browser-held key; the API returns encrypted entries. This is a meaningful loss
  even though a fully compromised browser can steal secrets in either design.
- Backend derivation work increases resource-exhaustion risk. The current server
  already verifies an Argon2 hash; this adds work previously done in the browser.
- Server key lifetimes, concurrent requests, tab behavior, and restart/worker
  handling need explicit implementation. Frontend simplification moves some
  complexity to backend session/key management.
- This is a material refactor with updated API/security evidence, and retaining
  the outer layer retains its private-key backup and rotation responsibilities.

Compromised browser code can still capture typed/displayed passwords in either
design. With a trusted unchanged client and passive server observation, the
current hybrid design keeps plaintext and the unwrapped vault key off the server.
A malicious server that can replace the delivered frontend may attack that
boundary too; browser encryption does not solve every server compromise.

Historical assessment: server-only is reasonable if course alignment and a simpler
frontend are the priorities. Preserve per-user password-wrapped vault keys and
the current storage format initially. Treat removing key layers as a separate
decision. A global-server-key-only design would be simpler still, but would lose
the password-derived barrier protecting locked vault keys.

## Reference guidance

- [OWASP: Cryptographic Storage](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html):
  choose the encryption boundary from the threat model; use authenticated
  encryption and deliberate key management/separation.
- [OWASP: Transport Layer Security](https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html):
  HTTPS protects communication in transit; it does not remove endpoint exposure.
- [OWASP: Session Management](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html):
  enforce idle/absolute timeouts on the server and invalidate sessions on logout.
