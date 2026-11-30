# Web-Based Secure Password Manager

Tallinn University of Technology · School of Information Technologies  
ICS0027 Web Application Security · Autumn 2026/2027  
Maksim Azarskov · 251668IVCM  
Lecturer Ali Ghasempour  
Tallinn · 29 November 2026

## Contents

- [1 Introduction](#1-introduction)
- [2 Implementation](#2-implementation)
- [3 Security analysis](#3-security-analysis)
- [4 Conclusion](#4-conclusion)
- [References](#references)

## 1 Introduction

The project implements a web password manager for storing credentials. Sign-in and registration have separate views. After signing in, the user enters the master password again in the vault to unlock it and can then create, read, edit, or delete entries. Each entry contains a title, website URL, username, password, and notes. The interface masks passwords until the user chooses to reveal them and clears the vault when it locks.

The objective was to protect credentials in transit and at rest while enforcing ownership across accounts. The project applies the requirements for authentication and session security, SQL injection prevention, cross-site scripting (XSS) and cross-site request forgery (CSRF) defences, validation, and security logging. It targets a local HTTPS demonstration under the Project 2 requirements [1].

## 2 Implementation

The application uses browser JavaScript and Web Crypto, a Node.js HTTPS server with Express, and SQLite through `better-sqlite3`. The browser uses a locally served Argon2 WebAssembly bundle. The server uses native Argon2 for verification and Node.js AES-GCM for storage encryption. [Setup and usage](../README.MD) and [API documentation](API.md) cover the operational details.

### 2.1 Encryption and storage

The browser uses a random 16-byte salt and Argon2id to derive a 32-byte root from the master password. The configured cost is 64 MiB, three iterations, and parallelism one [2]. HKDF-SHA-256 derives two independent outputs from that root using the labels `auth/v1` and `vault-wrap/v1` [3]. The authentication output goes to the server over HTTPS. It is password-equivalent for account login, so the server stores an independently salted Argon2id verifier.

The browser uses the wrapping key to protect a random 256-bit per-user data-encryption key. An unlocked browser holds that vault key as a non-exportable `CryptoKey`. When creating or updating an entry, the browser serializes all its fields together and encrypts the result in a single Web Crypto AES-256-GCM operation with a fresh random 12-byte nonce. The format version, account ID, and entry UUID are authenticated as additional data [4].

Before writing to SQLite, the server applies a second AES-256-GCM layer to each browser-encrypted entry and each already-wrapped vault key. Its separate 256-bit storage key and random nonce protect the outer envelope, whose additional authenticated data binds the record type, account, record ID, browser nonce, and format version. On reads, the server authenticates and removes its storage layer. The browser unwraps the vault key at local unlock and uses it to decrypt the credentials. This implements server-side encryption at rest as described in §4.2 [1]. The normal protocol keeps the master password, unwrapped vault key, and plaintext credentials in the browser. [Storage encryption code](../src/storage-crypto.js)

**Table 1. Data retained in the vault database.**

| Table | Data retained |
| --- | --- |
| `users` | Account ID, email, authentication verifier, and creation time. |
| `vault_keys` | Outer-encrypted wrapped vault key, derivation parameters and salt, browser nonce, and format version. |
| `vault_items` | Outer-encrypted credential entries with owner ID, UUID, browser nonce, format version, and timestamps. |
| `sessions` | SHA-256 session identifiers, account IDs, activity timestamps, and absolute expiry. |
| `login_throttle` | Keyed account identifiers and deadlines for recent failures and active cooldowns. |

The demo reads its pre-provisioned storage key from the repository's ignored `.runtime/web-app-security/secrets/` directory, outside the app and its database directory. The same runtime root groups the database, logs, and revocation state into separate subdirectories. An existing encrypted database requires its original key. Startup authenticates stored envelopes. Recovery requires a consistent database backup and the separately backed-up key. [Recovery instructions](OPERATIONS.md#database-and-server-key-recovery)

### 2.2 Authentication, sessions, and CSRF

The per-IP login limit counts requests. A separate SQLite counter tracks failed credential checks for each normalized email across client addresses. Ten failures in a rolling 15-minute window start a 60-second cooldown. The cooldown survives restarts, and attempts during it leave the deadline fixed.

Registration requires at least 12 Unicode code points and at most 1,024 UTF-8 bytes in the browser. The server receives the derived authentication secret, which prevents it from independently verifying the original password length. Login returns the same generic failure for an unknown email or incorrect secret. Unknown accounts receive same-shaped derivation parameters and undergo verification against a dummy Argon2id hash. Rate limits and concurrency caps bound registration and login work.

Successful login rotates the presented session and sets a random session ID in the `__Host-session` cookie. The cookie uses `Secure`, `HttpOnly`, `SameSite=Strict`, and `Path=/`, with no `Domain` attribute. The server enforces 15 minutes of inactivity and an eight-hour absolute lifetime. Each session requires a matching grant in a separate runtime database. Logout removes that grant, so restoring an older vault backup cannot reactivate the session. TLS 1.2 or newer protects transport, with the bundled self-signed certificate limited to local demonstration.

Registration and login require a CSRF token tied to a temporary pre-authentication cookie. Login rechecks the token after asynchronous password verification, then issues the account session and consumes the temporary session in the same synchronous step. Authenticated writes and logout require a token bound to the authenticated session. State-changing requests also require a matching origin and JSON content type [5].

The unlock form retrieves the wrapped vault key through a session-protected `GET` request. The browser checks the master password locally by deriving the wrapping key and attempting to unwrap the vault key. Unlocking changes vault state only in the browser, so the key read falls outside the CSRF token checks for state-changing requests. The vault locks after five minutes of browser inactivity, independently of the account session. Manual locking, logout, or expiry clears displayed credentials and drops the live key reference. Generation checks discard asynchronous results that arrive after a lock or account change.

### 2.3 Validation, access control, and logging

The server validates request shapes, UUIDs, format versions, canonical Base64, nonce lengths, and encrypted payload sizes. The browser validates plaintext fields and permits only HTTP or HTTPS entry URLs. Rendering uses `textContent` and input values [6]. The enforced Content Security Policy (CSP) starts at `default-src 'none'`, permits required local resources, and blocks inline scripts, inline handlers, JavaScript evaluation, framing, and external connections. The `wasm-unsafe-eval` permission allows the Argon2 bundle to compile WebAssembly [7].

Prepared statements bind input values as parameters [8]. Vault queries derive ownership from the authenticated session. Entry updates and deletions constrain both the UUID and the owner in SQL, and the server returns the same `404` for a missing entry and a foreign entry on those routes. Transactional revision checks reject stale edits and deletes.

Errors use controlled messages. The structured log records the operation, timestamp, outcome, status, method, source address, account ID when available, fixed reason, and server-generated request ID. It excludes passwords, authentication or CSRF tokens, cookies, keys, ciphertext, request bodies, and raw exceptions [9]. The response includes the request ID for correlation.

On a handled shutdown signal, the server stops accepting connections, allows up to five seconds for active HTTPS requests, and closes SQLite. If the deadline expires, it closes the remaining sockets and logs a timeout.

The HTTPS server emits the redacted audit record to stdout and a rotating JSON Lines file. A file holds up to 1 MiB. Cleanup keeps up to ten files from the last seven UTC dates. During a file-write outage, events continue to stdout and the server retries file logging on the next event. [Audit log operations](OPERATIONS.md#security-logs)

## 3 Security analysis

The assessment tested both the intended workflow and rejection paths. In particular, the cross-account cases used valid sessions and CSRF tokens for two accounts so that ownership checks decided the outcome. Browser tests exercised encrypted credentials through actual rendering under HTTPS.

### 3.1 Verification results

On 30 November 2026, `npm run test:security` passed **140 Node tests**, **six HTTPS browser tests**, and the anonymous smoke probe on Windows x64 with Node.js 24.21.0 and Chromium 158.0.8127.37. Installed direct dependency versions matched the lockfile. Fixtures used temporary databases and storage keys. Most Node integration tests and the anonymous probe used loopback HTTP. The audit restart, shutdown, and browser tests used HTTPS with the local development certificate.

The smoke probe checked a successful health response and confirmed that an anonymous vault read returned `401` with `Cache-Control: no-store`, the configured CSP, and a request ID that matched the security log. A separate clean installation from the lockfile served the UI, health endpoint, browser configuration, and Argon2 asset over HTTPS. Requests for server source and the development TLS private-key file returned `404`.

**Table 2. Selected security tests and observed outcomes.**

| Area | Attempt | Observed result and relevant control |
| --- | --- | --- |
| SQL injection | Submit SQL-shaped login and registration inputs, IDs, and selectors. | Shape checks rejected malformed requests and prepared statements treated accepted inputs as data. Database snapshots confirmed no unintended writes or schema changes. |
| XSS and CSP | Save script-like markup in entries, try unsafe URL schemes, and exercise inline and external scripts. | Entries rendered as literal text, including when the test browser bypassed CSP. URL validation blocked unsupported schemes, and enforced CSP blocked the script probes. |
| CSRF | Try cross-origin requests, invalid token and cookie combinations, and two overlapping logins sharing one temporary token. | Origin and token checks denied the invalid requests. Overlapping logins produced one successful response, one `403`, and exactly one stored session. Ordinary registration, login, logout, and vault writes succeeded with matching tokens. |
| Access control | Use one account's valid session and token with another account's known entry UUID and revision. | Foreign reads via the owner-scoped list exposed no entries. Foreign updates and deletes returned `404`, the records were unchanged, and the owner could still edit and delete them. |
| Storage and sessions | Modify encrypted envelopes, reopen data with the wrong key, and use forged, expired, or revoked sessions. | Integrity checks rejected the modified data or wrong key. The session checks denied access. Valid storage and sessions survived a normal restart where expected. |
| Error handling and logging | Send malformed requests and trigger test database and log-writer errors with synthetic secret markers. | Responses remained controlled, failed transactions left no unintended changes, and sensitive markers stayed out of log records. |
| Server shutdown | Stop the server with an active HTTPS request, then repeat with a stalled request. | The active request finished before SQLite closed. The stalled connection closed at the deadline, and the server logged the timeout. |

The deployment recovery tests initially found four failures. A missing database volume could start an empty deployment, a restored session row could reverse a logout, a lost save confirmation could create a duplicate entry, and a clock jump could delete audit archives. Each now has a passing regression test. The online backup and registration transaction also passed during concurrent edits and database page exhaustion. [Deployment recovery tests](SECURITY-TESTS.md#deployment-recovery-tests)

[Detailed test cases](SECURITY-TESTS.md) record the attempted inputs, mitigations, and comparisons with successful requests. The [verification instructions](EVIDENCE.md) explain how to rerun the suite. The [retained evidence](evidence/latest.json) identifies the tested source by its SHA-256 digest, `a1cdfe3990c74c98dc94c5da8930305634fc504e5583727a7d04562622c739ce`.

### 3.2 Residual risks

- **Storage theft.** Database-only theft exposes account metadata and authentication verifiers. With the server storage key, a thief can remove the outer layer, while the browser ciphertext still requires the user vault key. The authentication verifier and, when available, the wrapped vault key allow offline checks of master-password guesses. Record counts, sizes, and timestamps remain visible.
- **Session theft and client compromise.** A stolen session can retrieve encrypted records and authorize destructive changes. A compromised browser or extension can capture typed or displayed secrets. A compromised server can replace the JavaScript it serves and capture secrets on subsequent use. An application lock drops references and clears the interface, while managed browser memory may retain copies.
- **Account enumeration.** Login uses generic errors and comparable verification work for known and unknown accounts. Duplicate registration responses can still reveal whether an email is registered.
- **Operational limits.** The development certificate and its published key support a loopback demo using test credentials. Production would require a trusted TLS identity with a private key, restricted access to the separate storage key, tested backups, and durable log collection. In-memory rate limits reset on restart. The test results describe the recorded environment and cases.

## 4 Conclusion

The project delivers encrypted credential management with per-account access control, protected sessions, CSRF tokens, safe rendering, and structured logging. The two encryption layers required separate key lifecycles and fail-closed startup checks. Browser locking required expiry and generation checks so a late result could not restore a vault after locking. The final review found that a pre-authentication token could become invalid while login waited for password verification. Rechecking before session issuance closed that gap.

The tests showed why each defence needs an explicit security boundary and a working comparison case. A cross-account request with a valid session tests ownership directly. Rendering the same stored content with CSP bypassed isolates the effect of safe DOM methods. Checking stored rows after rejection verifies that a failed request also left the data intact. These checks made it possible to describe both the application's protections and the remaining risks precisely.

## References

1. A. Ghasempour, *ICS0027 Web Application Security Project Instructions*, §§1.3 and 4.1–4.3, Tallinn University of Technology, 2026. [Course brief](../Project.pdf)
2. A. Biryukov, D. Dinu, D. Khovratovich, and S. Josefsson, *Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications*, RFC 9106, 2021. [RFC 9106](https://www.rfc-editor.org/rfc/rfc9106.html)
3. H. Krawczyk and P. Eronen, *HMAC-based Extract-and-Expand Key Derivation Function (HKDF)*, RFC 5869, 2010. [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869.html)
4. W3C, *Web Cryptography API*, W3C Recommendation, 2017. [Web Cryptography API](https://www.w3.org/TR/2017/REC-WebCryptoAPI-20170126/)
5. OWASP, *Cross-Site Request Forgery Prevention Cheat Sheet*. [CSRF prevention](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)
6. OWASP, *Cross Site Scripting Prevention Cheat Sheet*. [XSS prevention](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html)
7. W3C, *Content Security Policy Level 3*, W3C Working Draft, 2026. [Content Security Policy](https://www.w3.org/TR/2026/WD-CSP3-20261027/)
8. OWASP, *SQL Injection Prevention Cheat Sheet*. [SQL injection prevention](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)
9. OWASP, *Logging Cheat Sheet*. [Security logging](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html)
