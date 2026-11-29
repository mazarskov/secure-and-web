# Secure Web Password Manager — Checkpoint 3 Report Draft

- **Author:** Maksim Azarskov
- **Student code:** 251668IVCM
- **Course:** ICS0027 Web Application Security, 2026/2027 autumn semester
- **Lecturer:** Ali Ghasempour
- **Report date:** 15 November 2026

This draft covers the four sections required by [Project.pdf, §1.3](../Project.pdf).
The implementation and results describe the source snapshot recorded on
15 November 2026 (Tallinn time) in [the checkpoint 3 security evidence artifact](https://github.com/mazarskov/secure-and-web/blob/345bb8ef809015b8093284982ea60551b0288c87/web-app-security/docs/evidence/latest.json).
The report is maintained in this Markdown file for review and version control.
Personal review and final submission formatting remain before hand-in.

Contents:

- [1. Introduction](#1-introduction)
- [2. Implementation](#2-implementation)
- [3. Security Analysis](#3-security-analysis)
- [4. Conclusion](#4-conclusion)
- [References](#references)

## 1. Introduction

This project implements a web password manager in which users register an
account, authenticate with a master password, and create, read, update, or delete
their own credential entries. Each entry contains a title, URL, username,
password, and notes. Account authentication and vault unlocking are separate:
an authenticated session grants access to encrypted records, while the browser
needs the master password to unlock their contents.

The objective is to apply the Web Application Security course techniques to an
application handling sensitive information. The password-manager requirements
in Project.pdf §4.2 include encrypted storage, HTTPS, secure authentication and
sessions, parameterized SQL, XSS and CSRF defences, per-user access control, and
safe error handling and logging. The project combines these controls and tests
their interaction, including requests from authenticated users attempting to
access another account's data.

The final design uses hybrid encryption. The browser encrypts credentials with
a user-specific vault key; the server independently encrypts the resulting
ciphertext before storing it. The server also adds this storage layer to the
already-wrapped vault key. The server therefore performs encryption and
decryption, but only of its outer storage layer. Credential plaintext and the
unwrapped vault key remain in the browser during normal operation. This is the
implemented interpretation of the server-side encryption requirement; the
report distinguishes the two layers explicitly.

The implementation targets a local course demonstration. Multi-factor
authentication is optional in the specification and is not implemented.
Production deployment, independent security review, and a trusted public TLS
certificate are outside the demonstrated result.

## 2. Implementation

This section explains the application components, cryptographic key roles,
authentication and session flows, and request/display protections. Table 1
summarizes the responsibilities of the main components.

### 2.1. Components and data flow

The application uses vanilla HTML, CSS, and JavaScript for the browser interface,
Node.js and Express for the HTTPS server, and SQLite through `better-sqlite3`
for persistence. Browser cryptography uses the Web Crypto API and a self-hosted
Argon2 WebAssembly bundle. The server uses the native `argon2` package for
authentication-secret verification and Node cryptography for storage encryption.

Table 1. Application components and responsibilities.

| Component | Responsibility |
| --- | --- |
| Browser interface and vault state | Forms, safe display, local unlocking, encryption, inactivity locking, and cancellation of stale asynchronous results |
| Authentication and session API | Registration, password-derived secret verification, cookies, expiry, CSRF checks, and rate limits |
| Vault API | Session-derived ownership, encrypted envelope validation, CRUD operations, and concurrent-edit checks |
| Server storage layer | Independent authenticated encryption of stored entry ciphertext and wrapped vault keys |
| SQLite | Accounts, wrapped keys, encrypted entries, and hashed session identifiers |
| Security logging | Restricted JSON events and request correlation without sensitive request contents |

The four database tables are `users`, `vault_keys`, `vault_items`, and `sessions`.
STRICT schemas, constraints, and foreign keys enforce basic data relationships.
Request values are supplied through prepared SQL statements. The database and
server storage key are outside the public asset directory. The complete schema
and installation commands are in [README.MD](../README.MD); the [API reference](API.md)
documents request formats and error codes.

### 2.2. Master-password derivation and authentication

Registration generates a random 16-byte salt. In the browser, Argon2id v19
derives a 32-byte root from the master password using 65,536 KiB of memory,
three iterations, and parallelism one. Argon2 is designed as a memory-hard
password-hashing function; these are the project's configured parameters,
rather than a claim of universal suitability. [RFC 9106][argon2]

HKDF-SHA-256 derives two separate 32-byte outputs from that root, using the
context labels `auth/v1` and `vault-wrap/v1`. The labels separate the purpose of
the authentication secret from the vault-wrapping key. HKDF supports such
context-specific key derivation through its information field. [RFC 5869][hkdf]

The browser sends the authentication secret over HTTPS. This value is
password-equivalent for account login and must be protected accordingly. The
server independently salts and hashes it with Argon2id before storing a
verifier. The master password, root key, and wrapping key are not sent by the
normal protocol. Authentication is therefore hashing and verification of a
derived secret, not reversible encryption of the master password.

The registration interface requires at least 12 Unicode code points and at most
1,024 UTF-8 bytes, preserving the exact password without trimming or Unicode
normalization. The two limits serve different purposes: minimum length is a
user-facing policy, while the byte limit bounds the encoded input. Because the
server receives a derived secret, it cannot independently verify the original
master-password length; a modified client can bypass that frontend policy.

Login retrieves public derivation metadata and submits the derived
authentication secret for verification. Unknown accounts receive same-shaped
decoy metadata, and unknown-account and wrong-secret logins return the same
generic failure with an equivalent Argon2 verification cost. These measures
reduce obvious enumeration differences; they do not eliminate enumeration,
including the duplicate-registration response.

### 2.3. Vault keys and hybrid encryption

Three key roles must be distinguished, as summarized in Table 2.

Table 2. Encryption keys and their roles.

| Key | Origin and location | Purpose |
| --- | --- | --- |
| Vault data-encryption key (DEK) | Random 32 bytes generated in the browser; retained as a non-exportable `CryptoKey` while unlocked | Encrypts and decrypts complete credential entries |
| Key-encryption key (KEK) | Derived from the master password in the browser | Wraps and unwraps the DEK |
| Server storage key | Independent random 32-byte key in a private server file | Encrypts the browser ciphertext and already-wrapped DEK for SQLite storage |

The browser wraps the DEK using AES-256-GCM with a fresh random 12-byte nonce.
It encrypts each complete entry with the DEK using AES-256-GCM and another fresh
random nonce. Entry authenticated additional data contains the format version,
account ID, and entry UUID. Verification of the GCM tag precedes accepting the
decrypted entry. Web Crypto supplies the AES-GCM and key operations.
[Web Cryptography API][webcrypto]

On a write, the server validates the browser's encrypted envelope and seals its
ciphertext using the independent storage key. Its authenticated additional data
binds the record type, owner, identifier, client format version, and client
nonce. On a read, the server removes this outer layer and returns the browser
ciphertext. Only the browser can complete normal credential decryption. The
same outer process protects the browser-wrapped DEK; the server does not unwrap
that key.

The storage format includes an explicit version marker. New databases are
initialized directly with the current schema. Existing unversioned/version-0
schemas are rejected; legacy migration and automatic migration backups have
been removed. Startup authenticates stored envelopes and rejects an incompatible
format or missing/wrong storage key. It does not silently replace a lost key for
an existing encrypted database.
Recovery requires the correct server key and a consistent database backup.

### 2.4. Sessions, CSRF, and local locking

Successful login issues a fresh random 32-byte opaque session identifier. SQLite
stores only its SHA-256 hash. The `__Host-session` cookie uses `Secure`,
`HttpOnly`, `SameSite=Strict`, and `Path=/`, without a Domain attribute. The
server enforces 15-minute idle and eight-hour absolute expiry, invalidates the
previous presented session on login, and revokes the session on logout.

CSRF protection combines same-origin checks, JSON content-type enforcement,
and explicit tokens. Before registration or login, the browser obtains a token
bound to a temporary HttpOnly pre-authentication cookie. Its server-side
registry is bounded and expires entries after 15 minutes. Successful login
consumes this temporary session. Authenticated mutations use a separate token
bound to the authenticated session. Both token types use HMAC-SHA-256 with
different context labels. Verification precedes body parsing and expensive
authentication work where applicable. This follows the principle of binding
CSRF tokens to the relevant session rather than relying solely on cookie flags.
[OWASP CSRF Prevention Cheat Sheet][csrf]

The unlocked browser vault has a separate five-minute inactivity deadline.
Trusted user activity refreshes that deadline; it does not send session
keep-alive requests. Manual lock, expiry, logout, account changes, and page exit
drop key references and clear displayed entries and edit drafts. Timestamp
checks on focus, visibility changes, and key access supplement timers that may
be delayed in background tabs. Generation checks prevent late unlock/read
results from restoring a locked vault. Cross-tab session changes trigger local
locking through `BroadcastChannel`, which carries no secrets. Manual vault
locking remains local to each tab and does not revoke the server session.

### 2.5. Request, display, and operational protections

Every protected vault route derives ownership from the verified session.
Updates and deletes constrain both entry ID and owner in SQL; foreign and
nonexistent IDs receive the same generic response. Ciphertext-derived ETags and
transactional `If-Match` checks reject stale edits or deletes. They prevent
accidental overwrites, rather than proving freshness against a malicious server.

The browser validates decrypted field types, lengths, and HTTP/HTTPS URLs, and
uses text/value DOM properties to display user data. The server validates
request shape, identifiers, versions, canonical Base64, nonce lengths, and
ciphertext limits. It cannot validate encrypted plaintext fields. Prepared
statements keep SQL values separate from SQL syntax, while safe DOM sinks keep
entry text out of executable markup. [OWASP SQL Injection Prevention][sqli],
[OWASP XSS Prevention][xss]

An enforced Content Security Policy starts from `default-src 'none'`, permits
the required same-origin resources, and blocks inline scripts, event handlers,
JavaScript evaluation, framing, and foreign connections. The narrower
`wasm-unsafe-eval` permission supports the Argon2 bundle without allowing
JavaScript `eval`. Assets are served locally rather than from a CDN.

The server supports TLS 1.2 or newer. The bundled self-signed certificate and
its deliberately public development key simplify local setup, but do not
provide a trustworthy production server identity. Browser acceptance during
testing is an explicit development accommodation.

Registration and login are rate-limited to five and ten attempts per IP per
15-minute window. Public derivation and pre-authentication token endpoints also
have limits. At most two registration hashes and two login verifications run
concurrently. Policy settings are centralized in `config.js`.

Structured security logs retain a generated request ID, timestamp, event,
outcome, status, method, direct source address, resolved account ID, and a fixed
reason. They exclude request bodies, raw headers, query strings, email
addresses, passwords, tokens, keys, ciphertext, and raw exceptions. Error
responses use controlled messages, including unexpected database failures.
These choices support investigation while avoiding sensitive-data leakage.
[OWASP Logging Cheat Sheet][logging]

## 3. Security Analysis

This section examines the protection boundaries, attempted attacks, observed
test results, and remaining risks. Table 3 summarizes the principal threat
scenarios and the exposure that remains after applying the implemented controls.

### 3.1. Threat model and protection boundaries

The relevant attackers include unauthenticated callers, malicious account
holders, external sites attempting CSRF, injected scripts, and thieves obtaining
database files. Browser/device compromise and server compromise are considered
limitations of the confidentiality boundary rather than assumed impossible.

Table 3. Threat scenarios and remaining exposure.

| Scenario | Protection and remaining exposure |
| --- | --- |
| Database stolen without the storage key | Entry data and wrapped DEKs retain the independent outer encryption layer. Account emails, verifiers, metadata, and hashed session IDs remain exposed. Authentication verifiers still permit offline guessing attempts. |
| Database and server storage key stolen | The outer layer can be removed; browser ciphertext and password-wrapped DEKs remain. Password guesses can still be tested offline, so master-password strength matters. |
| Valid session stolen | The attacker can access encrypted records and perform permitted account operations, including destructive changes. The cookie alone does not supply the browser DEK. |
| Browser or script compromised while secrets are used | Typed passwords, unlocked plaintext, and cryptographic operations can be observed or abused. Non-exportable keys do not prevent malicious code from invoking permitted operations. |
| Application server compromised | Its storage key and incoming password-equivalent authentication secrets may be exposed. It can also deliver modified JavaScript that captures master passwords or plaintext on subsequent use. Hybrid encryption does not remove this delivery trust. |

AES-GCM authenticates individual encrypted records and their bound context; it
does not hide record counts, sizes, timestamps, or account metadata. Random
nonces make accidental reuse unlikely, but the implementation does not retain a
complete nonce history or provide an absolute uniqueness guarantee. It also
does not provide a protocol for detecting rollback of an entire valid historical
vault by a malicious storage provider.

### 3.2. Testing method and recorded results

The consolidated command, `npm run test:security`, runs isolated Node tests,
real-browser HTTPS tests, and an anonymous API/log probe. Fixtures use temporary
databases and storage keys. The runner saves aggregate results and environment
details without retaining raw diagnostics or fixture secrets. Source hashes
before and after testing connect the result to the actual working-tree files,
including uncommitted changes; the recorded baseline commit alone does not
identify the tested implementation.

The run completed on **15 November 2026 at 16:20:33 EET**
(15 November at 14:20:33 UTC), using Windows x64,
Node.js **24.21.0**, npm **11.19.0**, and Chromium **157.0.8103.51**.
All **113 Node tests and four HTTPS browser tests passed**, with zero failed,
skipped, cancelled, or TODO tests. The anonymous probe also passed: health
returned `200`, and an unauthenticated vault read returned a generic `401`
with `no-store`, CSP, and matching response/log request identifiers. That probe
and the Node integration tests use loopback HTTP; the browser suite exercises
HTTPS. Installed direct dependency versions matched the lockfile.

A separate fresh source copy passed `npm ci --no-audit --no-fund` and the full
security command. Normal application startup then served the page, health
endpoint, browser configuration, and Argon2 asset successfully over TLS 1.3.
Requests for server source and the certificate private key returned `404`.
The HTTPS probes explicitly trusted the bundled local development certificate;
they do not establish a publicly trusted deployment identity. Verification used
isolated databases and keys rather than application data.

The tested source digest is:

```text
529e014e1a0c9789e2bb3fcbf1261a41731b5de76b30c20646daf55ce285b077
```

The [evidence package](EVIDENCE.md) explains reproduction and scope. Detailed
vectors and observed results are recorded in [SECURITY-TESTS.md](SECURITY-TESTS.md).
Table 4 describes coverage within the totals above; its groups are not
additional independent test totals.

Table 4. Security test groups and observed results.

| Area | Attempt and observed result |
| --- | --- |
| SQL injection | Nine cases exercise SQL-shaped account inputs, verifier-substitution attempts, IDs, headers, ownership selectors, and encrypted SQL-text entries. Inputs are rejected or treated literally; protected rows and schema remain unchanged. |
| XSS and CSP | Four browser cases exercise stored markup through encrypted CRUD, safe rendering with CSP bypassed as an independent control, real policy restrictions, and unsafe URL rejection. Payloads remain text; policy-blocked operations fail; positive controls demonstrate that execution would otherwise be possible. |
| CSRF | Pre-authentication and authenticated tests reject missing, forged, mismatched, expired, consumed, and cross-origin credentials as applicable. Valid submissions succeed, and successful login invalidates the temporary pre-authentication session. |
| Access control | Six dedicated two-account cases use genuine sessions, CSRF tokens, and known foreign IDs/revisions. Cross-owner operations fail without changing protected data; legitimate owner CRUD and re-login still succeed. |
| Cryptography and storage | Reference-vector, tampering, context-binding, fresh initialization, unversioned-schema rejection, restart, and missing/wrong-key tests verify expected acceptance and rejection. Session and vault-state tests cover expiry, rotation, conflicts, and asynchronous locking races. |
| Logging and errors | Ten dedicated cases check event shape, correlation, synthetic-secret exclusion, malformed requests, database failures, disconnects, writer failures, and safe startup errors. Responses remain controlled and failed transactions do not leave unintended writes. |

These tests go beyond checking for a rejection code. For example, foreign-entry
attacks use valid attacker authentication and CSRF credentials so that ownership
is the decisive control. Rendering tests include a CSP-bypassed context to
verify safe DOM handling independently. SQL injection cases include inputs that
pass preliminary shape validation. Positive owner operations establish that the
same protections still allow intended functionality.

### 3.3. Limitations and residual risks

The results establish the documented behavior on the tested Windows/Chromium setup;
they do not establish universal browser compatibility, exhaustive attack
coverage, or an independent penetration test. The cryptographic composition
and custom envelope formats have automated tests but no external security
review or formal proof.

Local locking reduces ordinary exposure on an unattended page. JavaScript
reference cleanup cannot guarantee physical erasure of strings, library
buffers, or previously copied data. A write already accepted by the server may
complete after the browser aborts its local request. A locked browser also
retains its account session until server expiry or logout.

Key loss is an availability risk: a database backup alone cannot restore data
without the corresponding server storage key. Automated key rotation and a
fully managed backup lifecycle are not implemented. POSIX permission controls
do not configure Windows ACLs, which remain an operational responsibility.
Database deletion settings do not guarantee physical erasure from all storage
media or backups.

IP limits and bounded hashing reduce resource abuse but do not prevent
distributed denial of service or offline password guessing. In-memory rate
limits reset on restart. Logging currently writes to a supplied sink, normally
stdout; durable retention, rotation, alerting, and tamper-resistant collection
require deployment work. Deliberately controlled handling of a failed log sink
preserves request behavior but cannot preserve an event the sink failed to save.

Before real deployment, the application needs a trusted TLS certificate with
a private deployment key, reviewed host access controls, tested recovery
procedures, and independent security review. The bundled development
certificate's acceptance for the course demonstration remains a separate
lecturer confirmation. These operational limits do not change which encryption
layers the application currently implements.

## 4. Conclusion

The project delivers the core password-manager workflow with encrypted storage,
HTTPS, authentication, expiring sessions, per-user authorization, CSRF tokens,
safe rendering, CSP, and controlled security logging. Its hybrid design keeps
credential decryption in the browser while adding independent server-side
encryption for persisted ciphertext and wrapped vault keys. The consolidated
evidence records 113 passing Node tests, four passing browser tests, and a
successful anonymous API/log probe for the identified source snapshot.

Several implementation challenges illustrate why security controls must be
designed together. Server storage encryption required consistent database/key
lifecycles and explicit failure behavior for a lost or incorrect key. Database
initialization distinguishes a fresh store from an unsupported existing schema.
Browser locking required cancellation and timestamp
checks to handle delayed timers and late asynchronous results. Supporting
Argon2 WebAssembly required a CSP permission narrower than JavaScript evaluation.
Protecting login and registration required a token flow before an authenticated
session existed.

The main lesson is that an individual mechanism is not a complete security
boundary. HTTPS protects transport, encryption protects stored content, sessions
identify callers, ownership checks constrain their authority, and CSRF and XSS
defences address different browser threats. Testing those boundaries requires
valid surrounding credentials, unchanged-data assertions, and positive controls
as well as negative requests. Separating observed results from assumptions and
operational limitations makes the resulting claims more precise.

The next development priorities would be deployment identity and key management,
recovery verification, independent review, and durable security monitoring.
Optional MFA could strengthen account authentication, while the browser/server
delivery trust and offline-password risks would still require explicit
consideration.

## References

Technical references were accessed on 8 November 2026; TalTech formatting
guidance and the course specification were checked on 15 November 2026.
The final submission should follow the School of IT formatting guidance [9]
and the course's four required report sections [1]. Repository links identify the
project requirements, implementation documentation, and retained test evidence.

1. Course project specification, [Project.pdf](../Project.pdf), §§1.3, 4.2–4.4.
2. Biryukov, Dinu, Khovratovich, and Josefsson. [RFC 9106: Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications][argon2], 2021.
3. Krawczyk and Eronen. [RFC 5869: HMAC-based Extract-and-Expand Key Derivation Function (HKDF)][hkdf], 2010.
4. W3C. [Web Cryptography API, Recommendation of 26 January 2017][webcrypto].
5. OWASP. [SQL Injection Prevention Cheat Sheet][sqli].
6. OWASP. [Cross Site Scripting Prevention Cheat Sheet][xss].
7. OWASP. [Cross-Site Request Forgery Prevention Cheat Sheet][csrf].
8. OWASP. [Logging Cheat Sheet][logging].
9. TalTech School of IT. [Guidelines for writing and formatting a thesis](https://haldus.taltech.ee/sites/default/files/2025-08/School%20of%20IT_Guidelines%20for%20writing%20and%20formatting%20a%20thesis.pdf), approved 11 August 2025; [official templates](https://taltech.ee/en/thesis-and-graduation-it).

[argon2]: https://www.rfc-editor.org/rfc/rfc9106.html
[hkdf]: https://www.rfc-editor.org/rfc/rfc5869.html
[webcrypto]: https://www.w3.org/TR/2017/REC-WebCryptoAPI-20170126/
[sqli]: https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html
[xss]: https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html
[csrf]: https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html
[logging]: https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html
