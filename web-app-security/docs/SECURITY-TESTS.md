# Security test evidence

This document records checks for SQL injection, CSP and XSS, CSRF, two-account
access control, structured logging, and error handling. The [evidence package](EVIDENCE.md)
and [generated result](evidence/latest.json) record the current tested source snapshot.
The [final report](FINAL-REPORT.md) summarizes these results.

## SQL injection audit

Result: no request-derived SQL interpolation was found in the audited source.
Queries that use account, session, or vault data bind values with `?` placeholders.
SQL keywords, table names, columns, and ordering are application-owned constants.
No runtime query rewrite was needed for this step.

| Source | Audited operations | How input is handled |
| --- | --- | --- |
| `src/authentication.js` | User/verifier lookup, public KDF metadata lookup, post-verification recheck | Normalized email is bound to fixed SELECT statements. |
| `src/registration.js` | User and wrapped-key inserts inside a transaction | IDs, email, verifier, salt, metadata, encrypted key, and nonce are bound values. |
| `src/sessions.js` | Session lookup/join, insertion, rotation, activity update, expiry cleanup, logout deletion | Cookie IDs are validated and hashed; hashes, user IDs, and timestamps are bound values. |
| `src/vault.js` | Key lookup, list, item lookup, nonce check, creation, update, deletion | IDs, owner IDs, encrypted blobs, and nonces are bound. Owner comes from the verified session. Ordering is fixed; revisions are compared in JavaScript. |
| `src/db.js` | Current-schema setup, storage-version checks, startup validation | DDL/PRAGMAs are fixed. Legacy migration, automatic backups, and dynamic trigger restoration have been removed. |

No HTTP endpoint accepts schema definitions or SQL, and account/entry fields are
never interpreted as schema. Tests cover request-derived SQL injection, rather
than establishing safety against an attacker who can replace the database schema.

To repeat the source inventory from the project directory:

```bash
rg -n '\b(prepare|exec|pragma|transaction)\(' src
```

Prepared statements separate query structure from bound data. Input validation
adds format constraints; it does not replace binding. This follows the
[OWASP SQL injection prevention guidance](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html).

## Reproduction and environment

From `web-app-security`, after `npm ci`:

```bash
node --test test/sql-injection.test.js
npm test
```

At the SQL step: **9 SQL injection tests passed; 96 tests passed in the full suite**.
Execution used Node.js 24.21.0 on Windows, invoked from WSL. The SQL tests run the
real Express application on an ephemeral loopback HTTP port, with temporary
SQLite databases and temporary server storage keys. This harness tests API/SQL
behavior, not HTTPS or browser rendering. It never opens the application's
configured database, and removes temporary data after each case.

Fixtures contain two accounts with different Argon2 authentication verifiers,
separate authenticated sessions, wrapped-key records, and encrypted vault entries.
Mutation requests supply valid Origin/JSON headers and the appropriate CSRF token
unless the header itself is the attack target. Requests run sequentially within
each case so rate limiting does not mask the expected result.

Before negative cases, tests snapshot the schema and all rows in `users`,
`vault_keys`, `vault_items`, and `sessions`, including encrypted BLOBs. They compare
the complete snapshot afterwards and check SQLite integrity/foreign keys.
Positive controls exercise real login, registration, and encrypted CRUD.

## SQL attack cases and observed results

All cases below are implemented in
[`test/sql-injection.test.js`](../test/sql-injection.test.js), with names beginning
`SQLi:`. Payload strings below are synthetic test data.

| Case | Target and representative payload | Expected and observed behavior |
| --- | --- | --- |
| SQLI-01 | Email and authentication-secret fields: `' OR 1=1 --`, `'; DROP TABLE users; --` | Malformed email/secret inputs return `400` on login/registration; malformed parameter-lookup email returns `400`. Database unchanged. |
| SQLI-02 | Email lookup: `owner@example.com'OR'1'='1'--` and `missing@example.com';DELETE/**/FROM/**/users;--` | Both pass current email validation. Login returns generic `401` without a session; metadata lookup returns `200` with decoy metadata rather than either stored salt. Database unchanged; normal owner login succeeds. |
| SQLI-03 | Email lookup with a UNION that tries to pair the victim ID with the other account's verifier; exact construction below | Payload passes email validation but login returns generic `401`, even with the other account's correct secret. Metadata lookup returns `200` rather than a SQL error. No victim session or database change; normal other-account login succeeds. |
| SQLI-04 | Registration with the SQLI-02 emails and `O'Connor@example.com` | `201`; normalized email strings are stored literally with complete new account/key records. Existing records/schema remain unchanged. Case-insensitive duplicate returns `409`. Logging in with the exact SQL-shaped email reaches only its own newly registered account. |
| SQLI-05 | Entry IDs in JSON and encoded PUT/DELETE paths: valid UUID plus `' OR '1'='1'--`, `'; DROP TABLE vault_items;--`, or `' UNION SELECT id FROM vault_items--` | `400` from UUID validation. No insert, broad update/delete, or schema change. |
| SQLI-06 | `If-Match`, nonce, ciphertext, and format-version fields containing SQL syntax | `400` from revision/crypto-format validation. Existing entries remain identical. |
| SQLI-07 | Session cookie and CSRF header: `' OR '1'='1'--`, `'; DELETE FROM sessions;--` | Cookie attempts return `401` on account/list/key routes. Forged CSRF headers return `403` on deletion. Sessions, entries, and schema remain unchanged. |
| SQLI-08 | `user_id`, `id`, `sort`, `order` query parameters: another account's ID, `' OR '1'='1'--`, `id; DROP TABLE users;--` | List/key return `200` with only the session owner's data. Parameters cannot override ownership or fixed ordering. Direct PUT/DELETE of a valid foreign entry ID returns `404`; database unchanged. |
| SQLI-09 | Encrypted credential fields containing `'); DROP TABLE users; --`, `' OR 1=1 --`, `UNION SELECT auth_verifier FROM users; --` | Owner create/read/update/delete succeeds (`201`/`200`/`200`/`204`). Client decryption reproduces literal strings. Only the intended temporary entry changes; after its deletion all snapshotted data matches the baseline. |

SQLI-03 uses these fixed fixture IDs:

- Victim: `11111111-1111-4111-8111-111111111111`.
- Other account: `22222222-2222-4222-8222-222222222222`.

Its exact email payload is:

```text
missing@example.com'/**/UNION/**/SELECT/**/'11111111-1111-4111-8111-111111111111',email,auth_verifier/**/FROM/**/users/**/WHERE/**/id='22222222-2222-4222-8222-222222222222'--
```

The comment separators avoid whitespace, allowing the string through the current
email shape check. It remains one bound email value in the actual SQL. SQLI-04
also demonstrates why SQL-looking text need not be blacklisted: binding permits
literal storage, including ordinary apostrophes, without executing it.

Entry-field SQL text is encrypted before upload in the current hybrid design.
SQLI-09 verifies that supported data flow; it does not claim plaintext entry fields
are queried by the server. The account tests exercise SQL-looking strings that
actually reach bound text lookups/inserts.

These checks provide regression evidence for the audited paths and listed
payloads. Future queries and schema changes still require review and relevant
tests; a passing finite test set is not a proof against every SQL injection.

## CSP and XSS browser verification

At the CSP step: **97 Node tests and 4 HTTPS browser tests passed**. A clean source copy
passed `npm ci`, `npm test`, and `npm run test:browser` using Node.js 24.21.0 and
installed Google Chrome 156.0.8078.81 on Windows. Unlike the earlier one-off
walkthroughs, the browser scenarios are now maintained in the repository.

From `web-app-security`:

```bash
npm ci
npx playwright install chromium
npm test
npm run test:browser
```

The browser runner prefers installed Playwright Chromium, then tries installed
Google Chrome. `BROWSER_CHANNEL=chrome` selects Chrome explicitly (PowerShell:
`$env:BROWSER_CHANNEL = "chrome"`). The browser download command is only needed
for browser tests; normal server startup does not launch Playwright. On Linux,
missing system dependencies can be installed with
`npx playwright install --with-deps chromium`. See the
[Playwright browser installation guidance](https://playwright.dev/docs/browsers).

### Policy and rendering controls

The enforced header comes from `server.CONTENT_SECURITY_POLICY` in `config.js`.
It defaults to denying resource types; permits only same-origin scripts,
connections, styles, and images; and blocks inline scripts, inline handlers,
JavaScript eval, base changes, plugins, workers, and framing of the app. Form
actions are same-origin. The explicit `'wasm-unsafe-eval'` permission supports
Argon2's WebAssembly compilation without enabling JavaScript eval. See
[CSP script-src guidance](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy/script-src).

`X-Content-Type-Options: nosniff` accompanies the policy. Generic JSON 404s prevent
Express's default missing-page handler from substituting a different CSP.
`test/security-headers.test.js` checks actual responses from HTML, app/config/vendor
scripts, APIs, authorization failures, malformed JSON, and missing routes. It
also confirms that the test-only policy-driver URL is unavailable in the app.

The renderer assigns credential text through `textContent`, input `.value`, and
fixed attribute names. URLs must use HTTP/HTTPS and are rendered as text. CSP is
additional protection alongside safe rendering, as described by
[OWASP's XSS prevention guidance](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html).

### Test isolation and positive controls

[`browser-tests/security.cjs`](../browser-tests/security.cjs) uses Playwright as a
development dependency, with Node's test runner. Each case starts an ephemeral
HTTPS server using the bundled development certificate, creates its own temporary
SQLite database/server storage key, and opens an isolated browser context. It
accepts the local certificate only in that context and cleans up afterwards.
There is no dependency on a running app server or a real user's account/data.

The browser adds test-only marker/violation observers before navigation. Production
responses retain their CSP in all cases. One context deliberately bypasses CSP to
test the renderer independently; this is a Playwright option, not an application
flag. An unsafe test-only `innerHTML` insertion then executes the image marker,
proving that the stored-payload test is capable of detecting execution.

For enforcement probes, the isolated server exposes a test-only same-origin
driver script from [`policy-probes.js`](../browser-tests/policy-probes.js). It
executes as an ordinary loaded script so JavaScript eval is subject to page CSP;
DevTools evaluation alone would not reliably test that restriction. Controlled
foreign resources use the same temporary server via `localhost` instead of
`127.0.0.1`. Under CSP no probe reaches them. A bypassed control successfully
fetches the endpoint, demonstrating that failed requests were not just an
unreachable server. No probe contacts external infrastructure.

### Attack cases and observed results

| Case | Reproduction in the browser suite | Expected and observed behavior |
| --- | --- | --- |
| XSS-01 | Store the payloads below using real registration/login/unlock and encrypted credential forms, with CSP enforced | Create/read/update/delete works. Reload/unlock, edit, password reveal, and lock cleanup work. Fields remain literal text/values, with no injected image/SVG/script/link/iframe elements, executed markers, or payload image requests. Normal flows produce no CSP violations. |
| XSS-02 | Repeat XSS-01 in a test context with CSP bypassed, then deliberately insert the title as unsafe HTML outside the app UI | App rendering still creates no injected elements or executed markers. The unsafe control executes the `img` marker, confirming the safe-rendering result independently of CSP. |
| CSP-01 | Load the test-only driver, which attempts inline script, an inline click handler, eval, a foreign script, a foreign fetch, and a base-URL change | Inline/handler markers remain absent; eval raises EvalError; fetch and foreign script are blocked; base URI stays unchanged. Violation events include script element, script attribute, eval, connection, and base directives. No foreign request reaches the server until the explicit bypass control. |
| XSS-03 | Submit `javascript:window.__xssExecuted.push('url')`, `data:text/html,<script>alert(1)</script>`, and `vbscript:msgbox(1)` as entry URLs | The app validator reports `Use an HTTP or HTTPS URL.` before sending any encrypted write. The test disables native form validation to exercise our validator directly. No entry is created and no marker executes. |

Exact stored payloads:

```text
title: <img src="/__xss_probe__" onerror="window.__xssExecuted.push('img')">
url: https://example.com/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E
username: "><svg onload="window.__xssExecuted.push('svg')">
password: "><img src=x onerror="window.__xssExecuted.push('password')">
notes: <script>window.__xssExecuted.push("script")</script><a href="javascript:window.__xssExecuted.push('link')">click</a>
edited notes: <iframe srcdoc="<script>parent.__xssExecuted.push(1)</script>"></iframe>
```

The tests assert that API writes contain only encrypted entry fields; after page
reload the app fetches and decrypts the saved entry before checking its rendering.
This covers stored data, not just temporary form inputs. The browser scenarios
therefore also verify real Argon2/WebAssembly and Web Crypto compatibility with
the policy, including CSRF-protected forms and vault mutations.

Scope: these scenarios were observed in Chromium/Chrome, not every browser.
The same-origin script policy trusts app-served JavaScript; it is not a defense
against malicious changes to those trusted files. No finite payload list proves
absence of every XSS variant. The tests keep CSP enabled in the real app and
separately establish the tested safe-rendering and policy-enforcement behavior.

## CSRF verification

The complete run includes **16 pre-login CSRF cases**, plus authenticated CSRF
checks in the authentication, vault, access-control, and logging suites. Reproduce
the focused coverage with:

```bash
node --test test/preauth-csrf.test.js test/authentication.test.js test/vault-items.test.js
```

| Case | Attempted vector | Expected and observed result / mitigation |
| --- | --- | --- |
| CSRF-01 | Missing/malformed/forged token; missing/unissued/duplicated pre-login cookie, on both login and registration | `403` before JSON parsing or expensive auth work, with no account/session writes. A registered temporary cookie and its derived token must match. |
| CSRF-02 | Token from one pre-login browser paired with the other's cookie | `403` on both forms. Valid pairs reach ordinary input validation, demonstrating that legitimate submissions are not blocked indiscriminately. |
| CSRF-03 | Foreign Origin or cross-site token-fetch metadata; foreign submission even with a valid cookie/token | Token fetch/submission returns `403`, with no permissive CORS response. Same-origin JSON and token checks both remain enforced. |
| CSRF-04 | Expired/restart-invalidated pre-login state, replay after successful login, or reuse of the pre-login token for logout | Old pairs/tokens are rejected; a fresh fetch restores legitimate login. Registration/failed login permit retry; successful login consumes temporary state and issues a distinct authenticated token. |
| CSRF-05 | Missing/forged/other-session token on logout or POST/PUT/DELETE vault mutations | `403` without unauthorized writes or logout. Correct session/token pairs permit real owner operations; tokens do not replace ownership checks. |
| CSRF-06 | Treat a pre-login cookie as authentication, exhaust token issuance, or fill temporary-session storage | Pre-login state cannot access `/me` (`401`). Issuance hits `429` with a retry hint; capacity returns `503` without evicting existing clients. Unit checks verify capacity/expiry reclamation without conflating it with the per-IP HTTP limit. |
| CSRF-07 | Two login submissions reach password verification with the same temporary cookie and token | The final token check lets one login issue a session. The other returns `403` with no `Set-Cookie` header, and the database contains one session. |

The token/cookie lifecycle and exact request fields are in [API.md](API.md#request-protection-and-sessions).
Both cookie types are Secure/HttpOnly/SameSite=Strict/host-only. Tests verify
anonymous cookies grant no account access and genuine registration/login work.
Vault unlock reads the wrapped key and checks the password locally. The unlock
form sends no state-changing server request.

## Two-account access-control verification

Result: **6 dedicated access-control tests pass; all 103 Node tests pass**.
No runtime guard changes were necessary. The four existing browser cases are
unchanged and were not rerun for this step.

From `web-app-security`, after `npm ci`:

```bash
node --test test/access-control.test.js
npm test
```

[`test/access-control.test.js`](../test/access-control.test.js) runs the real
Express app on an ephemeral loopback HTTP port with a temporary SQLite database
and server storage key per case. It does not open configured application data.
The environment was Windows Node.js 24.21.0 invoked from WSL.

### Fixtures and controls

Each case registers accounts A/B through `/api/auth/register` and logs them in
through `/api/auth/login`, with genuine pre-login CSRF tokens. Fixture registration
payloads and independent non-exportable vault keys are produced by the actual
browser crypto helpers and bundled Argon2 JS/WASM. Each account creates a distinct
encrypted entry through the API. Passwords, cookies, tokens, keys, and entries are
synthetic test data; temporary files are removed after the case.

Tests exercise both A attacking B and B attacking A. They supply each attacker's
valid session and CSRF token, a correctly shaped encrypted body, and the victim's
actual UUID/revision where applicable. Thus a `404` cannot merely be attributed
to missing CSRF or malformed IDs/revisions. Matching owner operations are positive
controls, not inferred from the failures.

Snapshots compare all schema definitions and complete `users`, `vault_keys`, and
`vault_items` rows, including outer ciphertext and timestamps, after rejected
actions. Session rows are excluded because legitimate activity and expired-row
cleanup change them. Expiration/revocation checks separately verify denial and
successful owner re-login. Accepted creates are checked for the expected owner
and for preservation of every pre-existing protected row.

### Cases and observed results

In the request patterns below, `A.id`, `B.id`, and `B.entry.id` refer to IDs returned
by the fixture API, and `B.entry.etag` is the genuine saved revision. Cookies and
token values are supplied in memory rather than written into evidence files.

| Case | Attack/request pattern | Expected and observed behavior |
| --- | --- | --- |
| ACL-01 | A requests `/api/auth/me`, `/api/vault/items`, and `/api/vault/key` with `user_id=B.id`, `userId=B.id`, `ownerId=B.id`, and `id=B.entry.id`; request headers also claim B through `X-User-Id`/`X-Vault-User-Id` | `200` contains only A's identity, list, or wrapped key. The response owner header identifies A. A can unwrap its returned key/decrypt its own entry; it cannot decrypt B's known fixture ciphertext with that key. Reverse direction behaves identically; protected data is unchanged. |
| ACL-02 | A sends PUT/DELETE to `/api/vault/items/B.entry.id` with A's valid cookie/CSRF token and `If-Match: B.entry.etag`; PUT contains a valid encrypted replacement bound to A and the target ID | Both return `404` with `{ "error": "Entry not found." }`, identical to an absent valid UUID. Complete protected snapshots remain unchanged after each attempt. Reverse attacks also fail. Owners then read/decrypt/update/delete their own entries successfully (`200`/`200`/`204`). |
| ACL-03 | Inject `user_id`, `userId`, or `ownerId` identifying B into A's POST/PUT/DELETE body | `400`; no foreign assignment, ownership transfer, entry creation, or data change. Tested in both directions. |
| ACL-04 | A POSTs an encrypted entry using B's existing entry ID; separately creates a fresh ID while query parameters claim B as owner | Existing ID returns `409` without overwrite. Fresh ID returns `201` and is stored under A, absent from B's list. Reverse direction also passes; only the two authorized new entries are added. |
| ACL-05 | Pair A's cookie with B's CSRF token for POST/PUT/DELETE, then reverse the pair | `403` with the generic CSRF error; every protected record remains identical. |
| ACL-06 | No cookie, correctly shaped but unissued cookie, A's idle-expired cookie, or B's logged-out cookie; try key/list/create/update/delete | All five vault routes return `401`; protected data is unchanged. Refreshing B before A's expiry keeps B usable. B's re-login creates a new cookie and restores access to B's original entry only. |

### Authorization boundary and limits

`src/sessions.js` resolves the server-stored session hash. `src/vault.js` uses that
authenticated user ID for key/list operations and the combination of entry ID and
user ID for updates/deletes. Strict mutation field lists reject owner overrides.
No caller-supplied owner ID becomes authorization. These cases follow
[OWASP authorization guidance](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html)
to check permission on each operation and test both permitted and forbidden actions.

The API exposes entries through an owner-scoped list, not an individual-entry GET
route. A guessed `/api/vault/items/:id` GET would return the app's generic missing
route response for everyone and is not counted as evidence of ownership checks.
Public KDF metadata is intentionally retrievable by email; it is not the protected
wrapped vault key. A passing finite integration suite is regression evidence for
these routes, not a proof covering future endpoints or every authorization flaw.

## Structured logging and error handling

Result: **10 new logging/error tests pass; all 113 Node tests and all 4 HTTPS
browser tests pass**. Execution used Windows Node.js 24.21.0, with Google Chrome
156.0.8078.81 for the existing browser suite, invoked from WSL.

```bash
node --test test/security-logging.test.js
npm test
npm run test:browser
```

[`test/security-logging.test.js`](../test/security-logging.test.js) runs the real
Express app on loopback HTTP with temporary SQLite/key files and a capturing log
writer. The HTTPS entry point sends each record to stdout and a rotating file. The
existing HTTPS browser suite is rerun to verify that extra response headers and
error handling preserve registration/login, crypto, CSRF, and vault behavior.

### Event format and exclusions

[`src/security-log.js`](../src/security-log.js) emits one JSON event for each
auth/CSRF/session/vault operation or other failed HTTP request. Successful static
and health requests are omitted. A representative synthetic failed-login event:

```json
{"timestamp":"2026-11-08T12:00:00.000Z","requestId":"00000000-0000-4000-8000-000000000001","event":"auth.login","outcome":"denied","status":401,"method":"POST","sourceAddress":"127.0.0.1","accountId":null,"reason":"credentials_invalid"}
```

The nine fields are projected explicitly; there is no serialization/spread of
request, response, error, or arbitrary context objects. Event/reason/method labels
are constrained; IP addresses and account-ID formats are checked. JSON preserves
one record per line. `X-Request-Id` is generated by the server and matches the
record, regardless of a supplied request-ID header. Source addresses come from
the direct socket, not forwarded headers. Resolved account IDs come from session
or user lookups; early failures can legitimately have no resolved account.

Bodies, headers/cookies, URLs/query strings, emails, plaintext fields, authentication
secrets/verifiers, wrapped keys, ciphertext, raw session IDs, CSRF tokens, and raw
exceptions/SQL diagnostics are not included. Known parser failures return fixed
4xx messages; unexpected errors return `{ "error": "Unable to process the request." }`.
Existing JSON contracts are unchanged apart from the added correlation header.
After headers are sent, a failure closes the connection rather than invoking
Express's default stack-printing error handler.

This follows [OWASP logging guidance](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html)
to record useful security outcomes, exclude secrets, prevent injected records,
and verify logging/error behavior under failure.

### Cases and observed results

The fixture uses `PRIVATE-CANARY-DO-NOT-LOG`, a distinct authentication-secret
marker, distinct email addresses, random cookies/tokens/wrapped keys, and the
database error marker `SQL-ERROR-CANARY /private/database/path`. Each is checked
against captured records as applicable; generic error responses are checked too.

| Case | Scenario | Expected and observed behavior |
| --- | --- | --- |
| LOG-01 | Request ID, forwarded address, user header, User-Agent, URL/query, and encoded newline spoofing | One fixed-schema JSON event with a generated response-correlated UUID, actual loopback source, and authenticated account. No raw supplied metadata, secret URL values, or extra forged lines. Health success produces no event. |
| LOG-02 | Registration, failed known/unknown login, successful login, logout | Correct operation/status/outcome and known account IDs; unknown login has null account. Emails, verifier/authentication secret, temporary/authenticated cookies, and tokens remain absent. |
| LOG-03 | Vault create/list/update/delete, foreign deletion, stale revision | Correct caller and operation, `404` denial and `412` conflict; no item payload, nonce, ciphertext, or item ID is logged. |
| LOG-04 | Foreign Origin, non-JSON request, invalid pre-login/authenticated CSRF, expired session | Fixed origin/content-type/CSRF/expiry reasons and unchanged `403`/`415`/`401` guards; known expired account is recorded without its session material. |
| LOG-05 | Login rate limit and concurrent registration capacity | `429`/`503`, stable event reasons, and retained Retry-After hints; no request data is added to logs. |
| ERR-01 | Malformed JSON containing a secret, oversized body, unsupported charset/encoding, invalid gzip, malformed percent-encoded path | Controlled `400`/`413`/`415` JSON and fixed reasons. No input/error reflection; CSP and request IDs remain available. |
| ERR-02 | SQLite triggers raise the database marker during synchronous entry creation and registration after asynchronous hashing | Generic `500` response and safe `internal_error` event. No SQL/path/exception output. Failed writes roll back; subsequent normal creation succeeds after removing test triggers. |
| LOG-06 | Client disconnects during a partial upload | One `vault.item.create` error event with log-only status `499`; no mutation or partial body content is recorded. No new HTTP response is sent to the disconnected client. |
| LOG-07 | Unknown event/reason/context fields and invalid metadata; writer throws a secret-bearing exception | Projection discards unknown/private fields and limits labels. A synchronous writer failure does not alter a successful HTTP result or authorization. A single fixed `Security log output failed.` notice is expected in this deliberate failure test. |
| ERR-03 | Actual startup script executed with mocked database/certificate/listen failures carrying a secret-bearing exception | Exit status 1 and fixed operational messages, without the exception message or stack. No real database or network listener is used by this bootstrap test. |

### Deployment recovery tests

| Scenario | Observed before the change | Current regression check |
| --- | --- | --- |
| Missing database mount, original key available | HTTPS accepted requests against a new empty database. | Startup exits before listening and leaves the mount point absent. Reattaching the volume restores the original entry. |
| A pre-logout database snapshot returns | The logged-out cookie received HTTP 200. | Replacing the vault file still yields 401 for the old cookie. Fresh login can decrypt the restored entry. An ordinary restart preserves an active login. |
| Browser loses the reply after an entry commits | Clicking Save again created two records. | Chromium retries the same encrypted request. One entry decrypts after reload, and the UI distinguishes confirmation from a new commit. |
| Live backup overlaps a committed edit | SQLite's online backup produced a consistent, decryptable copy. | The backup command preserves a confirmed entry still in WAL and a coherent pair of entries updated after incremental copying begins. |
| SQLite runs out of pages during registration | The existing transaction rolled back. | A real `SQLITE_FULL` occurs at the wrapped-key write after the user insert. After restart, the previous account can sign in and the failed email can register. |
| Running server clock jumps forward a month | Retention deleted an existing audit file. | A controlled wall-clock jump warns and preserves the archive. A genuine month of downtime expires it on restart. |

The operator-command tests cover explicit first installation, legacy snapshots
containing sessions, public and occupied destinations, and orphaned SQLite
sidecars. The browser suite also covers a lost request before commit with an
edited draft. Run `npm run test:security` to exercise all of these checks.

### Audit file failure tests

Run the file tests and the real HTTPS restart tests together:

```bash
node --test test/audit-files.test.js test/audit-restart.test.js
```

| Condition | Expected result |
| --- | --- |
| Fill a file with multibyte records and exceed the ten-file limit | Each complete record fits the byte limit, and cleanup removes the oldest managed file. |
| Advance across UTC midnight and through eight dates with an idle server | A new day gets its own file. Expired files disappear on schedule and a neighboring operator file survives. |
| Restart twelve times with small writes | The same active file contains all twelve records. |
| Exit a child immediately after the archive rename, immediately after opening the next file, or partway through a record | On restart, every earlier complete line parses and logging resumes. If just the final newline was lost, the complete object survives. |
| Issue sixteen simultaneous HTTPS requests during rotation | Each denied request has one server-generated ID in the files and an identical event on stdout. |
| Simulate a short write followed by a disk-full error across two outages | The vault still denies anonymous access. All events reach stdout, each outage produces one warning, and repaired files accept new records. |
| Point the audit directory at another directory with a link or Windows junction | The target and its contents stay intact, and the event reaches stdout. |
| Delete the active file, restart HTTPS, then remove the disposable vault key and restart again | The first restart creates a fresh log and preserves archives. The second exits before listening and leaves the logs byte-for-byte intact. Restoring the original key reopens the same encrypted entry. |

The file tests use temporary directories and keys. The restart fixture runs the
actual HTTPS entry point with a small file threshold to reach rotation quickly.
The child-process tests cover process interruption. Power loss and storage
hardware failures are outside the verified conditions. See the
[retention and recovery policy](OPERATIONS.md#security-logs).
