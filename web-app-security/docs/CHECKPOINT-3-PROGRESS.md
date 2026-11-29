# Checkpoint 3 progress

## Current status and deliverables

| Checkpoint 3 requirement | Status and submission evidence |
| --- | --- |
| Feature-complete application | Registration, login/logout, local vault unlocking/locking, encrypted credential CRUD, persistence, and HTTPS are implemented. Setup and use: [README.MD](../README.MD). |
| Prepared/parameterized SQL and injection verification | Complete. Nine SQL injection cases and the query audit are documented in [SECURITY-TESTS.md](SECURITY-TESTS.md#sql-injection-audit). |
| XSS defences | Complete. Safe DOM rendering, URL validation, and enforced CSP; four HTTPS browser cases include independent positive controls. See [browser evidence](SECURITY-TESTS.md#csp-and-xss-browser-verification). |
| Per-user access control on every operation | Complete. Six two-account cases attempt foreign reads, key/list access, updates, deletes, owner spoofing, and ID collisions. See [access-control evidence](SECURITY-TESTS.md#two-account-access-control-verification). |
| Secure errors and structured logging | Complete. Generic responses, fixed JSON event fields, request correlation, and secret-exclusion/error tests. See [logging evidence](SECURITY-TESTS.md#structured-logging-and-error-handling). |
| Security cases with attack vectors, mitigations, and results | Complete. [EVIDENCE.md](EVIDENCE.md), [SECURITY-TESTS.md](SECURITY-TESTS.md), and the [checkpoint 3 test result][checkpoint-3-evidence]. |
| Report draft with Introduction, Implementation, Security Analysis, and Conclusion | All four sections are present in [REPORT-DRAFT.md](REPORT-DRAFT.md), including methods, results, limitations, challenges, and lessons. |

## Latest verification

On **15 November 2026**, `npm run test:security` passed **113 Node tests,
4 HTTPS browser tests, and the anonymous API/log probe**, with zero failed,
skipped, cancelled, or TODO tests. The retained [evidence][checkpoint-3-evidence]
records the exact UTC times, commands, dependency/browser versions, and source
manifest. Installed direct dependencies match the lockfile, and executable
source hashes are unchanged before/after the run.

[checkpoint-3-evidence]: https://github.com/mazarskov/secure-and-web/blob/345bb8ef809015b8093284982ea60551b0288c87/web-app-security/docs/evidence/latest.json

A separate fresh source copy passed `npm ci --no-audit --no-fund` followed by
`npm run test:security`. Normal server startup in that copy also succeeded:
the page, health endpoint, browser configuration, and Argon2 asset returned
`200` over TLS 1.3; server-source and certificate-key URLs returned `404`.
The bundled certificate was explicitly trusted for these local HTTPS probes.
All accounts, databases, and storage keys used for verification were isolated
from application data. These results apply to the tested Windows installation
and Chromium browser.

The tested executable source digest remains:

```text
529e014e1a0c9789e2bb3fcbf1261a41731b5de76b30c20646daf55ce285b077
```

Documentation is outside this digest. Rerun `npm run test:security` after changing
executable inputs; use [EVIDENCE.md](EVIDENCE.md) to reproduce the checks.

## Encryption architecture finalized

The final choice is the existing hybrid design: browser encryption of entries,
browser wrapping of the per-user vault key, and independent server storage
encryption around both encrypted values. The server never receives the master
password, unwrapped user vault key, or plaintext credential entries through the
application's normal protocol. Its storage key removes only its outer layer.

## Login and registration CSRF protection

Implemented pre-login CSRF protection without changing the hybrid encryption
design or the database schema. Both forms fetch `/api/auth/csrf`, retain its
temporary HttpOnly cookie, and post the returned token in `X-CSRF-Token`.
Origin and JSON-content-type checks are retained. Validation runs before parsing
the body or performing expensive authentication/registration operations.

Temporary sessions have a fixed 15-minute deadline, bounded in-memory storage,
and rate-limited token issuance; settings live in `config.js`. They do not grant
account access. Successful login destroys the temporary session and creates an
independent authenticated session and CSRF token. Registration and failed login
allow legitimate retry. Expired or restart-invalidated cookies are replaced on
the next token fetch. The existing authenticated CSRF guards remain in place.

Validation:

- `npm test`: **87 tests pass**, including 15 new pre-login CSRF cases.
- Missing, malformed, forged, browser-mismatched, duplicated-cookie, expired,
  and consumed pairs fail with `403` on both forms, without account/session writes.
- Cross-origin requests fail even with a valid pair. Valid pairs reach normal
  input validation; registration/login, session rotation, and logout still work.
- Token issuance limits and temporary-session capacity/expiry are tested.
- A separate headless Chrome check used HTTPS and an isolated temporary database:
  token-fetch network failure recovered, real forms sent token headers, browser
  cookies stayed HttpOnly, expired temporary state refreshed, and registration,
  login, local unlock, encrypted entry creation, and logout succeeded. Test data
  and temporary browser tooling were removed. This check is not part of `npm test`.

Reproduce the focused automated checks with:

```bash
node --test test/preauth-csrf.test.js test/authentication.test.js test/registration.test.js
```

## SQL injection verification

Audited all SQL execution paths in authentication, registration, sessions, vault
operations and database initialization. HTTP-derived values already use bound
parameters; no runtime query rewrite was required. Legacy migration, including
its dynamic restoration of trusted trigger definitions, has since been removed.

Added nine tests in `test/sql-injection.test.js`. They cover malformed and
email-shaped SQL payloads, a UNION verifier-substitution attempt, literal
registration of SQL-shaped emails, entry IDs/revisions, binary fields, cookies,
CSRF headers, ownership/sort selectors, and SQL text inside encrypted credentials.
Valid CSRF/session controls let the requests reach their intended validation or
query paths. Schema and complete row snapshots catch unintended changes, and
positive controls demonstrate normal login/registration and encrypted CRUD.

Validation: **9 focused tests pass; all 96 tests pass in the full suite**.
Tests used isolated temporary databases/keys and did not touch application data.
See [SECURITY-TESTS.md](SECURITY-TESTS.md) for the audit inventory, exact payloads,
commands, observed results, and verification limits.

## CSP and reproducible XSS browser tests

Added an enforced CSP from `config.js` and `nosniff` on application responses.
The policy permits same-origin scripts and the WebAssembly-specific compilation
permission needed by Argon2, without inline JavaScript or JavaScript eval.
Generic JSON 404s retain the policy instead of Express replacing it. Existing
safe DOM rendering and HTTP/HTTPS URL validation remain in place.

Added a pinned Playwright development dependency and `npm run test:browser`.
Four HTTPS tests exercise stored HTML/script/event-handler payloads through
registration, login, local unlock, encrypted create/read/update/delete, reload,
password reveal, and locking. A CSP-bypassed test verifies safe rendering
independently and includes a positive unsafe-HTML control. Policy probes verify
blocking of inline code/handlers, eval, foreign scripts/connections, and base
changes. Unsafe URL schemes are rejected before any encrypted write.

Validation: **97 Node tests and all 4 browser tests pass**. Clean `npm ci` and both
test commands were checked in an isolated source copy with Google Chrome
156.0.8078.81 on Windows. The tests create temporary databases/keys and require no
running server. Probe routes and the browser-only CSP bypass are test harness
features, not production routes or switches. Reproduction instructions, exact
payloads, positive controls, and verification limits are in SECURITY-TESTS.md.

## Two-account access-control evidence

Added six integration cases in `test/access-control.test.js`. Each starts with
two accounts registered and signed in through the real API, independent
browser-generated wrapped keys, and distinct encrypted entries. Both A-to-B and
B-to-A attacks use valid sessions/CSRF tokens and known foreign entry IDs/revisions
so ownership checks are exercised directly.

Verified owner-scoped account/list/key responses despite spoofed selectors and
headers; foreign edits/deletes return generic `404`; owner fields are rejected;
ID collisions cannot overwrite another entry; mixed session/CSRF pairs fail;
and missing, forged, expired, or revoked sessions cannot access vault routes.
Schema, account, key, and entry snapshots remain unchanged after rejected actions.
Positive controls verify owner decryption, CRUD, and recovery by re-login.

Validation: **6 focused tests pass; all 103 Node tests pass**. These tests use
temporary databases/keys and loopback HTTP, without touching application data.
Existing guards passed, so no runtime access-control change was needed. The four
HTTPS browser cases remain unchanged and were not rerun for this test/docs step.
See [SECURITY-TESTS.md](SECURITY-TESTS.md#two-account-access-control-verification)
for request patterns, observed results, and scope.

## Structured security logging and error handling

The existing generic errors are retained. Added `src/security-log.js` for one
JSON event per completed security operation or failed HTTP request, including
timestamp, server-generated request ID, operation/outcome/status, direct socket
source address, resolved account ID, and a fixed reason. Responses expose the
matching `X-Request-Id`. Fields are allowlisted; no bodies, raw headers/URLs,
passwords, authentication secrets, keys, ciphertext, session IDs, CSRF tokens,
emails, or raw exceptions are serialized. Forwarded/spoofed metadata is ignored.

Known parser/path errors now return controlled `400`/`413`/`415` JSON; unexpected
errors remain generic `500`. After headers are sent the connection is closed
without invoking Express's raw-error fallback. Interrupted uploads produce one
log-only `499` event. Startup errors use fixed messages. Synchronous sink errors
do not change authorization or HTTP results. Logging does not add persistence,
rotation, alerts, or a browser endpoint.

Validation: **10 focused tests pass; all 113 Node tests and all 4 HTTPS browser
tests pass**. Tests inject distinctive synthetic secrets into inputs/errors and
check that records/responses exclude them. They cover real auth/vault outcomes,
known/unknown account IDs, correlation, guard failures, rate/capacity limits,
malformed requests, database rollback errors, disconnects, context projection,
writer failures, and startup errors. Temporary data remains isolated. Existing
tests use silent writers; dedicated tests capture and inspect actual records.
Details: [SECURITY-TESTS.md](SECURITY-TESTS.md#structured-logging-and-error-handling).

## Consolidated security evidence package

Added `npm run test:security` and [EVIDENCE.md](EVIDENCE.md) as the review entry
point. The runner selects every Node test file, runs the HTTPS browser suite,
and probes a fresh anonymous app for health, authorization denial, headers, and
safe request/log correlation. Existing per-case vectors/results are linked in a
requirement matrix, with explicit CSRF evidence added to SECURITY-TESTS.md.

The retained [checkpoint 3 test result][checkpoint-3-evidence] records **113 Node tests and all
4 browser tests passing**, no skipped/cancelled/TODO cases, a successful anonymous
probe, exact command arguments, environment/dependency versions, and a SHA-256
manifest for the tested working-tree inputs. Direct installed versions match the
lock and source hashes match before/after the run. Raw diagnostics, screenshots,
traces, cookies, credentials, and temporary data/key files are not retained.

Additional integrity checks rejected failed/empty/incomplete/duplicate TAP
summaries and skipped/cancelled/TODO cases. A disposable fixture confirmed that
private/output folders do not affect the source digest, source edits do, and a
missing dependency installation replaces stale success with failed evidence.
The package command uses existing test isolation rather than application data;
its anonymous probe also removes its temporary database/key. Documentation edits
are outside the executable source digest.

## Four-section report draft

Added [REPORT-DRAFT.md](REPORT-DRAFT.md) with Introduction, Implementation,
Security Analysis, and Conclusion as required by Project.pdf §1.3. It covers
the actual components, key roles and hybrid boundary, authentication/session
and CSRF flows, other defences, threat scenarios, recorded results, limitations,
engineering challenges, and lessons. External technical references are primary
sources; implementation claims are tied to repository documentation and the
retained evidence artifact.

### Serialization review

Entry serialization now opens the outer storage envelope once and reuses the
browser ciphertext for both the JSON response and ETag hashing. Hash order and
inputs remain entry ID, crypto version, client nonce, and browser ciphertext.
Mutation revision checks retain their existing behavior.

Current tests cover stale revisions, restart persistence, fresh encrypted schema
initialization, rejection of existing unversioned schemas, and missing/wrong-key
failures. The full evidence package passes with **113 Node tests, 4 HTTPS browser
tests, and the anonymous probe**.

## Submission checklist

- [x] Review the implementation against every checkpoint 3 requirement.
- [x] Verify setup/use instructions, a fresh dependency installation, normal
  HTTPS startup, and the complete isolated security suite.
- [x] Include the progress note, report draft, detailed security cases, and
  retained machine-readable evidence in the checkpoint materials.
- [x] Check local documentation links and the existing incremental commit history.
- [x] Confirm and add the report's author details: Maksim Azarskov, 251668IVCM.
- [ ] Review the report's account of personal experience and lessons before
  handing it in.
- [x] Maintain the full checkpoint 3 report draft in [REPORT-DRAFT.md](REPORT-DRAFT.md)
  with author details, the four required sections, tables, and references.
- [ ] Apply the [TalTech School of IT formatting guidance](https://taltech.ee/en/thesis-and-graduation-it)
  when preparing the final report for submission.
  The [guidelines approved 11 August 2025](https://haldus.taltech.ee/sites/default/files/2025-08/School%20of%20IT_Guidelines%20for%20writing%20and%20formatting%20a%20thesis.pdf)
  specify A4, 2.5 cm top/bottom and 3 cm side margins, Times New Roman 12 pt,
  1.5 line spacing, justified paragraphs, and 12 pt paragraph spacing after.
  Apply the required heading, reference, caption, and page-number formatting.
  The course specification sets the four sections and no page-count limit.
- [x] Check the Markdown draft for readable tables, working references, and the four
  required sections. Keep recorded results tied to their source digest; rerun
  `npm run test:security` if executable inputs change.
- [x] Record the updated checkpoint documents, Markdown report draft, and evidence in a
  meaningful checkpoint commit.
