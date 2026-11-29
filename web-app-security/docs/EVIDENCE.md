# Security evidence package

The [final report](FINAL-REPORT.md) uses this package to connect implemented
controls to the recorded checks.

## Reproduce the package

From `web-app-security`, using Node/npm from one operating-system environment:

```bash
npm ci
npx playwright install chromium
npm run test:security
```

The browser install is unnecessary if a supported Google Chrome is already
installed; the harness tries Chrome when Playwright Chromium is absent. See
[browser setup](OPERATIONS.md#troubleshooting) for channel/Linux dependencies.
Do not start the application separately. Existing test fixtures and the final
probe use their own temporary SQLite/key files and ephemeral loopback ports.

The command runs every `test/*.test.js`/`*.test.mjs`/`*.test.cjs` file and the HTTPS
browser suite using Node's TAP reporter. It then makes anonymous health/vault
requests against a fresh isolated app. The selected test files and exact argument
arrays are saved in the result. See [Node test reporter documentation](https://nodejs.org/docs/latest-v24.x/api/test.html#test-reporters).

## Retained artifact

[`evidence/latest.json`](evidence/latest.json) is the current generated artifact.
The verified run contains **140 passing Node tests, 6 passing HTTPS browser tests,
and a passing anonymous smoke probe**, with no failed/skipped/cancelled/TODO tests.
The retained run completed on **30 November 2026 at 00:03:31 EET**
(29 November at 22:03:31 UTC), using Node 24.21.0, npm 11.19.0, and Chromium 158.0.8127.37 on
Windows x64. The [final report](FINAL-REPORT.md#31-verification-results) also
records a separate clean installation and normal HTTPS startup.
It records:

- UTC run times, Node/npm/platform/architecture, dependency versions, and browser version.
- A SHA-256 manifest/digest of the working-tree source, config, package/lock files,
  tests/tooling, and intentionally public development certificate pair.
- Exact test commands, exit statuses, counts, and durations.
- Before/after source consistency and installed direct-dependency/lock checks.
- A validated `401` response, CSP/cache/correlation headers, and a real safe
  anonymous security event, plus a successful health control.

Raw stdout/stderr, assertion diagnostics, screenshots, traces, cookies, account
fixtures, and temporary database/key files are not retained. Only TAP summary
numbers and a numeric browser version are extracted from child output. The probe
is saved only if its anonymous response and nine-field event match the expected
safe shape; unexpected bodies/logs are discarded.

The source digest describes actual files, including uncommitted source changes;
`baselineCommit` is context, not a claim that HEAD alone produced this result.
Standard `data/`, `secrets/`, `node_modules/`, and documentation/output directories
are outside the source inventory. Installed direct versions are compared with
the lockfile; this does not hash the complete dependency installation.

The runner rejects failed exits, empty/incomplete summaries, and any failed,
skipped, cancelled, or TODO checks. A browser failure cannot silently become a
successful run. A failed verification writes a failed result instead of leaving
a stale success. If writing the artifact itself fails, the command fails and an
older artifact must not be treated as current. If the result is unsuccessful, run `npm test` or
`npm run test:browser` for detailed local diagnostics; those diagnostics are not
copied into the retained report.

Rerun after changing executable inputs. To compare the current source to a saved
report without rerunning tests:

```bash
node -e "const fs=require('node:fs'); const {sourceSnapshot}=require('./scripts/security-evidence.cjs'); const r=JSON.parse(fs.readFileSync('docs/evidence/latest.json')); const same=r.source?.sha256===sourceSnapshot().sha256; console.log(same?'Source matches recorded run':'Source changed; rerun verification'); process.exitCode=same?0:1;"
```

## Requirement-to-evidence map

| Requirement/control | Cases and mitigation | Reproduction/source |
| --- | --- | --- |
| Prepared/parameterized SQL and injection attempts | SQLI-01–09: rejected/literal payloads; bound data, no unintended writes or schema changes | `test/sql-injection.test.js`; [SQL audit/cases](SECURITY-TESTS.md#sql-injection-audit) |
| XSS defence and CSP | XSS-01–03, CSP-01: safe DOM sinks/URL validation and enforced CSP, with independent positive controls | `browser-tests/security.cjs`, `test/security-headers.test.js`; [browser evidence](SECURITY-TESTS.md#csp-and-xss-browser-verification) |
| CSRF protection on forms/mutations | CSRF-01–07: session-bound tokens, same-origin JSON, expiry, single session issuance for overlapping logins, and successful owner operations | `test/preauth-csrf.test.js`, `test/authentication.test.js`, `test/vault-items.test.js`; [CSRF cases](SECURITY-TESTS.md#csrf-verification) |
| Per-user access on every vault operation | ACL-01–06: session-derived ownership, valid-guard foreign-ID attacks, unchanged records, positive owner CRUD | `test/access-control.test.js`; [two-account evidence](SECURITY-TESTS.md#two-account-access-control-verification) |
| Structured logging and safe errors | LOG-01–07, ERR-01–03: fixed metadata projection, request correlation, redaction and failure tests | `test/security-logging.test.js`; [logging/error evidence](SECURITY-TESTS.md#structured-logging-and-error-handling) |
| Server shutdown | Request draining, a bounded deadline, and explicit SQLite closure | [`test/shutdown.test.js`](../test/shutdown.test.js); [shutdown behavior](OPERATIONS.md#server-shutdown) |
| Audit log retention and rotation | Byte and date boundaries, concurrent HTTPS requests, interrupted writes, disk-full recovery, and restart with a missing file or vault key. | [Audit failure cases](SECURITY-TESTS.md#audit-file-failure-tests) |
| Deployment recovery | Missing storage volume, restored sessions, lost save confirmations, live WAL backups, registration under `SQLITE_FULL`, and clock jumps. | [Before-and-after results](SECURITY-TESTS.md#deployment-recovery-tests) |
| Storage key separation | Restore a database-only backup, supply its original key, and verify stored records. Check that directory aliases and hard links cannot put the key inside a database backup. | [Storage tests](../test/storage-crypto.test.js) |
| Per-account login cooldown | Verify address normalization, independent accounts, restart persistence, deadline expiry, and session denial when verification overlaps the start of a cooldown. | [Authentication tests](../test/authentication.test.js) |
| Hybrid crypto, storage, and sessions | Reference vectors, GCM/AAD tampering, fresh schema creation, rejection of unversioned schemas, key recovery, expiry/rotation, conflict/lock races | Remaining crypto, DB, session, and vault tests listed in the artifact; [design](DESIGN.md) |

Each detailed case records its attempted vector, expected/observed behavior, and
mitigation. The artifact supplies a current aggregate result for that tested
source snapshot rather than replacing the case descriptions with a pass count.

## Scope

Most Node integration tests and the anonymous probe use loopback HTTP. The
shutdown integration tests and the browser suite use HTTPS with the bundled
development certificate accepted inside the isolated test environment. This
demonstrates local TLS with a development identity.
Tests cover the documented routes/payloads on the recorded Windows/Chromium setup,
not all browsers, deployment environments, or possible attacks. The artifact is
a local verification record, not a signed audit or a production penetration test.
