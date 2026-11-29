# Configuration and recovery

Basic installation and usage are in the [README](../README.MD). This guide covers
configuration, troubleshooting, and preserving encrypted data when moving or
restoring an installation. Commands assume the `web-app-security` directory.
For a reproducible test/evidence run, use `npm run test:security`; see
[EVIDENCE.md](EVIDENCE.md) for output, source matching, and verification limits.

## Configuration

Edit [config.js](../config.js), then restart the server and reload the browser.

| Group | Settings |
| --- | --- |
| `public` | Vault idle timeout, password/email policy, entry-field limits, and maximum serialized entry bytes. |
| `server` | Host/port, TLS minimum and certificate paths, database/server-key paths, CSP, session/pre-login limits, throttling, body sizes, and Argon2 verifier cost. |
| `protocol` | Stored format-v1 KDF parameters; compatibility values requiring a migration if changed. |

Session/pre-login durations use seconds; vault/rate-limit timers use milliseconds.
Password/payload limits use bytes, and entry-field lengths use UTF-16 code units.
Registration's password minimum counts Unicode code points. For example,
`VAULT_IDLE_MS: 2 * 60 * 1000` selects two minutes. Messages and browser field
limits read the same configuration as validation.

The backend imports configuration directly. Browser modules use
`public/settings.mjs` and an ESM projection at `/config.js`, which exposes only
`public` and `protocol`. Never put secrets in tracked configuration. Database and
server-key paths resolve relative to the project, not the launch directory.

Numeric settings must be positive integers. Invalid timers, unsupported TLS or
crypto formats, and a vault body cap too small for Base64-expanded ciphertext
fail during configuration loading. Keep limits high enough to read existing
records. Fixed AES-GCM sizes, cookie flags, labels, and schema constraints are
format/security invariants rather than routine tuning knobs.

Changing `AUTH_HASH_OPTIONS` affects new verifiers; existing encoded verifiers
retain their own parameters. Do not change `protocol.KDF_PARAMETERS` for existing
accounts without a migration: the current implementation accepts one exact
profile and needs the original metadata to recover keys.

## Health checks and development HTTPS

After accepting the local certificate warning, open
<https://127.0.0.1:3000/api/health>. Expected response: `{"status":"ok"}`.

To verify it in a terminal while trusting only the bundled certificate:

```bash
curl --cacert certs/dev/localhost.pem https://127.0.0.1:3000/api/health
```

Use `curl.exe` in PowerShell. If Windows curl reports
`CRYPT_E_NO_REVOCATION_CHECK`, add `--ssl-revoke-best-effort`; certificate and
hostname checks remain enabled. The certificate covers localhost, 127.0.0.1,
and ::1; the server binds to 127.0.0.1. Its deliberately public development key
stays outside `public/`. For validity and OpenSSL regeneration instructions, see
[certs/dev/README.md](../certs/dev/README.md).

## Server shutdown

Press `Ctrl+C` in the server terminal. The server stops accepting connections,
gives active HTTPS requests up to five seconds to finish, and closes SQLite.
It logs `Server stopped.` after a clean shutdown. If the grace period expires,
it closes the remaining connections, logs the timeout, and sets exit status 1.

The same handler runs for Windows `Ctrl+Break` and for `SIGTERM` or `SIGHUP` when
the platform delivers those signals. Force-kills bypass application cleanup.
On Windows, `npm.cmd start` can show `Terminate batch job (Y/N)?` after Node has
stopped. `node src/server.js` starts the server directly in the terminal.

## Database and server-key recovery

The default database is `data/password-manager.sqlite`; SQLite requires no
separate server or manual schema setup. Foreign keys and STRICT tables enforce
storage constraints; WAL supports concurrent reads. See the README's
[table schemas](../README.MD#table-schemas) and [src/db.js](../src/db.js).

The independent server storage key defaults to `secrets/server-storage.key`.
First startup generates its 32 random bytes when no server-encrypted records
exist. The ignored `secrets/` directory and key must stay outside `public/`.
Restrictive POSIX modes are requested; use appropriate filesystem ACLs on Windows.
Unlike the bundled TLS development key, this key is private. Never commit it or
put it in configuration, responses, or logs.

Back up the original server key securely and separately alongside a matching,
consistent database backup. A database without that key cannot be opened, even
with the correct master password. Missing, malformed, or wrong keys make startup
fail; the app does not silently replace keys protecting existing records.

For a simple offline move or restore:

1. Stop the app and any other processes writing the database.
2. Preserve the complete SQLite database state, including any `-wal`/`-shm`
   sidecar files present, and the original server key. Avoid copying a live
   database file alone; committed data may still be in its WAL.
3. Restore the matching files to their configured paths with private permissions.
4. Start the app, sign in, unlock, and verify entries before discarding backups.

Server-key rotation is not automated. Do not overwrite the key file: rotation
needs a controlled old-key/new-key re-encryption procedure and matching backups.
See [DESIGN.md](DESIGN.md#server-storage-encryption) for the outer envelope format.

## Database initialization and local reset

Startup creates the current schema directly in a new or empty database and sets
`PRAGMA user_version = 1`. Reopening a current database preserves its records
and authenticates stored envelopes before accepting requests. Existing
unversioned/version-0 schemas and unknown future storage versions are rejected;
legacy migration and automatic migration backups have been removed.

To reset local test data, stop the server, then delete the configured SQLite
file and any matching `-wal`, `-shm`, or `-journal` sidecars. The default is
`data/password-manager.sqlite`. The next `npm start` recreates an empty database;
register a new account to test it. The independent server storage key may remain
in place and be reused. Database deletion does not guarantee physical erasure
from storage media or existing backups.

## Security logs

While the app runs, security events are emitted as JSON lines to standard output.
Normal startup/status messages remain separate human-readable messages. There is
no automatic log file, database log table, log browser endpoint, retention/rotation
service, or alerting system. A deployment can collect stdout; protect collected
logs because source addresses and account IDs are operational user data.

Authentication/CSRF/session requests and vault operations are logged on success
and rejection. Other HTTP failures are logged too; healthy static/health requests
are omitted. Each event records UTC timestamp, server-generated request ID,
operation, outcome, status, method, socket source address, account ID when resolved,
and a fixed reason. `X-Request-Id` in the response matches the event. Client request
IDs, forwarded-address headers, owner headers, and raw URLs cannot replace these
values. The source is the direct socket peer; proxy deployment would require a
separate trusted-proxy design.

Bodies, query strings, raw headers/cookies, emails, authentication secrets,
passwords, encryption material/ciphertext, session IDs, tokens, and raw errors are
not passed to the log writer. Only allowlisted fields/reason labels are projected
into JSON. Account IDs come from server lookups/session resolution; they can be
null on anonymous requests or failures before authentication runs.

Malformed JSON, oversized bodies, invalid paths, and unsupported/invalid body
encodings return controlled 4xx JSON. Unexpected errors return generic `500`
responses. Startup failures use fixed messages instead of echoing exceptions.
If headers were already written, the connection closes without an Express stack
dump. An interrupted connection is logged once with synthetic status `499` and a
fixed reason; it does not result in a new response to the disconnected browser.

The logger catches synchronous writer exceptions and emits at most one fixed
`Security log output failed.` notice per app instance without changing request
authorization/results. This is best-effort output, not durable audit storage;
operators must monitor their collection pipeline. Tests deliberately exercise
this notice. Other tests inject silent writers to keep routine output concise.
For examples and redaction checks, see [SECURITY-TESTS.md](SECURITY-TESTS.md#structured-logging-and-error-handling).

## Troubleshooting

- If port 3000 is occupied, stop the conflicting process or set another `PORT`.
- Use one hostname consistently; localhost and 127.0.0.1 have separate cookies.
- Use Node/npm from one environment. Do not share installed native modules
  between Windows and WSL/Linux; run `npm ci` in the environment you use.
- If native-module prebuilts are unavailable, install Python 3 and a C++ toolchain
  (Visual Studio C++ Build Tools on Windows; make and GCC/Clang on Linux).
- If browser tests cannot launch, install Chromium with
  `npx playwright install chromium`; Linux may need `--with-deps`. Installed Google
  Chrome is also supported. Set `BROWSER_CHANNEL=chrome` explicitly if desired
  (PowerShell: `$env:BROWSER_CHANNEL = "chrome"`). Browser tests require the
  development dependencies; a browser download is not needed to run the app.
