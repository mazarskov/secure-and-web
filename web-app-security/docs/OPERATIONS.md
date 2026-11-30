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
| `server` | Host/port, TLS minimum and certificate paths, database path, CSP, session/pre-login limits, throttling, body sizes, and Argon2 verifier cost. |
| `protocol` | Stored format-v1 KDF parameters; compatibility values requiring a migration if changed. |

Session/pre-login durations use seconds; vault/rate-limit timers use milliseconds.
Password/payload limits use bytes, and entry-field lengths use UTF-16 code units.
Registration's password minimum counts Unicode code points. For example,
`VAULT_IDLE_MS: 2 * 60 * 1000` selects two minutes. Messages and browser field
limits read the same configuration as validation.

The backend imports configuration directly. Browser modules use
`public/settings.mjs` and an ESM projection at `/config.js`, which exposes only
`public` and `protocol`. `RUNTIME_DIRECTORY` resolves relative to the app, and
`DATABASE_FILE` resolves inside that runtime directory. These paths are therefore
independent of the launch directory. To override the demo key, set
`STORAGE_KEY_FILE` in the server environment.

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

The default database is `.runtime/web-app-security/database/password-manager.sqlite`
at the repository root; SQLite requires no separate server or manual schema setup.
Foreign keys and STRICT tables enforce
storage constraints; WAL supports concurrent reads. See the README's
[table schemas](../README.MD#table-schemas) and [src/db.js](../src/db.js).

The default demo database reads a regular 32-byte key from
`../.runtime/web-app-security/secrets/server-storage.key`, relative to the app.
Git ignores the runtime directory. Exclude its `secrets/` subtree from database
backups and back the key up separately. For a custom database path, supply an explicit key path.
`STORAGE_KEY_FILE` takes an absolute path outside both the application and
database directories. A read-only secret mount works. A separately managed
mount also separates the key from a full-disk image of the app host.

Use a private destination directory before copying or generating a key. On
Windows, restrict its ACL to the server identity and authorized operators. On
POSIX, use directory mode 0700 and key mode 0600. Run the commands below from
`web-app-security/`. They use the demo path unless `STORAGE_KEY_FILE` is set.

**Existing vault.** Stop the server and make a consistent database backup and
a separate protected key backup. Earlier versions used
`secrets/server-storage.key` for the default database or `.server-storage.key`
beside a custom database. Copy the original key to the configured destination.
For the former default, run this from the app directory in either shell:

```sh
node -e "const fs = require('node:fs'), dst = process.env.STORAGE_KEY_FILE || '../.runtime/web-app-security/secrets/server-storage.key'; fs.mkdirSync(require('node:path').dirname(dst), { recursive: true, mode: 0o700 }); fs.copyFileSync('secrets/server-storage.key', dst, fs.constants.COPYFILE_EXCL)"
```

Start the app, unlock the existing vault and verify an entry. After successful
recovery, retire the legacy key copy. Older backups containing the key still
need protection. A custom key path must also be set in the service environment.

**Brand-new vault only.** The normal demo setup provisions a fresh key and
initializes SQLite in one step. It verifies an existing pair without replacing it:

```sh
npm run setup
```

Back up the original server key securely and separately alongside a matching,
consistent database backup. A database without that key cannot be opened, even
with the correct master password. Missing, malformed, or wrong keys make startup
fail; the app does not silently replace keys protecting existing records.

**Live backup.** From the app directory, run
`npm run db:backup -- <new-snapshot-file>` with access to the original key.
SQLite's online backup API includes committed changes still in the write-ahead
log and produces a consistent snapshot while edits continue. The command
authenticates stored envelopes, checks SQLite integrity and foreign keys, and
clears session rows from the copy. It publishes the verified file with an
exclusive hard link in the destination filesystem. Use a private filesystem
that supports hard links, outside `public/` and separate from the key.

**Restore.** Stop the app. Preserve the current database and any matching
`-wal`, `-shm` or `-journal` files together in a separate location. With
the destination vacant and the original key configured, run
`npm run db:restore -- <snapshot-file>`. The command also clears sessions
from older snapshots. It refuses to replace an existing database or publish
over leftover sidecars. Start the server, sign in, unlock and verify an entry.

**Session state.** The live server keeps a second copy of each active session
ID hash in `.runtime/web-app-security/session-authority/`, outside the vault
database directory.
A session needs a matching grant there. Logout, rotation and deletion remove
the corresponding grant. If an old vault database is put back at the same
path, the current grants still enforce later logouts. Ordinary restarts retain
current grants. Give the service account write access to this private directory
and exclude it from disaster recovery. Rolling back the entire host and both
stores together also rolls back their record of revocation. Use the restore
command to require fresh authentication in that case. The first start after
this upgrade requires existing users to sign in again.

Server-key rotation is not automated. Do not overwrite the key file: rotation
needs a controlled old-key/new-key re-encryption procedure and matching backups.
See [DESIGN.md](DESIGN.md#server-storage-encryption) for the outer envelope format.

## Database initialization and local reset

For a **new** demo installation, run `npm run setup`. For an externally managed
key, provision it first and run `npm run db:init`. Initialization creates the
current schema and sets `PRAGMA user_version = 1`. Normal
startup requires the initialized database and exits before HTTPS listens if
the database is missing or empty. For an established deployment with a missing
volume, reattach the volume or restore its backup. Reopening a current database preserves its records
and authenticates stored envelopes before accepting requests. Existing
unversioned/version-0 schemas and unknown future storage versions are rejected;
legacy migration and automatic migration backups have been removed.

To reset local test data, stop the server, then delete the configured SQLite
file and any matching `-wal`, `-shm`, or `-journal` sidecars. The default is
`.runtime/web-app-security/database/password-manager.sqlite` at the repository
root. Run `npm run db:init` to deliberately create an empty database before
starting again. To reset the entire local demo, remove
`.runtime/web-app-security/` and rerun `npm run setup`. Database deletion does
not guarantee physical erasure
from storage media or existing backups.

## Security logs

The HTTPS server writes each redacted event as one JSON line to stdout and to
`.runtime/web-app-security/logs/audit/` at the repository root. Startup and
shutdown messages stay on the console. Git ignores the runtime directory, and Express serves public
assets from a separate directory. The files contain source IP addresses and
internal account IDs. Restrict access to the service account and authorized
operators. Newly created directories request mode 0700 and files request 0600
on POSIX. On Windows, set the ACL on the log directory before running the app.

The active file is `audit-YYYY-MM-DD-current.jsonl`, dated in UTC. When the
next complete line would exceed 1 MiB, the server gives the full file an
eight-digit sequence number. The first event on a new UTC day opens that
day's file. A restart on the same day resumes the active file if it has room.

The server keeps today and the preceding six UTC dates. At most ten managed
files fit in the directory, including the active file. A busy day can therefore
shorten the available history. Cleanup runs on startup, at UTC midnight even
when idle, and when opening a new file. The logger manages only regular files
with its reserved names. Other files in the directory are outside the policy.
The limits are `AUDIT_LOG_MAX_BYTES`, `AUDIT_LOG_MAX_FILES`, and
`AUDIT_LOG_RETENTION_DAYS` in `config.js`. The demo uses one HTTPS process
per log directory and serializes local file writes.

While the process runs, the logger compares wall-clock time with elapsed time
from a monotonic clock. A discrepancy over five minutes produces one warning per
incident. File dates and retention then follow elapsed time until the clocks
agree again. Event timestamps still record the host's reported UTC time.
After a genuine shutdown, startup applies retention using the current clock.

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

If the disk fills or the file becomes unwritable, stdout continues to receive
events. Stderr reports `Audit file unavailable. Security events continue on stdout.`
once per outage. The next event retries the file. Events missed on disk during
an outage remain available only from captured stdout. File logging resumes
after writes succeed, and a later outage produces a new warning.

After an interrupted write, the server preserves earlier complete lines,
finishes a complete object missing its newline, and removes an incomplete
last object. Deleting the active file causes the next event to create a fresh
one. Its deleted contents require an independent copy to recover. A missing
vault storage key prevents HTTPS startup before log maintenance begins.
See the [failure tests](SECURITY-TESTS.md#audit-file-failure-tests).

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
