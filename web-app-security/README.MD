# Secure Password Manager

A password manager for the Web Application Security course, built with Node.js,
Express, SQLite, and vanilla browser JavaScript.

Implemented: registration/login/logout, encrypted credential CRUD, password
masking, automatic vault locking, per-user access controls, CSRF protection, CSP,
and structured security logs. Password generation and MFA remain optional future work.

The HTTPS server keeps redacted audit events in `.runtime/web-app-security/logs/audit/`
at the repository root for up to seven
UTC dates, capped at ten 1 MiB files. It also writes the same events to the
console. [Retention and recovery](docs/OPERATIONS.md#security-logs).

## Run locally

Requirements: Node.js **22 or newer** with npm, Git, and a browser supporting
Web Crypto and WebAssembly. Use Node/npm from the same environment (Windows or
WSL/Linux). Native dependencies may need Python 3 and a C++ toolchain if prebuilts
are unavailable; see [troubleshooting](docs/OPERATIONS.md#troubleshooting).

```bash
git clone https://github.com/mazarskov/secure-and-web
cd secure-and-web/web-app-security
npm ci
npm run setup
npm start
```

`npm run setup` is safe to rerun: it creates the demo key and database only when
they are missing, and otherwise verifies that the existing pair is readable.
For an existing installation, restore the original database and storage key
instead of creating a new pair. Disaster recovery uses
`npm run db:restore -- <snapshot-file>` before startup. You can override the key
path with the absolute `STORAGE_KEY_FILE` environment variable.

Open **<https://127.0.0.1:3000>**. Accept the self-signed certificate warning for
this local demo. The bundled certificate/key are intentionally public; use test
credentials. The demo certificate comes with the checkout.
[Certificate details and regeneration](certs/dev/README.md).

Use `npm run dev` for automatic server restarts. Press `Ctrl+C` to stop the server
and let it close SQLite. [Shutdown behavior](docs/OPERATIONS.md#server-shutdown)
Health check: <https://127.0.0.1:3000/api/health> returns `{"status":"ok"}`.
Normal startup requires an initialized SQLite database. A missing database
volume stops the server before it accepts requests. Dependency versions are
recorded in `package-lock.json`.

## Use the app

1. From **Sign in**, choose **Create an account**. Use an email and a master
   password of at least 12 characters.
2. Return to **Sign in**. After signing in, enter the master password again in
   **Vault** to unlock locally.
3. Create an entry with a title/password and optional URL, username, and notes.
   Reveal, edit, or delete it using the entry buttons.
4. **Lock vault** clears displayed entries while keeping the account signed in.
   Inactivity locks the vault after five minutes by default; reload also locks it.
5. **Log out** revokes the account session. Session changes/logout in another tab
   lock this tab too. Use one hostname consistently so cookies are shared.

## Encryption and storage

The final design is **hybrid encryption**:

- The browser encrypts entries with a per-user vault key and wraps that key using
  a separate key derived from the master password.
- The server adds independent AES-256-GCM encryption around the browser ciphertext
  and already-wrapped vault key before SQLite storage, removing only its own layer
  on reads. The master password and unwrapped vault key stay in the browser.

All generated demo files are grouped under `.runtime/web-app-security/` at the
repository root: `database/` contains SQLite, `logs/` contains audit output,
`session-authority/` contains revocation state, and `secrets/` contains the
server storage key. The key remains outside the application and database
directories; back it up separately from SQLite. Git ignores the whole runtime
folder, and deleting it resets all local demo data.
[Backup and recovery instructions](docs/OPERATIONS.md#database-and-server-key-recovery).

| Table | Stores |
| --- | --- |
| `users` | Account ID, unique email, salted authentication verifier, creation time. |
| `vault_keys` | Per-user encrypted vault key, KDF metadata, nonce, format version. |
| `vault_items` | Owner-linked encrypted entries, nonce, version, timestamps. |
| `sessions` | Hashed session IDs, owner, activity times, absolute expiry. |
| `login_throttle` | Keyed account identifiers and expiry times for login failures and cooldowns. |

### Table schemas

<details>
<summary>Expand the full SQLite schema</summary>

The schema below matches [src/db.js](src/db.js), including constraints and indexes.

```sql
CREATE TABLE IF NOT EXISTS users (
		id TEXT PRIMARY KEY NOT NULL,
		email TEXT NOT NULL COLLATE NOCASE UNIQUE,
		auth_verifier TEXT NOT NULL,
		created_at INTEGER NOT NULL DEFAULT (unixepoch())
) STRICT;

CREATE TABLE IF NOT EXISTS vault_keys (
		user_id TEXT PRIMARY KEY NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		kdf_salt BLOB NOT NULL CHECK (length(kdf_salt) >= 16),
		kdf_parameters TEXT NOT NULL CHECK (json_valid(kdf_parameters)),
		wrapped_dek BLOB NOT NULL CHECK (length(wrapped_dek) = 80),
		wrapping_nonce BLOB NOT NULL CHECK (length(wrapping_nonce) = 12),
		crypto_version INTEGER NOT NULL CHECK (crypto_version > 0)
) STRICT;

CREATE TABLE IF NOT EXISTS vault_items (
		id TEXT PRIMARY KEY NOT NULL,
		user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		ciphertext BLOB NOT NULL CHECK (length(ciphertext) >= 16),
		nonce BLOB NOT NULL CHECK (length(nonce) = 12),
		crypto_version INTEGER NOT NULL CHECK (crypto_version > 0),
		created_at INTEGER NOT NULL DEFAULT (unixepoch()),
		updated_at INTEGER NOT NULL DEFAULT (unixepoch())
) STRICT;

CREATE TABLE IF NOT EXISTS sessions (
		session_id_hash TEXT PRIMARY KEY NOT NULL CHECK (length(session_id_hash) = 64),
		user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		created_at INTEGER NOT NULL DEFAULT (unixepoch()),
		last_activity_at INTEGER NOT NULL DEFAULT (unixepoch()),
		absolute_expiry INTEGER NOT NULL,
		CHECK (last_activity_at >= created_at),
		CHECK (absolute_expiry > created_at)
) STRICT;

CREATE INDEX IF NOT EXISTS vault_items_user_id ON vault_items(user_id);
CREATE INDEX IF NOT EXISTS sessions_user_id ON sessions(user_id);
CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions(absolute_expiry);

CREATE TABLE IF NOT EXISTS login_throttle (
		account_key BLOB NOT NULL,
		expires_at INTEGER NOT NULL,
		is_cooldown INTEGER NOT NULL CHECK (is_cooldown IN (0, 1))
) STRICT;
CREATE INDEX IF NOT EXISTS login_throttle_account ON login_throttle(account_key, is_cooldown, expires_at);
CREATE INDEX IF NOT EXISTS login_throttle_expiry ON login_throttle(expires_at);
```

</details>

## Configuration

Edit [config.js](config.js), then restart the server and reload the browser.
`public` contains browser policy/limits; `server` contains paths, session/rate
limits, CSP, and verifier settings. `protocol` contains persisted KDF metadata;
changing it requires a migration. [Configuration reference](docs/OPERATIONS.md#configuration).

## Tests

```bash
npm test                            # Node tests
npx playwright install chromium     # only needed for browser tests
npm run test:browser                 # HTTPS browser tests
```

Tests use temporary databases/keys and do not require a running app server.
The browser runner prefers Playwright Chromium and otherwise tries installed
Google Chrome. [Browser setup](docs/OPERATIONS.md#troubleshooting) and
[attack payloads, results, and verification limits](docs/SECURITY-TESTS.md).
`npm run test:security` runs both suites and saves a sanitized result with source
hashes and environment details; see the [evidence package](docs/EVIDENCE.md).

## Documentation

- [Architecture, cryptography, and threat model](docs/DESIGN.md).
- [API routes, payloads, CSRF/session flow, and error codes](docs/API.md).
- [Configuration, troubleshooting, recovery, and logs](docs/OPERATIONS.md).
- [Final project report](docs/FINAL-REPORT.md).
- [Checkpoint 2 verification](docs/CHECKPOINT-2-PROGRESS.md).
- [Checkpoint 3 progress, verification, and submission checklist](docs/CHECKPOINT-3-PROGRESS.md).
