# API reference

The browser and API share one HTTPS origin. Binary JSON fields use canonical
Base64. Authentication/vault responses use `Cache-Control: no-store`.
The API never accepts the master password or plaintext credential fields.
Responses include a server-generated `X-Request-Id` for correlation with security
logs. Client-provided request IDs are ignored; response-body formats are unchanged.

## Routes

| Method | Route | Behavior |
| --- | --- | --- |
| GET | `/api/health` | Returns `{ "status": "ok" }`. |
| GET | `/api/auth/csrf` | Issues/reuses a temporary browser cookie and returns `{ csrfToken }`. |
| GET | `/api/auth/parameters?email=...` | Returns `{ kdfSalt, kdfParameters }`; unknown accounts receive stable decoys within a server run. |
| POST | `/api/auth/register` | Creates an account and encrypted key record; returns `201` and `{ user: { id, email } }`. |
| POST | `/api/auth/login` | Verifies credentials, rotates the session, and returns `{ user: { id, email }, csrfToken }`. |
| GET | `/api/auth/me` | Returns the authenticated account and session-bound CSRF token. |
| POST | `/api/auth/logout` | Revokes the session, clears its cookie, and returns `204`. |
| GET | `/api/vault/key` | Returns the session owner's wrapped key and public KDF metadata. |
| GET | `/api/vault/items` | Returns `{ userId, items }`, scoped to the session owner. |
| POST | `/api/vault/items` | Returns `201` for a new entry or `200` for an exact retry by its owner, with `{ userId, item }`. |
| PUT | `/api/vault/items/:id` | Replaces an owned encrypted entry; returns `{ userId, item }`. |
| DELETE | `/api/vault/items/:id` | Deletes an owned entry; returns `204`. |

Vault routes require authentication. Owner IDs come from the verified session,
never query parameters or request bodies. There is no individual-entry GET route;
the client reads entries through the owner's list. Vault unlocking/locking happens
locally in the browser, without a server unlock endpoint.

## Request protection and sessions

Every POST/PUT/DELETE request requires `Content-Type: application/json` and an
`Origin` matching the server's scheme and host. No cross-origin read permissions
are granted. API clients must explicitly preserve cookies and send the headers
that the browser supplies automatically.

Before registration/login, fetch `/api/auth/csrf` and preserve `__Host-preauth`.
Send the returned token in `X-CSRF-Token`. This temporary session does not
authenticate an account; it expires after 15 minutes by default. Failed login and
registration retain it for retry. After verifying the password, login rechecks
that the temporary session is still active. A successful login consumes it and
clears its cookie. Fetch again before the next submission to recover from expiry,
restart, or consumption by another login.

Authenticated mutations instead require `__Host-session` and its own
`X-CSRF-Token`, returned by login or `/api/auth/me`. Both cookie types use Secure,
HttpOnly, SameSite=Strict, Path=/, and no Domain. Authenticated cookies have no
persistent expiry; SQLite enforces 15-minute idle and 8-hour absolute lifetimes.
Only ID hashes are stored. Session rotation revokes the previous cookie presented
by that browser; other sessions remain independent. Valid account sessions
survive server restarts, while temporary pre-login sessions do not.

Login, `/api/auth/me`, and protected vault responses include
`X-Session-Expires-At` as Unix seconds, capped by idle and absolute expiry. The
browser uses this hint for local locking; authorization is still checked on the
server. Tokens never appear in URLs or localStorage/sessionStorage.

## Registration and login payloads

The browser requires at least 12 Unicode code points and at most 1024 UTF-8 bytes
for registration passwords, preserving spaces and Unicode without normalization.

| Registration field | Format |
| --- | --- |
| `email` | ASCII email, at most 254 characters after trimming; normalized lowercase. |
| `authenticationSecret` | Base64 encoding of the browser-derived 32-byte secret. |
| `kdfSalt` | Base64 encoding of 16 bytes. |
| `kdfParameters` | Exact supported format-v1 object below. |
| `wrappedDek` | Base64 encoding of 48 bytes: browser-wrapped vault key plus tag. |
| `wrappingNonce` | Base64 encoding of 12 bytes. |
| `cryptoVersion` | Integer `1`. |

```json
{"algorithm":"argon2id","version":19,"memoryKiB":65536,"iterations":3,"parallelism":1,"hashLength":32,"formatVersion":1}
```

The server hashes the authentication secret with independently salted Argon2id;
it does not store the secret itself. User/key writes are atomic. Unexpected
fields are rejected, and registration does not create an authenticated session.
Email ownership is not verified. The server validates the wrapped key's shape,
but cannot authenticate its inner browser encryption.

Login accepts only `{ email, authenticationSecret }`. The browser first obtains
the email's KDF metadata and reproduces the secret. Wrong credentials and unknown
accounts both return generic `401` responses; unknown accounts still undergo a
dummy verification. Registration password policy is checked in the browser
because the server cannot measure the original password from its derived secret.

## Wrapped key and encrypted entries

`GET /api/vault/key` returns `userId`, `kdfSalt`, `kdfParameters`, `wrappedDek`,
`wrappingNonce`, and `cryptoVersion`. It removes the server storage envelope but
does not unwrap the user key. Missing keys return `404`; missing/expired sessions
return `401`. The browser validates ownership and crypto metadata before local
unwrapping. See [DESIGN.md](DESIGN.md) for the key hierarchy and AAD formats.

Create/update bodies contain exactly `{ id, ciphertext, nonce, cryptoVersion: 1 }`.
IDs are lowercase UUID v4; updates must match the path ID. Nonces contain 12 bytes;
ciphertext contains 17–16,400 bytes with the default 16 KiB plaintext limit.
Returned items also include `createdAt`, `updatedAt` (Unix seconds), and `etag`.
The POST/PUT response also sets the `ETag` header.

A new entry returns `201`. Retrying the same POST with the owner's original
ID, nonce and ciphertext returns `200` with the existing item and ETag. A
different envelope at that ID returns `409`. The browser retains the encrypted
request in memory until confirmation, reset or lock. On retry it can confirm
the first save or report that it completed on the second attempt. If the draft
changed, it applies those edits with the confirmed revision.

PUT/DELETE require `If-Match` containing the item's quoted ETag. DELETE accepts an
empty JSON object. ETags hash the ID, version, client nonce, and client ciphertext;
transactional comparisons prevent stale overwrites. They are unchanged by server
storage re-encryption. Current per-account nonce reuse is rejected; historical
nonces are not retained, so clients must always generate fresh secure randomness.
Session verification follows bounded body parsing for vault mutations, preventing
an upload from retaining authorization after logout.

Browser field limits default to title 200, URL 2048, username 320, password 1024,
and notes 4096 UTF-16 code units; serialized UTF-8 JSON is capped at 16 KiB. Title
and password are required. URLs use HTTP/HTTPS and are displayed as text. The
server receives opaque ciphertext, so it cannot inspect those inner fields.

## Errors and limits

| Status | Meaning |
| --- | --- |
| `400` | Invalid input, metadata, revision format, JSON, path encoding, or compressed body. |
| `401` | Invalid login credentials or missing/expired authenticated session. |
| `403` | Missing/foreign Origin or invalid CSRF token. |
| `404` | Missing/foreign entry, missing key, or unknown route. |
| `409` | Unavailable account/entry ID or reused nonce. |
| `412` | Entry changed since the supplied revision. |
| `413` | Body exceeds 4 KiB for auth or 24 KiB for vault mutations. |
| `415` | A mutation was not sent as JSON, or its content encoding/charset is unsupported. |
| `428` | Missing `If-Match` revision. |
| `429` | IP rate limit or account cooldown. `Retry-After` gives seconds to wait. |
| `503` | Hashing or temporary-session capacity exhausted; includes a retry hint. |
| `500` | Generic internal failure, without stack traces or SQL details. |

Defaults per IP per 15 minutes: registration 5, login 10, KDF metadata 30, and
CSRF-token requests 60. Registration and login each allow two concurrent expensive
operations; pre-login storage holds at most 1000 sessions. In-memory limits reset
on restart. Change policies in [config.js](../config.js), not this reference.

Ten failed credential checks for the same normalized email in a rolling
15-minute window start a 60-second cooldown across client addresses. The tenth
failure and attempts during the cooldown receive the same generic 429 for both
registered and unregistered addresses. A blocked attempt leaves the deadline
fixed. A successful login clears earlier failures for that address. SQLite
preserves the account cooldown across restarts. Both limits apply independently,
so an IP address can still be rate-limited after its account cooldown expires.

Internal errors remain generic. If an error occurs after response headers have
already been sent, the connection is closed rather than delegating a raw error
to Express's default handler. Interrupted connections may appear in logs with
status `499`; this is an internal log convention, not an HTTP response sent to
the disconnected client. See [logging operations](OPERATIONS.md#security-logs).
