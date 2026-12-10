# Password Manager — Threat Model, Architecture and Implementation Contract

**Project:** Offline Password Manager  
**Language:** C17  
**Target platforms:** Linux, macOS, Windows

Sections 1–5 retain the checkpoint 1 design, with corrections for checkpoint 2. Section 6 defines the checkpoint 2 implementation contract; it describes intended behavior, not features already implemented.

## 1. Scope and security objectives

The project is a single-user, offline command-line password manager that stores one encrypted vault on a local device. Planned operations are `init`, `add`, `list`, `get`, `update`, `delete`, `lock`, `unlock` and `change-master`. Credentials are stored as a label, account name, password, and optional URL/notes.

Checkpoint 2 implements `init`, `add`, `list`, `get` and `help`. The project
also implements `update` and `delete` with the same authenticated write lock.
Each standalone command performs one operation and wipes sensitive state before
exit. The launcher offers a timed login with explicit logout and re-login. The
interface displays entry passwords as `[hidden]`. `change-master` remains future work.

The security objectives are confidentiality and integrity of vault contents at rest:

- resistance to offline guessing subject to the entropy of the master password and the configured password-KDF cost
- minimizing plaintext exposure in memory and the interface
- rejecting modified, truncated, or incorrectly authenticated vaults.

## 2. Components and trust boundaries

```mermaid
flowchart TD
    INPUT["Untrusted Terminal / User Input"]

    subgraph APP["Password Manager Application"]
        direction TB

        CLI["CLI<br/>Parse commands<br/>Bound and validate input<br/>No master password in argv"]

        VAULT["User / Vault Management<br/>Initialize and authenticate vault<br/>Credential operations and cleanup<br/>Owns in-memory plaintext and key"]

        CRYPTO["Crypto<br/>Argon2id key derivation<br/>Random salt and nonce<br/>XChaCha20-Poly1305 encryption/decryption<br/>Authentication and sensitive buffer wiping"]

        STORAGE["Storage<br/>Validate header and lengths<br/>Read/write encrypted vault<br/>Restrictive file permissions<br/>Atomic(an all-or-nothing) save"]

        CLI -->|"Validated requests"| VAULT
        VAULT -->|"Command results / output"| CLI

        VAULT -->|"Key derivation / encrypt / decrypt requests"| CRYPTO
        CRYPTO -->|"Derived key / ciphertext / authenticated plaintext"| VAULT

        VAULT -->|"Read requests / encrypted bytes to save"| STORAGE
        STORAGE -->|"Encrypted vault bytes / public metadata"| VAULT
    end

    subgraph FS["Local File-System Boundary"]
        FILE[("Versioned Encrypted Vault File")]
    end

    INPUT -->|"Untrusted input"| CLI
    CLI -->|"Terminal output"| INPUT

    STORAGE -->|"Atomic encrypted write"| FILE
    FILE -->|"Encrypted file read"| STORAGE
```

The master password is read through a no-echo terminal prompt into a bounded buffer, passed to the crypto module for key derivation, and promptly wiped.

On **unlock**:

1. storage loads an untrusted file and validates its bounds
2. crypto derives a key from the entered master password and authenticates/decrypts the payload
3. the vault module parses records.

On **save**:

1. the vault module serializes records with explicit size limits
2. crypto encrypts/authenticates them using a newly generated nonce
3. storage atomically replaces the vault on disk.

The CLI displays labels and requested non-password fields with safe escaping. It never prints master or credential passwords. After authentication, an explicit `copy` command sends only the selected entry's password to the desktop clipboard and wipes the unlocked vault before logging the result.

The timed session keeps a guarded key for the selected vault path in the menu process. Each action opens the current owned file and authenticates its contents with that key. Writers acquire the same lock used by standalone commands and release it after the action. The app wipes decrypted records after each action and wipes the key on logout, expiry, or exit. The lifetime in `config/session.conf` is measured from login on a monotonic clock. Prompt polling checks the deadline while waiting for input, and an expired edit is discarded before publication.

The audit module emits one JSON object per event to `.pm-<vault filename>.audit.jsonl` next to the vault. Each object contains only `timestamp` (UTC), `event` (`vault_create`, `vault_unlock`, `vault_lock`, `record_add`, `record_update`, `record_delete`, or `password_copy`), `outcome` (`success`, `failure`, `canceled`, or `expired`), and the numeric `status`. A failed unlock uses the same status for a wrong passphrase and invalid vault data. Failed password setup uses status 5 for a short passphrase and 6 for a confirmation mismatch. Both return exit code 2 from the CLI. Record changes and copy attempts are logged only after successful unlock.

Storage checks ownership of the audit file and any existing vault, and skips linked audit files. An invalid or canceled password setup may write the sidecar before the vault exists. Storage appends each event in a single bounded write. Audit appends are best effort and independent of vault saves. The log is readable by its owner and can be altered or removed by accounts with sufficient filesystem permissions.

The architecture diagram shows logical calls rather than directly coupling all modules: vault management orchestrates storage and crypto; storage must never receive a key or plaintext credential; crypto must not perform file I/O. The file system, vault bytes, terminal input, and command arguments are untrusted boundaries. The process memory and cryptographic library are trusted **only while the host OS and process remain uncompromised**.

## 3. Threat model

**Adversaries:** (A) someone who obtains a copy of the encrypted vault; (B) another local account who can view files/process arguments/terminal output subject to OS permissions; (C) a person who can modify or replace the vault; (D) malware or an administrator on the running device (explicitly outside the confidentiality guarantee). Assets include the master password, derived key, decrypted credentials, vault file, and user-visible output.

| Asset / entry point | Threat | Intended mitigation |
|---|---|---|
| Master password / entry | Shoulder surfing, terminal echo, password exposed in command arguments or shell history | Read using a platform-specific no-echo interactive prompt; do not accept the password as an argv value; no debug logging of secrets. |
| Master password / stolen vault | Offline dictionary or brute-force attack against a low-entropy password | Use libsodium `crypto_pwhash` with Argon2id, per-vault CSPRNG salt, recorded KDF parameters, and an explicit minimum passphrase policy; calibrate memory/CPU settings for supported devices. |
| Master password / memory | Password remains in buffers after use or in unintended copies | Minimize copies and lifetime; use `sodium_memzero` on mutable password buffers; test error paths. |
| Vault at rest / file theft | Disclosure of stored account names, passwords, URLs or notes | Encrypt **all** credential records, not just password fields, with XChaCha20-Poly1305; store only salt, KDF parameters, version, nonce, length and ciphertext/tag in cleartext. |
| Vault at rest / modification | Bit-flips, replacement, forged records, altered encryption metadata | AEAD authentication with an authenticated header as associated data; validate magic, version, KDF limits, file size and payload length before allocation or KDF work; reject authentication failures without releasing plaintext. |
| Vault at rest / rollback or deletion | Attacker restores an older valid vault or deletes it | Restrictive permissions reduce unauthorized access; backups support recovery. Atomic saves protect against incomplete writes, but do not detect rollback or prevent deletion by an authorized filesystem actor. No rollback detection is provided. |
| Vault at rest / partial write | Power loss leaves a corrupted or half-written vault | Write a same-directory temporary file with restrictive permissions, flush data, then atomically replace the destination where supported; document platform-specific durability limits; never overwrite the original before a successful encrypted write. |
| Vault in memory / command lifetime | Plaintext credentials or derived key exposed by a memory scraper, swap, crash dump or overly long operation | Keep plaintext and keys in guarded allocations. Each action wipes plaintext on completion or failure. Standalone commands wipe the key before exit, and the menu wipes its session key on explicit logout or automatic expiry. |
| Vault in memory / parser | Crafted vault causes integer overflow, out-of-bounds read/write, unbounded allocation, or malformed-record processing | Enforce total-size, record-count, field-length and checked-arithmetic limits; parse only **after** authentication. |
| Interface / input | Oversized or malformed labels, terminal-control injection, command injection, format-string bugs | Bounded input and explicit length checks; escape control characters in displayed fields; use fixed format strings; avoid invoking a shell with user data. |
| Interface / output | Secret leaks via stdout, scrollback, redirected output or clipboard | Never print master or credential passwords. `get` uses the fixed mask `[hidden]` and both password prompts disable echo. Copying is opt-in and sends the secret only to the OS clipboard. Windows excludes it from system clipboard history and sync, and macOS attaches a concealed-content marker. Apps with clipboard access may still read it. |
| Interface / error handling | Distinguishable password vs. tampered-file messages reveal internal state; diagnostic logs leak values | Generic unlock/authentication failure status, structured audit events with fixed fields and no credential data, and consistent cleanup across errors. |
| Dependencies / distribution | Modified or outdated crypto library; unsafe build flags | Pin/document a supported libsodium version and download from trusted distribution channels; enable compiler warnings, CI tests and platform-specific hardening. |

## 4. Vault format

Use a **single versioned binary file** (`vault.pmv` by default). All integers are unsigned little-endian and parsing must use explicit byte decoding rather than casting file bytes to a C struct. The header is fixed-size for format version 1:

| Field | Size | Meaning |
| --- | --- | --- |
| Magic | 8 bytes | ASCII `PMVAULT1` |
| Format version | 1 byte | `1` |
| KDF algorithm ID | 1 byte | `1` = Argon2id |
| AEAD algorithm ID | 1 byte | `1` = XChaCha20-Poly1305 |
| Reserved | 1 byte | Zero; reject otherwise |
| Argon2id opslimit | 8 bytes | Explicit stored work factor; bounded before use |
| Argon2id memlimit | 8 bytes | Explicit stored bytes; bounded before use |
| Salt | 16 bytes | Random `crypto_pwhash_SALTBYTES` |
| Nonce | 24 bytes | Random `crypto_aead_xchacha20poly1305_ietf_NPUBBYTES` |
| Ciphertext length | 8 bytes | Includes the 16-byte AEAD authentication tag |
| Ciphertext and tag | Variable | Encrypted serialized credential records |

The full fixed header (76 bytes) is supplied as **AEAD associated data**, binding the version, algorithms, KDF parameters, salt, nonce and declared ciphertext length to the ciphertext. KDF parameters are necessarily read before authentication, so they must be checked against conservative limits **before** they are used. The entire file length must equal the header length plus ciphertext length.

After successful AEAD verification, plaintext is decoded using the exact record schema in section 6.3 (no NUL-terminated strings on disk). The vault stores no master-password hash or recoverable master password. An incorrect master password and failed ciphertext authentication produce the same unlock failure. Save must generate a fresh random nonce for every encryption under a given key; changing the master password in a future checkpoint requires new salt, new derived key, and re-encryption. Fresh salt/nonce are generated using libsodium's CSPRNG.

### Storage behavior on local filesystems

The storage layer validates the header and file length before allocating a ciphertext buffer. Writers hold a lock next to the vault from the start of the read–modify–save operation. The empty lock file stays on disk so each writer opens the same lock. Both backends flush a same-directory temporary file before publishing it. Creation refuses to replace an existing file.

**Vault ownership.** Before password entry, storage checks the owner on the
opened file against the caller's effective UID on POSIX or user SID on
Windows. A writer checks the target before acquiring the lock, checks the lock
file's owner, and checks the target again immediately before replacement.
Ownership failures use the generic operational error and expose no records.
Windows assigns the current user's SID explicitly when creating the vault and
lock files. Each account manages its own vault on an ownership-capable local
filesystem. An administrator who can change file ownership remains outside
the local threat boundary.

POSIX creates files with owner-only permissions, uses a hard link to publish a new vault, and renames the temporary file over an existing vault when saving. It attempts to flush the directory after publication. This requires a local filesystem with hard-link and rename support.

Windows uses UTF-8 paths converted to UTF-16 within the standard Win32 path limit. New files get a protected ACL granting access to the owner and SYSTEM on filesystems that support Windows ACLs. The backend flushes the temporary file and requests a write-through move within the same directory. Power-loss durability depends on the filesystem and device. [Win32 file moves](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-movefileexw)

## 5. Cryptographic scheme and dependency justification

- Initialize libsodium with `sodium_init()` and fail closed if initialization fails.
- Use `crypto_pwhash(..., crypto_pwhash_ALG_ARGON2ID13)` to derive a 32-byte key from the master password and the stored random salt. Save the numeric opslimit/memlimit using the policy in section 6.5. Benchmark that policy during crypto implementation; reject parameters outside the accepted bounds before derivation.
- Use `crypto_aead_xchacha20poly1305_ietf_encrypt` and the matching decrypt function, with a fresh 24-byte nonce on **every** save and the full header as associated data. Never consume unauthenticated plaintext.
- Source randomness from libsodium `randombytes_buf`, not `rand()`; wipe sensitive mutable buffers with `sodium_memzero`.

**Why libsodium:** it supplies reviewed, portable, documented high-level C APIs for authenticated encryption, Argon2id, cryptographic randomness, and memory-handling utilities. It avoids creating custom cryptographic primitives or combining unauthenticated encryption with an ad hoc MAC.
**Why CMake:** it offers one cross-platform build definition and can discover/link a separately installed libsodium package. No web, GUI, database, or network framework is necessary for this offline CLI design.

## 6. Checkpoint 2 implementation contract

### 6.1 Commands and lifecycle

| Command | Required behavior |
| --- | --- |
| `pm init [--vault PATH]` | Prompt for a new master password twice, enforce the creation policy, and create an authenticated encrypted empty vault. Refuse to overwrite any existing destination. |
| `pm add [--vault PATH]` | Authenticate the existing vault, prompt for all five fields, reject a duplicate label, and persist the new entry with a fresh nonce. |
| `pm list [--vault PATH]` | Authenticate and print labels in insertion order; report an empty vault clearly. |
| `pm get LABEL [--vault PATH]` | Authenticate, find an exact label, and display label, username, URL and notes with safe escaping. Always display the password as `[hidden]`, independent of its length. |
| `pm help` | Print usage and explain vault location, authentication and masked output without opening a vault or prompting for a password. |

- The default path is `vault.pmv` relative to the current working directory. An explicit path may be relative or absolute; the parent directory must already exist.
- Accept `--vault PATH` at most once after the command, before or after the label for `get`. Support `--` to end option parsing, allowing labels beginning with `-`. Reject unknown options, missing values and extra arguments. No arguments prints usage and returns exit code 2.
- The label is the only credential field accepted as an argument; its possible visibility in shell history is documented. Passwords are accepted only through an interactive no-echo terminal prompt, never through arguments, environment variables, files or redirected stdin.
- Each standalone command runs in a fresh locked state. The menu may reuse an authenticated key within a single timed process.
- Successful AEAD verification authenticates the master password. Only after verification and successful record parsing may a command expose metadata or modify the vault. Even listing an empty vault requires authentication.
- `init` and `add` report success only after storage confirms persistence. Failed validation or authentication must not modify the vault. Mutating commands serialize access across the complete read/modify/save operation to prevent lost updates.
- Wipe mutable master-password input immediately after derivation, including confirmation copies. Wipe keys, record passwords and serialized/decrypted payloads on success and every handled failure; restore terminal settings on handled cancellation. Forced process termination and a compromised OS remain outside this cleanup guarantee.

### 6.2 Input, matching and output rules

- Text fields and master passwords use valid UTF-8. Single-line input excludes NUL, CR and LF from field content; the terminal line ending is removed. Preserve other bytes exactly: no trimming, case folding or Unicode normalization.
- Labels and credential passwords must be nonempty. Username, URL and notes may be empty. Notes are single-line for this checkpoint.
- Labels are unique by exact UTF-8 byte comparison, case-sensitive. For example, `Email` and `email` are distinct. Canonically equivalent Unicode spellings are also distinct unless their bytes match.
- Escape control characters in displayed metadata, including terminal escape sequences and Unicode formatting controls. Use fixed format strings. Passwords are neither printed nor interpolated into errors, diagnostics or test failure messages.
- Read master passwords, confirmation, credential passwords and notes without echo. Fail the operation if secure terminal input cannot be established; do not fall back to echoed input.
- Reject oversized input rather than silently truncating it. Input lengths exclude the line ending and any in-memory NUL terminator. Bound allocations and check arithmetic before computing buffer sizes.
- `get` intentionally exposes the requested non-password metadata after authentication; notes should not be used to hide passwords that must never be displayed. There is no password reveal or export mechanism in this checkpoint.

### 6.3 Encrypted payload encoding

The plaintext payload has this exact layout, with no padding. All lengths and counts are unsigned little-endian integers; all text lengths count UTF-8 bytes.

| Field | Encoding |
| --- | --- |
| Payload version | `u8`, exactly `1` |
| Entry count | `u32`, from 0 to 1,000 |
| Each entry, in insertion order | Five length-prefixed fields, in order: label, username, password, URL, notes |
| Each field | `u32` byte length, immediately followed by exactly that many bytes; no NUL terminator |

An empty vault payload is exactly five bytes: `01 00 00 00 00`. Each entry adds 20 bytes of length prefixes plus its field bytes. Empty optional fields have a zero length and no following field bytes. The payload version, entry count, field lengths and field bytes are all encrypted; only the outer 76-byte vault header remains public.

Decode the entire payload only after successful authentication. Reject unknown payload versions, invalid UTF-8, prohibited field bytes, missing required fields, duplicate labels, excessive counts/lengths, truncation and trailing bytes. Parse into temporary owned state; publish the vault as usable only when the complete payload is valid. Wipe partially parsed records on failure.

### 6.4 Size limits

| Item | Limit |
| --- | --- |
| Complete vault file, including header and tag | 16 MiB = 16,777,216 bytes |
| Header | Exactly 76 bytes |
| Ciphertext including tag | 21 to 16,777,140 bytes |
| Decrypted payload | 5 to 16,777,124 bytes, also constrained by record limits |
| Entry count | 0 to 1,000 |
| Label | 1 to 256 bytes |
| Username | 0 to 256 bytes |
| Credential password | 1 to 1,024 bytes |
| URL | 0 to 2,048 bytes |
| Notes | 0 to 4,096 bytes |
| Master-password input | 1 to 1,024 bytes; creation additionally requires the minimum below |

An empty encrypted vault is 97 bytes: 76-byte header + 5-byte payload + 16-byte tag. Check the complete file bound before allocating based on its contents. Require exact file-length agreement with the header; no appended bytes are accepted. Validate every count, length, addition and conversion to platform size types before use. The file-size cap does not override the stricter record limits.

### 6.5 Master-password and KDF policy

- Creation requires at least 12 Unicode scalar values (code points excluding surrogate values), within the 1,024-byte UTF-8 input limit, and exact confirmation. Do not impose character-class rules. Recommend a long, unique passphrase; the length threshold alone does not guarantee strength.
- Unlock accepts any nonempty password within the input bound and verifies it cryptographically. Do not reapply the creation minimum to existing vaults or normalize password bytes.
- Creation uses Argon2id version 1.3 explicitly, with `opslimit = 3` and `memlimit = 67,108,864` bytes (64 MiB), producing a 32-byte key. These are project defaults, not a claim of measured performance on supported machines.
- Accepted stored costs are `3 <= opslimit <= 6` and `67,108,864 <= memlimit <= 268,435,456` bytes (64–256 MiB inclusive), additionally constrained by the library's supported limits and platform representation. Reject out-of-policy values before allocation or KDF work; never clamp them or substitute defaults.
- Store numeric costs and map on-disk algorithm ID `1` explicitly to `crypto_pwhash_ALG_ARGON2ID13`; never assume library enum values match file IDs. Ordinary saves retain the authenticated salt and costs, while generating a new nonce.
- If measurements show the policy needs revision, propose a documented change before altering it. A memory-allocation failure ends the operation with the configured cost intact.
- Salt and nonce generation use libsodium randomness. There is no standalone password verifier, password recovery mechanism or weaker fallback scheme.

API references: [libsodium password-based key derivation](https://doc.libsodium.org/password_hashing/default_phf) and [XChaCha20-Poly1305 authenticated encryption](https://doc.libsodium.org/secret-key_cryptography/aead/chacha20-poly1305/xchacha20-poly1305_construction). The numeric acceptance policy above is a project decision.

#### Argon2id benchmarks

The measurements below are three separate process runs per cost on one Intel
Core i5-13600K. Times include process startup and one key derivation. All runs
succeeded, and the configured costs are unchanged.

| Environment | Default (3 passes, 64 MiB) | Maximum (6 passes, 256 MiB) |
| --- | ---: | ---: |
| Windows 11 Pro, 31.7 GiB RAM, libsodium 1.0.20 | 95 ms median (94–110 ms) | 689 ms median (682–702 ms) |
| Ubuntu 26.04.1 under WSL 2, 15.5 GiB RAM, libsodium 1.0.18 | 70 ms median (69–73 ms) | 548 ms median (530–608 ms) |

Build the `pm_test_encryption` test executable and time it with
`benchmark-default` or `benchmark-max` to repeat these measurements. The timing
driver uses a synthetic passphrase.

### 6.6 Errors and exit codes

| Code | Meaning and examples |
| --- | --- |
| `0` | Success, including help and listing an empty vault |
| `1` | Operational failure: missing/unreadable file, write or lock failure, unavailable secure terminal, crypto initialization or allocation failure |
| `2` | Usage/input failure: invalid command/options, invalid or oversized input, password-confirmation mismatch, creation-policy failure, or input EOF |
| `3` | Vault rejected: malformed/unsupported file, out-of-policy KDF metadata, failed authentication or invalid decrypted payload |
| `4` | Entry operation rejected after authentication: duplicate label or label not found |
| `130` | Handled user interruption; restore terminal settings and clean up sensitive state before exiting |

For code 3, use the same public message: `Unable to unlock vault: incorrect master password or invalid vault.` This does not promise constant runtime: malformed public metadata is deliberately rejected before KDF work. Operational errors may identify their category, but never include input passwords, decrypted buffers or record contents.

Send command results to stdout and prompts/errors to stderr. On rejection, do not emit partial decrypted results. Restoring terminal echo and wiping sensitive state are required regardless of which handled exit path is taken.

### 6.7 Completion criteria and documentation follow-up

The implementation must demonstrate creating a vault, adding multiple entries, reopening it in a new process, authenticating before every read, and displaying masked entry details. It must reject wrong passwords, tampering and malformed files without releasing plaintext or changing the original file. Tests must also cover save failures, input limits and cleanup paths.

The [Checkpoint 2 progress note](../README.MD#checkpoint-2-progress-note)
records test results and the verified platforms.
