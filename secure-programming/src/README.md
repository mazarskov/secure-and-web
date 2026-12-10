# Module boundaries

The executable initializes libsodium and dispatches `init`, `session`, `add`,
`list`, `get`, `copy`, `update`, `delete`, and `help`. Invalid arguments return 2. Initialization
failure returns 1.
Tests exercise the vault lifecycle through both a synthetic password reader and
the commands' hidden terminal prompts.

| Module | Responsibility | Status |
| --- | --- | --- |
| `main.c` | Initialize dependencies, dispatch CLI requests and return exit status; convert Windows arguments to UTF-8 | Implemented |
| `crypto/crypto.c/.h` | Library initialization, guarded allocations, wiping, and secret comparison | Implemented |
| `cli/cli.c/.h` | Argument parsing, session menu, vault command dispatch, bounded prompts and escaped/masked output | Implemented |
| `clock/` | Monotonic deadline shared by the menu, terminal prompts, and vault operations | Implemented |
| `clipboard/` | Authenticated password delivery to the desktop clipboard on Windows, macOS, and X11 | Implemented |
| `terminal/platform.h`, `terminal/terminal.c` | Public terminal-input API and shared bounded input, editing, safe echo and cleanup | Implemented |
| `terminal/terminal_windows.c` | Windows console settings, input events, cancellation and UTF-8 conversion | Implemented |
| `terminal/terminal_posix.c` | Linux/macOS terminal settings, signal handling and input polling | Implemented |
| `terminal/terminal_backend.h` | Private context and interface shared by the terminal reader and selected OS backend | Implemented |
| `text/text.c/.h` | Single-line UTF-8 validation, scalar counting and safe ASCII rendering | Implemented; reusable by the record parser |
| `pm_limits.h`, `status.h` | Shared input limits and exit/status codes from the contract | Implemented |
| `vault/format.c/.h` | Version 1 header encoding, bounded decoding and format constants | Implemented |
| `vault/payload.c/.h`, `vault/record.h` | Record representation, payload codec, and exact label validation | Implemented |
| `vault/encryption.c/.h` | Argon2id key derivation and XChaCha20-Poly1305 encryption and decryption | Implemented and tested with the storage layer |
| `storage/` | Owner checks, bounded reads, exclusive creation, atomic replacement, writer locking, and audit appends | Implemented |
| `audit/audit.c/.h` | Format fixed JSON Lines events for vault creation, unlock, and record changes | Implemented |
| `vault/vault.c/.h` | Own authenticated handles and coordinate initialization, unlock, record changes, and cleanup | Implemented |

`pm_core` contains crypto, text, terminal, vault, storage, and audit code. `pm_cli` links
to it and is shared by the executable and CLI tests.

CMake selects the matching Windows or POSIX backends in `terminal/` and
`storage/`. The CLI calls `pm_platform_read_line` through `terminal/platform.h`.
The terminal context remains on the stack.

The terminal reader uses bounded, noncanonical input so the OS cannot silently
truncate an oversized canonical line. It disables OS echo for all prompts and
manually echoes only escaped, non-secret input. UTF-8 bytes are preserved in
memory; displayed backslashes are doubled and non-ASCII/control bytes use
`\xHH`. Secret prompts produce no per-character output. Backspace deletes the
last UTF-8 sequence, Ctrl+U clears the line, Ctrl+C/Ctrl+Z cancel, and Ctrl+D
rejects input as EOF. On overflow, the reader wipes the line immediately and
rejects it on Enter, even if the user presses backspace. Pending input is flushed
at prompt boundaries to avoid carrying secret typeahead into the next prompt or
shell.

On POSIX, temporary handlers turn SIGINT, SIGTERM, SIGHUP, SIGQUIT, SIGTSTP and
SIGPIPE into cleanup while a prompt is active; suspend is treated as cancellation.
Windows uses console input events and UTF-16-to-UTF-8 conversion, with Ctrl+Break
also requesting cancellation. Cleanup restores the original input mode. Console
closure, forced termination and signals outside the prompt lifetime are not
covered by these temporary handlers. No secret input falls back to a pipe/file.

Prompt callers own successful buffers and must wipe them after use. All rejected
input is wiped; master-password confirmation is wiped even on success. The
password-output function takes no secret argument and prints only `[hidden]`.

The vault reads the master password into guarded memory and releases it as soon
as key derivation returns. The new-password prompt uses a second guarded buffer
for confirmation and compares equal-length inputs in constant time. Unlock
returns a handle only after authentication and parsing succeed. Read handles
release the key immediately. Write handles retain the key and writer lock until
close, which releases the lock and wipes the key and decrypted records.

`add` and `update` collect fields in a guarded buffer owned by the authenticated
write handle. A duplicate label stops collection before the password prompt.
After encrypting an addition, update, or deletion, the vault wipes the key,
decrypted records, and any input buffer before publishing the ciphertext. The
writer lock remains held through publication. Closing the handle also wipes
those buffers if the command fails or is canceled before encryption. `list`
and `get` use a read handle and escape displayed text.

Storage receives ciphertext and public metadata. The vault encryption API
authenticates the header and ciphertext before calling the payload parser.
Decoded fields point into one guarded plaintext buffer. Freeing the record set
wipes that buffer and releases all field views. Serialized plaintext is wiped
after encryption, and derived keys have an explicit wiping destructor.

See [the implementation contract](../docs/DESIGN.md) for command behavior, limits
and error codes.
