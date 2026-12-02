# Module boundaries

At step 3 the executable initializes libsodium and supports command parsing and
`pm help` (exit 0). Invalid arguments return 2; recognized vault commands report
that operations are unavailable and return 1. Initialization failure also returns
1. Prompt helpers are exercised by a separate test driver until vault management
is ready to call them; the executable does not collect passwords prematurely.

| Module | Responsibility | Status |
| --- | --- | --- |
| `main.c` | Initialize dependencies, dispatch CLI requests and return exit status; convert Windows arguments to UTF-8 | Implemented |
| `crypto/crypto.c/.h` | Library initialization and wiping helpers; later key derivation and authenticated encryption; no file I/O | Initialization and wiping implemented |
| `cli/cli.c/.h` | Argument parsing, bounded prompts and escaped/masked output | Implemented; vault dispatch remains future work |
| `terminal/platform.h`, `terminal/terminal.c` | Public terminal-input API and shared bounded input, editing, safe echo and cleanup | Implemented |
| `terminal/terminal_windows.c` | Windows console settings, input events, cancellation and UTF-8 conversion | Implemented |
| `terminal/terminal_posix.c` | Linux/macOS terminal settings, signal handling and input polling | Implemented |
| `terminal/terminal_backend.h` | Private context and interface shared by the terminal reader and selected OS backend | Implemented |
| `text/text.c/.h` | Single-line UTF-8 validation, scalar counting and safe ASCII rendering | Implemented; reusable by the record parser |
| `pm_limits.h`, `status.h` | Shared input limits and exit/status codes from the contract | Implemented |
| `format.c/.h` | Explicit header and payload encoding, bounded decoding, format constants | Planned for step 4 |
| `storage.c/.h` | Bounded encrypted reads, exclusive creation, atomic writes and coordination between writers | Planned for step 6 |
| `vault.c/.h` | Own decrypted records and keys; orchestrate authentication, record operations and cleanup | Planned for steps 7–8 |

`pm_core` contains crypto initialization, text utilities and platform helpers.
`pm_cli` links to it and is shared by the executable and CLI tests. Other modules
are added as they are implemented. Headers for future operations are added with
their implementations rather than declaring functions that do not exist.

CMake selects the matching Windows or POSIX backend in `terminal/`. The CLI
calls `pm_platform_read_line` through `terminal/platform.h`. The terminal context
remains on the stack. Filesystem platform helpers will be added with storage in
step 6.

The terminal reader uses bounded, noncanonical input so the OS cannot silently
truncate an oversized canonical line. It disables OS echo for all prompts and
manually echoes only escaped, non-secret input. UTF-8 bytes are preserved in
memory; displayed backslashes are doubled and non-ASCII/control bytes use
`\xHH`. Secret prompts produce no per-character output. Backspace deletes the
last UTF-8 sequence, Ctrl+U clears the line, Ctrl+C/Ctrl+Z cancel, and Ctrl+D
rejects input as EOF. Overflow rejects the whole line after Enter, even if the
user presses backspace. Pending input is flushed at prompt boundaries to avoid
carrying secret typeahead into the next prompt or shell.

On POSIX, temporary handlers turn SIGINT, SIGTERM, SIGHUP, SIGQUIT, SIGTSTP and
SIGPIPE into cleanup while a prompt is active; suspend is treated as cancellation.
Windows uses console input events and UTF-16-to-UTF-8 conversion, with Ctrl+Break
also requesting cancellation. Cleanup restores the original input mode. Console
closure, forced termination and signals outside the prompt lifetime are not
covered by these temporary handlers. No secret input falls back to a pipe/file.

Prompt callers own successful buffers and must wipe them after use. All rejected
input is wiped; master-password confirmation is wiped even on success. The
password-output function takes no secret argument and prints only `[hidden]`.

Vault management calls storage and crypto. Storage receives only ciphertext and
public metadata, never a key or plaintext. Crypto does not call storage. Format
decoding does not authenticate a payload: vault management must authenticate it
before calling the payload parser. The owning module releases and wipes its
sensitive allocations on every handled exit path.

See [the implementation contract](../docs/DESIGN.md) for command behavior, limits
and error codes. This scaffold does not yet implement that complete contract.
