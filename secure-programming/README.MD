# Offline Password Manager

A cross-platform, single-user, offline CLI password-manager project for a secure-programming course.

## Scope

One master password unlocks a local encrypted vault. The launcher can reuse
that login for several operations. See the [architecture, threat model, vault
format, and crypto choices](docs/DESIGN.md).

## Run on Windows

From the repository root, run `.\secure-programming\run.ps1` in PowerShell
with CMake and 64-bit MinGW installed. The launcher downloads and verifies
libsodium, builds the executable, and opens an interactive menu. On first run,
it asks you to create your master passphrase. Use `-VaultPath` to work with
an existing vault elsewhere. The menu also shows recent audit events.

## Run on macOS

From the repository root, open Terminal and run:

```sh
bash secure-programming/run.sh
```

The launcher uses the Xcode Command Line Tools. If Homebrew is installed, the
launcher installs CMake and libsodium when needed, then builds the app and
opens the menu. On first run, create a master passphrase when prompted. To
open a vault copied from another machine, pass its path as an argument and
use the same master passphrase.

## Runtime files

Both launchers store the encrypted vault at `.runtime/secure-programming/vault.pmv`
relative to the repository root, even when launched from another directory.
The audit log (`.pm-vault.pmv.audit.jsonl`) and write lock (`.pm-vault.pmv.lock`)
sit beside it. The repository ignores `.runtime/`.

## Login and session timeout

Enter your master passphrase once when the launcher opens. Choose **4. Log out**
to lock the vault or **0. Quit** from the main menu. After logout or expiration,
choose **1. Log in** to unlock it again. The session keeps only the vault key in
guarded memory between actions. It checks access to the current vault and
clears decrypted records after each action.

Choose **1. List entries**, use the Up and Down arrows to highlight an entry,
and press **Enter** to open its details. Copy, update, and delete are available
there. The menu redraws as you navigate. **0. Back** from details returns to the
list. **Esc** returns to the main menu and discards unfinished entry edits.

Set `session_timeout_seconds` in [`config/session.conf`](config/session.conf)
and restart the launcher to apply it. The default is `300` seconds (5 minutes).
Use a whole number from `1` to `86400`. The timer runs from login, including
while you are using the menu. If it expires during an edit prompt, the edit
is discarded. Direct one-shot commands have their own authentication prompt.

## Project layout

- [`src/`](src/README.md) contains the executable and the CLI, terminal, text, crypto, vault, storage, and audit modules.
- [`tests/`](tests) contains the CLI and terminal tests.
- [`cmake/`](cmake) contains CMake support for finding libsodium.
- `docs/checkpoints/` contains the requirements for [Checkpoint 1](<docs/checkpoints/Checkpoint 1.md>), [Checkpoint 2](<docs/checkpoints/Checkpoint 2.md>) and [Checkpoint 3](<docs/checkpoints/Checkpoint 3.md>).

## Commands

```text
pm init [--vault PATH]                    # create an encrypted vault after password confirmation
pm session SECONDS [--vault PATH]         # open a menu with a time-limited login
pm add [--vault PATH]                     # unlock, then prompt for credential fields
pm list [--vault PATH]                    # list entry labels after unlock
pm get LABEL [--vault PATH]               # display metadata with the password masked
pm copy LABEL [--vault PATH]              # copy an entry password to the desktop clipboard
pm update LABEL [--vault PATH]            # change an entry's credential fields
pm delete LABEL [--vault PATH]            # remove an entry from the current vault
pm help                                  # show usage
```

When running `pm` directly without `--vault`, it uses `vault.pmv` in the current
directory. Standalone vault commands prompt for the master password without echo.
During `init`, enter and confirm a passphrase of at least 12 Unicode code points.
Labels and entry passwords are
required. Username, URL, and notes may be left blank.

Use a local filesystem that supports file ownership. Each existing vault and
its write-lock file must belong to the OS account running `pm`. The app checks
the vault owner before asking for a master password.

Run this example in PowerShell after building with MinGW. Enter `Demo` when
`add` prompts for the label.

```powershell
.\build-mingw\pm.exe init --vault demo.pmv
.\build-mingw\pm.exe add --vault demo.pmv
.\build-mingw\pm.exe list --vault demo.pmv
.\build-mingw\pm.exe get Demo --vault demo.pmv
```

Labels are case-sensitive. For a label that starts with a dash, put it after
`--`, as in `pm get --vault demo.pmv -- -example`. A label passed as an argument
may appear in shell history. Credential passwords appear as `[hidden]` in `get`.
Highlight the entry in **List entries** and press **Enter**. On the details
screen, choose **1. Copy password** to paste the password
into another app. Windows asks the OS to exclude
the copy from clipboard history and sync. macOS marks the copy as sensitive.
Linux clipboard copying requires an X11 clipboard and `xclip`. The copied
password remains available to other apps that can read the desktop clipboard
until the clipboard is cleared or overwritten.

`update` keeps the label and prompts for the username, password, URL, and notes
after unlocking. Leave the password blank to keep it. Leave username, URL, or
notes blank to clear that field. `delete` removes the named entry after unlocking.
Both commands save the change before reporting success.

```powershell
.\build-mingw\pm.exe update Demo --vault demo.pmv
.\build-mingw\pm.exe delete Demo --vault demo.pmv
```

Changing the master password remains a roadmap item.

## Audit log

For `vault.pmv`, the app appends events to `.pm-vault.pmv.audit.jsonl` in the
same directory. Each line contains a UTC timestamp, an event name, an outcome,
and a numeric status. Events cover vault creation, unlock attempts, session locks, and
add, update, delete, and password-copy operations after unlock. The log
contains no passwords, entry labels, usernames, URLs, notes, or vault paths.

For an existing vault, the app checks that it belongs to the current OS
account before logging. New logs use owner-only permissions on POSIX and
allow the owner and SYSTEM on Windows.
If vault creation is stopped by invalid input or cancellation, the app can
create the same private audit sidecar before the vault exists. Status `5` means
the new master password was too short, and `6` means confirmation did not
match. Both use exit code `2` in the CLI. The vault command reports its own
result even if the audit append fails.

## Build and run

Use a C17 compiler, CMake 3.23 or newer, and libsodium 1.0.18 or newer built
for your compiler and architecture. Run the build commands from
`secure-programming`.

### Ubuntu and Debian, including WSL

```sh
sudo apt update
sudo apt install build-essential cmake libsodium-dev python3
```

### macOS

With Xcode Command Line Tools and Homebrew installed, run the following.

```sh
brew install cmake libsodium python
```

### Build on Linux or macOS

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
./build/pm help
```

### Windows with MinGW x64

Install CMake and the 64-bit MinGW compiler and Make. The example uses the
default MSYS2 MINGW64 location. It downloads the official libsodium 1.0.22
archive into a local build directory and links the library statically, which
lets `pm.exe` run without setting up a separate libsodium DLL.
[MSYS2 toolchain packages](https://packages.msys2.org/groups/mingw-w64-x86_64-toolchain) · [libsodium releases and signatures](https://download.libsodium.org/libsodium/releases/)

```powershell
$env:PATH = "C:\msys64\mingw64\bin;$env:PATH"
$deps = Join-Path $PWD 'build-deps'
New-Item -ItemType Directory -Force $deps | Out-Null
curl.exe -fsSL 'https://download.libsodium.org/libsodium/releases/libsodium-1.0.22-mingw.tar.gz' -o "$deps\libsodium.tar.gz"
tar.exe -xf "$deps\libsodium.tar.gz" -C $deps
$sodium = Join-Path $deps 'libsodium-win64'

cmake -S . -B build-mingw -G "MinGW Makefiles" -DCMAKE_BUILD_TYPE=Release `
    "-DSodium_ROOT=$sodium" "-DSodium_LIBRARY=$sodium/lib/libsodium.a" -DPM_SODIUM_STATIC=ON
cmake --build build-mingw
ctest --test-dir build-mingw --output-on-failure
.\build-mingw\pm.exe help
```

The `cmake -S . -B build-mingw` step creates the configuration cache. After that,
rebuild with `cmake --build build-mingw`. An existing build configured for DLL
linking can keep using that setup, or you can use a fresh build directory for
the static configuration.

### Windows with Visual Studio

Install the Visual Studio C++ desktop workload and use the matching x64
libsodium MSVC package. The example uses the DLL build for Visual Studio 2022.
Set the path to the folder where you extracted the package.
[libsodium Windows installation instructions](https://doc.libsodium.org/installation)

```powershell
$sodium = 'C:\path\to\libsodium'
$lib = Join-Path $sodium 'x64\Release\v143\dynamic'
$env:PATH = "$lib;$env:PATH"
cmake -S . -B build-vs -G "Visual Studio 17 2022" -A x64 `
    "-DSodium_INCLUDE_DIR=$sodium/include" "-DSodium_LIBRARY=$lib/libsodium.lib"
cmake --build build-vs --config Release
ctest --test-dir build-vs -C Release --output-on-failure
.\build-vs\Release\pm.exe help
```

For other libsodium layouts, use `Sodium_ROOT` for a prefix with `include` and
`lib`, or specify `Sodium_INCLUDE_DIR` and `Sodium_LIBRARY` separately. Use
`-DPM_SODIUM_STATIC=ON` when selecting a static Windows library.

### Tests

CTest runs argument and text handling, storage, encryption, and authentication
checks with synthetic credentials. On Linux and macOS, Python 3.8 or newer and
a working pseudo-terminal also enable interactive tests for the shipped
commands. Configure with `-DBUILD_TESTING=OFF` to build the app alone. See the
[module notes](src/README.md) for terminal behavior and output escaping.

On Linux, running `vault_authentication` as root also exercises access from a
second OS account using a synthetic vault in the test directory. It verifies
that a permissive file mode and a correct password are insufficient for a
foreign vault, and that saving fails if ownership changes while a writer
holds the lock.

## Checkpoint 2 progress note

The CLI can create an encrypted vault, add credentials, and reopen the vault
from a new process. Every record operation requires the master password.
`list` shows labels and `get` displays escaped metadata with the password masked.
Wrong passwords, malformed vaults, and failed saves leave the original file
intact.

Verification started from a fresh checkout with the pending checkpoint changes
applied and no pre-existing build files.

| Environment | Result |
| --- | --- |
| Windows 11 x64, MinGW, libsodium 1.0.22 static | 4 CTest tests passed. The interactive CLI passed in a Windows pseudoconsole. |
| Windows 11 x64, Visual Studio 2022, libsodium 1.0.22 DLL | 4 CTest tests passed. The interactive CLI passed in a Windows pseudoconsole. |
| Ubuntu 26.04 under WSL 2, libsodium 1.0.18 | 5 CTest tests passed in Release and in a separate Debug build with address and undefined-behavior sanitizers. |

macOS remains unverified.

## External dependency justification

**libsodium** provides portable C APIs for Argon2id password-based key derivation, XChaCha20-Poly1305 authenticated encryption, secure random bytes and sensitive-memory cleanup.

**CMake** provides a shared build and test setup for Windows, Linux, and macOS.
