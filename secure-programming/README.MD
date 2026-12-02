# Offline Password Manager

A cross-platform, single-user, offline CLI password-manager project for a secure-programming course.

## Scope

Planned: one master password unlocks one locally stored, versioned encrypted vault; create, list, retrieve, update and delete credential entries; change master password; explicitly lock or quit. See [architecture, threat model, vault format, and crypto choices](docs/DESIGN.md).

## Project layout

- [`src/`](src/README.md) contains the executable and its CLI, crypto, terminal and text modules.
- [`tests/`](tests) contains the CLI and terminal tests.
- [`cmake/`](cmake) contains CMake support for finding libsodium.
- `docs/checkpoints/` contains the requirements for [Checkpoint 1](<docs/checkpoints/Checkpoint 1.md>), [Checkpoint 2](<docs/checkpoints/Checkpoint 2.md>) and [Checkpoint 3](<docs/checkpoints/Checkpoint 3.md>).

## Commands and roadmap

`pm help` is implemented. Other commands below are a roadmap; checkpoint 2 covers
`init`, `add`, `list` and masked `get`. Vault operations are not available yet.

```text
pm init [--vault PATH]                    # create encrypted vault; prompt for master password
pm add [--vault PATH]                     # prompt for account fields and secret
pm list [--vault PATH]                    # list entry labels after unlock
pm get LABEL [--vault PATH]               # display metadata with the password masked
pm update LABEL [--vault PATH]            # change an entry
pm delete LABEL [--vault PATH]            # remove an entry
pm change-master [--vault PATH]           # re-encrypt under a new master password
pm help                                   # show usage (implemented)
pm lock                                   # lock vault
pm unlock                                 # unlock vault
```

All commands that use a vault will prompt interactively for the master password without echo; it must **not** be supplied through command arguments. Command spellings and flags are a W.I.P.

## Build and run

Requirements: a C17 compiler, CMake 3.23 or newer, and libsodium 1.0.18 or newer
(development headers and a library built for the same architecture/toolchain).
`pkg-config` is optional; CMake can also locate libsodium directly.

Ubuntu / Debian (including WSL):

```sh
sudo apt install build-essential cmake libsodium-dev
```

macOS, with Xcode Command Line Tools and Homebrew installed:

```sh
brew install cmake libsodium
```

Run these commands from `secure-programming`:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build
./build/pm help
```

For a custom libsodium installation, add `-DSodium_ROOT=/path/to/prefix` to the
configuration command (the prefix should contain `include` and `lib`). If its
layout differs, set `Sodium_INCLUDE_DIR` to the directory containing `sodium.h`
and `Sodium_LIBRARY` to the full path of the library instead.

On Windows, use a compiler with C17 support (for example a recent Visual Studio
Developer PowerShell), CMake, and compatible libsodium headers/library from the
[official installation instructions](https://doc.libsodium.org/installation).
Configure with the paths for your installed package:

```powershell
cmake -S . -B build -DSodium_INCLUDE_DIR="C:/path/to/libsodium/include" -DSodium_LIBRARY="C:/path/to/libsodium/lib/libsodium.lib"
cmake --build build --config Debug
.\build\Debug\pm.exe help
```

For a **static** Windows libsodium library, also pass `-DPM_SODIUM_STATIC=ON`
during configuration. For a DLL build, make the matching libsodium DLL available
beside `pm.exe` or on `PATH`. Single-configuration Windows generators place the
executable at `.\build\pm.exe` instead.

**Current status (step 3):** `pm help` prints usage and exits with code 0.
No arguments or invalid arguments return 2. Valid vault commands currently report
that operations are unavailable and return 1; they do not read passwords or touch
files. The input helpers are implemented and tested separately, ready for vault
integration. Libsodium initialization failure returns 1.

CTest support is enabled by default. After building, run:

```sh
ctest --test-dir build --output-on-failure
```

On a multi-configuration generator, add `-C Debug`. The C tests cover argument
parsing, UTF-8 and safe output. POSIX terminal integration tests additionally need
Python 3.8 or newer and a working pseudo-terminal; configuration warns if Python
is unavailable. They check no-echo prompts, limits, confirmation, cancellation,
terminal restoration and failure cleanup using synthetic credentials. The
terminal probe is a test-only executable and never prints input values.

Use `-DBUILD_TESTING=OFF` at configuration time to disable test setup. See
[module boundaries and terminal behavior](src/README.md) for implementation
details. Visible metadata uses ASCII escaping for non-ASCII/control bytes while
preserving the original UTF-8 bytes in memory. Passwords are always masked.

## External dependency justification

**libsodium** provides portable C APIs for Argon2id password-based key derivation, XChaCha20-Poly1305 authenticated encryption, secure random bytes and sensitive-memory cleanup.

**CMake** is a build tool that is convinient for cross-platform
