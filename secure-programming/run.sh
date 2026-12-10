#!/usr/bin/env bash
set -e
umask 077

if [[ $# -gt 1 ]]; then
    printf 'Usage: bash %s [vault-path]\n' "$0" >&2
    exit 2
fi

project_dir=$(cd -- "$(dirname -- "$0")" && pwd)
repo_dir=$(dirname -- "$project_dir")
config="$project_dir/config/session.conf"
setting=$(<"$config")
if [[ ! "$setting" =~ ^[[:space:]]*session_timeout_seconds[[:space:]]*=[[:space:]]*([0-9]+)[[:space:]]*$ ]]; then
    printf 'Set session_timeout_seconds in %s to a whole number from 1 to 86400.\n' "$config" >&2
    exit 2
fi
timeout=${BASH_REMATCH[1]}
platform=$(uname -s)
cmake_args=()

case "$platform" in
    Darwin)
        if ! xcrun --find clang >/dev/null 2>&1; then
            printf 'Install the Xcode Command Line Tools with xcode-select --install, then rerun the launcher.\n' >&2
            exit 1
        fi

        if ! command -v brew >/dev/null 2>&1; then
            for brew_dir in /opt/homebrew/bin /usr/local/bin; do
                if [[ -x "$brew_dir/brew" ]]; then
                    export PATH="$brew_dir:$PATH"
                    break
                fi
            done
        fi
        if command -v brew >/dev/null 2>&1; then
            sodium_prefix="$(brew --prefix)/opt/libsodium"
            missing=()
            if ! command -v cmake >/dev/null 2>&1; then missing+=(cmake); fi
            if [[ ! -r "$sodium_prefix/include/sodium.h" || ! -r "$sodium_prefix/lib/libsodium.dylib" ]]; then
                missing+=(libsodium)
            fi
            if [[ ${#missing[@]} -gt 0 ]]; then
                HOMEBREW_NO_AUTO_UPDATE=1 brew install "${missing[@]}"
            fi
            cmake_args+=("-DSodium_ROOT=$sodium_prefix")
        fi
        ;;
    Linux) ;;
    *)
        printf 'Use run.sh on macOS or Linux, or run.ps1 on Windows.\n' >&2
        exit 1
        ;;
esac

if ! command -v cmake >/dev/null 2>&1; then
    printf 'Install CMake 3.23 or newer and libsodium. On macOS, the launcher can install both if Homebrew is available.\n' >&2
    exit 1
fi

build_dir="$project_dir/build-launcher-$platform-$(uname -m)"
pm="$build_dir/pm"
if [[ ! -x "$pm" ]]; then printf 'Building the password manager...\n'; fi
if ! build_output=$(cmake -S "$project_dir" -B "$build_dir" -DCMAKE_BUILD_TYPE=Release \
        -DBUILD_TESTING=OFF "${cmake_args[@]}" 2>&1 &&
        cmake --build "$build_dir" --config Release --parallel 2>&1); then
    printf '%s\n' "$build_output" >&2
    exit 1
fi

vault=${1:-"$repo_dir/.runtime/secure-programming/vault.pmv"}
if [[ "$vault" != /* ]]; then vault="$PWD/$vault"; fi
vault_dir=$(dirname -- "$vault")
mkdir -p -- "$vault_dir"
printf 'Vault: %s\n' "$vault"

launch_args=(session "$timeout" --vault "$vault")
if [[ ! -f "$vault" ]]; then
    printf 'Create your vault with a master passphrase of at least 12 characters. Press Ctrl+C to exit.\n'
    launch_args+=(--create)
fi
exec "$pm" "${launch_args[@]}"
