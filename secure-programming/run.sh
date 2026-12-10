#!/usr/bin/env bash
set -e
umask 077

if [[ $# -gt 1 ]]; then
    printf 'Usage: bash %s [vault-path]\n' "$0" >&2
    exit 2
fi

project_dir=$(cd -- "$(dirname -- "$0")" && pwd)
platform=$(uname -s)
cmake_args=()

case "$platform" in
    Darwin)
        data_dir="$HOME/Library/Application Support/SecurePasswordManager"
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
    Linux)
        data_dir="${XDG_DATA_HOME:-$HOME/.local/share}/secure-password-manager"
        ;;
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

vault=${1:-"$data_dir/vault.pmv"}
if [[ "$vault" != /* ]]; then vault="$PWD/$vault"; fi
vault_dir=$(dirname -- "$vault")
audit_log="$vault_dir/.pm-$(basename -- "$vault").audit.jsonl"
mkdir -p -- "$vault_dir"
printf 'Vault: %s\n' "$vault"

while [[ ! -f "$vault" ]]; do
    printf 'Create your vault with a master passphrase of at least 12 characters. Press Ctrl+C to exit.\n'
    if "$pm" init --vault "$vault"; then break; else status=$?; fi
    if [[ "$status" -ne 2 ]]; then exit "$status"; fi
done

while true; do
    printf '\n1. List entries    2. Add entry     3. View entry\n'
    printf '4. Update entry   5. Delete entry  6. View audit log  Q. Quit\n'
    IFS= read -r -p 'Choose an option: ' choice || break
    case "$choice" in
        1) "$pm" list --vault "$vault" || : ;;
        2) "$pm" add --vault "$vault" || : ;;
        3|4|5)
            case "$choice" in
                3) action=get ;;
                4) action=update ;;
                5) action=delete ;;
            esac
            IFS= read -r -p 'Entry label: ' label || break
            "$pm" "$action" --vault "$vault" -- "$label" || :
            ;;
        6)
            if [[ -f "$audit_log" ]]; then
                printf '%s\n' "$audit_log"
                tail -n 20 "$audit_log" || :
            else
                printf 'No audit events have been saved yet.\n'
            fi
            ;;
        q|Q) break ;;
        *) printf 'Choose 1 through 6 or Q.\n' ;;
    esac
done
