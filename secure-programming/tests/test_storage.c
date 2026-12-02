#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif

#include "crypto/crypto.h"
#include "storage/storage.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <signal.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "Check failed at line %d: %s\n", __LINE__, #condition); \
        return false; \
    } \
} while (0)

static const char vault_path[] = "vault \xc3\xb5.pmv";
static const unsigned char known_header[PM_VAULT_HEADER_BYTES] = {
    'P', 'M', 'V', 'A', 'U', 'L', 'T', '1', 1, 1, 1, 0,
    3, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 4, 0, 0, 0, 0,
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27,
    28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39,
    21, 0, 0, 0, 0, 0, 0, 0
};
/* Opaque fixtures for storage only. They are never used as credentials. */
static const unsigned char initial[PM_VAULT_MIN_CIPHERTEXT_BYTES] = {0x13, 0xff};
static const unsigned char updated[PM_VAULT_MIN_CIPHERTEXT_BYTES] = {0x27, 0xa2};

static bool check_header(void)
{
    pm_vault_header header;
    CHECK(pm_vault_header_decode(known_header, &header));
    CHECK(header.opslimit == 3 && header.memlimit == UINT64_C(67108864));
    CHECK(header.ciphertext_bytes == sizeof initial);
    for (size_t i = 0; i < sizeof header.salt; ++i) {
        CHECK(header.salt[i] == i);
    }
    for (size_t i = 0; i < sizeof header.nonce; ++i) {
        CHECK(header.nonce[i] == i + sizeof header.salt);
    }
    unsigned char encoded[PM_VAULT_HEADER_BYTES];
    CHECK(pm_vault_header_encode(&header, encoded));
    CHECK(memcmp(encoded, known_header, sizeof encoded) == 0);

    const size_t invalid_offsets[] = {0, 8, 9, 10, 11, 12, 23, 68, 75};
    for (size_t i = 0; i < sizeof invalid_offsets / sizeof invalid_offsets[0]; ++i) {
        memcpy(encoded, known_header, sizeof encoded);
        const size_t offset = invalid_offsets[i];
        encoded[offset] = offset == 68 ? 0 : 0xff;
        CHECK(!pm_vault_header_decode(encoded, &header));
    }

    header.opslimit = PM_VAULT_MAX_OPSLIMIT;
    header.memlimit = PM_VAULT_MAX_MEMLIMIT;
    header.ciphertext_bytes = PM_VAULT_MAX_CIPHERTEXT_BYTES;
    CHECK(pm_vault_header_encode(&header, encoded));
    CHECK(pm_vault_header_decode(encoded, &header));
    CHECK(header.ciphertext_bytes == PM_VAULT_MAX_CIPHERTEXT_BYTES);
    ++header.ciphertext_bytes;
    CHECK(!pm_vault_header_encode(&header, encoded));
    return true;
}

static bool check_blob(const pm_storage_lock *lock, const unsigned char *expected)
{
    pm_storage_blob blob = {0};
    const pm_status status = lock == NULL ? pm_storage_read(vault_path, &blob) :
                                           pm_storage_read_locked(lock, &blob);
    CHECK(status == PM_OK);
    const bool match = blob.ciphertext_bytes == sizeof initial &&
                       memcmp(blob.header, known_header, sizeof known_header) == 0 &&
                       memcmp(blob.ciphertext, expected, sizeof initial) == 0;
    pm_storage_blob_free(&blob);
    CHECK(match);
    return true;
}

static bool check_failed_save(pm_storage_lock *lock)
{
#ifdef _WIN32
    /* A handle that denies deletion forces publication to fail after the write. */
    HANDLE reader = CreateFileW(L"vault \u00f5.pmv", GENERIC_READ, FILE_SHARE_READ,
                                NULL, OPEN_EXISTING, 0, NULL);
    CHECK(reader != INVALID_HANDLE_VALUE);
    const pm_status status = pm_storage_write(lock, PM_STORAGE_REPLACE, known_header,
                                              updated, sizeof updated);
    CHECK(CloseHandle(reader));
#else
    /* Force a real short write, then an error when the limit is reached. */
    struct rlimit original;
    CHECK(getrlimit(RLIMIT_FSIZE, &original) == 0);
    struct rlimit limited = original;
    limited.rlim_cur = 10;
    struct sigaction action = {.sa_handler = SIG_IGN};
    struct sigaction previous;
    CHECK(sigemptyset(&action.sa_mask) == 0);
    CHECK(sigaction(SIGXFSZ, &action, &previous) == 0);
    CHECK(setrlimit(RLIMIT_FSIZE, &limited) == 0);
    const pm_status status = pm_storage_write(lock, PM_STORAGE_REPLACE, known_header,
                                              updated, sizeof updated);
    CHECK(setrlimit(RLIMIT_FSIZE, &original) == 0);
    CHECK(sigaction(SIGXFSZ, &previous, NULL) == 0);
#endif
    CHECK(status == PM_ERROR);
    CHECK(check_blob(lock, initial));
    return true;
}

static bool check_storage(void)
{
    pm_storage_blob blob = {0};
    CHECK(pm_storage_read(vault_path, &blob) == PM_ERROR);
    pm_storage_lock *lock = NULL;
    pm_storage_lock *other = NULL;
    CHECK(pm_storage_lock_acquire(vault_path, &lock) == PM_OK);
    CHECK(pm_storage_lock_acquire("./vault \xc3\xb5.pmv", &other) == PM_ERROR);
    CHECK(other == NULL);
    CHECK(pm_storage_lock_acquire("other.pmv", &other) == PM_OK);
    pm_storage_lock_release(other);
    other = NULL;

    CHECK(pm_storage_write(lock, PM_STORAGE_REPLACE, known_header,
                           initial, sizeof initial) == PM_ERROR);
    CHECK(pm_storage_write(lock, PM_STORAGE_CREATE, known_header,
                           initial, sizeof initial) == PM_OK);
    CHECK(check_blob(lock, initial));
    CHECK(pm_storage_write(lock, PM_STORAGE_CREATE, known_header,
                           updated, sizeof updated) == PM_ERROR);
    CHECK(pm_storage_write(lock, PM_STORAGE_REPLACE, known_header,
                           updated, sizeof updated - 1U) == PM_VAULT_ERROR);
    CHECK(check_blob(NULL, initial));
    CHECK(check_failed_save(lock));
    CHECK(pm_storage_write(lock, PM_STORAGE_REPLACE, known_header,
                           updated, sizeof updated) == PM_OK);
    pm_storage_lock_release(lock);

    CHECK(pm_storage_lock_acquire("./vault \xc3\xb5.pmv", &other) == PM_OK);
    CHECK(check_blob(other, updated));
    pm_storage_lock_release(other);

#ifndef _WIN32
    struct stat vault_info;
    CHECK(stat(vault_path, &vault_info) == 0 && (vault_info.st_mode & 0077) == 0);
    CHECK(symlink(vault_path, "linked.pmv") == 0);
    CHECK(pm_storage_read("linked.pmv", &blob) == PM_ERROR);
    CHECK(mkfifo("pipe.pmv", 0600) == 0);
    CHECK(pm_storage_read("pipe.pmv", &blob) == PM_ERROR);
#endif
    return true;
}

static bool write_fixture(const unsigned char *header, size_t ciphertext_bytes)
{
    FILE *fixture = fopen("malformed.pmv", "wb");
    CHECK(fixture != NULL);
    const unsigned char trailing[sizeof initial + 1U] = {0};
    const bool complete = fwrite(header, 1, PM_VAULT_HEADER_BYTES, fixture)
                          == PM_VAULT_HEADER_BYTES &&
                          fwrite(trailing, 1, ciphertext_bytes, fixture) == ciphertext_bytes;
    CHECK(fclose(fixture) == 0 && complete);
    return true;
}

static bool check_malformed_files(void)
{
    pm_storage_blob blob = {0};
    unsigned char bad_header[PM_VAULT_HEADER_BYTES];
    memcpy(bad_header, known_header, sizeof bad_header);
    bad_header[8] = 2;
    CHECK(write_fixture(bad_header, sizeof initial));
    CHECK(pm_storage_read("malformed.pmv", &blob) == PM_VAULT_ERROR);
    CHECK(write_fixture(known_header, sizeof initial - 1U));
    CHECK(pm_storage_read("malformed.pmv", &blob) == PM_VAULT_ERROR);
    CHECK(write_fixture(known_header, sizeof initial + 1U));
    CHECK(pm_storage_read("malformed.pmv", &blob) == PM_VAULT_ERROR);

    FILE *fixture = fopen("malformed.pmv", "r+b");
    CHECK(fixture != NULL);
    CHECK(fseek(fixture, (long)PM_VAULT_MAX_FILE_BYTES, SEEK_SET) == 0);
    CHECK(fputc(0, fixture) == 0);
    CHECK(fclose(fixture) == 0);
    CHECK(pm_storage_read("malformed.pmv", &blob) == PM_VAULT_ERROR);
    CHECK(blob.ciphertext == NULL);
    return true;
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "reopen") == 0) {
        return check_blob(NULL, updated) ? EXIT_SUCCESS : EXIT_FAILURE;
    }
    return argc == 1 && pm_crypto_init() && check_header() &&
           check_storage() && check_malformed_files() ? EXIT_SUCCESS : EXIT_FAILURE;
}
