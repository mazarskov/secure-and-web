#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#else
#define _DEFAULT_SOURCE
#endif
#endif

#include "audit/audit.h"
#include "crypto/crypto.h"
#include "pm_limits.h"
#include "storage/storage.h"
#include "vault/vault.h"

#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef _WIN32
#include <grp.h>
#include <pwd.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "Check failed at line %d\n", __LINE__); \
        return false; \
    } \
} while (0)

static const char path[] = "auth.pmv";
static const char master[] = "synthetic authentication passphrase";
static const char label[] = "synthetic entry";
static const char record_password[] = "synthetic entry password";

static struct {
    const char *input;
    pm_status status;
    bool creating;
    unsigned int calls;
} prompt;

static void answer(const char *input, pm_status status, bool creating)
{
    prompt.input = input;
    prompt.status = status;
    prompt.creating = creating;
    prompt.calls = 0;
}

static pm_status read_password(bool creating, char *buffer, size_t capacity, size_t *length)
{
    ++prompt.calls;
    const size_t bytes = strlen(prompt.input);
    if (creating != prompt.creating || capacity != PM_MASTER_MAX + 1U || bytes >= capacity) {
        return PM_ERROR;
    }
    memcpy(buffer, prompt.input, bytes + 1U);
    *length = bytes;
    return prompt.status;
}

static bool save_fixture(const char *destination, const pm_storage_blob *blob)
{
    pm_storage_lock *lock = NULL;
    CHECK(pm_storage_lock_acquire(destination, &lock) == PM_OK);
    const pm_status status = pm_storage_write(lock, PM_STORAGE_CREATE, blob->header,
                                              blob->ciphertext, blob->ciphertext_bytes);
    pm_storage_lock_release(lock);
    CHECK(status == PM_OK);
    return true;
}

static bool check_initialize(void)
{
    pm_storage_blob blob = {0};
    answer("partial synthetic password", PM_INTERRUPTED, true);
    CHECK(pm_vault_initialize(path, read_password) == PM_INTERRUPTED);
    CHECK(prompt.calls == 1 && pm_storage_read(path, &blob) == PM_ERROR);

    answer(master, PM_OK, true);
    CHECK(pm_vault_initialize(path, read_password) == PM_OK);
    CHECK(prompt.calls == 1 && pm_storage_read(path, &blob) == PM_OK);
    CHECK(sizeof blob.header + blob.ciphertext_bytes == 97U);

    pm_vault *vault = NULL;
    answer("wrong", PM_OK, false);
    CHECK(pm_vault_unlock(path, PM_VAULT_READ, read_password, &vault) == PM_VAULT_ERROR);
    CHECK(prompt.calls == 1 && vault == NULL);
    answer(master, PM_OK, false);
    CHECK(pm_vault_unlock(path, PM_VAULT_READ, read_password, &vault) == PM_OK);
    size_t count = 1;
    CHECK(vault != NULL && pm_vault_entries(vault, &count) == NULL && count == 0);
    pm_vault_close(vault);

    answer("a different synthetic passphrase", PM_OK, true);
    CHECK(pm_vault_initialize(path, read_password) == PM_ERROR);
    pm_storage_blob existing = {0};
    CHECK(pm_storage_read(path, &existing) == PM_OK);
    CHECK(existing.ciphertext_bytes == blob.ciphertext_bytes);
    CHECK(memcmp(existing.header, blob.header, sizeof blob.header) == 0);
    CHECK(memcmp(existing.ciphertext, blob.ciphertext, blob.ciphertext_bytes) == 0);
    pm_storage_blob_free(&existing);
    pm_storage_blob_free(&blob);

    const pm_record fixture = {.fields = {
        [PM_FIELD_LABEL] = {label, sizeof label - 1U},
        [PM_FIELD_PASSWORD] = {record_password, sizeof record_password - 1U}
    }};
    vault = NULL;
    answer(master, PM_OK, false);
    CHECK(pm_vault_unlock(path, PM_VAULT_WRITE, read_password, &vault) == PM_OK);
    CHECK(pm_vault_change_and_close(&vault, PM_VAULT_ADD, (pm_record_field){0}, &fixture)
          == PM_OK && vault == NULL);
    return true;
}

static bool check_record_changes(void)
{
    static const char extra_label[] = "another entry";
    static const char new_password[] = "synthetic replacement password";
    const pm_record_field primary = {label, sizeof label - 1U};
    const pm_record_field extra = {extra_label, sizeof extra_label - 1U};
    const pm_record addition = {.fields = {
        [PM_FIELD_LABEL] = extra,
        [PM_FIELD_PASSWORD] = {record_password, sizeof record_password - 1U}
    }};
    const pm_record replacement = {.fields = {
        [PM_FIELD_PASSWORD] = {new_password, sizeof new_password - 1U}
    }};
    pm_vault *vault = NULL;
    answer(master, PM_OK, false);
    CHECK(pm_vault_unlock(path, PM_VAULT_WRITE, read_password, &vault) == PM_OK);
    CHECK(pm_vault_change_and_close(&vault, PM_VAULT_ADD, (pm_record_field){0}, &addition)
          == PM_OK && vault == NULL);
    CHECK(pm_vault_unlock(path, PM_VAULT_WRITE, read_password, &vault) == PM_OK);
    CHECK(pm_vault_change_and_close(&vault, PM_VAULT_UPDATE, primary, &replacement)
          == PM_OK && vault == NULL);
    CHECK(pm_vault_unlock(path, PM_VAULT_WRITE, read_password, &vault) == PM_OK);
    CHECK(pm_vault_change_and_close(&vault, PM_VAULT_DELETE, extra, NULL)
          == PM_OK && vault == NULL);

    CHECK(pm_vault_unlock(path, PM_VAULT_READ, read_password, &vault) == PM_OK);
    size_t count;
    const pm_record *items = pm_vault_entries(vault, &count);
    CHECK(count == 1 && pm_record_find(items, count, primary) != NULL);
    const pm_record_field password = items[0].fields[PM_FIELD_PASSWORD];
    CHECK(password.bytes == sizeof new_password - 1U &&
          memcmp(password.text, new_password, password.bytes) == 0);
    CHECK(pm_vault_change_and_close(&vault, PM_VAULT_DELETE, primary, NULL)
          == PM_ERROR && vault == NULL);
    return true;
}

static bool check_read_access(void)
{
    pm_vault *vault = NULL;
    size_t count = 2;
    CHECK(pm_vault_entries(vault, &count) == NULL && count == 0);
    answer(master, PM_OK, false);
    CHECK(pm_vault_unlock(path, PM_VAULT_READ, read_password, &vault) == PM_OK);
    CHECK(prompt.calls == 1);
    const pm_record *items = pm_vault_entries(vault, &count);
    CHECK(items != NULL && count == 1);
    const pm_record_field view = items[0].fields[PM_FIELD_LABEL];
    CHECK(view.bytes == sizeof label - 1U && memcmp(view.text, label, view.bytes) == 0);
    CHECK(pm_vault_change_and_close(&vault, PM_VAULT_UPDATE, view, &items[0])
          == PM_ERROR && vault == NULL);
    return true;
}

static bool check_write_access(void)
{
    pm_vault *vault = NULL;
    answer("wrong", PM_OK, false);
    CHECK(pm_vault_unlock(path, PM_VAULT_WRITE, read_password, &vault) == PM_VAULT_ERROR);
    CHECK(prompt.calls == 1 && vault == NULL);
    answer("partial synthetic password", PM_INTERRUPTED, false);
    CHECK(pm_vault_unlock(path, PM_VAULT_WRITE, read_password, &vault) == PM_INTERRUPTED);
    CHECK(prompt.calls == 1 && vault == NULL);

    answer(master, PM_OK, false);
    CHECK(pm_vault_unlock(path, PM_VAULT_WRITE, read_password, &vault) == PM_OK);
    CHECK(vault != NULL && prompt.calls == 1);
    pm_vault *second = NULL;
    CHECK(pm_vault_unlock(path, PM_VAULT_WRITE, read_password, &second) == PM_ERROR);
    CHECK(second == NULL && prompt.calls == 1);
    pm_vault_close(vault);

    pm_storage_lock *lock = NULL;
    CHECK(pm_storage_lock_acquire(path, &lock) == PM_OK);
    pm_storage_lock_release(lock);
    return true;
}

static bool check_authentic_but_invalid_payload(pm_vault_header params)
{
    /* A test fixture with a valid tag but an invalid record payload version. */
    const unsigned char invalid[PM_VAULT_MIN_PAYLOAD_BYTES] = {2, 0, 0, 0, 0};
    unsigned char ciphertext[sizeof invalid + PM_VAULT_TAG_BYTES];
    unsigned char key[crypto_aead_xchacha20poly1305_ietf_KEYBYTES];
    randombytes_buf(params.salt, sizeof params.salt);
    randombytes_buf(params.nonce, sizeof params.nonce);
    params.ciphertext_bytes = sizeof ciphertext;
    pm_storage_blob blob = {.ciphertext = ciphertext, .ciphertext_bytes = sizeof ciphertext};
    CHECK(pm_vault_header_encode(&params, blob.header));
    const int derived = crypto_pwhash(key, sizeof key, master, sizeof master - 1U,
                                      params.salt, params.opslimit, (size_t)params.memlimit,
                                      crypto_pwhash_ALG_ARGON2ID13);
    const bool sealed = derived == 0 && crypto_aead_xchacha20poly1305_ietf_encrypt(
        ciphertext, NULL, invalid, sizeof invalid, blob.header, sizeof blob.header,
        NULL, params.nonce, key) == 0;
    pm_crypto_wipe(key, sizeof key);
    CHECK(sealed && save_fixture("bad-payload.pmv", &blob));

    pm_vault *vault = NULL;
    answer(master, PM_OK, false);
    CHECK(pm_vault_unlock("bad-payload.pmv", PM_VAULT_READ, read_password, &vault)
          == PM_VAULT_ERROR);
    CHECK(prompt.calls == 1 && vault == NULL);
    return true;
}

static bool check_rejected_files(void)
{
    pm_vault *vault = NULL;
    answer(master, PM_OK, false);
    CHECK(pm_vault_unlock("missing.pmv", PM_VAULT_READ, read_password, &vault) == PM_ERROR);
    CHECK(prompt.calls == 0 && vault == NULL);
    FILE *file = fopen("short.pmv", "wb");
    CHECK(file != NULL);
    CHECK(fclose(file) == 0);
    CHECK(pm_vault_unlock("short.pmv", PM_VAULT_READ, read_password, &vault) == PM_VAULT_ERROR);
    CHECK(prompt.calls == 0 && vault == NULL);

    pm_storage_blob blob = {0};
    CHECK(pm_storage_read(path, &blob) == PM_OK);
    pm_vault_header params;
    CHECK(pm_vault_header_decode(blob.header, &params));
    blob.ciphertext[0] ^= 0x80U;
    CHECK(save_fixture("tampered.pmv", &blob));
    pm_storage_blob_free(&blob);
    CHECK(pm_vault_unlock("tampered.pmv", PM_VAULT_WRITE, read_password, &vault)
          == PM_VAULT_ERROR);
    CHECK(prompt.calls == 1 && vault == NULL);
    pm_storage_lock *lock = NULL;
    CHECK(pm_storage_lock_acquire("tampered.pmv", &lock) == PM_OK);
    pm_storage_lock_release(lock);

    CHECK(check_authentic_but_invalid_payload(params));
    return true;
}

static bool check_audit_append(void)
{
    const char *log = ".pm-auth.pmv.audit.jsonl";
    pm_audit_record(path, PM_AUDIT_VAULT_UNLOCK, PM_VAULT_ERROR);
    pm_audit_record(path, PM_AUDIT_RECORD_UPDATE, PM_OK);

    char content[2 * PM_STORAGE_AUDIT_MAX_BYTES] = {0};
    FILE *file = fopen(log, "rb");
    CHECK(file != NULL);
    const size_t bytes = fread(content, 1, sizeof content - 1U, file);
    const bool complete = feof(file) != 0 && ferror(file) == 0;
    CHECK(fclose(file) == 0);
    CHECK(complete && bytes > 0);
    CHECK(strstr(content, "\"event\":\"vault_unlock\",\"outcome\":\"failure\",\"status\":3}\n") != NULL);
    CHECK(strstr(content, "\"event\":\"record_update\",\"outcome\":\"success\",\"status\":0}\n") != NULL);

#ifndef _WIN32
    const char *target = "audit-target.jsonl";
    CHECK(rename(log, target) == 0);
    CHECK(symlink(target, log) == 0);
    pm_audit_record(path, PM_AUDIT_VAULT_UNLOCK, PM_OK);
    CHECK(remove(log) == 0);
    CHECK(link(target, log) == 0);
    pm_audit_record(path, PM_AUDIT_VAULT_UNLOCK, PM_OK);
    CHECK(remove(log) == 0);
    struct stat info;
    CHECK(stat(target, &info) == 0 && info.st_size == (off_t)bytes);
#endif

    const char marker[] = "unrelated file\n";
    file = fopen(log, "wb");
    CHECK(file != NULL);
    const size_t saved = fwrite(marker, 1, sizeof marker - 1U, file);
    CHECK(fclose(file) == 0);
    CHECK(saved == sizeof marker - 1U);
    pm_audit_record(path, PM_AUDIT_RECORD_DELETE, PM_OK);
    file = fopen(log, "rb");
    CHECK(file != NULL);
    const size_t remaining = fread(content, 1, sizeof content, file);
    CHECK(fclose(file) == 0);
    CHECK(remaining == sizeof marker - 1U && memcmp(content, marker, remaining) == 0);

    return true;
}

#ifndef _WIN32
static bool check_other_user(const char *foreign_vault, const struct passwd *other)
{
    CHECK(setgroups(0, NULL) == 0);
    CHECK(setgid(other->pw_gid) == 0);
    CHECK(setuid(other->pw_uid) == 0);
    CHECK(geteuid() == other->pw_uid);

    /* Confirm that OS mode bits alone would allow access to this fixture. */
    FILE *accessible = fopen(foreign_vault, "r+b");
    CHECK(accessible != NULL);
    CHECK(fclose(accessible) == 0);

    pm_vault *vault = NULL;
    answer(master, PM_OK, false);
    CHECK(pm_vault_unlock(foreign_vault, PM_VAULT_READ, read_password, &vault) == PM_ERROR);
    CHECK(prompt.calls == 0 && vault == NULL);
    CHECK(pm_vault_unlock(foreign_vault, PM_VAULT_WRITE, read_password, &vault) == PM_ERROR);
    CHECK(prompt.calls == 0 && vault == NULL);
    pm_audit_record(foreign_vault, PM_AUDIT_VAULT_UNLOCK, PM_ERROR);
    return true;
}

static bool check_posix_ownership(void)
{
    /* Switching to a second OS user requires an explicitly privileged test run. */
    if (geteuid() != 0) {
        return true;
    }

    const struct passwd *other = getpwnam("nobody");
    CHECK(other != NULL && other->pw_uid != 0);
    const char *owned_vault = "ownership/vault.pmv";
    const char *sidecar = "ownership/.pm-vault.pmv.lock";
    CHECK(mkdir("ownership", 0700) == 0);
    answer(master, PM_OK, true);
    CHECK(pm_vault_initialize(owned_vault, read_password) == PM_OK);
    CHECK(chmod(owned_vault, 0666) == 0);
    CHECK(chmod("ownership", 01777) == 0);
    CHECK(unlink(sidecar) == 0);

    const pid_t child = fork();
    CHECK(child >= 0);
    if (child == 0) {
        _exit(check_other_user(owned_vault, other) ? EXIT_SUCCESS : EXIT_FAILURE);
    }
    int status;
    CHECK(waitpid(child, &status, 0) == child);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == EXIT_SUCCESS);
    CHECK(access(sidecar, F_OK) != 0);
    CHECK(access("ownership/.pm-vault.pmv.audit.jsonl", F_OK) != 0);

    /* Check ownership again on reads and publication while a writer holds its lock. */
    pm_storage_blob original = {0};
    pm_storage_blob rejected = {0};
    pm_storage_lock *lock = NULL;
    CHECK(pm_storage_read(owned_vault, &original) == PM_OK);
    CHECK(pm_storage_lock_acquire(owned_vault, &lock) == PM_OK);
    CHECK(chown(owned_vault, other->pw_uid, (gid_t)-1) == 0);
    CHECK(pm_storage_read_locked(lock, &rejected) == PM_ERROR);
    CHECK(pm_storage_write(lock, PM_STORAGE_REPLACE, original.header,
                           original.ciphertext, original.ciphertext_bytes) == PM_ERROR);
    pm_storage_lock_release(lock);
    pm_storage_blob_free(&original);
    puts("POSIX ownership checks passed for another OS user and a changed owner.");
    return true;
}
#endif

int main(int argc, char **argv)
{
    if (!pm_crypto_init()) {
        return EXIT_FAILURE;
    }
    if (argc == 2 && strcmp(argv[1], "reopen") == 0) {
        return check_read_access() ? EXIT_SUCCESS : EXIT_FAILURE;
    }
    if (argc != 1 || !check_initialize() || !check_record_changes() || !check_read_access() ||
        !check_write_access() || !check_rejected_files() || !check_audit_append()) {
        return EXIT_FAILURE;
    }
#ifndef _WIN32
    if (!check_posix_ownership()) {
        return EXIT_FAILURE;
    }
#endif
    return EXIT_SUCCESS;
}

