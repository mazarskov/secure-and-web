#include "crypto/crypto.h"
#include "pm_limits.h"
#include "vault/encryption.h"
#include "vault/payload.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Failures report the assertion without printing credential values. */
#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "Check failed at line %d\n", __LINE__); \
        return false; \
    } \
} while (0)

#define FIELD(value) {value, sizeof(value) - 1U}

static const char path[] = "encrypted.pmv";
static const char master[] = "test master passphrase only";
static const pm_record sample[] = {
    {.fields = {
        FIELD("Sample account"), FIELD("sample-username"),
        FIELD("sample-record-password"), FIELD("https://example.test/"),
        FIELD("sample notes with UTF-8: \xc3\xb5")
    }},
    {.fields = {
        FIELD("sample account"), {0}, FIELD("second-password"), {0}, FIELD("second note")
    }}
};
static const size_t sample_count = sizeof sample / sizeof sample[0];

static bool matching_records(const pm_vault_records *actual, const pm_record *expected,
                             size_t count)
{
    CHECK(actual->count == count);
    for (size_t i = 0; i < count; ++i) {
        for (size_t field = 0; field < PM_FIELD_COUNT; ++field) {
            const pm_record_field left = actual->items[i].fields[field];
            const pm_record_field right = expected[i].fields[field];
            CHECK(left.bytes == right.bytes);
            CHECK(left.bytes == 0 || memcmp(left.text, right.text, left.bytes) == 0);
        }
    }
    return true;
}

static bool rejects_payload(unsigned char *bytes, size_t size)
{
    pm_vault_records records = {0};
    CHECK(pm_payload_decode(bytes, size, &records) == PM_VAULT_ERROR);
    CHECK(records.items == NULL && records.payload == NULL && records.count == 0);
    return true;
}

static bool check_payload_format(void)
{
    static const unsigned char expected[] = {
        1, 1, 0, 0, 0,        /* version and count */
        1, 0, 0, 0, 'A',     /* label */
        0, 0, 0, 0,          /* username */
        1, 0, 0, 0, 'x',     /* password */
        0, 0, 0, 0,          /* URL */
        0, 0, 0, 0           /* notes */
    };
    const pm_record minimal = {.fields = {[PM_FIELD_LABEL] = FIELD("A"),
                                           [PM_FIELD_PASSWORD] = FIELD("x")}};
    unsigned char *payload = NULL;
    size_t size = 0;
    CHECK(pm_payload_encode(NULL, 0, &payload, &size) == PM_OK);
    static const unsigned char empty[] = {1, 0, 0, 0, 0};
    CHECK(size == sizeof empty && memcmp(payload, empty, sizeof empty) == 0);
    pm_crypto_free(payload);
    payload = NULL;
    CHECK(pm_payload_encode(&minimal, 1, &payload, &size) == PM_OK);
    CHECK(size == sizeof expected && memcmp(payload, expected, size) == 0);

    pm_vault_records records = {0};
    CHECK(pm_payload_decode(payload, size, &records) == PM_OK);
    CHECK(matching_records(&records, &minimal, 1));
    pm_vault_records_free(&records);
    CHECK(records.items == NULL && records.payload == NULL && records.count == 0);

    unsigned char duplicate[sizeof expected * 2U - PM_VAULT_MIN_PAYLOAD_BYTES];
    memcpy(duplicate, expected, sizeof expected);
    memcpy(duplicate + sizeof expected, expected + PM_VAULT_MIN_PAYLOAD_BYTES,
           sizeof expected - PM_VAULT_MIN_PAYLOAD_BYTES);
    duplicate[1] = 2;
    CHECK(rejects_payload(duplicate, sizeof duplicate));

    unsigned char invalid[sizeof expected + 1U] = {0};
    memcpy(invalid, expected, sizeof expected);
    CHECK(rejects_payload(invalid, sizeof invalid));
    CHECK(rejects_payload(invalid, sizeof expected - 1U));
    const size_t offsets[] = {0, 4, 8, 9};
    for (size_t i = 0; i < sizeof offsets / sizeof offsets[0]; ++i) {
        memcpy(invalid, expected, sizeof expected);
        invalid[offsets[i]] = 0xff;
        CHECK(rejects_payload(invalid, sizeof expected));
    }
    memcpy(invalid, expected, sizeof expected);
    invalid[9] = '\n';
    CHECK(rejects_payload(invalid, sizeof expected));
    invalid[9] = '\0';
    CHECK(rejects_payload(invalid, sizeof expected));

    payload = NULL;
    const pm_record duplicates[] = {minimal, minimal};
    CHECK(pm_payload_encode(duplicates, 2, &payload, &size) == PM_ENTRY_ERROR);
    CHECK(payload == NULL);
    pm_record bad = minimal;
    bad.fields[PM_FIELD_NOTES] = (pm_record_field){NULL, PM_NOTES_MAX + 1U};
    CHECK(pm_payload_encode(&bad, 1, &payload, &size) == PM_INPUT_ERROR);
    bad = minimal;
    bad.fields[PM_FIELD_PASSWORD] = (pm_record_field){0};
    CHECK(pm_payload_encode(&bad, 1, &payload, &size) == PM_INPUT_ERROR);
    CHECK(pm_payload_encode(&minimal, PM_VAULT_MAX_RECORDS + 1U,
                            &payload, &size) == PM_INPUT_ERROR);
    CHECK(payload == NULL);
    return true;
}

static bool contains_bytes(const unsigned char *bytes, size_t size, pm_record_field needle)
{
    if (needle.bytes == 0 || needle.bytes > size) {
        return false;
    }
    for (size_t i = 0; i <= size - needle.bytes; ++i) {
        if (memcmp(bytes + i, needle.text, needle.bytes) == 0) {
            return true;
        }
    }
    return false;
}

static bool check_file_bytes(void)
{
    FILE *file = fopen(path, "rb");
    CHECK(file != NULL);
    unsigned char bytes[2048U];
    const size_t size = fread(bytes, 1, sizeof bytes, file);
    const bool complete = feof(file) && !ferror(file);
    CHECK(fclose(file) == 0 && complete);
    CHECK(size > PM_VAULT_HEADER_BYTES);
    for (size_t i = 0; i < sample_count; ++i) {
        for (size_t field = 0; field < PM_FIELD_COUNT; ++field) {
            CHECK(!contains_bytes(bytes, size, sample[i].fields[field]));
        }
    }
    CHECK(!contains_bytes(bytes, size, (pm_record_field)FIELD(master)));
    return true;
}

static bool check_save(void)
{
    pm_vault_key *key = NULL;
    CHECK(pm_vault_key_create("short", 5, &key) == PM_INPUT_ERROR);
    CHECK(key == NULL);
    CHECK(pm_vault_key_create(master, sizeof master - 1U, &key) == PM_OK);

    pm_storage_blob empty = {0};
    CHECK(pm_vault_encrypt(key, NULL, 0, &empty) == PM_OK);
    CHECK(empty.ciphertext_bytes + sizeof empty.header == 97U);
    pm_vault_records records = {0};
    CHECK(pm_vault_decrypt(key, &empty, &records) == PM_OK);
    CHECK(records.count == 0);
    pm_vault_records_free(&records);

    pm_storage_lock *lock = NULL;
    CHECK(pm_storage_lock_acquire(path, &lock) == PM_OK);
    CHECK(pm_storage_write(lock, PM_STORAGE_CREATE, empty.header,
                           empty.ciphertext, empty.ciphertext_bytes) == PM_OK);

    pm_storage_blob encrypted = {0};
    pm_storage_blob again = {0};
    CHECK(pm_vault_encrypt(key, sample, sample_count, &encrypted) == PM_OK);
    CHECK(pm_vault_encrypt(key, sample, sample_count, &again) == PM_OK);
    CHECK(encrypted.ciphertext_bytes == again.ciphertext_bytes);
    CHECK(memcmp(encrypted.ciphertext, again.ciphertext, encrypted.ciphertext_bytes) != 0);
    pm_vault_header before;
    pm_vault_header after;
    CHECK(pm_vault_header_decode(encrypted.header, &before));
    CHECK(pm_vault_header_decode(again.header, &after));
    CHECK(before.opslimit == 3 && before.memlimit == UINT64_C(67108864));
    CHECK(before.opslimit == after.opslimit && before.memlimit == after.memlimit);
    CHECK(memcmp(before.salt, after.salt, sizeof before.salt) == 0);
    CHECK(memcmp(before.nonce, after.nonce, sizeof before.nonce) != 0);

    CHECK(pm_storage_write(lock, PM_STORAGE_REPLACE, encrypted.header,
                           encrypted.ciphertext, encrypted.ciphertext_bytes) == PM_OK);
    pm_storage_lock_release(lock);
    pm_storage_blob_free(&again);
    pm_storage_blob_free(&encrypted);
    pm_storage_blob_free(&empty);
    pm_vault_key_free(key);
    CHECK(check_file_bytes());
    return true;
}

static bool rejects_blob(const pm_vault_key *key, const pm_storage_blob *blob)
{
    pm_vault_records records = {0};
    CHECK(pm_vault_decrypt(key, blob, &records) == PM_VAULT_ERROR);
    CHECK(records.items == NULL && records.payload == NULL && records.count == 0);
    return true;
}

static bool check_reopen(void)
{
    pm_storage_blob blob = {0};
    CHECK(pm_storage_read(path, &blob) == PM_OK);
    pm_vault_key *key = NULL;
    CHECK(pm_vault_key_from_header(blob.header, master, sizeof master - 1U, &key) == PM_OK);
    pm_vault_records records = {0};
    CHECK(pm_vault_decrypt(key, &blob, &records) == PM_OK);
    CHECK(matching_records(&records, sample, sample_count));
    pm_vault_records_free(&records);

    pm_vault_key *wrong = NULL;
    CHECK(pm_vault_key_from_header(blob.header, "wrong", 5, &wrong) == PM_OK);
    CHECK(rejects_blob(wrong, &blob));
    pm_vault_key_free(wrong);

    pm_vault_header params;
    CHECK(pm_vault_header_decode(blob.header, &params));
    pm_storage_blob changed = blob;
    ++params.opslimit;
    CHECK(pm_vault_header_encode(&params, changed.header));
    /* A valid header edit fails with the original key, proving AAD binding. */
    CHECK(rejects_blob(key, &changed));

    blob.ciphertext[0] ^= 0x80U;
    CHECK(rejects_blob(key, &blob));
    blob.ciphertext[0] ^= 0x80U;
    blob.ciphertext[blob.ciphertext_bytes - 1U] ^= 0x80U;
    CHECK(rejects_blob(key, &blob));
    pm_vault_key_free(key);
    pm_storage_blob_free(&blob);
    return true;
}

static bool benchmark_key(bool maximum)
{
    pm_vault_key *key = NULL;
    if (maximum) {
        const pm_vault_header params = {.opslimit = PM_VAULT_MAX_OPSLIMIT,
                                        .memlimit = PM_VAULT_MAX_MEMLIMIT,
                                        .ciphertext_bytes = PM_VAULT_MIN_CIPHERTEXT_BYTES};
        unsigned char header[PM_VAULT_HEADER_BYTES];
        CHECK(pm_vault_header_encode(&params, header));
        CHECK(pm_vault_key_from_header(header, master, sizeof master - 1U, &key) == PM_OK);
    } else {
        CHECK(pm_vault_key_create(master, sizeof master - 1U, &key) == PM_OK);
    }
    pm_vault_key_free(key);
    return true;
}

int main(int argc, char **argv)
{
    if (!pm_crypto_init()) {
        return EXIT_FAILURE;
    }
    if (argc == 2 && strcmp(argv[1], "reopen") == 0) {
        return check_reopen() ? EXIT_SUCCESS : EXIT_FAILURE;
    }
    if (argc == 2 && strcmp(argv[1], "benchmark-default") == 0) {
        return benchmark_key(false) ? EXIT_SUCCESS : EXIT_FAILURE;
    }
    if (argc == 2 && strcmp(argv[1], "benchmark-max") == 0) {
        return benchmark_key(true) ? EXIT_SUCCESS : EXIT_FAILURE;
    }
    return argc == 1 && check_payload_format() && check_save() ? EXIT_SUCCESS : EXIT_FAILURE;
}
