#include "vault.h"

#include "clock/clock.h"
#include "crypto/crypto.h"
#include "encryption.h"
#include "payload.h"
#include "pm_limits.h"
#include "storage/storage.h"

#include <stdlib.h>
#include <string.h>

struct pm_vault {
    pm_vault_key *key;
    bool owns_key;
    uint64_t deadline_ms;
    pm_vault_records records;
    pm_storage_lock *lock;
    char *record_input;
};

struct pm_vault_session {
    const char *path;
    pm_vault_key *key;
    uint64_t deadline_ms;
};

static pm_status read_key(pm_vault_password_reader read_password,
                           const unsigned char *header, pm_vault_key **key)
{
    const size_t capacity = PM_MASTER_MAX + 1U;
    char *password = pm_crypto_alloc(capacity);
    if (password == NULL) {
        return PM_ERROR;
    }

    size_t length = 0;
    const bool creating = header == NULL;
    pm_status status = read_password(creating, password, capacity, &length);
    if (status == PM_OK) {
        status = creating ? pm_vault_key_create(password, length, key) :
                            pm_vault_key_from_header(header, password, length, key);
    }
    pm_crypto_free(password);
    return status;
}

static pm_status initialize(const char *path, pm_vault_password_reader read_password,
                             pm_vault_key **session_key)
{
    if (read_password == NULL) {
        return PM_ERROR;
    }
    pm_storage_lock *lock;
    pm_status status = pm_storage_lock_acquire(path, &lock);
    if (status != PM_OK) {
        return status;
    }

    pm_vault_key *key = NULL;
    pm_storage_blob blob = {0};
    status = read_key(read_password, NULL, &key);
    if (status == PM_OK) {
        status = pm_vault_encrypt(key, NULL, 0, &blob);
    }
    if (session_key == NULL) {
        pm_vault_key_free(key);
        key = NULL;
    }
    if (status == PM_OK) {
        status = pm_storage_write(lock, PM_STORAGE_CREATE, blob.header,
                                  blob.ciphertext, blob.ciphertext_bytes);
    }
    if (session_key != NULL && status == PM_OK) {
        *session_key = key;
    } else {
        pm_vault_key_free(key);
    }
    pm_storage_blob_free(&blob);
    pm_storage_lock_release(lock);
    return status;
}

pm_status pm_vault_initialize(const char *path, pm_vault_password_reader read_password)
{
    return initialize(path, read_password, NULL);
}

static pm_status open_vault(const char *path, pm_vault_access access,
                             pm_vault_password_reader read_password,
                             const pm_vault_session *session, pm_vault **vault)
{
    if (vault == NULL || (read_password == NULL && session == NULL) ||
        (access != PM_VAULT_READ && access != PM_VAULT_WRITE)) {
        return PM_ERROR;
    }

    const uint64_t deadline_ms = session == NULL ? 0 : session->deadline_ms;
    if (pm_clock_expired(deadline_ms)) {
        return PM_SESSION_EXPIRED;
    }
    pm_vault *opened = calloc(1, sizeof *opened);
    if (opened == NULL) {
        return PM_ERROR;
    }
    opened->owns_key = session == NULL;
    opened->deadline_ms = deadline_ms;
    pm_storage_blob blob = {0};
    pm_status status;
    if (access == PM_VAULT_WRITE) {
        status = pm_storage_lock_acquire(path, &opened->lock);
        if (status == PM_OK) {
            status = pm_storage_read_locked(opened->lock, &blob);
        }
    } else {
        status = pm_storage_read(path, &blob);
    }
    if (status == PM_OK && pm_clock_expired(deadline_ms)) {
        status = PM_SESSION_EXPIRED;
    }
    if (status == PM_OK) {
        if (session == NULL) {
            status = read_key(read_password, blob.header, &opened->key);
        } else {
            opened->key = session->key;
        }
    }
    if (status == PM_OK) {
        status = pm_vault_decrypt(opened->key, &blob, &opened->records);
    }
    pm_storage_blob_free(&blob);

    if (pm_clock_expired(deadline_ms)) {
        status = PM_SESSION_EXPIRED;
    }
    if (status != PM_OK) {
        pm_vault_close(opened);
        return status;
    }
    *vault = opened;
    return PM_OK;
}

pm_status pm_vault_unlock(const char *path, pm_vault_access access,
                           pm_vault_password_reader read_password, pm_vault **vault)
{
    const pm_status status = open_vault(path, access, read_password, NULL, vault);
    if (status == PM_OK && access == PM_VAULT_READ) {
        pm_vault_key_free((*vault)->key);
        (*vault)->key = NULL;
    }
    return status;
}

pm_status pm_vault_session_begin(const char *path, bool create, unsigned timeout_seconds,
                                 pm_vault_password_reader read_password, pm_vault_session **session)
{
    if (session == NULL || timeout_seconds == 0 || timeout_seconds > PM_SESSION_MAX_SECONDS) {
        return PM_ERROR;
    }
    pm_vault_session *opened = calloc(1, sizeof *opened);
    if (opened == NULL) {
        return PM_ERROR;
    }

    pm_status status;
    if (create) {
        status = initialize(path, read_password, &opened->key);
    } else {
        pm_vault *vault;
        status = open_vault(path, PM_VAULT_READ, read_password, NULL, &vault);
        if (status == PM_OK) {
            opened->key = vault->key;
            vault->key = NULL;
            pm_vault_close(vault);
        }
    }
    uint64_t now;
    if (status == PM_OK && !pm_clock_elapsed_ms(&now)) {
        status = PM_ERROR;
    }
    if (status != PM_OK) {
        pm_vault_session_close(opened);
        return status;
    }
    opened->path = path;
    opened->deadline_ms = now + (uint64_t)timeout_seconds * 1000U;
    *session = opened;
    return PM_OK;
}

uint64_t pm_vault_session_deadline(const pm_vault_session *session)
{
    return session == NULL ? 0 : session->deadline_ms;
}

pm_status pm_vault_session_open(const pm_vault_session *session, pm_vault_access access,
                                pm_vault **vault)
{
    if (session == NULL) {
        return PM_ERROR;
    }
    return open_vault(session->path, access, NULL, session, vault);
}

void pm_vault_session_close(pm_vault_session *session)
{
    if (session != NULL) {
        pm_vault_key_free(session->key);
        free(session);
    }
}

const pm_record *pm_vault_entries(const pm_vault *vault, size_t *count)
{
    if (count != NULL) {
        *count = vault == NULL ? 0 : vault->records.count;
    }
    return vault == NULL ? NULL : vault->records.items;
}

char *pm_vault_alloc_record_input(pm_vault *vault, size_t capacity)
{
    if (vault == NULL || vault->lock == NULL || vault->record_input != NULL || capacity == 0) {
        return NULL;
    }
    vault->record_input = pm_crypto_alloc(capacity);
    return vault->record_input;
}

static pm_status update_records(pm_vault_records *records, pm_vault_change change,
                                 pm_record_field target, const pm_record *replacement)
{
    if ((change != PM_VAULT_DELETE && replacement == NULL) ||
        (change != PM_VAULT_ADD && change != PM_VAULT_UPDATE && change != PM_VAULT_DELETE)) {
        return PM_ERROR;
    }

    if (change == PM_VAULT_ADD) {
        if (records->count >= PM_VAULT_MAX_RECORDS) {
            return PM_INPUT_ERROR;
        }
        /* Grow field views only. Credential bytes stay in their guarded buffers. */
        const pm_record entry = *replacement;
        pm_record *items = realloc(records->items, (records->count + 1U) * sizeof *items);
        if (items == NULL) {
            return PM_ERROR;
        }
        records->items = items;
        items[records->count++] = entry;
        return PM_OK;
    }

    const pm_record *entry = pm_record_find(records->items, records->count, target);
    if (entry == NULL) {
        return PM_ENTRY_ERROR;
    }
    const size_t index = (size_t)(entry - records->items);
    if (change == PM_VAULT_UPDATE) {
        const pm_record_field label = entry->fields[PM_FIELD_LABEL];
        records->items[index] = *replacement;
        records->items[index].fields[PM_FIELD_LABEL] = label;
    } else {
        --records->count;
        const size_t remaining = records->count - index;
        if (remaining > 0) {
            memmove(&records->items[index], &records->items[index + 1U],
                    remaining * sizeof *records->items);
        }
        records->items[records->count] = (pm_record){0};
    }
    return PM_OK;
}

pm_status pm_vault_change_and_close(pm_vault **vault, pm_vault_change change,
                                     pm_record_field target, const pm_record *replacement)
{
    if (vault == NULL || *vault == NULL) {
        return PM_ERROR;
    }

    pm_vault *opened = *vault;
    *vault = NULL;
    pm_storage_lock *lock = opened->lock;
    const uint64_t deadline_ms = opened->deadline_ms;
    pm_status status = PM_ERROR;
    pm_storage_blob encrypted = {0};
    if (pm_clock_expired(deadline_ms)) {
        status = PM_SESSION_EXPIRED;
    } else if (lock != NULL && opened->key != NULL) {
        status = update_records(&opened->records, change, target, replacement);
        if (status == PM_OK) {
            status = pm_vault_encrypt(opened->key, opened->records.items,
                                      opened->records.count, &encrypted);
        }
    }

    /* Keep the writer lock through publication after wiping the vault secrets. */
    opened->lock = NULL;
    pm_vault_close(opened);
    if (status == PM_OK && pm_clock_expired(deadline_ms)) {
        status = PM_SESSION_EXPIRED;
    }
    if (status == PM_OK) {
        status = pm_storage_write(lock, PM_STORAGE_REPLACE, encrypted.header,
                                  encrypted.ciphertext, encrypted.ciphertext_bytes);
    }
    pm_storage_blob_free(&encrypted);
    pm_storage_lock_release(lock);
    return status;
}

void pm_vault_close(pm_vault *vault)
{
    if (vault != NULL) {
        if (vault->owns_key) {
            pm_vault_key_free(vault->key);
        }
        pm_vault_records_free(&vault->records);
        pm_crypto_free(vault->record_input);
        pm_storage_lock_release(vault->lock);
        free(vault);
    }
}
