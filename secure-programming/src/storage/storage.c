#include "storage_backend.h"

#include <sodium.h>
#include <stdlib.h>
#include <string.h>

static pm_status read_exact(FILE *stream, void *buffer, size_t bytes)
{
    if (fread(buffer, 1, bytes, stream) == bytes) {
        return PM_OK;
    }
    return ferror(stream) ? PM_ERROR : PM_VAULT_ERROR;
}

static pm_status read_blob(FILE *stream, uint64_t size, pm_storage_blob *blob)
{
    if (size < PM_VAULT_HEADER_BYTES + PM_VAULT_MIN_CIPHERTEXT_BYTES ||
        size > PM_VAULT_MAX_FILE_BYTES) {
        return PM_VAULT_ERROR;
    }

    pm_status status = read_exact(stream, blob->header, sizeof blob->header);
    if (status != PM_OK) {
        return status;
    }

    pm_vault_header header;
    if (!pm_vault_header_decode(blob->header, &header) ||
        header.ciphertext_bytes != size - PM_VAULT_HEADER_BYTES ||
        header.ciphertext_bytes > SIZE_MAX) {
        return PM_VAULT_ERROR;
    }

    blob->ciphertext_bytes = (size_t)header.ciphertext_bytes;
    blob->ciphertext = malloc(blob->ciphertext_bytes);
    if (blob->ciphertext == NULL) {
        return PM_ERROR;
    }

    status = read_exact(stream, blob->ciphertext, blob->ciphertext_bytes);
    if (status == PM_OK) {
        if (fgetc(stream) != EOF) {
            return PM_VAULT_ERROR;
        }
        if (ferror(stream)) {
            return PM_ERROR;
        }
    }
    return status;
}

static pm_status read_from(const char *path, const pm_storage_lock *lock, pm_storage_blob *blob)
{
    if (blob == NULL) {
        return PM_ERROR;
    }

    FILE *stream;
    uint64_t size;
    pm_status status = pm_storage_open_read(path, lock, &stream, &size);
    if (status != PM_OK) {
        return status;
    }

    pm_storage_blob loaded = {0};
    status = read_blob(stream, size, &loaded);
    if (fclose(stream) != 0 && status == PM_OK) {
        status = PM_ERROR;
    }
    if (status != PM_OK) {
        pm_storage_blob_free(&loaded);
        return status;
    }

    *blob = loaded;
    return PM_OK;
}

pm_status pm_storage_read(const char *path, pm_storage_blob *blob)
{
    if (path == NULL || *path == '\0') {
        return PM_ERROR;
    }
    return read_from(path, NULL, blob);
}

pm_status pm_storage_read_locked(const pm_storage_lock *lock, pm_storage_blob *blob)
{
    if (lock == NULL) {
        return PM_ERROR;
    }
    return read_from(NULL, lock, blob);
}

void pm_storage_blob_free(pm_storage_blob *blob)
{
    if (blob != NULL) {
        free(blob->ciphertext);
        *blob = (pm_storage_blob){0};
    }
}

pm_status pm_storage_write(pm_storage_lock *lock, pm_storage_write_mode mode,
                           const unsigned char header[PM_VAULT_HEADER_BYTES],
                           const unsigned char *ciphertext, size_t ciphertext_bytes)
{
    if (lock == NULL || ciphertext == NULL ||
        (mode != PM_STORAGE_CREATE && mode != PM_STORAGE_REPLACE)) {
        return PM_ERROR;
    }

    pm_vault_header decoded;
    if (!pm_vault_header_decode(header, &decoded) ||
        decoded.ciphertext_bytes != ciphertext_bytes) {
        return PM_VAULT_ERROR;
    }

    return pm_storage_publish(lock, mode, header, ciphertext, ciphertext_bytes);
}

void pm_storage_temp_name(char name[PM_STORAGE_TEMP_NAME_CAPACITY])
{
    static const char digits[] = "0123456789abcdef";
    unsigned char random[16];
    randombytes_buf(random, sizeof random);
    memcpy(name, ".pm-", 4);
    for (size_t i = 0; i < sizeof random; ++i) {
        name[4U + i * 2U] = digits[random[i] >> 4U];
        name[5U + i * 2U] = digits[random[i] & 15U];
    }
    memcpy(name + 4U + sizeof random * 2U, ".tmp", sizeof ".tmp");
}
