#ifndef PM_STORAGE_H
#define PM_STORAGE_H

#include "status.h"
#include "vault/format.h"

#include <stddef.h>

typedef struct pm_storage_lock pm_storage_lock;

typedef struct {
    unsigned char header[PM_VAULT_HEADER_BYTES];
    unsigned char *ciphertext;
    size_t ciphertext_bytes;
} pm_storage_blob;

typedef enum {
    PM_STORAGE_CREATE,
    PM_STORAGE_REPLACE
} pm_storage_write_mode;

/* Use an empty blob. On success the caller owns the returned ciphertext. On error
 * the blob is unchanged. The returned bytes still need authentication. */
pm_status pm_storage_read(const char *path, pm_storage_blob *blob);
void pm_storage_blob_free(pm_storage_blob *blob);

/* Hold the lock before reading a vault for a write, and until the write finishes.
 * The lock is tied to the vault pathname. Contention returns PM_ERROR promptly. */
pm_status pm_storage_lock_acquire(const char *path, pm_storage_lock **lock);
void pm_storage_lock_release(pm_storage_lock *lock);
pm_status pm_storage_read_locked(const pm_storage_lock *lock, pm_storage_blob *blob);

/* Writes accept only encoded headers and ciphertext produced by the caller.
 * Create refuses existing destinations; replace requires an existing vault file. */
pm_status pm_storage_write(pm_storage_lock *lock, pm_storage_write_mode mode,
                           const unsigned char header[PM_VAULT_HEADER_BYTES],
                           const unsigned char *ciphertext, size_t ciphertext_bytes);

#endif
