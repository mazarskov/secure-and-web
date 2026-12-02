#ifndef PM_STORAGE_BACKEND_H
#define PM_STORAGE_BACKEND_H

#include "storage.h"

#include <stdio.h>

#define PM_STORAGE_TEMP_NAME_CAPACITY (sizeof ".pm-00000000000000000000000000000000.tmp")

/* Use the lock's target when a lock is supplied. */
pm_status pm_storage_open_read(const char *path, const pm_storage_lock *lock,
                                FILE **stream, uint64_t *size);
pm_status pm_storage_publish(pm_storage_lock *lock, pm_storage_write_mode mode,
                             const unsigned char header[PM_VAULT_HEADER_BYTES],
                             const unsigned char *ciphertext, size_t ciphertext_bytes);

/* The process must initialize libsodium before writing a vault. */
void pm_storage_temp_name(char name[PM_STORAGE_TEMP_NAME_CAPACITY]);

#endif
