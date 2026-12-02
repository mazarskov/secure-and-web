#ifndef PM_VAULT_ENCRYPTION_H
#define PM_VAULT_ENCRYPTION_H

#include "record.h"
#include "storage/storage.h"

typedef struct pm_vault_key pm_vault_key;

/* Initialize libsodium before using this API. Key functions borrow the password.
 * The caller owns the password buffer and wipes it after derivation. */
pm_status pm_vault_key_create(const char *password, size_t password_bytes,
                             pm_vault_key **key);
/* Derive a candidate key. Authentication occurs when the vault is decrypted. */
pm_status pm_vault_key_from_header(const unsigned char header[PM_VAULT_HEADER_BYTES],
                                  const char *password, size_t password_bytes,
                                  pm_vault_key **key);
void pm_vault_key_free(pm_vault_key *key);

/* Use empty outputs. Success transfers ownership to the caller. Errors leave the
 * output unchanged. Release results with pm_storage_blob_free or
 * pm_vault_records_free, respectively. */
pm_status pm_vault_encrypt(const pm_vault_key *key, const pm_record *records,
                           size_t count, pm_storage_blob *blob);
pm_status pm_vault_decrypt(const pm_vault_key *key, const pm_storage_blob *blob,
                           pm_vault_records *records);

#endif
