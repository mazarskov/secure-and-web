#ifndef PM_VAULT_FORMAT_H
#define PM_VAULT_FORMAT_H

#include <stdbool.h>
#include <stdint.h>

#define PM_VAULT_HEADER_BYTES 76U
#define PM_VAULT_SALT_BYTES 16U
#define PM_VAULT_NONCE_BYTES 24U
#define PM_VAULT_TAG_BYTES 16U
#define PM_VAULT_MIN_PAYLOAD_BYTES 5U
#define PM_VAULT_MAX_FILE_BYTES (16U * 1024U * 1024U)
#define PM_VAULT_MIN_CIPHERTEXT_BYTES (PM_VAULT_MIN_PAYLOAD_BYTES + PM_VAULT_TAG_BYTES)
#define PM_VAULT_MAX_CIPHERTEXT_BYTES (PM_VAULT_MAX_FILE_BYTES - PM_VAULT_HEADER_BYTES)
#define PM_VAULT_MAX_PAYLOAD_BYTES (PM_VAULT_MAX_CIPHERTEXT_BYTES - PM_VAULT_TAG_BYTES)

#define PM_VAULT_MIN_OPSLIMIT UINT64_C(3)
#define PM_VAULT_MAX_OPSLIMIT UINT64_C(6)
#define PM_VAULT_MIN_MEMLIMIT UINT64_C(67108864)
#define PM_VAULT_MAX_MEMLIMIT UINT64_C(268435456)

typedef struct {
    uint64_t opslimit;
    uint64_t memlimit;
    unsigned char salt[PM_VAULT_SALT_BYTES];
    unsigned char nonce[PM_VAULT_NONCE_BYTES];
    uint64_t ciphertext_bytes;
} pm_vault_header;

/* Encoding and decoding enforce the version 1 format and its public bounds.
 * The original encoded bytes must be passed to AEAD as associated data. */
bool pm_vault_header_encode(const pm_vault_header *header,
                            unsigned char bytes[PM_VAULT_HEADER_BYTES]);
bool pm_vault_header_decode(const unsigned char bytes[PM_VAULT_HEADER_BYTES],
                            pm_vault_header *header);

#endif
