#include "format.h"

#include <string.h>

static const unsigned char prefix[] = {
    'P', 'M', 'V', 'A', 'U', 'L', 'T', '1',
    1, /* format version */
    1, /* Argon2id */
    1, /* XChaCha20-Poly1305 */
    0  /* reserved */
};

enum {
    OPSLIMIT_OFFSET = sizeof prefix,
    MEMLIMIT_OFFSET = OPSLIMIT_OFFSET + 8U,
    SALT_OFFSET = MEMLIMIT_OFFSET + 8U,
    NONCE_OFFSET = SALT_OFFSET + PM_VAULT_SALT_BYTES,
    CIPHERTEXT_LENGTH_OFFSET = NONCE_OFFSET + PM_VAULT_NONCE_BYTES
};

_Static_assert(CIPHERTEXT_LENGTH_OFFSET + 8U == PM_VAULT_HEADER_BYTES,
               "Unexpected vault header size");

static void write_u64le(unsigned char *bytes, uint64_t value)
{
    for (unsigned int i = 0; i < 8U; ++i) {
        bytes[i] = (unsigned char)(value >> (i * 8U));
    }
}

static uint64_t read_u64le(const unsigned char *bytes)
{
    uint64_t value = 0;
    for (unsigned int i = 0; i < 8U; ++i) {
        value |= (uint64_t)bytes[i] << (i * 8U);
    }
    return value;
}

static bool supported(const pm_vault_header *header)
{
    return header->opslimit >= PM_VAULT_MIN_OPSLIMIT &&
           header->opslimit <= PM_VAULT_MAX_OPSLIMIT &&
           header->memlimit >= PM_VAULT_MIN_MEMLIMIT &&
           header->memlimit <= PM_VAULT_MAX_MEMLIMIT &&
           header->ciphertext_bytes >= PM_VAULT_MIN_CIPHERTEXT_BYTES &&
           header->ciphertext_bytes <= PM_VAULT_MAX_CIPHERTEXT_BYTES;
}

bool pm_vault_header_encode(const pm_vault_header *header,
                            unsigned char bytes[PM_VAULT_HEADER_BYTES])
{
    if (header == NULL || bytes == NULL || !supported(header)) {
        return false;
    }

    memcpy(bytes, prefix, sizeof prefix);
    write_u64le(bytes + OPSLIMIT_OFFSET, header->opslimit);
    write_u64le(bytes + MEMLIMIT_OFFSET, header->memlimit);
    memcpy(bytes + SALT_OFFSET, header->salt, sizeof header->salt);
    memcpy(bytes + NONCE_OFFSET, header->nonce, sizeof header->nonce);
    write_u64le(bytes + CIPHERTEXT_LENGTH_OFFSET, header->ciphertext_bytes);
    return true;
}

bool pm_vault_header_decode(const unsigned char bytes[PM_VAULT_HEADER_BYTES],
                            pm_vault_header *header)
{
    if (bytes == NULL || header == NULL || memcmp(bytes, prefix, sizeof prefix) != 0) {
        return false;
    }

    pm_vault_header decoded = {
        .opslimit = read_u64le(bytes + OPSLIMIT_OFFSET),
        .memlimit = read_u64le(bytes + MEMLIMIT_OFFSET),
        .ciphertext_bytes = read_u64le(bytes + CIPHERTEXT_LENGTH_OFFSET)
    };
    if (!supported(&decoded)) {
        return false;
    }

    memcpy(decoded.salt, bytes + SALT_OFFSET, sizeof decoded.salt);
    memcpy(decoded.nonce, bytes + NONCE_OFFSET, sizeof decoded.nonce);
    *header = decoded;
    return true;
}
