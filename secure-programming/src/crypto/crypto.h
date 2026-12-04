#ifndef PM_CRYPTO_H
#define PM_CRYPTO_H

#include <stdbool.h>
#include <stddef.h>

/* Initialize before any cryptographic operation. Repeated calls are safe. */
bool pm_crypto_init(void);

/* Wipe mutable secret buffers without allowing the compiler to omit it. */
void pm_crypto_wipe(void *buffer, size_t size);

/* Compare secret byte strings of the same length. */
bool pm_crypto_equal(const void *left, const void *right, size_t size);

/* Guarded memory for keys and plaintext. Release it here to wipe its contents. */
void *pm_crypto_alloc(size_t size);
void pm_crypto_free(void *buffer);

#endif
