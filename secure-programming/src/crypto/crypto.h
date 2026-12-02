#ifndef PM_CRYPTO_H
#define PM_CRYPTO_H

#include <stdbool.h>
#include <stddef.h>

/* Initialize before any cryptographic operation. Repeated calls are safe. */
bool pm_crypto_init(void);

/* Wipe mutable secret buffers without allowing the compiler to omit it. */
void pm_crypto_wipe(void *buffer, size_t size);

#endif
