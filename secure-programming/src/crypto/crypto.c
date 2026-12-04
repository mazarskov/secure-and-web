#include "crypto.h"

#include <sodium.h>

bool pm_crypto_init(void)
{
    /* Both first initialization (0) and already initialized (1) are success. */
    return sodium_init() >= 0;
}

void pm_crypto_wipe(void *buffer, size_t size)
{
    if (buffer != NULL) {
        sodium_memzero(buffer, size);
    }
}

bool pm_crypto_equal(const void *left, const void *right, size_t size)
{
    return sodium_memcmp(left, right, size) == 0;
}

void *pm_crypto_alloc(size_t size)
{
    return sodium_malloc(size);
}

void pm_crypto_free(void *buffer)
{
    sodium_free(buffer);
}
