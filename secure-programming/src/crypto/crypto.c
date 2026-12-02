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
