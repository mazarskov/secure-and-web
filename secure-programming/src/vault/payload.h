#ifndef PM_VAULT_PAYLOAD_H
#define PM_VAULT_PAYLOAD_H

#include "record.h"
#include "status.h"

#define PM_VAULT_MAX_RECORDS 1000U

/* Encoding borrows the record fields. The caller must free the resulting
 * guarded buffer with pm_crypto_free. */
pm_status pm_payload_encode(const pm_record *records, size_t count,
                            unsigned char **payload, size_t *payload_bytes);

/* Decode only authenticated bytes. On success the result owns the guarded
 * buffer. On failure it is unchanged and the caller still owns the buffer. */
pm_status pm_payload_decode(unsigned char *payload, size_t payload_bytes,
                            pm_vault_records *records);

#endif
