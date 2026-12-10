#ifndef PM_VAULT_H
#define PM_VAULT_H

#include "record.h"
#include "status.h"

#include <stdbool.h>
#include <stdint.h>

typedef struct pm_vault pm_vault;
typedef struct pm_vault_session pm_vault_session;

typedef enum {
    PM_VAULT_READ,
    PM_VAULT_WRITE
} pm_vault_access;

typedef enum {
    PM_VAULT_ADD,
    PM_VAULT_UPDATE,
    PM_VAULT_DELETE
} pm_vault_change;

/* Collect input without echo. On success, report its length excluding the NUL.
 * When creating, confirm the new password before returning success. */
typedef pm_status (*pm_vault_password_reader)(bool creating, char *buffer,
                                              size_t capacity, size_t *length);

/* Initialize libsodium before using this API. Each operation prompts once
 * through the supplied reader. Initialization writes an encrypted empty vault. */
pm_status pm_vault_initialize(const char *path, pm_vault_password_reader read_password);

/* Pass an empty output. Only successful authentication and parsing publish an
 * unlocked handle. A write handle holds the writer lock until it is closed. */
pm_status pm_vault_unlock(const char *path, pm_vault_access access,
                           pm_vault_password_reader read_password, pm_vault **vault);

/* Start a timed session for this path. The path must outlive the session.
 * Session operations still open and authenticate the current file each time.
 * Close any operation handle before ending its session. */
pm_status pm_vault_session_begin(const char *path, bool create, unsigned timeout_seconds,
                                 pm_vault_password_reader read_password, pm_vault_session **session);
uint64_t pm_vault_session_deadline(const pm_vault_session *session);
pm_status pm_vault_session_open(const pm_vault_session *session, pm_vault_access access,
                                pm_vault **vault);
void pm_vault_session_close(pm_vault_session *session);

/* Borrow authenticated record views until the handle is closed. */
const pm_record *pm_vault_entries(const pm_vault *vault, size_t *count);

/* Allocate one guarded input buffer for a write handle. The vault owns it
 * and wipes it when the handle is closed or before publishing a change. */
char *pm_vault_alloc_record_input(pm_vault *vault, size_t capacity);

/* Apply one change under an authenticated write lock and close the handle.
 * The target identifies an existing entry for update and delete. Replacement
 * fields are borrowed for add and update. *vault is cleared on either outcome. */
pm_status pm_vault_change_and_close(pm_vault **vault, pm_vault_change change,
                                     pm_record_field target, const pm_record *replacement);

void pm_vault_close(pm_vault *vault);

#endif
