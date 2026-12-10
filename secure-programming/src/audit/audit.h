#ifndef PM_AUDIT_H
#define PM_AUDIT_H

#include "status.h"

#include <stdint.h>

typedef enum {
    PM_AUDIT_VAULT_CREATE,
    PM_AUDIT_VAULT_UNLOCK,
    PM_AUDIT_RECORD_ADD,
    PM_AUDIT_RECORD_UPDATE,
    PM_AUDIT_RECORD_DELETE,
    PM_AUDIT_PASSWORD_COPY,
    PM_AUDIT_VAULT_LOCK
} pm_audit_event;

/* The path selects the sidecar. Event and outcome are fixed values. */
void pm_audit_record(const char *vault_path, pm_audit_event event, pm_status status);
pm_status pm_audit_show_recent(const char *vault_path, uint64_t deadline_ms);

#endif
