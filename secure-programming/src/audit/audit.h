#ifndef PM_AUDIT_H
#define PM_AUDIT_H

#include "status.h"

typedef enum {
    PM_AUDIT_VAULT_CREATE,
    PM_AUDIT_VAULT_UNLOCK,
    PM_AUDIT_RECORD_ADD,
    PM_AUDIT_RECORD_UPDATE,
    PM_AUDIT_RECORD_DELETE
} pm_audit_event;

/* The path selects the sidecar. Event and outcome are fixed values. */
void pm_audit_record(const char *vault_path, pm_audit_event event, pm_status status);

#endif
