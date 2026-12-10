#include "audit.h"
#include "storage/storage.h"

#include <stdio.h>
#include <time.h>

void pm_audit_record(const char *vault_path, pm_audit_event event, pm_status status)
{
    static const char *const names[] = {
        [PM_AUDIT_VAULT_CREATE] = "vault_create",
        [PM_AUDIT_VAULT_UNLOCK] = "vault_unlock",
        [PM_AUDIT_RECORD_ADD] = "record_add",
        [PM_AUDIT_RECORD_UPDATE] = "record_update",
        [PM_AUDIT_RECORD_DELETE] = "record_delete"
    };
    if ((size_t)event >= sizeof names / sizeof *names) {
        return;
    }

    char timestamp[32];
    const time_t now = time(NULL);
    if (now == (time_t)-1) {
        return;
    }
#ifdef _MSC_VER
    struct tm utc_buffer;
    const struct tm *utc = gmtime_s(&utc_buffer, &now) == 0 ? &utc_buffer : NULL;
#else
    const struct tm *utc = gmtime(&now);
#endif
    if (utc == NULL || strftime(timestamp, sizeof timestamp, "%Y-%m-%dT%H:%M:%SZ", utc) == 0) {
        return;
    }
    const char *outcome = "failure";
    if (status == PM_OK) {
        outcome = "success";
    } else if (status == PM_INTERRUPTED) {
        outcome = "canceled";
    }

    char line[PM_STORAGE_AUDIT_MAX_BYTES];
    const int written = snprintf(line, sizeof line, PM_STORAGE_AUDIT_PREFIX "%s\","
        "\"event\":\"%s\",\"outcome\":\"%s\",\"status\":%d}\n",
        timestamp, names[event], outcome, (int)status);
    if (written > 0 && (size_t)written < sizeof line) {
        const bool rejected_enrollment = event == PM_AUDIT_VAULT_CREATE &&
            (status == PM_MASTER_TOO_SHORT || status == PM_MASTER_MISMATCH ||
             status == PM_INPUT_ERROR || status == PM_INTERRUPTED);
        pm_storage_append_audit(vault_path, line, (size_t)written, rejected_enrollment);
    }
}
