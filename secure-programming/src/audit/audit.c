#include "audit.h"
#include "clock/clock.h"
#include "storage/storage.h"
#include "text/text.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

void pm_audit_record(const char *vault_path, pm_audit_event event, pm_status status)
{
    static const char *const names[] = {
        [PM_AUDIT_VAULT_CREATE] = "vault_create",
        [PM_AUDIT_VAULT_UNLOCK] = "vault_unlock",
        [PM_AUDIT_RECORD_ADD] = "record_add",
        [PM_AUDIT_RECORD_UPDATE] = "record_update",
        [PM_AUDIT_RECORD_DELETE] = "record_delete",
        [PM_AUDIT_PASSWORD_COPY] = "password_copy",
        [PM_AUDIT_VAULT_LOCK] = "vault_lock"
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
    } else if (status == PM_INTERRUPTED || status == PM_BACK) {
        outcome = "canceled";
    } else if (status == PM_SESSION_EXPIRED) {
        outcome = "expired";
    }

    char line[PM_STORAGE_AUDIT_MAX_BYTES];
    const int written = snprintf(line, sizeof line, PM_STORAGE_AUDIT_PREFIX "%s\","
        "\"event\":\"%s\",\"outcome\":\"%s\",\"status\":%d}\n",
        timestamp, names[event], outcome, (int)status);
    if (written > 0 && (size_t)written < sizeof line) {
        const bool rejected_enrollment = event == PM_AUDIT_VAULT_CREATE &&
            (status == PM_MASTER_TOO_SHORT || status == PM_MASTER_MISMATCH ||
             status == PM_INPUT_ERROR || status == PM_INTERRUPTED || status == PM_BACK);
        pm_storage_append_audit(vault_path, line, (size_t)written, rejected_enrollment);
    }
}

pm_status pm_audit_show_recent(const char *vault_path, uint64_t deadline_ms)
{
    FILE *stream = pm_storage_open_audit(vault_path);
    if (stream == NULL) {
        return fputs("No audit events are available.\n", stdout) == EOF ? PM_ERROR : PM_OK;
    }
    enum { RECENT_EVENTS = 20 };
    char recent[RECENT_EVENTS][PM_STORAGE_AUDIT_MAX_BYTES];
    char line[PM_STORAGE_AUDIT_MAX_BYTES];
    size_t next = 0;
    size_t count = 0;
    while (!pm_clock_expired(deadline_ms) && fgets(line, sizeof line, stream) != NULL) {
        char *end = strchr(line, '\n');
        if (end != NULL && strncmp(line, PM_STORAGE_AUDIT_PREFIX, sizeof PM_STORAGE_AUDIT_PREFIX - 1U) == 0) {
            *end = '\0';
            memcpy(recent[next], line, (size_t)(end - line) + 1U);
            next = (next + 1U) % RECENT_EVENTS;
            if (count < RECENT_EVENTS) {
                ++count;
            }
        }
    }
    const bool failed = ferror(stream) != 0;
    fclose(stream);
    if (failed) {
        return PM_ERROR;
    }
    for (size_t i = 0; i < count; ++i) {
        if (pm_clock_expired(deadline_ms)) {
            return PM_SESSION_EXPIRED;
        }
        const char *entry = recent[(next + RECENT_EVENTS - count + i) % RECENT_EVENTS];
        if (!pm_text_write_escaped(stdout, entry, strlen(entry)) || fputc('\n', stdout) == EOF) {
            return PM_ERROR;
        }
    }
    return pm_clock_expired(deadline_ms) ? PM_SESSION_EXPIRED : PM_OK;
}
