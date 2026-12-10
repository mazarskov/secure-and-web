#ifndef PM_STATUS_H
#define PM_STATUS_H

typedef enum {
    PM_OK = 0,
    PM_ERROR = 1,
    PM_INPUT_ERROR = 2,
    PM_VAULT_ERROR = 3,
    PM_ENTRY_ERROR = 4,
    PM_MASTER_TOO_SHORT = 5,
    PM_MASTER_MISMATCH = 6,
    PM_CLIPBOARD_ERROR = 7,
    PM_SESSION_EXPIRED = 8,
    PM_BACK = 9,
    PM_INTERRUPTED = 130
} pm_status;

#endif
