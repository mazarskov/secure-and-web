#ifndef PM_CLI_H
#define PM_CLI_H

#include "status.h"
#include "vault/record.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>

typedef enum {
    PM_COMMAND_HELP,
    PM_COMMAND_INIT,
    PM_COMMAND_ADD,
    PM_COMMAND_LIST,
    PM_COMMAND_GET,
    PM_COMMAND_UPDATE,
    PM_COMMAND_DELETE,
    PM_COMMAND_COPY,
    PM_COMMAND_SESSION
} pm_command;

typedef struct {
    pm_command command;
    const char *vault_path;
    const char *label;
    unsigned timeout_seconds;
    bool create_session_vault;
} pm_request;

/* Request strings borrow argv storage; no secrets are accepted in argv. */
pm_status pm_cli_parse(int argc, char *const argv[], pm_request *request);
bool pm_cli_usage(FILE *output);
int pm_cli_run(int argc, char *const argv[]);

/* Caller owns and must wipe successful input; all failures wipe the buffer.
 * New master input enforces creation policy and exact confirmation. */
pm_status pm_cli_read_master(bool creating, char *buffer, size_t capacity,
                             size_t *length);
pm_status pm_cli_read_field(pm_field field, char *buffer, size_t capacity,
                            size_t *length);

/* Password output has no password parameter: only a constant mask. */
bool pm_cli_write_password(FILE *output);
bool pm_cli_write_field(FILE *output, pm_field field,
                        const char *value, size_t length);

#endif
