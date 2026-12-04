/* Test-only driver. Never prints input values; not part of the pm executable. */
#include "cli/cli.h"
#include "crypto/crypto.h"
#include "pm_limits.h"

#include <stdio.h>
#include <string.h>

int main(int argc, char *argv[])
{
    char buffer[PM_NOTES_MAX + 1U];
    size_t length = 0;
    pm_status status;
    if (argc != 2 || !pm_crypto_init()) {
        return PM_ERROR;
    }
    memset(buffer, 0x5a, sizeof buffer);
    if (strcmp(argv[1], "new") == 0 || strcmp(argv[1], "master") == 0) {
        status = pm_cli_read_master(strcmp(argv[1], "new") == 0,
            buffer, sizeof buffer, &length);
    } else {
        pm_field field;
        if (strcmp(argv[1], "label") == 0) {
            field = PM_FIELD_LABEL;
        } else if (strcmp(argv[1], "password") == 0) {
            field = PM_FIELD_PASSWORD;
        } else if (strcmp(argv[1], "notes") == 0) {
            field = PM_FIELD_NOTES;
        } else {
            return PM_INPUT_ERROR;
        }
        status = pm_cli_read_field(field, buffer, sizeof buffer, &length);
    }
    bool cleared = true;
    for (size_t i = 0; i < sizeof buffer; ++i) {
        if (buffer[i] != 0) {
            cleared = false;
        }
    }
    /* Report only structural properties; synthetic passwords never reach output. */
    const bool valid_result = status == PM_OK ?
        length <= PM_NOTES_MAX && buffer[length] == '\0' : cleared && length == 0;
    pm_crypto_wipe(buffer, sizeof buffer);
    printf("status=%d valid=%d length=%zu\n", (int)status, valid_result ? 1 : 0, length);
    return (int)status;
}
