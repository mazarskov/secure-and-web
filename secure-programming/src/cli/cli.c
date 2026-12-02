#include "cli.h"

#include "crypto/crypto.h"
#include "pm_limits.h"
#include "terminal/platform.h"
#include "text/text.h"

#include <string.h>

typedef struct {
    const char *name;
    const char *prompt;
    size_t maximum;
    bool required;
    bool hidden;
} field_spec;

static const field_spec fields[PM_FIELD_COUNT] = {
    {"Label", "Label: ", PM_LABEL_MAX, true, false},
    {"Username", "Username (optional): ", PM_USERNAME_MAX, false, false},
    {"Password", "Password (hidden): ", PM_PASSWORD_MAX, true, true},
    {"URL", "URL (optional): ", PM_URL_MAX, false, false},
    {"Notes", "Notes (optional, hidden): ", PM_NOTES_MAX, false, true}
};

static bool valid_field(pm_field field)
{
    return field >= PM_FIELD_LABEL && field < PM_FIELD_COUNT;
}

pm_status pm_cli_parse(int argc, char *const argv[], pm_request *request)
{
    bool options = true;
    bool has_path = false;
    pm_request parsed = {PM_COMMAND_HELP, "vault.pmv", NULL};
    if (request == NULL) {
        return PM_INPUT_ERROR;
    }
    *request = parsed;
    if (argc < 2 || argv == NULL) {
        return PM_INPUT_ERROR;
    }
    if (strcmp(argv[1], "help") == 0) {
        return argc == 2 ? PM_OK : PM_INPUT_ERROR;
    }
    if (strcmp(argv[1], "init") == 0) {
        parsed.command = PM_COMMAND_INIT;
    } else if (strcmp(argv[1], "add") == 0) {
        parsed.command = PM_COMMAND_ADD;
    } else if (strcmp(argv[1], "list") == 0) {
        parsed.command = PM_COMMAND_LIST;
    } else if (strcmp(argv[1], "get") == 0) {
        parsed.command = PM_COMMAND_GET;
    } else {
        return PM_INPUT_ERROR;
    }
    for (int i = 2; i < argc; ++i) {
        const char *arg = argv[i];
        if (options && strcmp(arg, "--") == 0) {
            options = false;
        } else if (options && strcmp(arg, "--vault") == 0) {
            if (has_path || i + 1 >= argc || argv[i + 1][0] == '\0') {
                return PM_INPUT_ERROR;
            }
            parsed.vault_path = argv[++i];
            has_path = true;
        } else if (options && arg[0] == '-') {
            return PM_INPUT_ERROR;
        } else if (parsed.command == PM_COMMAND_GET && parsed.label == NULL) {
            const size_t length = strlen(arg);
            if (length == 0U || length > PM_LABEL_MAX ||
                !pm_text_validate(arg, length, NULL)) {
                return PM_INPUT_ERROR;
            }
            parsed.label = arg;
        } else {
            return PM_INPUT_ERROR;
        }
    }
    if (parsed.command == PM_COMMAND_GET && parsed.label == NULL) {
        return PM_INPUT_ERROR;
    }
    *request = parsed;
    return PM_OK;
}

bool pm_cli_usage(FILE *output)
{
    return fputs(
        "Usage:\n"
        "  pm init [--vault PATH]\n"
        "  pm add [--vault PATH]\n"
        "  pm list [--vault PATH]\n"
        "  pm get LABEL [--vault PATH]\n"
        "  pm help\n\n"
        "Default vault: vault.pmv in the current directory.\n"
        "Use -- before a label starting with - (put --vault before --).\n"
        "Each existing-vault command will authenticate independently.\n"
        "Passwords are entered through hidden terminal prompts, never arguments.\n"
        "Passwords are always displayed as [hidden]; no reveal option exists.\n"
        "Labels in arguments may be recorded in shell history.\n"
        "Current status: help and input helpers are implemented; vault operations\n"
        "are not yet available.\n", output) != EOF;
}

int pm_cli_run(int argc, char *const argv[])
{
    pm_request request;
    if (pm_cli_parse(argc, argv, &request) != PM_OK) {
        fputs("Invalid command or arguments.\n", stderr);
        return pm_cli_usage(stderr) ? PM_INPUT_ERROR : PM_ERROR;
    }
    if (request.command == PM_COMMAND_HELP) {
        return pm_cli_usage(stdout) && fflush(stdout) == 0 ? PM_OK : PM_ERROR;
    }
    fputs("Vault operations are not implemented yet.\n", stderr);
    return PM_ERROR;
}

static pm_status read_validated(const char *prompt, bool hidden, bool required,
                                size_t maximum, char *buffer, size_t capacity,
                                size_t *length)
{
    if (length != NULL) {
        *length = 0;
    }
    if (buffer == NULL || length == NULL || capacity <= maximum) {
        pm_crypto_wipe(buffer, capacity);
        return PM_ERROR;
    }
    pm_crypto_wipe(buffer, capacity);
    pm_status status = pm_platform_read_line(prompt, hidden, buffer,
                                             maximum + 1U, length);
    if (status == PM_OK && ((required && *length == 0U) ||
                           !pm_text_validate(buffer, *length, NULL))) {
        status = PM_INPUT_ERROR;
    }
    if (status != PM_OK) {
        pm_crypto_wipe(buffer, capacity);
        *length = 0;
    }
    return status;
}

pm_status pm_cli_read_master(bool creating, char *buffer, size_t capacity,
                             size_t *length)
{
    char confirmation[PM_MASTER_MAX + 1U] = {0};
    size_t confirmation_length = 0;
    size_t characters = 0;
    pm_status status = read_validated(creating ? "New master password (hidden): " :
        "Master password (hidden): ", true, true, PM_MASTER_MAX,
        buffer, capacity, length);
    if (status == PM_OK && creating) {
        if (!pm_text_validate(buffer, *length, &characters) ||
            characters < PM_MASTER_MIN_CHARS) {
            status = PM_INPUT_ERROR;
        } else {
            status = read_validated("Confirm master password (hidden): ", true,
                true, PM_MASTER_MAX, confirmation, sizeof confirmation,
                &confirmation_length);
            if (status == PM_OK && (confirmation_length != *length ||
                memcmp(buffer, confirmation, *length) != 0)) {
                status = PM_INPUT_ERROR;
            }
        }
    }
    pm_crypto_wipe(confirmation, sizeof confirmation);
    if (status != PM_OK) {
        pm_crypto_wipe(buffer, capacity);
        if (length != NULL) {
            *length = 0;
        }
    }
    return status;
}

pm_status pm_cli_read_field(pm_field field, char *buffer, size_t capacity,
                            size_t *length)
{
    if (!valid_field(field)) {
        pm_crypto_wipe(buffer, capacity);
        if (length != NULL) {
            *length = 0;
        }
        return PM_ERROR;
    }
    const field_spec *spec = &fields[field];
    return read_validated(spec->prompt, spec->hidden, spec->required,
                           spec->maximum, buffer, capacity, length);
}

bool pm_cli_write_password(FILE *output)
{
    return output != NULL && fputs("Password: [hidden]\n", output) != EOF;
}

bool pm_cli_write_field(FILE *output, pm_field field,
                        const char *value, size_t length)
{
    if (output == NULL || !valid_field(field)) {
        return false;
    }
    if (field == PM_FIELD_PASSWORD) {
        return pm_cli_write_password(output);
    }
    if (value == NULL || length > fields[field].maximum) {
        return false;
    }
    return fprintf(output, "%s: ", fields[field].name) >= 0 &&
        pm_text_write_escaped(output, value, length) &&
        fputc('\n', output) != EOF;
}
