#include "cli.h"

#include "audit/audit.h"
#include "crypto/crypto.h"
#include "pm_limits.h"
#include "terminal/platform.h"
#include "text/text.h"
#include "vault/vault.h"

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

static pm_status read_validated(const char *prompt, bool hidden, size_t minimum_characters,
                                pm_status short_status, size_t maximum, char *buffer,
                                size_t capacity, size_t *length);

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
    } else if (strcmp(argv[1], "update") == 0) {
        parsed.command = PM_COMMAND_UPDATE;
    } else if (strcmp(argv[1], "delete") == 0) {
        parsed.command = PM_COMMAND_DELETE;
    } else {
        return PM_INPUT_ERROR;
    }
    const bool needs_label = parsed.command == PM_COMMAND_GET ||
                             parsed.command == PM_COMMAND_UPDATE ||
                             parsed.command == PM_COMMAND_DELETE;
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
        } else if (needs_label && parsed.label == NULL) {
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
    if (needs_label && parsed.label == NULL) {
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
        "  pm update LABEL [--vault PATH]\n"
        "  pm delete LABEL [--vault PATH]\n"
        "  pm help\n\n"
        "Default vault: vault.pmv in the current directory.\n"
        "Use -- before a label starting with - (put --vault before --).\n"
        "Each existing-vault command will authenticate independently.\n"
        "Passwords are entered through hidden terminal prompts, never arguments.\n"
        "Passwords are always displayed as [hidden]; no reveal option exists.\n"
        "Labels in arguments may be recorded in shell history.\n", output) != EOF;
}

static pm_status write_entry(pm_vault **vault, const pm_record *existing)
{
    const bool updating = existing != NULL;
    if (updating && fputs("Blank username, URL, and notes clear those fields.\n"
                         "Leave the password blank to keep it.\n", stderr) == EOF) {
        return PM_ERROR;
    }

    const size_t first_field = updating ? PM_FIELD_USERNAME : PM_FIELD_LABEL;
    size_t capacity = 0;
    for (size_t field = first_field; field < PM_FIELD_COUNT; ++field) {
        capacity += fields[field].maximum + 1U;
    }
    char *input = pm_vault_alloc_record_input(*vault, capacity);
    if (input == NULL) {
        return PM_ERROR;
    }

    pm_record entry = {0};
    if (updating) {
        entry = *existing;
    }
    char *next = input;
    pm_status status = PM_OK;
    for (size_t field = first_field; field < PM_FIELD_COUNT; ++field) {
        const size_t field_capacity = fields[field].maximum + 1U;
        size_t length;
        const bool keep_on_empty = updating && field == PM_FIELD_PASSWORD;
        if (keep_on_empty) {
            status = read_validated(fields[field].prompt, true, 0,
                                    PM_INPUT_ERROR, fields[field].maximum,
                                    next, field_capacity, &length);
        } else {
            status = pm_cli_read_field((pm_field)field, next, field_capacity, &length);
        }
        if (status != PM_OK) {
            break;
        }
        if (!keep_on_empty || length > 0) {
            entry.fields[field] = (pm_record_field){next, length};
        }
        next += field_capacity;
        if (field == PM_FIELD_LABEL) {
            size_t count;
            const pm_record *entries = pm_vault_entries(*vault, &count);
            if (pm_record_find(entries, count, entry.fields[PM_FIELD_LABEL]) != NULL) {
                status = PM_ENTRY_ERROR;
                break;
            }
        }
    }
    if (status == PM_OK) {
        status = pm_vault_change_and_close(vault, updating ? PM_VAULT_UPDATE : PM_VAULT_ADD,
                                           entry.fields[PM_FIELD_LABEL], &entry);
    }
    return status;
}

static pm_status list_entries(const pm_vault *vault)
{
    size_t count;
    const pm_record *entries = pm_vault_entries(vault, &count);
    if (count == 0) {
        return fputs("Vault has no entries.\n", stdout) == EOF ? PM_ERROR : PM_OK;
    }
    for (size_t i = 0; i < count; ++i) {
        const pm_record_field label = entries[i].fields[PM_FIELD_LABEL];
        if (!pm_text_write_escaped(stdout, label.text, label.bytes) || fputc('\n', stdout) == EOF) {
            return PM_ERROR;
        }
    }
    return PM_OK;
}

static const pm_record *find_entry(const pm_vault *vault, const char *label)
{
    size_t count;
    const pm_record *entries = pm_vault_entries(vault, &count);
    return pm_record_find(entries, count, (pm_record_field){label, strlen(label)});
}

static pm_status get_entry(const pm_vault *vault, const char *label)
{
    const pm_record *entry = find_entry(vault, label);
    if (entry == NULL) {
        return PM_ENTRY_ERROR;
    }
    for (size_t field = 0; field < PM_FIELD_COUNT; ++field) {
        const pm_record_field value = field == PM_FIELD_PASSWORD ? (pm_record_field){0} :
                                                                  entry->fields[field];
        if (!pm_cli_write_field(stdout, (pm_field)field, value.text, value.bytes)) {
            return PM_ERROR;
        }
    }
    return PM_OK;
}

static pm_status finish_write(const pm_request *request, pm_status status)
{
    static const struct {
        pm_audit_event event;
        const char *message;
    } changes[] = {
        [PM_COMMAND_INIT] = {PM_AUDIT_VAULT_CREATE, "Vault created.\n"},
        [PM_COMMAND_ADD] = {PM_AUDIT_RECORD_ADD, "Entry added.\n"},
        [PM_COMMAND_UPDATE] = {PM_AUDIT_RECORD_UPDATE, "Entry updated.\n"},
        [PM_COMMAND_DELETE] = {PM_AUDIT_RECORD_DELETE, "Entry deleted.\n"}
    };
    const pm_command command = request->command;
    pm_audit_record(request->vault_path, changes[command].event, status);
    if (status == PM_OK && fputs(changes[command].message, stdout) == EOF) {
        return PM_ERROR;
    }
    return status;
}

static pm_status run_vault_command(const pm_request *request)
{
    if (request->command == PM_COMMAND_INIT) {
        return finish_write(request, pm_vault_initialize(request->vault_path, pm_cli_read_master));
    }

    pm_vault *vault = NULL;
    const bool writing = request->command == PM_COMMAND_ADD ||
                         request->command == PM_COMMAND_UPDATE ||
                         request->command == PM_COMMAND_DELETE;
    const pm_vault_access access = writing ? PM_VAULT_WRITE : PM_VAULT_READ;
    pm_status status = pm_vault_unlock(request->vault_path, access, pm_cli_read_master, &vault);
    pm_audit_record(request->vault_path, PM_AUDIT_VAULT_UNLOCK, status);
    if (status != PM_OK) {
        return status;
    }
    switch (request->command) {
        case PM_COMMAND_ADD:
            status = write_entry(&vault, NULL);
            break;
        case PM_COMMAND_LIST:
            status = list_entries(vault);
            break;
        case PM_COMMAND_GET:
            status = get_entry(vault, request->label);
            break;
        case PM_COMMAND_UPDATE: {
            const pm_record *entry = find_entry(vault, request->label);
            status = entry == NULL ? PM_ENTRY_ERROR : write_entry(&vault, entry);
            break;
        }
        case PM_COMMAND_DELETE:
            status = pm_vault_change_and_close(&vault, PM_VAULT_DELETE,
                (pm_record_field){request->label, strlen(request->label)}, NULL);
            break;
        default:
            status = PM_INPUT_ERROR;
            break;
    }
    pm_vault_close(vault);
    return writing ? finish_write(request, status) : status;
}

static const char *error_message(pm_status status, pm_command command)
{
    switch (status) {
        case PM_INPUT_ERROR:
            return "Invalid input or confirmation.";
        case PM_VAULT_ERROR:
            return "Unable to unlock vault: incorrect master password or invalid vault.";
        case PM_ENTRY_ERROR:
            return command == PM_COMMAND_ADD ? "An entry with that label already exists." :
                                               "Entry not found.";
        case PM_INTERRUPTED:
            return "Operation canceled.";
        default:
            return "Unable to complete the vault operation.";
    }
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
    pm_status status = run_vault_command(&request);
    if (status == PM_OK && fflush(stdout) == EOF) {
        status = PM_ERROR;
    }
    if (status == PM_MASTER_TOO_SHORT) {
        fprintf(stderr, "Master password must be at least %u characters.\n", PM_MASTER_MIN_CHARS);
        return PM_INPUT_ERROR;
    }
    if (status == PM_MASTER_MISMATCH) {
        fputs("Master password confirmation did not match.\n", stderr);
        return PM_INPUT_ERROR;
    }
    if (status != PM_OK) {
        fprintf(stderr, "%s\n", error_message(status, request.command));
    }
    return status;
}

static pm_status read_validated(const char *prompt, bool hidden, size_t minimum_characters,
                                pm_status short_status, size_t maximum, char *buffer,
                                size_t capacity, size_t *length)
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
    size_t characters;
    if (status == PM_OK) {
        if (!pm_text_validate(buffer, *length, &characters)) {
            status = PM_INPUT_ERROR;
        } else if (characters < minimum_characters) {
            status = short_status;
        }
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
    pm_status status = read_validated(creating ? "New master password (hidden): " :
        "Master password (hidden): ", true, creating ? PM_MASTER_MIN_CHARS : 1U,
        creating ? PM_MASTER_TOO_SHORT : PM_INPUT_ERROR, PM_MASTER_MAX, buffer, capacity, length);
    if (status != PM_OK || !creating) {
        return status;
    }

    const size_t confirmation_capacity = PM_MASTER_MAX + 1U;
    char *confirmation = pm_crypto_alloc(confirmation_capacity);
    if (confirmation == NULL) {
        status = PM_ERROR;
    } else {
        size_t confirmation_length;
        status = read_validated("Confirm master password (hidden): ", true,
            0U, PM_INPUT_ERROR, PM_MASTER_MAX, confirmation, confirmation_capacity,
            &confirmation_length);
        if (status == PM_OK && (confirmation_length != *length ||
            !pm_crypto_equal(buffer, confirmation, *length))) {
            status = PM_MASTER_MISMATCH;
        }
        pm_crypto_free(confirmation);
    }
    if (status != PM_OK) {
        pm_crypto_wipe(buffer, capacity);
        *length = 0;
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
    return read_validated(spec->prompt, spec->hidden, spec->required ? 1U : 0U,
                           PM_INPUT_ERROR, spec->maximum, buffer, capacity, length);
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
