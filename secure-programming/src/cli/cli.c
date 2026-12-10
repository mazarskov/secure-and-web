#include "cli.h"

#include "audit/audit.h"
#include "clipboard/clipboard.h"
#include "clock/clock.h"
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
                                size_t capacity, size_t *length, uint64_t deadline_ms);

static bool valid_field(pm_field field)
{
    return field >= PM_FIELD_LABEL && field < PM_FIELD_COUNT;
}

static bool parse_timeout(const char *text, unsigned *seconds)
{
    unsigned value = 0;
    for (const char *digit = text; *digit != '\0'; ++digit) {
        if (*digit < '0' || *digit > '9') {
            return false;
        }
        value = value * 10U + (unsigned)(*digit - '0');
        if (value > PM_SESSION_MAX_SECONDS) {
            return false;
        }
    }
    *seconds = value;
    return value != 0;
}

pm_status pm_cli_parse(int argc, char *const argv[], pm_request *request)
{
    bool options = true;
    bool has_path = false;
    pm_request parsed = {.command = PM_COMMAND_HELP, .vault_path = "vault.pmv"};
    int start = 2;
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
    } else if (strcmp(argv[1], "copy") == 0) {
        parsed.command = PM_COMMAND_COPY;
    } else if (strcmp(argv[1], "session") == 0) {
        if (argc < 3 || !parse_timeout(argv[2], &parsed.timeout_seconds)) {
            return PM_INPUT_ERROR;
        }
        parsed.command = PM_COMMAND_SESSION;
        start = 3;
    } else {
        return PM_INPUT_ERROR;
    }
    const bool needs_label = parsed.command == PM_COMMAND_GET ||
                             parsed.command == PM_COMMAND_UPDATE ||
                             parsed.command == PM_COMMAND_DELETE ||
                             parsed.command == PM_COMMAND_COPY;
    for (int i = start; i < argc; ++i) {
        const char *arg = argv[i];
        if (options && strcmp(arg, "--") == 0) {
            options = false;
        } else if (options && strcmp(arg, "--vault") == 0) {
            if (has_path || i + 1 >= argc || argv[i + 1][0] == '\0') {
                return PM_INPUT_ERROR;
            }
            parsed.vault_path = argv[++i];
            has_path = true;
        } else if (options && parsed.command == PM_COMMAND_SESSION &&
                   strcmp(arg, "--create") == 0 && !parsed.create_session_vault) {
            parsed.create_session_vault = true;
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
        "  pm session SECONDS [--vault PATH] [--create]\n"
        "  pm init [--vault PATH]\n"
        "  pm add [--vault PATH]\n"
        "  pm list [--vault PATH]\n"
        "  pm get LABEL [--vault PATH]\n"
        "  pm copy LABEL [--vault PATH]\n"
        "  pm update LABEL [--vault PATH]\n"
        "  pm delete LABEL [--vault PATH]\n"
        "  pm help\n\n"
        "Default vault: vault.pmv in the current directory.\n"
        "Use -- before a label starting with - (put --vault before --).\n"
        "Session duration is 1 to 86400 seconds. Standalone commands authenticate independently.\n"
        "Passwords are entered through hidden terminal prompts, never arguments.\n"
        "Passwords appear as [hidden]; copy sends them to the clipboard.\n"
        "Labels in arguments may be recorded in shell history.\n", output) != EOF;
}

static pm_status write_entry(pm_vault **vault, const pm_record *existing, uint64_t deadline_ms)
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
        status = read_validated(fields[field].prompt, fields[field].hidden,
                                fields[field].required && !keep_on_empty ? 1U : 0U,
                                PM_INPUT_ERROR, fields[field].maximum, next, field_capacity,
                                &length, deadline_ms);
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

static pm_status list_entries(const pm_vault *vault, uint64_t deadline_ms)
{
    size_t count;
    const pm_record *entries = pm_vault_entries(vault, &count);
    if (count == 0) {
        return fputs("Vault has no entries.\n", stdout) == EOF ? PM_ERROR : PM_OK;
    }
    for (size_t i = 0; i < count; ++i) {
        if (pm_clock_expired(deadline_ms)) {
            return PM_SESSION_EXPIRED;
        }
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

static pm_status get_entry(const pm_vault *vault, const char *label, uint64_t deadline_ms)
{
    const pm_record *entry = find_entry(vault, label);
    if (entry == NULL) {
        return PM_ENTRY_ERROR;
    }
    for (size_t field = 0; field < PM_FIELD_COUNT; ++field) {
        if (pm_clock_expired(deadline_ms)) {
            return PM_SESSION_EXPIRED;
        }
        const pm_record_field value = field == PM_FIELD_PASSWORD ? (pm_record_field){0} :
                                                                  entry->fields[field];
        if (!pm_cli_write_field(stdout, (pm_field)field, value.text, value.bytes)) {
            return PM_ERROR;
        }
    }
    return PM_OK;
}

static pm_status copy_entry(const pm_vault *vault, const char *label, uint64_t deadline_ms)
{
    const pm_record *entry = find_entry(vault, label);
    if (entry == NULL) {
        return PM_ENTRY_ERROR;
    }
    const pm_record_field password = entry->fields[PM_FIELD_PASSWORD];
    if (pm_clock_expired(deadline_ms)) {
        return PM_SESSION_EXPIRED;
    }
    return pm_clipboard_copy(password.text, password.bytes) ? PM_OK : PM_CLIPBOARD_ERROR;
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

static pm_status run_vault_command(const pm_request *request, const pm_vault_session *session)
{
    if (request->command == PM_COMMAND_INIT) {
        return finish_write(request, pm_vault_initialize(request->vault_path, pm_cli_read_master));
    }

    pm_vault *vault = NULL;
    const bool writing = request->command == PM_COMMAND_ADD ||
                         request->command == PM_COMMAND_UPDATE ||
                         request->command == PM_COMMAND_DELETE;
    const pm_vault_access access = writing ? PM_VAULT_WRITE : PM_VAULT_READ;
    pm_status status;
    if (session == NULL) {
        status = pm_vault_unlock(request->vault_path, access, pm_cli_read_master, &vault);
        pm_audit_record(request->vault_path, PM_AUDIT_VAULT_UNLOCK, status);
    } else {
        status = pm_vault_session_open(session, access, &vault);
    }
    if (status != PM_OK) {
        return status;
    }
    const uint64_t deadline_ms = pm_vault_session_deadline(session);
    switch (request->command) {
        case PM_COMMAND_ADD:
            status = write_entry(&vault, NULL, deadline_ms);
            break;
        case PM_COMMAND_LIST:
            status = list_entries(vault, deadline_ms);
            break;
        case PM_COMMAND_GET:
            status = get_entry(vault, request->label, deadline_ms);
            break;
        case PM_COMMAND_COPY:
            status = copy_entry(vault, request->label, deadline_ms);
            break;
        case PM_COMMAND_UPDATE: {
            const pm_record *entry = find_entry(vault, request->label);
            status = entry == NULL ? PM_ENTRY_ERROR : write_entry(&vault, entry, deadline_ms);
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
    if (request->command == PM_COMMAND_COPY) {
        pm_audit_record(request->vault_path, PM_AUDIT_PASSWORD_COPY, status);
        if (status == PM_OK && fputs("Password copied to the clipboard.\n", stdout) == EOF) {
            return PM_ERROR;
        }
    }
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
        case PM_CLIPBOARD_ERROR:
            return "Unable to copy the password. Check that a desktop clipboard is available.";
        case PM_INTERRUPTED:
            return "Operation canceled.";
        default:
            return "Unable to complete the vault operation.";
    }
}

static pm_status report_status(pm_status status, pm_command command)
{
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
        fprintf(stderr, "%s\n", error_message(status, command));
    }
    return status;
}

static void end_session(pm_vault_session **session, const char *path, pm_status reason)
{
    if (*session != NULL) {
        pm_vault_session_close(*session);
        *session = NULL;
        pm_audit_record(path, PM_AUDIT_VAULT_LOCK, reason);
    }
}

static pm_status begin_session(const pm_request *request, bool create, pm_vault_session **session)
{
    const pm_status status = pm_vault_session_begin(request->vault_path, create,
        request->timeout_seconds, pm_cli_read_master, session);
    if (create) {
        pm_request init = *request;
        init.command = PM_COMMAND_INIT;
        (void)finish_write(&init, status);
    }
    if (!create || status == PM_OK) {
        pm_audit_record(request->vault_path, PM_AUDIT_VAULT_UNLOCK, status);
    }
    if (status == PM_OK) {
        fputs("Vault unlocked.\n", stdout);
    }
    return report_status(status, PM_COMMAND_SESSION);
}

static pm_status read_menu(bool unlocked, uint64_t deadline_ms, char *choice)
{
    const char *menu = unlocked ?
        "\n1. List entries    2. Add entry     3. View entry\n"
        "4. Update entry   5. Delete entry  6. View audit log\n"
        "7. Copy password  8. Log out      Q. Quit\n" :
        "\nVault locked. L. Log in  Q. Quit\n";
    if (fputs(menu, stdout) == EOF || fflush(stdout) == EOF) {
        return PM_ERROR;
    }
    char input[16];
    size_t length;
    const pm_status status = pm_platform_read_line("Choose an option: ", false,
        input, sizeof input, &length, deadline_ms);
    *choice = status == PM_OK && length == 1 ? input[0] : '\0';
    return status;
}

static pm_status run_session_action(const pm_request *request, pm_vault_session *session, char choice)
{
    static const pm_command commands[] = {
        PM_COMMAND_LIST, PM_COMMAND_ADD, PM_COMMAND_GET, PM_COMMAND_UPDATE,
        PM_COMMAND_DELETE, PM_COMMAND_HELP, PM_COMMAND_COPY
    };
    const uint64_t deadline_ms = pm_vault_session_deadline(session);
    if (choice == '6') {
        const pm_status status = pm_audit_show_recent(request->vault_path, deadline_ms);
        return status == PM_SESSION_EXPIRED ? status : report_status(status, PM_COMMAND_SESSION);
    }
    if (choice < '1' || choice > '7') {
        return fputs("Choose 1 through 8 or Q.\n", stdout) == EOF ? PM_ERROR : PM_OK;
    }

    pm_request action = *request;
    action.command = commands[choice - '1'];
    char label[PM_LABEL_MAX + 1U];
    if (choice == '3' || choice == '4' || choice == '5' || choice == '7') {
        size_t length;
        const pm_status status = read_validated("Entry label: ", false, 1, PM_INPUT_ERROR,
                                                PM_LABEL_MAX, label, sizeof label, &length, deadline_ms);
        if (status != PM_OK) {
            return status == PM_SESSION_EXPIRED || status == PM_INTERRUPTED ? status :
                report_status(status, action.command);
        }
        action.label = label;
    }
    const pm_status status = run_vault_command(&action, session);
    if (status == PM_SESSION_EXPIRED || status == PM_VAULT_ERROR) {
        return status;
    }
    return report_status(status, action.command);
}

static pm_status run_session(const pm_request *request)
{
    pm_vault_session *session = NULL;
    bool create = request->create_session_vault;
    bool login = true;
    pm_status status = PM_OK;
    for (;;) {
        if (login) {
            status = begin_session(request, create, &session);
            if (status == PM_OK) {
                create = false;
            } else if (status != PM_INPUT_ERROR && status != PM_VAULT_ERROR) {
                break;
            }
            login = false;
        }

        char choice;
        const uint64_t deadline_ms = pm_vault_session_deadline(session);
        status = read_menu(session != NULL, deadline_ms, &choice);
        if (status == PM_OK) {
            if (choice == 'Q' || choice == 'q') {
                break;
            }
            if (session == NULL) {
                login = choice == 'L' || choice == 'l';
                continue;
            }
            if (choice == '8') {
                end_session(&session, request->vault_path, PM_OK);
                continue;
            }
            status = run_session_action(request, session, choice);
            if (status == PM_INTERRUPTED) {
                break;
            }
        } else if (status != PM_SESSION_EXPIRED) {
            break;
        }

        if (status == PM_SESSION_EXPIRED || pm_clock_expired(deadline_ms)) {
            end_session(&session, request->vault_path, PM_SESSION_EXPIRED);
            fputs("Session expired. Log in again to continue.\n", stdout);
        } else if (status == PM_VAULT_ERROR) {
            end_session(&session, request->vault_path, status);
            fputs("The vault changed or could not be authenticated. Log in again.\n", stderr);
        }
    }
    end_session(&session, request->vault_path, status);
    return status;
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
    if (request.command == PM_COMMAND_SESSION) {
        return run_session(&request);
    }
    return report_status(run_vault_command(&request, NULL), request.command);
}

static pm_status read_validated(const char *prompt, bool hidden, size_t minimum_characters,
                                pm_status short_status, size_t maximum, char *buffer,
                                size_t capacity, size_t *length, uint64_t deadline_ms)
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
                                             maximum + 1U, length, deadline_ms);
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
        creating ? PM_MASTER_TOO_SHORT : PM_INPUT_ERROR, PM_MASTER_MAX, buffer, capacity, length, 0);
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
            &confirmation_length, 0);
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
                           PM_INPUT_ERROR, spec->maximum, buffer, capacity, length, 0);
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
