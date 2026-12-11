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
                                size_t capacity, size_t *length, pm_prompt options);
static pm_status read_session_master(bool creating, char *buffer, size_t capacity, size_t *length);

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

static pm_status write_entry(pm_vault **vault, const pm_record *existing, pm_prompt options)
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
                                &length, options);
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

static const struct {
    pm_audit_event event;
    const char *message;
} changes[] = {
    [PM_COMMAND_INIT] = {PM_AUDIT_VAULT_CREATE, "Vault created.\n"},
    [PM_COMMAND_ADD] = {PM_AUDIT_RECORD_ADD, "Entry added.\n"},
    [PM_COMMAND_UPDATE] = {PM_AUDIT_RECORD_UPDATE, "Entry updated.\n"},
    [PM_COMMAND_DELETE] = {PM_AUDIT_RECORD_DELETE, "Entry deleted.\n"}
};

static pm_status finish_write(const pm_request *request, pm_status status, bool print)
{
    const pm_command command = request->command;
    pm_audit_record(request->vault_path, changes[command].event, status);
    if (print && status == PM_OK && fputs(changes[command].message, stdout) == EOF) {
        return PM_ERROR;
    }
    return status;
}

static pm_status run_vault_command(const pm_request *request, const pm_vault_session *session)
{
    if (request->command == PM_COMMAND_INIT) {
        return finish_write(request, pm_vault_initialize(request->vault_path, pm_cli_read_master), true);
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
    const pm_prompt options = {deadline_ms, session != NULL};
    switch (request->command) {
        case PM_COMMAND_ADD:
            status = write_entry(&vault, NULL, options);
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
            status = entry == NULL ? PM_ENTRY_ERROR : write_entry(&vault, entry, options);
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
        if (session == NULL && status == PM_OK && fputs("Password copied to the clipboard.\n", stdout) == EOF) {
            return PM_ERROR;
        }
    }
    return writing ? finish_write(request, status, session == NULL) : status;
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

static bool write_error(FILE *output, pm_status status, pm_command command)
{
    if (status == PM_MASTER_TOO_SHORT) {
        return fprintf(output, "Master password must be at least %u characters.\n", PM_MASTER_MIN_CHARS) >= 0;
    }
    if (status == PM_MASTER_MISMATCH) {
        return fputs("Master password confirmation did not match.\n", output) != EOF;
    }
    return fprintf(output, "%s\n", error_message(status, command)) >= 0;
}

static pm_status report_status(pm_status status, pm_command command)
{
    if (status == PM_OK && fflush(stdout) == EOF) {
        status = PM_ERROR;
    }
    if (status != PM_OK) {
        (void)write_error(stderr, status, command);
    }
    return status == PM_MASTER_TOO_SHORT || status == PM_MASTER_MISMATCH ? PM_INPUT_ERROR : status;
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
        request->timeout_seconds, read_session_master, session);
    if (create) {
        pm_request init = *request;
        init.command = PM_COMMAND_INIT;
        (void)finish_write(&init, status, false);
    }
    if (!create || status == PM_OK) {
        pm_audit_record(request->vault_path, PM_AUDIT_VAULT_UNLOCK, status);
    }
    return status;
}

typedef struct {
    const char *message;
    pm_status error;
    pm_command command;
} session_notice;

static bool draw_page(const pm_screen *screen, const char *title, session_notice notice)
{
    return pm_platform_screen_redraw(screen) && fprintf(stdout, "%s\n\n", title) >= 0 &&
        (notice.message == NULL || fputs(notice.message, stdout) != EOF) &&
        (notice.error == PM_OK || write_error(stdout, notice.error, notice.command));
}

static pm_status read_choice(pm_prompt options, char *choice)
{
    if (fflush(stdout) != 0) {
        return PM_ERROR;
    }
    char input[16];
    size_t length;
    const pm_status status = pm_platform_read_line("Choose an option: ", false,
        input, sizeof input, &length, options);
    *choice = status == PM_OK && length == 1 ? input[0] : '\0';
    return status;
}

static pm_status read_menu(const pm_screen *screen, bool unlocked, pm_prompt options,
                            session_notice notice, char *choice)
{
    const char *menu = unlocked ?
        "\n1. List entries    2. Add entry\n"
        "3. View audit log  4. Log out\n"
        "0. Quit\n" :
        "\n1. Log in        0. Quit\n";
    if (!draw_page(screen, unlocked ? "Password Manager" : "Vault locked", notice) ||
        fputs(menu, stdout) == EOF) {
        return PM_ERROR;
    }
    return read_choice(options, choice);
}

static pm_status view_audit_log(const pm_screen *screen, const char *vault_path, pm_prompt options)
{
    session_notice notice = {0};
    for (;;) {
        if (!draw_page(screen, "Audit log", notice)) {
            return PM_ERROR;
        }
        pm_status status = pm_audit_show_recent(vault_path, options.deadline_ms);
        if (status != PM_OK) {
            return status;
        }
        if (fputs("\n0. Back\n", stdout) == EOF) {
            return PM_ERROR;
        }
        char choice;
        status = read_choice(options, &choice);
        if (status != PM_OK || choice == '0') {
            return status;
        }
        notice.message = "Choose 0 to go back.\n";
    }
}

typedef struct {
    char text[PM_LABEL_MAX + 1U];
} entry_name;

typedef struct {
    const pm_screen *screen;
    const entry_name *names;
    size_t count;
    session_notice notice;
} entry_list;

static bool draw_entry_list(size_t cursor, void *context)
{
    const entry_list *list = context;
    if (!draw_page(list->screen, "Vault entries", list->notice)) {
        return false;
    }
    if (list->count == 0) {
        return fputs("Vault has no entries.\n\n0. Back\n", stdout) != EOF;
    }

    enum { PAGE_SIZE = 8 };
    const size_t first = cursor / PAGE_SIZE * PAGE_SIZE;
    const size_t end = list->count - first > PAGE_SIZE ? first + PAGE_SIZE : list->count;
    for (size_t i = first; i < end; ++i) {
        const char *label = list->names[i].text;
        if (fputs(i == cursor ? "> " : "  ", stdout) == EOF ||
            !pm_text_write_escaped(stdout, label, strlen(label)) || fputc('\n', stdout) == EOF) {
            return false;
        }
    }
    if (list->count > PAGE_SIZE && fprintf(stdout, "\n%zu of %zu entries\n", cursor + 1U, list->count) < 0) {
        return false;
    }
    return fputs("\nUp/Down to select, Enter to view, 0. Back\n", stdout) != EOF;
}

static pm_status select_entry(const pm_screen *screen, const pm_vault_session *session,
                               uint64_t deadline_ms, session_notice notice, size_t *cursor, char *label)
{
    pm_vault *vault;
    pm_status status = pm_vault_session_open(session, PM_VAULT_READ, &vault);
    if (status != PM_OK) {
        return status;
    }
    size_t count;
    const pm_record *entries = pm_vault_entries(vault, &count);
    entry_name *names = count == 0 ? NULL : pm_crypto_alloc(count * sizeof *names);
    if (names == NULL && count != 0) {
        pm_vault_close(vault);
        return PM_ERROR;
    }
    for (size_t i = 0; i < count; ++i) {
        const pm_record_field name = entries[i].fields[PM_FIELD_LABEL];
        memcpy(names[i].text, name.text, name.bytes);
        names[i].text[name.bytes] = '\0';
    }
    pm_vault_close(vault);

    if (*cursor >= count) {
        *cursor = count > 0 ? count - 1U : 0;
    }
    entry_list list = {screen, names, count, notice};
    status = pm_platform_select(count, cursor, deadline_ms, draw_entry_list, &list);
    if (status == PM_OK) {
        const char *name = names[*cursor].text;
        memcpy(label, name, strlen(name) + 1U);
    }
    pm_crypto_free(names);
    return status;
}

static pm_status confirm_delete(const pm_screen *screen, const char *label, pm_prompt options,
                                 bool *confirmed)
{
    if (!draw_page(screen, "Delete entry", (session_notice){0}) ||
        !pm_cli_write_field(stdout, PM_FIELD_LABEL, label, strlen(label)) ||
        fputs("\n1. Delete entry   0. Back\n", stdout) == EOF) {
        return PM_ERROR;
    }
    char choice;
    const pm_status status = read_choice(options, &choice);
    *confirmed = status == PM_OK && choice == '1';
    return status;
}

static pm_status view_entry_details(const pm_screen *screen, const pm_request *request,
                                     const pm_vault_session *session, const char *label,
                                     pm_prompt options, session_notice *list_notice)
{
    session_notice notice = {0};
    pm_request action = *request;
    action.label = label;
    for (;;) {
        if (!draw_page(screen, "Entry details", notice)) {
            return PM_ERROR;
        }
        action.command = PM_COMMAND_GET;
        pm_status status = run_vault_command(&action, session);
        if (status != PM_OK) {
            return status;
        }
        if (fputs("\n1. Copy password   2. Update entry   3. Delete entry\n0. Back\n", stdout) == EOF) {
            return PM_ERROR;
        }
        char choice;
        status = read_choice(options, &choice);
        if (status != PM_OK || choice == '0') {
            return status;
        }
        notice = (session_notice){0};
        switch (choice) {
            case '1':
                action.command = PM_COMMAND_COPY;
                break;
            case '2': {
                const session_notice hint = {.message = "Press Escape to return to the main menu.\n"};
                if (!draw_page(screen, "Update entry", hint) || fflush(stdout) != 0) {
                    return PM_ERROR;
                }
                action.command = PM_COMMAND_UPDATE;
                break;
            }
            case '3': {
                bool confirmed;
                status = confirm_delete(screen, label, options, &confirmed);
                if (status != PM_OK) {
                    return status;
                }
                if (!confirmed) {
                    continue;
                }
                action.command = PM_COMMAND_DELETE;
                break;
            }
            default:
                notice.message = "Choose an option from 0 to 3.\n";
                continue;
        }

        status = run_vault_command(&action, session);
        if (status == PM_BACK || status == PM_INTERRUPTED || status == PM_SESSION_EXPIRED ||
            status == PM_VAULT_ERROR || status == PM_ENTRY_ERROR) {
            return status;
        }
        if (status == PM_OK && action.command == PM_COMMAND_DELETE) {
            list_notice->message = changes[PM_COMMAND_DELETE].message;
            return PM_OK;
        }
        notice = (session_notice){.error = status, .command = action.command};
        if (status == PM_OK) {
            notice.message = action.command == PM_COMMAND_COPY ? "Password copied to the clipboard.\n" :
                                                                changes[PM_COMMAND_UPDATE].message;
        }
    }
}

static pm_status browse_entries(const pm_screen *screen, const pm_request *request,
                                 const pm_vault_session *session, pm_prompt options)
{
    size_t cursor = 0;
    session_notice notice = {0};
    for (;;) {
        char label[PM_LABEL_MAX + 1U];
        pm_status status = select_entry(screen, session, options.deadline_ms, notice, &cursor, label);
        notice = (session_notice){0};
        if (status == PM_OK) {
            status = view_entry_details(screen, request, session, label, options, &notice);
        }
        pm_crypto_wipe(label, sizeof label);
        if (status == PM_ENTRY_ERROR) {
            notice = (session_notice){.error = status, .command = PM_COMMAND_GET};
        } else if (status != PM_OK) {
            return status;
        }
    }
}

static pm_status run_session_action(const pm_screen *screen, const pm_request *request,
                                     const pm_vault_session *session, char choice, session_notice *notice)
{
    const pm_prompt options = {pm_vault_session_deadline(session), true};
    switch (choice) {
        case '1':
            return browse_entries(screen, request, session, options);
        case '2': {
            const session_notice hint = {.message = "Press Escape to return to the main menu.\n"};
            if (!draw_page(screen, "Add entry", hint) || fflush(stdout) != 0) {
                return PM_ERROR;
            }
            pm_request action = *request;
            action.command = PM_COMMAND_ADD;
            notice->command = action.command;
            const pm_status status = run_vault_command(&action, session);
            if (status == PM_OK) {
                notice->message = changes[action.command].message;
            }
            return status;
        }
        case '3':
            return view_audit_log(screen, request->vault_path, options);
        default:
            notice->message = "Choose an option from 0 to 4.\n";
            return PM_OK;
    }
}

static pm_status run_session(const pm_request *request)
{
    pm_screen screen = {0};
    if (!pm_platform_screen_begin(&screen)) {
        return PM_ERROR;
    }
    pm_vault_session *session = NULL;
    bool create = request->create_session_vault;
    bool login = true;
    pm_status status = PM_OK;
    session_notice notice = {0};
    for (;;) {
        if (login) {
            const session_notice hint = {.message = "Press Escape to go back.\n"};
            if (!draw_page(&screen, create ? "Create vault" : "Log in", hint) || fflush(stdout) != 0) {
                status = PM_ERROR;
                break;
            }
            status = begin_session(request, create, &session);
            if (status == PM_OK) {
                notice.message = create ? "Vault created. Vault unlocked.\n" : "Vault unlocked.\n";
                create = false;
            } else if (status == PM_INTERRUPTED || status == PM_ERROR) {
                break;
            } else if (status != PM_BACK) {
                notice = (session_notice){.error = status, .command = PM_COMMAND_SESSION};
            }
            login = false;
        }

        char choice;
        const pm_prompt options = {pm_vault_session_deadline(session), true};
        status = read_menu(&screen, session != NULL, options, notice, &choice);
        notice = (session_notice){0};
        if (status == PM_OK) {
            if (choice == '0') {
                break;
            }
            if (session == NULL) {
                login = choice == '1';
                if (!login) {
                    notice.message = "Choose 1 to log in or 0 to quit.\n";
                }
                continue;
            }
            if (choice == '4') {
                end_session(&session, request->vault_path, PM_OK);
                continue;
            }
            status = run_session_action(&screen, request, session, choice, &notice);
            if (status == PM_INTERRUPTED) {
                break;
            }
        } else if (status != PM_SESSION_EXPIRED && status != PM_BACK) {
            break;
        }

        if (status == PM_SESSION_EXPIRED || pm_clock_expired(options.deadline_ms)) {
            end_session(&session, request->vault_path, PM_SESSION_EXPIRED);
            notice = (session_notice){.message = "Session expired. Log in again to continue.\n"};
        } else if (status == PM_VAULT_ERROR) {
            end_session(&session, request->vault_path, status);
            notice = (session_notice){.message = "The vault changed or could not be authenticated. Log in again.\n"};
        } else if (status != PM_OK && status != PM_BACK) {
            notice.error = status;
        }
    }
    end_session(&session, request->vault_path, status);
    pm_platform_screen_end(&screen);
    if (status == PM_ERROR) {
        (void)write_error(stderr, status, PM_COMMAND_SESSION);
    }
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
                                size_t capacity, size_t *length, pm_prompt options)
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
                                             maximum + 1U, length, options);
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

static pm_status read_master(bool creating, char *buffer, size_t capacity, size_t *length,
                             pm_prompt options)
{
    pm_status status = read_validated(creating ? "New master password (hidden): " :
        "Master password (hidden): ", true, creating ? PM_MASTER_MIN_CHARS : 1U,
        creating ? PM_MASTER_TOO_SHORT : PM_INPUT_ERROR, PM_MASTER_MAX, buffer, capacity, length, options);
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
            &confirmation_length, options);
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

pm_status pm_cli_read_master(bool creating, char *buffer, size_t capacity, size_t *length)
{
    return read_master(creating, buffer, capacity, length, (pm_prompt){0});
}

static pm_status read_session_master(bool creating, char *buffer, size_t capacity, size_t *length)
{
    return read_master(creating, buffer, capacity, length, (pm_prompt){.escape_back = true});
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
                           PM_INPUT_ERROR, spec->maximum, buffer, capacity, length, (pm_prompt){0});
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
