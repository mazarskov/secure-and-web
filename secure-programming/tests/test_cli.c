#include "cli/cli.h"
#include "crypto/crypto.h"
#include "pm_limits.h"
#include "text/text.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <fcntl.h>
#include <io.h>
#include <stdint.h>
#include <wchar.h>
#include <windows.h>
#endif

/* Avoid printing tested values: some cases deliberately contain fake secrets. */
#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "Check failed at line %d\n", __LINE__); \
        return EXIT_FAILURE; \
    } \
} while (0)

static int check_text(void)
{
    size_t count = 99;
    CHECK(pm_text_validate("", 0, &count) && count == 0);
    CHECK(pm_text_validate("a\xc3\xa4\xf0\x9f\x94\x90", 7, &count) && count == 3);
    const char *invalid[] = {
        "\x80", "\xc0\xaf", "\xe0\x80\xaf", "\xed\xa0\x80",
        "\xf0\x80\x80\xaf", "\xf4\x90\x80\x80", "\xf5\x80\x80\x80",
        "\xc2", "\xe2\x82", "\xf0\x9f\x94", "\xc2x", "a\r", "a\n"
    };
    for (size_t i = 0; i < sizeof invalid / sizeof invalid[0]; ++i) {
        CHECK(!pm_text_validate(invalid[i], strlen(invalid[i]), &count));
        CHECK(count == 0);
    }
    CHECK(!pm_text_validate("a\0b", 3, NULL));
    CHECK(!pm_text_validate(NULL, 0, NULL));
    CHECK(pm_text_validate(" leading and trailing ", 22, NULL));
    CHECK(pm_text_validate("\xf4\x8f\xbf\xbf", 4, &count) && count == 1);
    return EXIT_SUCCESS;
}

static int check_arguments(void)
{
    pm_request request;
    char *help[] = {"pm", "help"};
    CHECK(pm_cli_parse(2, help, &request) == PM_OK);
    CHECK(request.command == PM_COMMAND_HELP);
    char *get[] = {"pm", "get", "Email", "--vault", "folder with spaces/v.pmv"};
    CHECK(pm_cli_parse(5, get, &request) == PM_OK);
    CHECK(request.command == PM_COMMAND_GET && strcmp(request.label, "Email") == 0);
    CHECK(strcmp(request.vault_path, "folder with spaces/v.pmv") == 0);
    char *options_first[] = {"pm", "get", "--vault", "v.pmv", "email"};
    CHECK(pm_cli_parse(5, options_first, &request) == PM_OK);
    CHECK(strcmp(request.label, "email") == 0);
    char *dash_label[] = {"pm", "get", "--vault", "v.pmv", "--", "--vault"};
    CHECK(pm_cli_parse(6, dash_label, &request) == PM_OK);
    CHECK(strcmp(request.label, "--vault") == 0);
    char *session[] = {"pm", "session", "300", "--vault", "v.pmv", "--create"};
    CHECK(pm_cli_parse(6, session, &request) == PM_OK);
    CHECK(request.command == PM_COMMAND_SESSION && request.timeout_seconds == 300U);
    CHECK(request.create_session_vault && strcmp(request.vault_path, "v.pmv") == 0);
    char *commands[] = {"init", "add", "list"};
    for (size_t i = 0; i < sizeof commands / sizeof commands[0]; ++i) {
        char *args[] = {"pm", commands[i]};
        CHECK(pm_cli_parse(2, args, &request) == PM_OK);
        CHECK(strcmp(request.vault_path, "vault.pmv") == 0);
    }
    struct { int argc; char *argv[8]; } bad[] = {
        {1, {"pm"}},
        {2, {"pm", "unknown"}},
        {3, {"pm", "help", "extra"}},
        {2, {"pm", "get"}},
        {3, {"pm", "get", ""}},
        {3, {"pm", "get", "\xc0\xaf"}},
        {3, {"pm", "get", "a\n"}},
        {3, {"pm", "get", "--reveal"}},
        {4, {"pm", "get", "one", "two"}},
        {3, {"pm", "list", "unexpected"}},
        {2, {"pm", "session"}},
        {3, {"pm", "session", "0"}},
        {3, {"pm", "session", "-1"}},
        {3, {"pm", "session", "86401"}},
        {3, {"pm", "session", "5minutes"}},
        {5, {"pm", "session", "10", "--create", "--create"}},
        {3, {"pm", "list", "--create"}},
        {3, {"pm", "init", "--vault"}},
        {4, {"pm", "add", "--vault", ""}},
        {6, {"pm", "list", "--vault", "a", "--vault", "b"}},
        {4, {"pm", "init", "--password", "fake-secret"}},
        {5, {"pm", "get", "--", "label", "extra"}}
    };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; ++i) {
        CHECK(pm_cli_parse(bad[i].argc, bad[i].argv, &request) == PM_INPUT_ERROR);
        CHECK(request.label == NULL);
    }
    char boundary[PM_LABEL_MAX + 2U];
    memset(boundary, 'a', sizeof boundary);
    boundary[PM_LABEL_MAX] = '\0';
    char *args[] = {"pm", "get", boundary};
    CHECK(pm_cli_parse(3, args, &request) == PM_OK);
    boundary[PM_LABEL_MAX] = 'a';
    boundary[PM_LABEL_MAX + 1U] = '\0';
    CHECK(pm_cli_parse(3, args, &request) == PM_INPUT_ERROR);
    return EXIT_SUCCESS;
}

static FILE *open_output_capture(void)
{
#ifdef _WIN32
    /* The Windows CRT's tmpfile() may need write access to the drive root. */
    wchar_t path[MAX_PATH];
    const DWORD length = GetTempPathW(MAX_PATH, path);
    if (length == 0 || length >= MAX_PATH) {
        return NULL;
    }

    const size_t remaining = MAX_PATH - length;
    const int written = swprintf(path + length, remaining, L"pm-cli-%lu.tmp",
                                 (unsigned long)GetCurrentProcessId());
    if (written < 0 || (size_t)written >= remaining) {
        return NULL;
    }

    HANDLE file = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, NULL,
                              CREATE_NEW, FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE,
                              NULL);
    if (file == INVALID_HANDLE_VALUE) {
        return NULL;
    }

    const int descriptor = _open_osfhandle((intptr_t)file, _O_RDWR | _O_BINARY);
    if (descriptor == -1) {
        CloseHandle(file);
        return NULL;
    }

    FILE *stream = _fdopen(descriptor, "w+b");
    if (stream == NULL) {
        _close(descriptor);
    }
    return stream;
#else
    return tmpfile();
#endif
}

static int check_output(void)
{
    FILE *output = open_output_capture();
    CHECK(output != NULL);
    const char metadata[] = "x\x1b[31m\n\xe2\x80\xae\\%s";
    CHECK(pm_cli_write_field(output, PM_FIELD_LABEL, metadata, sizeof metadata - 1U));
    CHECK(pm_cli_write_field(output, PM_FIELD_PASSWORD, "fake-secret", 11));
    /* The password branch must never dereference its value or use its length. */
    CHECK(pm_cli_write_field(output, PM_FIELD_PASSWORD, NULL, (size_t)-1));
    CHECK(fflush(output) == 0);
    rewind(output);
    char actual[512] = {0};
    const size_t size = fread(actual, 1, sizeof actual - 1U, output);
    CHECK(!ferror(output) && size > 0);
    CHECK(strcmp(actual,
        "Label: x\\x1B[31m\\x0A\\xE2\\x80\\xAE\\\\%s\n"
        "Password: [hidden]\nPassword: [hidden]\n") == 0);
    CHECK(strstr(actual, "fake-secret") == NULL);
    CHECK(fclose(output) == 0);
    return EXIT_SUCCESS;
}

int main(void)
{
    CHECK(pm_crypto_init());
    CHECK(check_text() == EXIT_SUCCESS);
    CHECK(check_arguments() == EXIT_SUCCESS);
    CHECK(check_output() == EXIT_SUCCESS);
    return EXIT_SUCCESS;
}
