#include "cli/cli.h"
#include "crypto/crypto.h"

#include <stdio.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdlib.h>
#include <string.h>

/* The Windows console/argv encoding must not depend on the active code page. */
int wmain(int argc, wchar_t *wide_argv[]);

int wmain(int argc, wchar_t *wide_argv[])
{
    if (!pm_crypto_init()) {
        fputs("Unable to initialize cryptographic library.\n", stderr);
        return PM_ERROR;
    }
    char **argv = calloc((size_t)argc + 1U, sizeof *argv);
    if (argv == NULL) {
        return PM_ERROR;
    }
    int result = PM_ERROR;
    for (int i = 0; i < argc; ++i) {
        const int size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS,
            wide_argv[i], -1, NULL, 0, NULL, NULL);
        if (size <= 0) {
            goto cleanup;
        }
        argv[i] = malloc((size_t)size);
        if (argv[i] == NULL) {
            goto cleanup;
        }
        if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide_argv[i], -1,
                argv[i], size, NULL, NULL) == 0) {
            pm_crypto_wipe(argv[i], (size_t)size);
            goto cleanup;
        }
    }
    result = pm_cli_run(argc, argv);

cleanup:
    for (int i = 0; i < argc; ++i) {
        if (argv[i] != NULL) {
            pm_crypto_wipe(argv[i], strlen(argv[i]));
            free(argv[i]);
        }
    }
    free(argv);
    return result;
}
#else
int main(int argc, char *argv[])
{
    if (!pm_crypto_init()) {
        fputs("Unable to initialize cryptographic library.\n", stderr);
        return 1;
    }

    return pm_cli_run(argc, argv);
}
#endif
