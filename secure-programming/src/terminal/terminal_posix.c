#define _POSIX_C_SOURCE 200809L

#include "terminal_backend.h"

#include "crypto/crypto.h"

#include <string.h>
#include <errno.h>
#include <poll.h>
#include <stdlib.h>
#include <unistd.h>

static const int handled_signals[] = {
    SIGINT, SIGTERM, SIGHUP, SIGQUIT, SIGTSTP, SIGPIPE
};
_Static_assert(sizeof handled_signals / sizeof handled_signals[0] ==
               PM_TERMINAL_SIGNAL_COUNT, "Terminal signal storage must match handlers.");

static volatile sig_atomic_t interrupted = 0;

static void terminal_interrupt(int number)
{
    interrupted = number;
}

bool pm_terminal_begin(terminal *state)
{
    if (!isatty(STDIN_FILENO) || tcgetattr(STDIN_FILENO, &state->original_mode) != 0) {
        return false;
    }
    interrupted = 0;
    struct sigaction action;
    memset(&action, 0, sizeof action);
    action.sa_handler = terminal_interrupt;
    if (sigemptyset(&action.sa_mask) != 0) {
        return false;
    }
    for (size_t i = 0; i < PM_TERMINAL_SIGNAL_COUNT; ++i) {
        if (sigaction(handled_signals[i], &action, &state->original_handlers[i]) != 0) {
            return false;
        }
        ++state->handlers_installed;
    }
    struct termios mode = state->original_mode;
    /* Noncanonical input avoids the OS silently truncating long input lines.
     * No kernel echo: visible input is escaped by the common reader below. */
    mode.c_lflag &= (tcflag_t)~(ECHO | ECHONL | ICANON | IEXTEN | ISIG);
    mode.c_iflag &= (tcflag_t)~(ICRNL | INLCR | IGNCR | ISTRIP | IXON | IXOFF | PARMRK);
    mode.c_cc[VMIN] = 0;
    mode.c_cc[VTIME] = 0;
    if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &mode) != 0) {
        return false;
    }
    state->mode_changed = true;
    struct termios effective_mode;
    return tcgetattr(STDIN_FILENO, &effective_mode) == 0 &&
        (effective_mode.c_lflag & (ECHO | ECHONL | ICANON | ISIG | IEXTEN)) == 0 &&
        effective_mode.c_cc[VMIN] == 0 && effective_mode.c_cc[VTIME] == 0;
}

bool pm_terminal_cancelled(void)
{
    return interrupted != 0;
}

bool pm_terminal_end(terminal *state)
{
    bool ok = true;
    if (state->mode_changed) {
        /* Discard pending secret input before enabling the terminal's echo. */
        if (tcflush(STDIN_FILENO, TCIFLUSH) != 0) {
            ok = false;
        }
        int result;
        do {
            result = tcsetattr(STDIN_FILENO, TCSANOW, &state->original_mode);
        } while (result != 0 && errno == EINTR);
        if (result != 0) {
            ok = false;
        }
    }
    while (state->handlers_installed > 0U) {
        const size_t i = --state->handlers_installed;
        if (sigaction(handled_signals[i], &state->original_handlers[i], NULL) != 0) {
            ok = false;
        }
    }
    pm_crypto_wipe(state, sizeof *state);
    return ok;
}

bool pm_terminal_output_is_terminal(void)
{
    return isatty(STDERR_FILENO) != 0;
}

bool pm_terminal_screen_enable(uint32_t *previous_mode)
{
    (void)previous_mode;
    const char *type = getenv("TERM");
    return isatty(STDOUT_FILENO) && type != NULL && *type != '\0' && strcmp(type, "dumb") != 0;
}

void pm_terminal_screen_disable(uint32_t previous_mode)
{
    (void)previous_mode;
}

read_result pm_terminal_read_byte(terminal *state, unsigned char *byte, int wait_ms)
{
    (void)state;
    if (pm_terminal_cancelled()) {
        return READ_CANCEL;
    }
    struct pollfd descriptor = {STDIN_FILENO, POLLIN, 0};
    const int ready = poll(&descriptor, 1, wait_ms);
    if (ready < 0) {
        return errno == EINTR ? READ_AGAIN : READ_ERROR;
    }
    if (ready == 0) {
        return READ_AGAIN;
    }
    if ((descriptor.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
        return READ_ERROR;
    }
    const ssize_t count = read(STDIN_FILENO, byte, 1);
    if (count == 1) {
        return READ_BYTE;
    }
    return count == 0 || errno == EINTR || errno == EAGAIN ? READ_AGAIN : READ_ERROR;
}
