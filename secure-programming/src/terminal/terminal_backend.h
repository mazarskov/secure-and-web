#ifndef PM_TERMINAL_BACKEND_H
#define PM_TERMINAL_BACKEND_H

/* Private interface between terminal.c and the backend selected by CMake.
 * The context stays on the caller's stack; this split adds no allocations. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum {
    READ_BYTE, READ_AGAIN, READ_ERROR, READ_CANCEL, READ_UP, READ_DOWN
} read_result;

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

typedef struct {
    HANDLE input;
    DWORD original_mode;
    bool mode_changed;
    bool handler_installed;
    WCHAR high_surrogate;
    WCHAR repeated_character;
    WORD repeats;
    unsigned char pending[4];
    size_t pending_length;
    size_t pending_offset;
} terminal;
#else
#include <signal.h>
#include <termios.h>

#define PM_TERMINAL_SIGNAL_COUNT 6U

typedef struct {
    struct termios original_mode;
    struct sigaction original_handlers[PM_TERMINAL_SIGNAL_COUNT];
    size_t handlers_installed;
    bool mode_changed;
} terminal;
#endif

/* Start with a zero-initialized context. Always call end, even if begin fails,
 * to restore any settings or handlers installed before the failure. */
bool pm_terminal_begin(terminal *state);
bool pm_terminal_end(terminal *state);
bool pm_terminal_cancelled(void);
bool pm_terminal_output_is_terminal(void);
read_result pm_terminal_read_byte(terminal *state, unsigned char *byte, int wait_ms);
bool pm_terminal_screen_enable(uint32_t *previous_mode);
void pm_terminal_screen_disable(uint32_t previous_mode);

#endif
