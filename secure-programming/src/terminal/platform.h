#ifndef PM_PLATFORM_H
#define PM_PLATFORM_H

#include "status.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint64_t deadline_ms;
    bool escape_back;
} pm_prompt;

typedef struct {
    uint32_t previous_mode;
    bool active;
} pm_screen;

/* Implemented by terminal.c and the backend selected by CMake.
 * Interactive terminal only. Capacity includes space for the NUL terminator.
 * Clears the entire buffer and sets length to zero on failure. Prompts must be
 * trusted constant strings. No concurrent calls; handlers are scoped to input.
 * Non-hidden input is echoed using ASCII escaping, never terminal controls. */
pm_status pm_platform_read_line(const char *prompt, bool hidden,
                                char *buffer, size_t capacity, size_t *length,
                                pm_prompt options);

/* Render the highlighted entry on movement. Enter accepts the selection;
 * Escape and 0 return PM_BACK. An empty list can only be left. */
typedef bool (*pm_selection_render)(size_t cursor, void *context);
pm_status pm_platform_select(size_t count, size_t *cursor, uint64_t deadline_ms,
                             pm_selection_render render, void *context);

/* Use the alternate screen on terminals that support it. Redirected output
 * and basic terminals keep their ordinary text output. */
bool pm_platform_screen_begin(pm_screen *screen);
bool pm_platform_screen_redraw(const pm_screen *screen);
void pm_platform_screen_end(pm_screen *screen);

#endif
