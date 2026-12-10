#ifndef PM_PLATFORM_H
#define PM_PLATFORM_H

#include "status.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Implemented by terminal.c and the backend selected by CMake.
 * Interactive terminal only. Capacity includes space for the NUL terminator.
 * Clears the entire buffer and sets length to zero on failure. Prompts must be
 * trusted constant strings. No concurrent calls; handlers are scoped to input.
 * Non-hidden input is echoed using ASCII escaping, never terminal controls. */
pm_status pm_platform_read_line(const char *prompt, bool hidden,
                                char *buffer, size_t capacity, size_t *length,
                                uint64_t deadline_ms);

#endif
