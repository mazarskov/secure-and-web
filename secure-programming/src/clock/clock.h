#ifndef PM_CLOCK_H
#define PM_CLOCK_H

#include <stdbool.h>
#include <stdint.h>

bool pm_clock_elapsed_ms(uint64_t *value);
/* A zero deadline means untimed. Treat an unreadable clock as expired. */
bool pm_clock_expired(uint64_t deadline_ms);

#endif
