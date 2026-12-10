#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif
#endif

#include "clock.h"

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <time.h>
#endif

bool pm_clock_elapsed_ms(uint64_t *value)
{
#ifdef _WIN32
    *value = GetTickCount64();
#else
#ifdef __APPLE__
    const clockid_t clock = CLOCK_MONOTONIC_RAW;
#elif defined(CLOCK_BOOTTIME)
    const clockid_t clock = CLOCK_BOOTTIME;
#else
    const clockid_t clock = CLOCK_MONOTONIC;
#endif
    struct timespec now;
    if (clock_gettime(clock, &now) != 0) {
        return false;
    }
    *value = (uint64_t)now.tv_sec * 1000U + (uint64_t)now.tv_nsec / 1000000U;
#endif
    return true;
}

bool pm_clock_expired(uint64_t deadline_ms)
{
    uint64_t now;
    return deadline_ms != 0 && (!pm_clock_elapsed_ms(&now) || now >= deadline_ms);
}
