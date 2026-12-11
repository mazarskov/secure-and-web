#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif

#include "platform.h"

#include "clock/clock.h"
#include "crypto/crypto.h"
#include "terminal_backend.h"
#include "text/text.h"

#include <stdio.h>

bool pm_platform_screen_begin(pm_screen *screen)
{
    screen->active = pm_terminal_screen_enable(&screen->previous_mode);
    if (!screen->active || (fputs("\x1b[?1049h", stdout) != EOF && fflush(stdout) == 0)) {
        return true;
    }
    pm_platform_screen_end(screen);
    return false;
}

bool pm_platform_screen_redraw(const pm_screen *screen)
{
    return !screen->active || fputs("\x1b[2J\x1b[H", stdout) != EOF;
}

void pm_platform_screen_end(pm_screen *screen)
{
    if (screen->active) {
        fputs("\x1b[?1049l", stdout);
        fflush(stdout);
        pm_terminal_screen_disable(screen->previous_mode);
        screen->active = false;
    }
}

#ifndef _WIN32
/* On POSIX, arrows and other special keys arrive as Escape-prefixed bytes. */
static pm_status read_escape(terminal *state, uint64_t deadline_ms, read_result *key)
{
    unsigned char byte = 0;
    pm_status status = PM_BACK;
    read_result result = pm_terminal_read_byte(state, &byte, 40);
    if (result == READ_BYTE && (byte == '[' || byte == 'O')) {
        status = PM_OK;
        for (size_t i = 0; i < 32U && !pm_clock_expired(deadline_ms); ++i) {
            pm_crypto_wipe(&byte, sizeof byte);
            result = pm_terminal_read_byte(state, &byte, 40);
            if (result != READ_BYTE || (byte >= 0x40U && byte <= 0x7eU)) {
                break;
            }
        }
        if (key != NULL && result == READ_BYTE) {
            if (byte == 'A') {
                *key = READ_UP;
            } else if (byte == 'B') {
                *key = READ_DOWN;
            }
        }
    }
    pm_crypto_wipe(&byte, sizeof byte);
    if (result == READ_CANCEL || pm_terminal_cancelled()) {
        return PM_INTERRUPTED;
    }
    if (result == READ_ERROR) {
        return PM_ERROR;
    }
    return pm_clock_expired(deadline_ms) ? PM_SESSION_EXPIRED : status;
}
#endif

static bool erase_last(char *buffer, size_t *used, bool echo)
{
    if (*used == 0U) {
        return true;
    }
    size_t start = *used - 1U;
    while (start > 0U && ((unsigned char)buffer[start] & 0xc0U) == 0x80U) {
        --start;
    }
    bool ok = true;
    if (echo) {
        for (size_t i = start; i < *used; ++i) {
            const unsigned char byte = (unsigned char)buffer[i];
            const size_t width = byte == '\\' ? 2U :
                (byte >= 0x20U && byte <= 0x7eU ? 1U : 4U);
            for (size_t column = 0; column < width; ++column) {
                if (fputs("\b \b", stderr) == EOF) {
                    ok = false;
                }
            }
        }
    }
    pm_crypto_wipe(buffer + start, *used - start);
    *used = start;
    return ok;
}

pm_status pm_platform_read_line(const char *prompt, bool hidden,
                                char *buffer, size_t capacity, size_t *length,
                                pm_prompt options)
{
    const uint64_t deadline_ms = options.deadline_ms;
    terminal state = {0};
    pm_status status = PM_ERROR;
    size_t used = 0;
    bool overflow = false;
    bool prompted = false;
    unsigned char byte = 0;
    if (length != NULL) {
        *length = 0;
    }
    if (buffer == NULL || capacity == 0U || length == NULL || prompt == NULL) {
        pm_crypto_wipe(buffer, capacity);
        return PM_ERROR;
    }
    pm_crypto_wipe(buffer, capacity);
    if (pm_clock_expired(deadline_ms)) {
        return PM_SESSION_EXPIRED;
    }
    if (!pm_terminal_begin(&state)) {
        goto cleanup;
    }
    const bool echo = !hidden && pm_terminal_output_is_terminal();
    if (fputs(prompt, stderr) == EOF || fflush(stderr) != 0) {
        goto cleanup;
    }
    prompted = true;
    for (;;) {
        if (pm_clock_expired(deadline_ms)) {
            status = PM_SESSION_EXPIRED;
            break;
        }
        const read_result result = pm_terminal_read_byte(&state, &byte, 100);
        if (result == READ_AGAIN || result == READ_UP || result == READ_DOWN) {
            continue;
        }
        if (result == READ_ERROR || result == READ_CANCEL) {
            status = result == READ_CANCEL ? PM_INTERRUPTED : PM_ERROR;
            break;
        }
        if (options.escape_back && byte == 27U) {
#ifdef _WIN32
            status = PM_BACK;
#else
            status = read_escape(&state, deadline_ms, NULL);
            if (status == PM_OK) {
                continue;
            }
#endif
            break;
        }
        if (byte == 3U || byte == 26U) { /* Ctrl+C / Ctrl+Z: cancel, never suspend. */
            status = PM_INTERRUPTED;
            break;
        }
        if (byte == 4U) { /* Ctrl+D: EOF; partial input is rejected. */
            status = PM_INPUT_ERROR;
            break;
        }
        if (byte == '\n' || byte == '\r') {
            status = overflow ? PM_INPUT_ERROR : PM_OK;
            break;
        }
        if (overflow) {
            pm_crypto_wipe(&byte, sizeof byte);
            continue; /* Drain to Enter, without retaining or echoing excess input. */
        }
        if (byte == 8U || byte == 127U) {
            if (!erase_last(buffer, &used, echo)) {
                break;
            }
        } else if (byte == 21U) { /* Ctrl+U: clear the current line. */
            while (used > 0U) {
                if (!erase_last(buffer, &used, echo)) {
                    goto cleanup;
                }
            }
        } else if (used == capacity - 1U) {
            overflow = true;
            pm_crypto_wipe(buffer, capacity);
        } else {
            buffer[used++] = (char)byte;
            if (echo && !pm_text_write_escaped(stderr, (const char *)&byte, 1)) {
                break;
            }
        }
        pm_crypto_wipe(&byte, sizeof byte);
        if (echo && fflush(stderr) != 0) {
            break;
        }
    }

cleanup:
    pm_crypto_wipe(&byte, sizeof byte);
    if (prompted && (fputc('\n', stderr) == EOF || fflush(stderr) != 0)) {
        status = PM_ERROR;
    }
    if (status == PM_OK && pm_terminal_cancelled()) {
        status = PM_INTERRUPTED;
    }
    if (status == PM_OK && pm_clock_expired(deadline_ms)) {
        status = PM_SESSION_EXPIRED;
    }
    if (status != PM_OK) {
        pm_crypto_wipe(buffer, capacity);
    }
    if (!pm_terminal_end(&state)) {
        status = PM_ERROR;
        pm_crypto_wipe(buffer, capacity);
    }
    if (status == PM_OK) {
        buffer[used] = '\0';
        *length = used;
    }
    return status;
}

pm_status pm_platform_select(size_t count, size_t *cursor, uint64_t deadline_ms,
                             pm_selection_render render, void *context)
{
    terminal state = {0};
    pm_status status = PM_ERROR;
    unsigned char byte = 0;
    if (!pm_clock_expired(deadline_ms) && pm_terminal_begin(&state)) {
        bool redraw = true;
        while (!pm_clock_expired(deadline_ms)) {
            if (redraw && (!render(*cursor, context) || fflush(stdout) == EOF)) {
                break;
            }
            redraw = false;

            read_result key = pm_terminal_read_byte(&state, &byte, 100);
            if (key == READ_CANCEL || (key == READ_BYTE && (byte == 3U || byte == 26U))) {
                status = PM_INTERRUPTED;
                break;
            }
            if (key == READ_ERROR) {
                break;
            }
            if (key == READ_BYTE && (byte == '0' || byte == 4U)) {
                status = PM_BACK;
                break;
            }
            if (key == READ_BYTE && (byte == '\r' || byte == '\n') && count > 0) {
                status = PM_OK;
                break;
            }
            if (key == READ_BYTE && byte == 27U) {
#ifdef _WIN32
                status = PM_BACK;
#else
                key = READ_AGAIN;
                status = read_escape(&state, deadline_ms, &key);
#endif
                if (status != PM_OK) {
                    break;
                }
                status = PM_ERROR;
            }
            pm_crypto_wipe(&byte, sizeof byte);
            if (key == READ_UP && *cursor > 0) {
                --*cursor;
                redraw = true;
            } else if (key == READ_DOWN && count > 0 && *cursor < count - 1U) {
                ++*cursor;
                redraw = true;
            }
        }
    }
    pm_crypto_wipe(&byte, sizeof byte);
    if (pm_clock_expired(deadline_ms)) {
        status = PM_SESSION_EXPIRED;
    }
    return pm_terminal_end(&state) ? status : PM_ERROR;
}
