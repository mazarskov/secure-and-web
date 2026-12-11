#include "terminal_backend.h"

#include "crypto/crypto.h"

static volatile LONG interrupted = 0;

static BOOL WINAPI console_interrupt(DWORD event)
{
    if (event == CTRL_C_EVENT || event == CTRL_BREAK_EVENT) {
        InterlockedExchange(&interrupted, 1);
        return TRUE;
    }
    return FALSE;
}

bool pm_terminal_begin(terminal *state)
{
    state->input = GetStdHandle(STD_INPUT_HANDLE);
    if (state->input == INVALID_HANDLE_VALUE ||
        !GetConsoleMode(state->input, &state->original_mode)) {
        return false;
    }
    InterlockedExchange(&interrupted, 0);
    if (!SetConsoleCtrlHandler(console_interrupt, TRUE)) {
        return false;
    }
    state->handler_installed = true;
    const DWORD mode = (state->original_mode | ENABLE_EXTENDED_FLAGS) &
        ~(DWORD)(ENABLE_ECHO_INPUT | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT |
                 ENABLE_QUICK_EDIT_MODE | ENABLE_VIRTUAL_TERMINAL_INPUT);
    if (!SetConsoleMode(state->input, mode)) {
        return false;
    }
    state->mode_changed = true;
    DWORD effective_mode;
    if (!GetConsoleMode(state->input, &effective_mode) ||
        (effective_mode & (ENABLE_ECHO_INPUT | ENABLE_LINE_INPUT |
                           ENABLE_PROCESSED_INPUT)) != 0) {
        return false;
    }
    return FlushConsoleInputBuffer(state->input) != 0;
}

bool pm_terminal_cancelled(void)
{
    return InterlockedCompareExchange(&interrupted, 0, 0) != 0;
}

bool pm_terminal_end(terminal *state)
{
    bool ok = true;
    if (state->mode_changed) {
        if (!FlushConsoleInputBuffer(state->input)) {
            ok = false;
        }
        if (!SetConsoleMode(state->input, state->original_mode)) {
            ok = false;
        }
    }
    if (state->handler_installed && !SetConsoleCtrlHandler(console_interrupt, FALSE)) {
        ok = false;
    }
    pm_crypto_wipe(state, sizeof *state);
    return ok;
}

bool pm_terminal_output_is_terminal(void)
{
    DWORD mode;
    return GetConsoleMode(GetStdHandle(STD_ERROR_HANDLE), &mode) != 0;
}

bool pm_terminal_screen_enable(uint32_t *previous_mode)
{
    const HANDLE output = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD mode;
    if (!GetConsoleMode(output, &mode) ||
        !SetConsoleMode(output, mode | ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING)) {
        return false;
    }
    *previous_mode = (uint32_t)mode;
    return true;
}

void pm_terminal_screen_disable(uint32_t previous_mode)
{
    (void)SetConsoleMode(GetStdHandle(STD_OUTPUT_HANDLE), (DWORD)previous_mode);
}

read_result pm_terminal_read_byte(terminal *state, unsigned char *byte, int wait_ms)
{
    if (pm_terminal_cancelled()) {
        return READ_CANCEL;
    }
    if (state->pending_offset < state->pending_length) {
        *byte = state->pending[state->pending_offset];
        state->pending[state->pending_offset++] = 0;
        return READ_BYTE;
    }
    WCHAR character;
    if (state->repeats > 0) {
        character = state->repeated_character;
        if (--state->repeats == 0) {
            pm_crypto_wipe(&state->repeated_character, sizeof state->repeated_character);
        }
    } else {
        const DWORD wait = WaitForSingleObject(state->input, (DWORD)wait_ms);
        if (wait == WAIT_TIMEOUT) {
            return READ_AGAIN;
        }
        if (wait != WAIT_OBJECT_0) {
            return READ_ERROR;
        }
        INPUT_RECORD record;
        DWORD count;
        if (!ReadConsoleInputW(state->input, &record, 1, &count)) {
            pm_crypto_wipe(&record, sizeof record);
            return READ_ERROR;
        }
        if (count == 0 || record.EventType != KEY_EVENT ||
            !record.Event.KeyEvent.bKeyDown) {
            pm_crypto_wipe(&record, sizeof record);
            return READ_AGAIN;
        }
        const WORD key = record.Event.KeyEvent.wVirtualKeyCode;
        if (key == VK_UP || key == VK_DOWN) {
            pm_crypto_wipe(&record, sizeof record);
            return key == VK_UP ? READ_UP : READ_DOWN;
        }
        character = record.Event.KeyEvent.uChar.UnicodeChar;
        if (character == 0) {
            pm_crypto_wipe(&record, sizeof record);
            return READ_AGAIN;
        }
        state->repeats = record.Event.KeyEvent.wRepeatCount > 0 ?
            (WORD)(record.Event.KeyEvent.wRepeatCount - 1) : 0;
        if (state->repeats > 0) {
            state->repeated_character = character;
        }
        pm_crypto_wipe(&record, sizeof record);
    }
    if (character >= 0xd800 && character <= 0xdbff) {
        const bool duplicate = state->high_surrogate != 0;
        if (!duplicate) {
            state->high_surrogate = character;
        }
        pm_crypto_wipe(&character, sizeof character);
        return duplicate ? READ_ERROR : READ_AGAIN;
    }
    WCHAR units[2] = {character, 0};
    int unit_count = 1;
    if (state->high_surrogate != 0) {
        units[0] = state->high_surrogate;
        units[1] = character;
        pm_crypto_wipe(&state->high_surrogate, sizeof state->high_surrogate);
        unit_count = 2;
    }
    const int converted = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS,
        units, unit_count, (char *)state->pending, (int)sizeof state->pending,
        NULL, NULL);
    pm_crypto_wipe(units, sizeof units);
    pm_crypto_wipe(&character, sizeof character);
    if (converted <= 0) {
        return READ_ERROR;
    }
    state->pending_length = (size_t)converted;
    state->pending_offset = 1;
    *byte = state->pending[0];
    state->pending[0] = 0;
    return READ_BYTE;
}
