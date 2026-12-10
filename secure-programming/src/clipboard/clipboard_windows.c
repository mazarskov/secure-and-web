#include "clipboard.h"

#include "crypto/crypto.h"
#include "pm_limits.h"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

static bool publish(HGLOBAL password)
{
    const UINT private_format = RegisterClipboardFormatW(L"ExcludeClipboardContentFromMonitorProcessing");
    if (private_format == 0) {
        return false;
    }
    HGLOBAL marker = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, 1);
    if (marker == NULL) {
        return false;
    }

    HWND owner = CreateWindowExW(0, L"STATIC", L"", 0, 0, 0, 0, 0, HWND_MESSAGE,
                                 NULL, GetModuleHandleW(NULL), NULL);
    bool copied = false;
    if (owner != NULL && OpenClipboard(owner)) {
        if (EmptyClipboard() && SetClipboardData(private_format, marker) != NULL) {
            marker = NULL;
            copied = SetClipboardData(CF_UNICODETEXT, password) != NULL;
            if (!copied) {
                (void)EmptyClipboard();
            }
        }
        CloseClipboard();
    }
    if (owner != NULL) {
        DestroyWindow(owner);
    }
    if (marker != NULL) {
        GlobalFree(marker);
    }
    return copied;
}

bool pm_clipboard_copy(const char *text, size_t bytes)
{
    if (text == NULL || bytes == 0 || bytes > PM_PASSWORD_MAX) {
        return false;
    }
    const int count = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text,
                                          (int)bytes, NULL, 0);
    if (count <= 0) {
        return false;
    }
    const size_t size = ((size_t)count + 1U) * sizeof(wchar_t);
    HGLOBAL password = GlobalAlloc(GMEM_MOVEABLE, size);
    if (password == NULL) {
        return false;
    }
    wchar_t *buffer = GlobalLock(password);
    if (buffer == NULL) {
        GlobalFree(password);
        return false;
    }

    const bool converted = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text,
                                                (int)bytes, buffer, count) == count;
    buffer[count] = L'\0';
    GlobalUnlock(password);
    if (converted && publish(password)) {
        return true; /* Windows owns the buffer after SetClipboardData succeeds. */
    }

    buffer = GlobalLock(password);
    pm_crypto_wipe(buffer, size);
    if (buffer != NULL) {
        GlobalUnlock(password);
    }
    GlobalFree(password);
    return false;
}
