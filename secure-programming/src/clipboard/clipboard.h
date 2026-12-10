#ifndef PM_CLIPBOARD_H
#define PM_CLIPBOARD_H

#include <stdbool.h>
#include <stddef.h>

/* Copy one validated UTF-8 password to the desktop clipboard. The caller owns
 * the input and may wipe it as soon as the function returns. */
bool pm_clipboard_copy(const char *text, size_t bytes);

#endif
