#ifndef PM_TEXT_H
#define PM_TEXT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>

/* Validate single-line UTF-8 (no NUL/CR/LF), optionally count scalar values. */
bool pm_text_validate(const char *text, size_t length, size_t *characters);

/* ASCII rendering: escape backslashes and every non-printable/non-ASCII byte.
 * This also neutralizes invalid UTF-8 and Unicode formatting controls. */
bool pm_text_write_escaped(FILE *output, const char *text, size_t length);

#endif
