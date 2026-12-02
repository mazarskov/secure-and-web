#include "text.h"

#include <stdint.h>

bool pm_text_validate(const char *text, size_t length, size_t *characters)
{
    size_t offset = 0;
    size_t count = 0;
    if (characters != NULL) {
        *characters = 0;
    }
    if (text == NULL) {
        return false;
    }
    while (offset < length) {
        const unsigned char first = (unsigned char)text[offset++];
        uint32_t scalar;
        uint32_t minimum;
        size_t remaining;
        if (first < 0x80U) {
            if (first == 0U || first == '\r' || first == '\n') {
                return false;
            }
            ++count;
            continue;
        }
        if (first >= 0xc2U && first <= 0xdfU) {
            scalar = first & 0x1fU;
            minimum = 0x80U;
            remaining = 1;
        } else if (first >= 0xe0U && first <= 0xefU) {
            scalar = first & 0x0fU;
            minimum = 0x800U;
            remaining = 2;
        } else if (first >= 0xf0U && first <= 0xf4U) {
            scalar = first & 0x07U;
            minimum = 0x10000U;
            remaining = 3;
        } else {
            return false;
        }
        if (remaining > length - offset) {
            return false;
        }
        while (remaining-- > 0U) {
            const unsigned char next = (unsigned char)text[offset++];
            if ((next & 0xc0U) != 0x80U) {
                return false;
            }
            scalar = (scalar << 6U) | (next & 0x3fU);
        }
        if (scalar < minimum || scalar > 0x10ffffU ||
            (scalar >= 0xd800U && scalar <= 0xdfffU)) {
            return false;
        }
        ++count;
    }
    if (characters != NULL) {
        *characters = count;
    }
    return true;
}

bool pm_text_write_escaped(FILE *output, const char *text, size_t length)
{
    if (output == NULL || text == NULL) {
        return false;
    }
    for (size_t i = 0; i < length; ++i) {
        const unsigned char byte = (unsigned char)text[i];
        if (byte == '\\') {
            if (fputs("\\\\", output) == EOF) {
                return false;
            }
        } else if (byte >= 0x20U && byte <= 0x7eU) {
            if (fputc(byte, output) == EOF) {
                return false;
            }
        } else if (fprintf(output, "\\x%02X", (unsigned int)byte) < 0) {
            return false;
        }
    }
    return !ferror(output);
}
