#include "payload.h"

#include "crypto/crypto.h"
#include "format.h"
#include "pm_limits.h"
#include "text/text.h"

#include <stdlib.h>
#include <string.h>

enum {
    PAYLOAD_VERSION = 1,
    FIELD_LENGTH_BYTES = 4,
    MIN_RECORD_BYTES = FIELD_LENGTH_BYTES * PM_FIELD_COUNT + 2
};

static const struct {
    size_t max_bytes;
    bool required;
} field_rules[PM_FIELD_COUNT] = {
    [PM_FIELD_LABEL] = {PM_LABEL_MAX, true},
    [PM_FIELD_USERNAME] = {PM_USERNAME_MAX, false},
    [PM_FIELD_PASSWORD] = {PM_PASSWORD_MAX, true},
    [PM_FIELD_URL] = {PM_URL_MAX, false},
    [PM_FIELD_NOTES] = {PM_NOTES_MAX, false}
};

_Static_assert(PM_VAULT_MIN_PAYLOAD_BYTES == 1 + FIELD_LENGTH_BYTES,
               "Unexpected empty vault payload size");

static void write_u32le(unsigned char *bytes, uint32_t value)
{
    for (unsigned int i = 0; i < FIELD_LENGTH_BYTES; ++i) {
        bytes[i] = (unsigned char)(value >> (i * 8U));
    }
}

static uint32_t read_u32le(const unsigned char *bytes)
{
    uint32_t value = 0;
    for (unsigned int i = 0; i < FIELD_LENGTH_BYTES; ++i) {
        value |= (uint32_t)bytes[i] << (i * 8U);
    }
    return value;
}

static bool valid_field(size_t field, pm_record_field value)
{
    if (value.bytes == 0) {
        return !field_rules[field].required;
    }
    return value.bytes <= field_rules[field].max_bytes &&
           pm_text_validate(value.text, value.bytes, NULL);
}

const pm_record *pm_record_find(const pm_record *records, size_t count, pm_record_field label)
{
    if (records == NULL || label.text == NULL || label.bytes == 0) {
        return NULL;
    }
    for (size_t i = 0; i < count; ++i) {
        const pm_record_field prior = records[i].fields[PM_FIELD_LABEL];
        if (prior.bytes == label.bytes && memcmp(prior.text, label.text, label.bytes) == 0) {
            return &records[i];
        }
    }
    return NULL;
}

static pm_status payload_size(const pm_record *records, size_t count, size_t *payload_bytes)
{
    if (count > PM_VAULT_MAX_RECORDS || (records == NULL && count != 0)) {
        return PM_INPUT_ERROR;
    }
    size_t bytes = PM_VAULT_MIN_PAYLOAD_BYTES;
    for (size_t i = 0; i < count; ++i) {
        for (size_t field = 0; field < PM_FIELD_COUNT; ++field) {
            const pm_record_field value = records[i].fields[field];
            if (!valid_field(field, value) ||
                FIELD_LENGTH_BYTES + value.bytes > PM_VAULT_MAX_PAYLOAD_BYTES - bytes) {
                return PM_INPUT_ERROR;
            }
            bytes += FIELD_LENGTH_BYTES + value.bytes;
        }
        if (pm_record_find(records, i, records[i].fields[PM_FIELD_LABEL]) != NULL) {
            return PM_ENTRY_ERROR;
        }
    }
    *payload_bytes = bytes;
    return PM_OK;
}

pm_status pm_payload_encode(const pm_record *records, size_t count,
                            unsigned char **payload, size_t *payload_bytes)
{
    if (payload == NULL || payload_bytes == NULL) {
        return PM_ERROR;
    }

    size_t bytes;
    const pm_status status = payload_size(records, count, &bytes);
    if (status != PM_OK) {
        return status;
    }
    unsigned char *buffer = pm_crypto_alloc(bytes);
    if (buffer == NULL) {
        return PM_ERROR;
    }
    buffer[0] = PAYLOAD_VERSION;
    write_u32le(buffer + 1U, (uint32_t)count);
    unsigned char *next = buffer + PM_VAULT_MIN_PAYLOAD_BYTES;
    for (size_t i = 0; i < count; ++i) {
        for (size_t field = 0; field < PM_FIELD_COUNT; ++field) {
            const pm_record_field value = records[i].fields[field];
            write_u32le(next, (uint32_t)value.bytes);
            next += FIELD_LENGTH_BYTES;
            if (value.bytes != 0) {
                memcpy(next, value.text, value.bytes);
                next += value.bytes;
            }
        }
    }
    *payload = buffer;
    *payload_bytes = bytes;
    return PM_OK;
}

static bool decode_record(pm_record *record, const unsigned char **next, size_t *remaining)
{
    for (size_t field = 0; field < PM_FIELD_COUNT; ++field) {
        if (*remaining < FIELD_LENGTH_BYTES) {
            return false;
        }
        const uint32_t bytes = read_u32le(*next);
        *next += FIELD_LENGTH_BYTES;
        *remaining -= FIELD_LENGTH_BYTES;
        if (bytes > *remaining) {
            return false;
        }
        const pm_record_field value = {(const char *)*next, (size_t)bytes};
        if (!valid_field(field, value)) {
            return false;
        }
        record->fields[field] = value;
        *next += bytes;
        *remaining -= bytes;
    }
    return true;
}

pm_status pm_payload_decode(unsigned char *payload, size_t payload_bytes,
                            pm_vault_records *records)
{
    if (records == NULL) {
        return PM_ERROR;
    }
    if (payload == NULL || payload_bytes < PM_VAULT_MIN_PAYLOAD_BYTES ||
        payload_bytes > PM_VAULT_MAX_PAYLOAD_BYTES || payload[0] != PAYLOAD_VERSION) {
        return PM_VAULT_ERROR;
    }
    const unsigned char *next = payload + PM_VAULT_MIN_PAYLOAD_BYTES;
    size_t remaining = payload_bytes - PM_VAULT_MIN_PAYLOAD_BYTES;
    const uint32_t count = read_u32le(payload + 1U);
    if (count > PM_VAULT_MAX_RECORDS || count > remaining / MIN_RECORD_BYTES) {
        return PM_VAULT_ERROR;
    }

    pm_record *items = NULL;
    if (count != 0) {
        items = calloc((size_t)count, sizeof *items);
        if (items == NULL) {
            return PM_ERROR;
        }
    }
    for (size_t i = 0; i < count; ++i) {
        if (!decode_record(&items[i], &next, &remaining) ||
            pm_record_find(items, i, items[i].fields[PM_FIELD_LABEL]) != NULL) {
            free(items);
            return PM_VAULT_ERROR;
        }
    }
    if (remaining != 0) {
        free(items);
        return PM_VAULT_ERROR;
    }
    *records = (pm_vault_records){.items = items, .count = count, .payload = payload};
    return PM_OK;
}

void pm_vault_records_free(pm_vault_records *records)
{
    if (records != NULL) {
        free(records->items);
        pm_crypto_free(records->payload);
        *records = (pm_vault_records){0};
    }
}
