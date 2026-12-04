#ifndef PM_VAULT_RECORD_H
#define PM_VAULT_RECORD_H

#include <stddef.h>

/* The order of these fields is part of the version 1 payload format. */
typedef enum {
    PM_FIELD_LABEL,
    PM_FIELD_USERNAME,
    PM_FIELD_PASSWORD,
    PM_FIELD_URL,
    PM_FIELD_NOTES,
    PM_FIELD_COUNT
} pm_field;

typedef struct {
    const char *text;
    size_t bytes;
} pm_record_field;

typedef struct {
    pm_record_field fields[PM_FIELD_COUNT];
} pm_record;

typedef struct {
    pm_record *items;
    size_t count;
    /* Owns the backing bytes for all field views, which have no NUL terminator. */
    unsigned char *payload;
} pm_vault_records;

const pm_record *pm_record_find(const pm_record *records, size_t count, pm_record_field label);
void pm_vault_records_free(pm_vault_records *records);

#endif
