#include "encryption.h"
#include "payload.h"

#include "crypto/crypto.h"
#include "pm_limits.h"
#include "text/text.h"

#include <sodium.h>
#include <stdlib.h>
#include <string.h>

#define PM_VAULT_KEY_BYTES 32U
#define DEFAULT_OPSLIMIT UINT64_C(3)
#define DEFAULT_MEMLIMIT UINT64_C(67108864)

_Static_assert(PM_VAULT_KEY_BYTES == crypto_aead_xchacha20poly1305_ietf_KEYBYTES,
               "Unexpected XChaCha20-Poly1305 key size");
_Static_assert(PM_VAULT_NONCE_BYTES == crypto_aead_xchacha20poly1305_ietf_NPUBBYTES,
               "Unexpected XChaCha20-Poly1305 nonce size");
_Static_assert(PM_VAULT_TAG_BYTES == crypto_aead_xchacha20poly1305_ietf_ABYTES,
               "Unexpected XChaCha20-Poly1305 tag size");
_Static_assert(PM_VAULT_SALT_BYTES == crypto_pwhash_SALTBYTES,
               "Unexpected Argon2id salt size");

struct pm_vault_key {
    uint64_t opslimit;
    uint64_t memlimit;
    unsigned char salt[PM_VAULT_SALT_BYTES];
    unsigned char bytes[PM_VAULT_KEY_BYTES];
};

static pm_status derive_key(const pm_vault_header *params, const char *password,
                            size_t password_bytes, bool creating, pm_vault_key **key)
{
    if (key == NULL) {
        return PM_ERROR;
    }

    size_t characters;
    if (password_bytes == 0 || password_bytes > PM_MASTER_MAX ||
        !pm_text_validate(password, password_bytes, &characters) ||
        (creating && characters < PM_MASTER_MIN_CHARS)) {
        return PM_INPUT_ERROR;
    }
    if (params->opslimit < crypto_pwhash_OPSLIMIT_MIN ||
        params->opslimit > crypto_pwhash_OPSLIMIT_MAX ||
        params->memlimit < crypto_pwhash_MEMLIMIT_MIN ||
        params->memlimit > crypto_pwhash_MEMLIMIT_MAX ||
        params->memlimit > SIZE_MAX) {
        return PM_VAULT_ERROR;
    }

    pm_vault_key *derived = pm_crypto_alloc(sizeof *derived);
    if (derived == NULL) {
        return PM_ERROR;
    }
    if (crypto_pwhash(derived->bytes, sizeof derived->bytes, password, password_bytes,
                      params->salt, params->opslimit, (size_t)params->memlimit,
                      crypto_pwhash_ALG_ARGON2ID13) != 0) {
        pm_vault_key_free(derived);
        return PM_ERROR;
    }
    derived->opslimit = params->opslimit;
    derived->memlimit = params->memlimit;
    memcpy(derived->salt, params->salt, sizeof derived->salt);
    *key = derived;
    return PM_OK;
}

pm_status pm_vault_key_create(const char *password, size_t password_bytes,
                             pm_vault_key **key)
{
    pm_vault_header params = {.opslimit = DEFAULT_OPSLIMIT, .memlimit = DEFAULT_MEMLIMIT};
    randombytes_buf(params.salt, sizeof params.salt);
    return derive_key(&params, password, password_bytes, true, key);
}

pm_status pm_vault_key_from_header(const unsigned char header[PM_VAULT_HEADER_BYTES],
                                  const char *password, size_t password_bytes,
                                  pm_vault_key **key)
{
    pm_vault_header params;
    if (!pm_vault_header_decode(header, &params)) {
        return PM_VAULT_ERROR;
    }
    return derive_key(&params, password, password_bytes, false, key);
}

void pm_vault_key_free(pm_vault_key *key)
{
    pm_crypto_free(key);
}

static pm_status encrypt_payload(const pm_vault_key *key, const unsigned char *payload,
                                 size_t payload_bytes, pm_storage_blob *blob)
{
    pm_vault_header params = {
        .opslimit = key->opslimit,
        .memlimit = key->memlimit,
        .ciphertext_bytes = payload_bytes + PM_VAULT_TAG_BYTES
    };
    memcpy(params.salt, key->salt, sizeof params.salt);
    randombytes_buf(params.nonce, sizeof params.nonce);

    pm_storage_blob sealed = {.ciphertext_bytes = (size_t)params.ciphertext_bytes};
    if (!pm_vault_header_encode(&params, sealed.header)) {
        return PM_ERROR;
    }
    sealed.ciphertext = malloc(sealed.ciphertext_bytes);
    if (sealed.ciphertext == NULL) {
        return PM_ERROR;
    }
    unsigned long long written;
    if (crypto_aead_xchacha20poly1305_ietf_encrypt(
            sealed.ciphertext, &written, payload, payload_bytes,
            sealed.header, sizeof sealed.header, NULL, params.nonce, key->bytes) != 0 ||
        written != sealed.ciphertext_bytes) {
        pm_storage_blob_free(&sealed);
        return PM_ERROR;
    }
    *blob = sealed;
    return PM_OK;
}

pm_status pm_vault_encrypt(const pm_vault_key *key, const pm_record *records,
                           size_t count, pm_storage_blob *blob)
{
    if (key == NULL || blob == NULL) {
        return PM_ERROR;
    }

    unsigned char *payload;
    size_t payload_bytes;
    pm_status status = pm_payload_encode(records, count, &payload, &payload_bytes);
    if (status != PM_OK) {
        return status;
    }
    status = encrypt_payload(key, payload, payload_bytes, blob);
    pm_crypto_free(payload);
    return status;
}

pm_status pm_vault_decrypt(const pm_vault_key *key, const pm_storage_blob *blob,
                           pm_vault_records *records)
{
    if (key == NULL || blob == NULL || records == NULL) {
        return PM_ERROR;
    }
    pm_vault_header params;
    if (blob->ciphertext == NULL || !pm_vault_header_decode(blob->header, &params) ||
        params.ciphertext_bytes != blob->ciphertext_bytes) {
        return PM_VAULT_ERROR;
    }

    const size_t bytes = blob->ciphertext_bytes - PM_VAULT_TAG_BYTES;
    unsigned char *payload = pm_crypto_alloc(bytes);
    if (payload == NULL) {
        return PM_ERROR;
    }
    pm_status status = PM_VAULT_ERROR;
    unsigned long long written;
    if (crypto_aead_xchacha20poly1305_ietf_decrypt(
            payload, &written, NULL, blob->ciphertext, blob->ciphertext_bytes,
            blob->header, sizeof blob->header, params.nonce, key->bytes) == 0 &&
        written == bytes) {
        status = pm_payload_decode(payload, bytes, records);
    }
    if (status != PM_OK) {
        pm_crypto_free(payload);
    }
    return status;
}
