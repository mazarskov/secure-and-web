#include "storage_backend.h"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>

#include <fcntl.h>
#include <io.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

struct pm_storage_lock {
    HANDLE handle;
    TOKEN_USER *user;
    wchar_t path[MAX_PATH];
    size_t directory_length;
};

static bool resolve_path(const char *path, wchar_t resolved[MAX_PATH])
{
    wchar_t input[MAX_PATH];
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1,
                            input, MAX_PATH) == 0 ||
        wcsncmp(input, L"\\\\.\\", 4) == 0 ||
        wcsncmp(input, L"\\\\?\\", 4) == 0) {
        return false;
    }

    wchar_t *filename;
    const DWORD length = GetFullPathNameW(input, MAX_PATH, resolved, &filename);
    if (length < 3 || length >= MAX_PATH || filename == NULL ||
        resolved[length - 1U] == L'.' || resolved[length - 1U] == L' ' ||
        wcschr(resolved + 2, L':') != NULL || wcspbrk(resolved, L"*?") != NULL) {
        return false;
    }

    /* Existing short 8.3 names and long names must use the same sidecar. */
    wchar_t expanded[MAX_PATH];
    const DWORD expanded_length = GetLongPathNameW(resolved, expanded, MAX_PATH);
    if (expanded_length > 0) {
        if (expanded_length >= MAX_PATH) {
            return false;
        }
        wmemcpy(resolved, expanded, (size_t)expanded_length + 1U);
    }
    return true;
}

static bool regular_attributes(DWORD attributes)
{
    return attributes != INVALID_FILE_ATTRIBUTES &&
           (attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) == 0;
}

static bool regular_handle(HANDLE handle, BY_HANDLE_FILE_INFORMATION *info)
{
    return GetFileType(handle) == FILE_TYPE_DISK &&
           GetFileInformationByHandle(handle, info) &&
           regular_attributes(info->dwFileAttributes);
}

static TOKEN_USER *current_user(void)
{
    HANDLE token;
    if (!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token) &&
        (GetLastError() != ERROR_NO_TOKEN ||
         !OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))) {
        return NULL;
    }

    DWORD bytes = 0;
    (void)GetTokenInformation(token, TokenUser, NULL, 0, &bytes);
    TOKEN_USER *user = bytes >= sizeof *user ? malloc(bytes) : NULL;
    if (user != NULL && !GetTokenInformation(token, TokenUser, user, bytes, &bytes)) {
        free(user);
        user = NULL;
    }
    CloseHandle(token);
    return user;
}

static bool owned_by_user(HANDLE handle, const TOKEN_USER *user)
{
    PSID owner = NULL;
    PSECURITY_DESCRIPTOR descriptor = NULL;
    const DWORD status = GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION,
                                        &owner, NULL, NULL, NULL, &descriptor);
    const bool owned = status == ERROR_SUCCESS && owner != NULL && EqualSid(owner, user->User.Sid);
    LocalFree(descriptor);
    return owned;
}

static bool permitted_target(const pm_storage_lock *lock, bool allow_missing)
{
    HANDLE handle = CreateFileW(lock->path, READ_CONTROL,
                                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (handle == INVALID_HANDLE_VALUE) {
        return allow_missing && GetLastError() == ERROR_FILE_NOT_FOUND;
    }
    BY_HANDLE_FILE_INFORMATION info;
    const bool allowed = regular_handle(handle, &info) && owned_by_user(handle, lock->user);
    CloseHandle(handle);
    return allowed;
}

pm_status pm_storage_open_read(const char *path, const pm_storage_lock *lock,
                                FILE **stream, uint64_t *size)
{
    wchar_t resolved[MAX_PATH];
    if (lock == NULL && !resolve_path(path, resolved)) {
        return PM_ERROR;
    }

    const wchar_t *target = lock == NULL ? resolved : lock->path;
    HANDLE handle = CreateFileW(target, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE,
                                NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (handle == INVALID_HANDLE_VALUE) {
        return PM_ERROR;
    }
    TOKEN_USER *unlocked_user = lock == NULL ? current_user() : NULL;
    const TOKEN_USER *user = lock == NULL ? unlocked_user : lock->user;
    BY_HANDLE_FILE_INFORMATION info = {0};
    const bool allowed = user != NULL && regular_handle(handle, &info) &&
                         owned_by_user(handle, user);
    free(unlocked_user);
    if (!allowed) {
        CloseHandle(handle);
        return PM_ERROR;
    }

    const int fd = _open_osfhandle((intptr_t)handle, _O_RDONLY | _O_BINARY);
    if (fd < 0) {
        CloseHandle(handle);
        return PM_ERROR;
    }
    FILE *opened = _fdopen(fd, "rb");
    if (opened == NULL) {
        _close(fd);
        return PM_ERROR;
    }
    *stream = opened;
    *size = (uint64_t)info.nFileSizeHigh << 32U | info.nFileSizeLow;
    return PM_OK;
}

static bool sibling_path(const pm_storage_lock *lock, const wchar_t *prefix,
                         const wchar_t *stem, const wchar_t *suffix, wchar_t path[MAX_PATH])
{
    const size_t remaining = MAX_PATH - lock->directory_length;
    wmemcpy(path, lock->path, lock->directory_length);
    const int written = swprintf(path + lock->directory_length, remaining,
                                  L"%ls%ls%ls", prefix, stem, suffix);
    return written >= 0 && (size_t)written < remaining;
}

static HANDLE open_private_file(const wchar_t *path, const TOKEN_USER *user,
                                DWORD access, DWORD sharing, DWORD disposition)
{
    /* Assign the user SID explicitly, even when the token defaults to a group owner. */
    LPWSTR owner;
    if (!ConvertSidToStringSidW(user->User.Sid, &owner)) {
        return INVALID_HANDLE_VALUE;
    }
    wchar_t sddl[256];
    const size_t capacity = sizeof sddl / sizeof *sddl;
    const int written = swprintf(sddl, capacity, L"O:%lsD:P(A;;GA;;;OW)(A;;GA;;;SY)", owner);
    LocalFree(owner);
    if (written < 0 || (size_t)written >= capacity) {
        return INVALID_HANDLE_VALUE;
    }
    PSECURITY_DESCRIPTOR descriptor;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl, SDDL_REVISION_1, &descriptor, NULL)) {
        return INVALID_HANDLE_VALUE;
    }
    SECURITY_ATTRIBUTES security = {
        .nLength = sizeof security,
        .lpSecurityDescriptor = descriptor
    };
    HANDLE handle = CreateFileW(path, access, sharing, &security, disposition,
                                FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    LocalFree(descriptor);
    return handle;
}

void pm_storage_lock_release(pm_storage_lock *lock)
{
    if (lock != NULL) {
        if (lock->handle != INVALID_HANDLE_VALUE) {
            CloseHandle(lock->handle);
        }
        free(lock->user);
        free(lock);
    }
}

static pm_storage_lock *open_target(const char *path, bool allow_missing)
{
    if (path == NULL || *path == '\0') {
        return NULL;
    }

    pm_storage_lock *lock = malloc(sizeof *lock);
    if (lock == NULL) {
        return NULL;
    }
    lock->handle = INVALID_HANDLE_VALUE;
    lock->user = current_user();
    if (lock->user == NULL || !resolve_path(path, lock->path) ||
        !permitted_target(lock, allow_missing)) {
        pm_storage_lock_release(lock);
        return NULL;
    }

    const wchar_t *slash = wcsrchr(lock->path, L'\\');
    if (slash == NULL || slash[1] == L'\0') {
        pm_storage_lock_release(lock);
        return NULL;
    }
    const wchar_t *filename = slash + 1;
    lock->directory_length = (size_t)(filename - lock->path);
    return lock;
}

pm_status pm_storage_lock_acquire(const char *path, pm_storage_lock **result)
{
    if (result == NULL) {
        return PM_ERROR;
    }

    pm_storage_lock *lock = open_target(path, true);
    if (lock == NULL) {
        return PM_ERROR;
    }
    wchar_t sidecar[MAX_PATH];
    if (!sibling_path(lock, L".pm-", lock->path + lock->directory_length, L".lock", sidecar)) {
        pm_storage_lock_release(lock);
        return PM_ERROR;
    }
    lock->handle = open_private_file(sidecar, lock->user, GENERIC_READ | GENERIC_WRITE,
                                      0, OPEN_ALWAYS);
    BY_HANDLE_FILE_INFORMATION info;
    if (lock->handle == INVALID_HANDLE_VALUE || !regular_handle(lock->handle, &info) ||
        !owned_by_user(lock->handle, lock->user)) {
        pm_storage_lock_release(lock);
        return PM_ERROR;
    }

    *result = lock;
    return PM_OK;
}

static HANDLE open_audit(const pm_storage_lock *target, bool append)
{
    wchar_t path[MAX_PATH];
    if (!sibling_path(target, L".pm-", target->path + target->directory_length,
                      L".audit.jsonl", path)) {
        return INVALID_HANDLE_VALUE;
    }
    HANDLE handle = open_private_file(path, target->user, GENERIC_READ | (append ? FILE_APPEND_DATA : 0),
                                      FILE_SHARE_READ | FILE_SHARE_WRITE,
                                      append ? OPEN_ALWAYS : OPEN_EXISTING);
    if (handle == INVALID_HANDLE_VALUE) {
        return INVALID_HANDLE_VALUE;
    }

    BY_HANDLE_FILE_INFORMATION info;
    char prefix[sizeof PM_STORAGE_AUDIT_PREFIX - 1U];
    DWORD read_bytes;
    if (regular_handle(handle, &info) && owned_by_user(handle, target->user) &&
        info.nNumberOfLinks == 1 &&
        ((info.nFileSizeHigh == 0 && info.nFileSizeLow == 0) ||
         (ReadFile(handle, prefix, sizeof prefix, &read_bytes, NULL) &&
          read_bytes == sizeof prefix && memcmp(prefix, PM_STORAGE_AUDIT_PREFIX, sizeof prefix) == 0)) &&
        (append || SetFilePointer(handle, 0, NULL, FILE_BEGIN) == 0)) {
        return handle;
    }
    CloseHandle(handle);
    return INVALID_HANDLE_VALUE;
}

void pm_storage_append_audit(const char *vault_path, const char *line, size_t bytes,
                             bool allow_missing_vault)
{
    if (line == NULL || bytes == 0 || bytes > PM_STORAGE_AUDIT_MAX_BYTES) {
        return;
    }
    pm_storage_lock *target = open_target(vault_path, allow_missing_vault);
    if (target == NULL) {
        return;
    }
    HANDLE handle = open_audit(target, true);
    if (handle != INVALID_HANDLE_VALUE) {
        DWORD written;
        (void)WriteFile(handle, line, (DWORD)bytes, &written, NULL);
        CloseHandle(handle);
    }
    pm_storage_lock_release(target);
}

FILE *pm_storage_open_audit(const char *vault_path)
{
    pm_storage_lock *target = open_target(vault_path, false);
    if (target == NULL) {
        return NULL;
    }
    HANDLE handle = open_audit(target, false);
    pm_storage_lock_release(target);
    if (handle == INVALID_HANDLE_VALUE) {
        return NULL;
    }
    const int fd = _open_osfhandle((intptr_t)handle, _O_RDONLY | _O_BINARY);
    if (fd < 0) {
        CloseHandle(handle);
        return NULL;
    }
    FILE *stream = _fdopen(fd, "rb");
    if (stream == NULL) {
        _close(fd);
    }
    return stream;
}

static bool write_all(HANDLE handle, const unsigned char *data, size_t bytes)
{
    while (bytes > 0) {
        DWORD written;
        /* Storage has already bounded each write to less than 16 MiB. */
        if (!WriteFile(handle, data, (DWORD)bytes, &written, NULL) || written == 0) {
            return false;
        }
        data += written;
        bytes -= written;
    }
    return true;
}

pm_status pm_storage_publish(pm_storage_lock *lock, pm_storage_write_mode mode,
                             const unsigned char header[PM_VAULT_HEADER_BYTES],
                             const unsigned char *ciphertext, size_t ciphertext_bytes)
{
    char name[PM_STORAGE_TEMP_NAME_CAPACITY];
    wchar_t wide_name[PM_STORAGE_TEMP_NAME_CAPACITY];
    pm_storage_temp_name(name);
    for (size_t i = 0; i < sizeof name; ++i) {
        wide_name[i] = (wchar_t)name[i];
    }
    wchar_t temp[MAX_PATH];
    if (!sibling_path(lock, L"", wide_name, L"", temp)) {
        return PM_ERROR;
    }
    HANDLE handle = open_private_file(temp, lock->user, GENERIC_READ | GENERIC_WRITE,
                                      0, CREATE_NEW);
    if (handle == INVALID_HANDLE_VALUE) {
        return PM_ERROR;
    }
    const bool ready = owned_by_user(handle, lock->user) &&
                       write_all(handle, header, PM_VAULT_HEADER_BYTES) &&
                       write_all(handle, ciphertext, ciphertext_bytes) && FlushFileBuffers(handle);
    const bool closed = CloseHandle(handle) != 0;
    DWORD flags = MOVEFILE_WRITE_THROUGH;
    if (mode == PM_STORAGE_REPLACE) {
        flags |= MOVEFILE_REPLACE_EXISTING;
    }
    if (!ready || !closed || (mode == PM_STORAGE_REPLACE && !permitted_target(lock, false)) ||
        !MoveFileExW(temp, lock->path, flags)) {
        (void)DeleteFileW(temp);
        return PM_ERROR;
    }
    return PM_OK;
}
