#include "storage_backend.h"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <sddl.h>

#include <fcntl.h>
#include <io.h>
#include <stdlib.h>
#include <wchar.h>

struct pm_storage_lock {
    HANDLE handle;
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
    BY_HANDLE_FILE_INFORMATION info;
    if (!regular_handle(handle, &info)) {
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

static HANDLE open_private_file(const wchar_t *path, DWORD disposition)
{
    /* Protect new vault and lock files from inherited ACLs in shared folders. */
    PSECURITY_DESCRIPTOR descriptor;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P(A;;GA;;;OW)(A;;GA;;;SY)", SDDL_REVISION_1, &descriptor, NULL)) {
        return INVALID_HANDLE_VALUE;
    }
    SECURITY_ATTRIBUTES security = {
        .nLength = sizeof security,
        .lpSecurityDescriptor = descriptor
    };
    HANDLE handle = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0,
                                &security, disposition, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    LocalFree(descriptor);
    return handle;
}

void pm_storage_lock_release(pm_storage_lock *lock)
{
    if (lock != NULL) {
        if (lock->handle != INVALID_HANDLE_VALUE) {
            CloseHandle(lock->handle);
        }
        free(lock);
    }
}

pm_status pm_storage_lock_acquire(const char *path, pm_storage_lock **result)
{
    if (path == NULL || *path == '\0' || result == NULL) {
        return PM_ERROR;
    }

    pm_storage_lock *lock = malloc(sizeof *lock);
    if (lock == NULL) {
        return PM_ERROR;
    }
    lock->handle = INVALID_HANDLE_VALUE;
    if (!resolve_path(path, lock->path)) {
        pm_storage_lock_release(lock);
        return PM_ERROR;
    }

    const wchar_t *slash = wcsrchr(lock->path, L'\\');
    if (slash == NULL || slash[1] == L'\0') {
        pm_storage_lock_release(lock);
        return PM_ERROR;
    }
    const wchar_t *filename = slash + 1;
    lock->directory_length = (size_t)(filename - lock->path);
    wchar_t sidecar[MAX_PATH];
    if (!sibling_path(lock, L".pm-", filename, L".lock", sidecar)) {
        pm_storage_lock_release(lock);
        return PM_ERROR;
    }
    lock->handle = open_private_file(sidecar, OPEN_ALWAYS);
    BY_HANDLE_FILE_INFORMATION info;
    if (lock->handle == INVALID_HANDLE_VALUE || !regular_handle(lock->handle, &info)) {
        pm_storage_lock_release(lock);
        return PM_ERROR;
    }

    *result = lock;
    return PM_OK;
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
    if (mode == PM_STORAGE_REPLACE && !regular_attributes(GetFileAttributesW(lock->path))) {
        return PM_ERROR;
    }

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
    HANDLE handle = open_private_file(temp, CREATE_NEW);
    if (handle == INVALID_HANDLE_VALUE) {
        return PM_ERROR;
    }
    const bool ready = write_all(handle, header, PM_VAULT_HEADER_BYTES) &&
                       write_all(handle, ciphertext, ciphertext_bytes) && FlushFileBuffers(handle);
    const bool closed = CloseHandle(handle) != 0;
    DWORD flags = MOVEFILE_WRITE_THROUGH;
    if (mode == PM_STORAGE_REPLACE) {
        flags |= MOVEFILE_REPLACE_EXISTING;
    }
    if (!ready || !closed || !MoveFileExW(temp, lock->path, flags)) {
        (void)DeleteFileW(temp);
        return PM_ERROR;
    }
    return PM_OK;
}
