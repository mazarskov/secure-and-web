#define _POSIX_C_SOURCE 200809L
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif
#include "storage_backend.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

struct pm_storage_lock {
    int directory;
    int fd;
    char *path;
    const char *name;
};

static bool owned_regular_file(const struct stat *info)
{
    return S_ISREG(info->st_mode) && info->st_uid == geteuid();
}

static bool permitted_target(const pm_storage_lock *lock, bool allow_missing)
{
    struct stat info;
    if (fstatat(lock->directory, lock->name, &info, AT_SYMLINK_NOFOLLOW) != 0) {
        return allow_missing && errno == ENOENT;
    }
    return owned_regular_file(&info);
}

pm_status pm_storage_open_read(const char *path, const pm_storage_lock *lock,
                                FILE **stream, uint64_t *size)
{
    const int flags = O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK;
    const int fd = lock == NULL ? open(path, flags) : openat(lock->directory, lock->name, flags);
    if (fd < 0) {
        return PM_ERROR;
    }

    struct stat info;
    if (fstat(fd, &info) != 0 || !owned_regular_file(&info) || info.st_size < 0) {
        close(fd);
        return PM_ERROR;
    }

    FILE *opened = fdopen(fd, "rb");
    if (opened == NULL) {
        close(fd);
        return PM_ERROR;
    }
    *stream = opened;
    *size = (uint64_t)info.st_size;
    return PM_OK;
}

void pm_storage_lock_release(pm_storage_lock *lock)
{
    if (lock != NULL) {
        if (lock->fd >= 0) {
            close(lock->fd);
        }
        if (lock->directory >= 0) {
            close(lock->directory);
        }
        free(lock->path);
        free(lock);
    }
}

static bool open_vault_directory(pm_storage_lock *lock)
{
    char *slash = strrchr(lock->path, '/');
    const char *parent = ".";
    lock->name = lock->path;
    if (slash != NULL) {
        lock->name = slash + 1;
        if (slash == lock->path) {
            parent = "/";
        } else {
            *slash = '\0';
            parent = lock->path;
        }
    }
    if (*lock->name == '\0' || strcmp(lock->name, ".") == 0 ||
        strcmp(lock->name, "..") == 0) {
        return false;
    }
    lock->directory = open(parent, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    return lock->directory >= 0;
}

static char *sidecar_name(const pm_storage_lock *lock, const char *suffix)
{
    const size_t name_bytes = strlen(lock->name);
    const size_t extra_bytes = sizeof ".pm-" + strlen(suffix);
    if (name_bytes > SIZE_MAX - extra_bytes) {
        return NULL;
    }
    const size_t capacity = name_bytes + extra_bytes;
    char *sidecar = malloc(capacity);
    if (sidecar != NULL) {
        (void)snprintf(sidecar, capacity, ".pm-%s%s", lock->name, suffix);
    }
    return sidecar;
}

static bool lock_vault_name(pm_storage_lock *lock)
{
    char *sidecar = sidecar_name(lock, ".lock");
    if (sidecar == NULL) {
        return false;
    }
    lock->fd = openat(lock->directory, sidecar,
                      O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK,
                      S_IRUSR | S_IWUSR);
    free(sidecar);

    struct stat info;
    return lock->fd >= 0 && fstat(lock->fd, &info) == 0 && owned_regular_file(&info) &&
           flock(lock->fd, LOCK_EX | LOCK_NB) == 0;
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
    *lock = (pm_storage_lock){.directory = -1, .fd = -1, .path = strdup(path)};
    if (lock->path == NULL || !open_vault_directory(lock) ||
        !permitted_target(lock, allow_missing)) {
        pm_storage_lock_release(lock);
        return NULL;
    }
    return lock;
}

pm_status pm_storage_lock_acquire(const char *path, pm_storage_lock **result)
{
    if (result == NULL) {
        return PM_ERROR;
    }
    pm_storage_lock *lock = open_target(path, true);
    if (lock == NULL || !lock_vault_name(lock)) {
        pm_storage_lock_release(lock);
        return PM_ERROR;
    }

    *result = lock;
    return PM_OK;
}

static int open_audit(const pm_storage_lock *target, bool append)
{
    char *name = sidecar_name(target, ".audit.jsonl");
    if (name == NULL) {
        return -1;
    }
    const int access = append ? O_RDWR | O_APPEND | O_CREAT : O_RDONLY;
    const int fd = openat(target->directory, name, access | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK,
                          S_IRUSR | S_IWUSR);
    free(name);
    if (fd < 0) {
        return -1;
    }

    struct stat info;
    char prefix[sizeof PM_STORAGE_AUDIT_PREFIX - 1U];
    if (fstat(fd, &info) == 0 && owned_regular_file(&info) && info.st_nlink == 1 &&
        (info.st_mode & (S_IRWXG | S_IRWXO)) == 0 &&
        (info.st_size == 0 || (pread(fd, prefix, sizeof prefix, 0) == (ssize_t)sizeof prefix &&
                              memcmp(prefix, PM_STORAGE_AUDIT_PREFIX, sizeof prefix) == 0))) {
        return fd;
    }
    close(fd);
    return -1;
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
    const int fd = open_audit(target, true);
    if (fd >= 0) {
        ssize_t written;
        do {
            written = write(fd, line, bytes);
        } while (written < 0 && errno == EINTR);
        close(fd);
    }
    pm_storage_lock_release(target);
}

FILE *pm_storage_open_audit(const char *vault_path)
{
    pm_storage_lock *target = open_target(vault_path, false);
    if (target == NULL) {
        return NULL;
    }
    const int fd = open_audit(target, false);
    pm_storage_lock_release(target);
    if (fd < 0) {
        return NULL;
    }
    FILE *stream = fdopen(fd, "r");
    if (stream == NULL) {
        close(fd);
    }
    return stream;
}

static bool write_all(int fd, const unsigned char *data, size_t bytes)
{
    while (bytes > 0) {
        const ssize_t written = write(fd, data, bytes);
        if (written < 0 && errno == EINTR) {
            continue;
        }
        if (written <= 0) {
            return false;
        }
        data += (size_t)written;
        bytes -= (size_t)written;
    }
    return true;
}

pm_status pm_storage_publish(pm_storage_lock *lock, pm_storage_write_mode mode,
                             const unsigned char header[PM_VAULT_HEADER_BYTES],
                             const unsigned char *ciphertext, size_t ciphertext_bytes)
{
    char temp[PM_STORAGE_TEMP_NAME_CAPACITY];
    pm_storage_temp_name(temp);
    const int fd = openat(lock->directory, temp,
                          O_WRONLY | O_CLOEXEC | O_CREAT | O_EXCL, S_IRUSR | S_IWUSR);
    if (fd < 0) {
        return PM_ERROR;
    }
    const bool ready = write_all(fd, header, PM_VAULT_HEADER_BYTES) &&
                       write_all(fd, ciphertext, ciphertext_bytes) && fsync(fd) == 0;
    const bool closed = close(fd) == 0;

    int published = -1;
    if (ready && closed) {
        if (mode == PM_STORAGE_CREATE) {
            published = linkat(lock->directory, temp, lock->directory, lock->name, 0);
        } else if (permitted_target(lock, false)) {
            published = renameat(lock->directory, temp, lock->directory, lock->name);
        }
    }

    if (published != 0 || mode == PM_STORAGE_CREATE) {
        (void)unlinkat(lock->directory, temp, 0);
    }
    if (published != 0) {
        return PM_ERROR;
    }
    /* The publication has committed. A directory flush is best effort. */
    (void)fsync(lock->directory);
    return PM_OK;
}
