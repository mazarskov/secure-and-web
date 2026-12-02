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

pm_status pm_storage_open_read(const char *path, const pm_storage_lock *lock,
                                FILE **stream, uint64_t *size)
{
    const int flags = O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK;
    const int fd = lock == NULL ? open(path, flags) : openat(lock->directory, lock->name, flags);
    if (fd < 0) {
        return PM_ERROR;
    }

    struct stat info;
    if (fstat(fd, &info) != 0 || !S_ISREG(info.st_mode) || info.st_size < 0) {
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

static bool lock_vault_name(pm_storage_lock *lock)
{
    const size_t name_bytes = strlen(lock->name);
    if (name_bytes > SIZE_MAX - sizeof ".pm-.lock") {
        return false;
    }
    const size_t capacity = name_bytes + sizeof ".pm-.lock";
    char *sidecar = malloc(capacity);
    if (sidecar == NULL) {
        return false;
    }
    (void)snprintf(sidecar, capacity, ".pm-%s.lock", lock->name);
    lock->fd = openat(lock->directory, sidecar,
                      O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK,
                      S_IRUSR | S_IWUSR);
    free(sidecar);

    struct stat info;
    return lock->fd >= 0 && fstat(lock->fd, &info) == 0 && S_ISREG(info.st_mode) &&
           flock(lock->fd, LOCK_EX | LOCK_NB) == 0;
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
    *lock = (pm_storage_lock){.directory = -1, .fd = -1, .path = strdup(path)};
    if (lock->path == NULL || !open_vault_directory(lock) || !lock_vault_name(lock)) {
        pm_storage_lock_release(lock);
        return PM_ERROR;
    }

    *result = lock;
    return PM_OK;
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
    if (mode == PM_STORAGE_REPLACE) {
        struct stat info;
        if (fstatat(lock->directory, lock->name, &info, AT_SYMLINK_NOFOLLOW) != 0 ||
            !S_ISREG(info.st_mode)) {
            return PM_ERROR;
        }
    }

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
        } else {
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
