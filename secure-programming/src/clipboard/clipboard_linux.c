#define _POSIX_C_SOURCE 200809L

#include "clipboard.h"

#include <errno.h>
#include <fcntl.h>
#include <spawn.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

bool pm_clipboard_copy(const char *text, size_t bytes)
{
    const char *display = getenv("DISPLAY");
    if (text == NULL || bytes == 0 || display == NULL || *display == '\0') {
        return false;
    }
    int channel[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, channel) != 0) {
        return false;
    }

    posix_spawn_file_actions_t actions;
    const bool initialized = posix_spawn_file_actions_init(&actions) == 0;
    char *command[] = {"xclip", "-selection", "clipboard", "-in", "-silent", NULL};
    pid_t child;
    const bool started = initialized &&
        posix_spawn_file_actions_adddup2(&actions, channel[1], STDIN_FILENO) == 0 &&
        posix_spawn_file_actions_addopen(&actions, STDOUT_FILENO, "/dev/null", O_WRONLY, 0) == 0 &&
        posix_spawn_file_actions_adddup2(&actions, STDOUT_FILENO, STDERR_FILENO) == 0 &&
        posix_spawnp(&child, command[0], &actions, NULL, command, environ) == 0;
    if (initialized) {
        posix_spawn_file_actions_destroy(&actions);
    }
    close(channel[1]);

    if (!started) {
        close(channel[0]);
        return false;
    }
    size_t sent = 0;
    while (sent < bytes) {
        const ssize_t count = send(channel[0], text + sent, bytes - sent, MSG_NOSIGNAL);
        if (count > 0) {
            sent += (size_t)count;
        } else if (count == 0 || errno != EINTR) {
            break;
        }
    }
    close(channel[0]);

    int status;
    pid_t waited;
    do {
        waited = waitpid(child, &status, 0);
    } while (waited < 0 && errno == EINTR);
    return sent == bytes && waited == child && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}
