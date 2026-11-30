/*
 * broker_connect: open the agent's broker connection before the sandbox closes Unix sockets (SEC-1).
 *
 * Usage: broker_connect --path <ws>/broker.sock -- <cmd> [args...]
 *
 * Connects one AF_UNIX stream socket to the task's broker socket, leaves it open across exec,
 * puts its number in GOVERNANCE_BROKER_FD and execs <cmd> (the seccomp filter, which then denies
 * socket(AF_UNIX) for the agent and everything it starts). The process keeps its pid through
 * every exec, so the broker's SO_PEERCRED and cgroup checks see the agent shim itself.
 * Any failure exits 96 without running <cmd> (fail closed).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

int main(int argc, char **argv) {
    const char *path = NULL;
    int cmd_idx = -1;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--path") == 0 && i + 1 < argc) {
            path = argv[++i];
        } else if (strcmp(argv[i], "--") == 0) {
            cmd_idx = i + 1;
            break;
        }
    }
    if (!path || cmd_idx < 0 || cmd_idx >= argc) {
        fprintf(stderr, "Usage: %s --path <socket> -- <cmd> [args...]\n", argv[0]);
        return 96;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof(addr.sun_path)) {
        fprintf(stderr, "broker_connect: socket path too long\n");
        return 96;
    }
    strcpy(addr.sun_path, path);
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);  /* no SOCK_CLOEXEC: it must survive exec */
    if (fd < 0) {
        perror("broker_connect: socket");
        return 96;
    }
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        fprintf(stderr, "broker_connect: connect %s: %s\n", path, strerror(errno));
        return 96;
    }
    char num[16];
    snprintf(num, sizeof(num), "%d", fd);
    setenv("GOVERNANCE_BROKER_FD", num, 1);
    unsetenv("GOVERNANCE_BROKER_SOCK");
    execvp(argv[cmd_idx], &argv[cmd_idx]);
    perror("broker_connect: execvp");
    return 96;
}
