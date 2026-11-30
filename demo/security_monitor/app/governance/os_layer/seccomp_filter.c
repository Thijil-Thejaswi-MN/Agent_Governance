/*
 * Seccomp BPF Filter for Agent Sandboxing
 *
 * Denies io_uring_setup, io_uring_enter, io_uring_register (EPERM),
 * denies socket(AF_UNIX / AF_LOCAL, ...) (EPERM) and prohibits non-native 32-bit
 * compatibility syscall ABIs.
 *
 * SEC-1: Landlock on this kernel (ABI 7) has no right for connect() to a pathname Unix
 * socket, so without this rule a sandboxed process could reach the user's D-Bus (and ask
 * systemd to run a unit outside the sandbox), an ssh-agent or a Docker socket. No Unix
 * socket can be created at all; socketpair() (no path) stays allowed. The agent's broker
 * connection is opened before this filter by broker_connect and inherited. x86-64 has no
 * socketcall(2), and the 32-bit ABI is refused below, so socket() is the only way in.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <seccomp.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <unistd.h>

int apply_seccomp_filter(int trace_openat, int trace_execve, int trace_connect) {
    /* Initialize default allow */
    scmp_filter_ctx ctx = seccomp_init(SCMP_ACT_ALLOW);
    if (!ctx) {
        perror("seccomp_init");
        return -1;
    }

    /* Enforce strict native x86_64 architecture (deny x86 32-bit compat ABI) */
    int rc = seccomp_arch_add(ctx, SCMP_ARCH_X86_64);
    if (rc < 0 && rc != -EEXIST) {
        fprintf(stderr, "seccomp_arch_add failed: %d\n", rc);
        seccomp_release(ctx);
        return -1;
    }

    /* Block io_uring family with EPERM */
    seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EPERM), SCMP_SYS(io_uring_setup), 0);
    seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EPERM), SCMP_SYS(io_uring_enter), 0);
    seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EPERM), SCMP_SYS(io_uring_register), 0);

    /* No Unix sockets: socket(AF_UNIX/AF_LOCAL, ...) fails with EPERM (arg0 is the domain). */
    rc = seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EPERM), SCMP_SYS(socket), 1, SCMP_A0(SCMP_CMP_EQ, AF_UNIX));
    if (rc < 0) {
        fprintf(stderr, "seccomp_rule_add(socket AF_UNIX) failed: %d\n", rc);
        seccomp_release(ctx);
        return -1;
    }

    /* If OS sensor tracing is requested, set SECCOMP_RET_TRACE on monitored syscalls */
    if (trace_openat) {
        seccomp_rule_add(ctx, SCMP_ACT_TRACE(1), SCMP_SYS(openat), 0);
        seccomp_rule_add(ctx, SCMP_ACT_TRACE(1), SCMP_SYS(open), 0);
    }
    if (trace_execve) {
        seccomp_rule_add(ctx, SCMP_ACT_TRACE(2), SCMP_SYS(execve), 0);
        seccomp_rule_add(ctx, SCMP_ACT_TRACE(2), SCMP_SYS(execveat), 0);
    }
    if (trace_connect) {
        seccomp_rule_add(ctx, SCMP_ACT_TRACE(3), SCMP_SYS(connect), 0);
    }

    rc = seccomp_load(ctx);
    if (rc < 0) {
        fprintf(stderr, "seccomp_load failed: %d\n", rc);
        seccomp_release(ctx);
        return -1;
    }

    seccomp_release(ctx);
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <cmd> [args...]\n", argv[0]);
        return 1;
    }

    if (apply_seccomp_filter(0, 0, 0) != 0) {
        fprintf(stderr, "Failed to apply seccomp filter\n");
        return 1;
    }

    execvp(argv[1], &argv[1]);
    perror("execvp");
    return 1;
}
