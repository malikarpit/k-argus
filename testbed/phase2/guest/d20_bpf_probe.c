/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/* Copyright (c) 2026 Arpit. All rights reserved. */
/*
 * D20/M3 independent C syscall probe for scoped eBPF LSM block/release.
 *
 * Tests real Linux syscalls from inside an unprivileged target (or bystander)
 * cgroup and prints an objective JSON record of raw return codes and errnos:
 *   - execve() via fork+exec (bprm_check_security / KARGUS_DENY_EXEC -> EPERM)
 *   - socket() + connect() (socket_connect / KARGUS_DENY_SOCKET -> EACCES)
 *   - open() with O_WRONLY, O_RDWR, O_CREAT|O_WRONLY (file_open / KARGUS_DENY_FILE -> EACCES)
 *   - open() with O_RDONLY (allowed even under KARGUS_DENY_FILE)
 *   - write() on a pre-existing file descriptor opened prior to containment
 *     (explicitly outside the lsm/file_open promise)
 *
 * Never self-reports pass/fail policy conclusions; returns raw syscall facts.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif

struct syscall_result {
    int ok;
    int err;
    int detail;
};

static struct syscall_result probe_exec(const char *bin_path)
{
    struct syscall_result res = {0, 0, 0};
    pid_t pid = fork();
    if (pid < 0) {
        res.err = errno;
        return res;
    }
    if (pid == 0) {
        char *const argv[] = {(char *)bin_path, NULL};
        char *const envp[] = {NULL};
        execve(bin_path, argv, envp);
        _exit(127);
    }
    int status = 0;
    if (waitpid(pid, &status, 0) < 0) {
        res.err = errno;
        return res;
    }
    if (WIFEXITED(status) && WEXITSTATUS(status) == 0) {
        res.ok = 1;
        res.err = 0;
        res.detail = 0;
    } else if (WIFEXITED(status)) {
        res.ok = 0;
        res.err = (WEXITSTATUS(status) == 127) ? EPERM : WEXITSTATUS(status);
        res.detail = WEXITSTATUS(status);
    } else {
        res.ok = 0;
        res.err = EINTR;
        res.detail = status;
    }
    return res;
}

static struct syscall_result probe_exec_with_errno(const char *bin_path)
{
    struct syscall_result res = {0, 0, 0};
    int pfd[2];
    if (pipe(pfd) != 0) {
        res.err = errno;
        return res;
    }
    if (fcntl(pfd[1], F_SETFD, FD_CLOEXEC) != 0) {
        res.err = errno;
        close(pfd[0]);
        close(pfd[1]);
        return res;
    }
    pid_t pid = fork();
    if (pid < 0) {
        res.err = errno;
        close(pfd[0]);
        close(pfd[1]);
        return res;
    }
    if (pid == 0) {
        close(pfd[0]);
        char *const argv[] = {(char *)bin_path, NULL};
        char *const envp[] = {NULL};
        execve(bin_path, argv, envp);
        int saved = errno;
        ssize_t ignored = write(pfd[1], &saved, sizeof(saved));
        (void)ignored;
        _exit(127);
    }
    close(pfd[1]);
    int child_err = 0;
    ssize_t n = read(pfd[0], &child_err, sizeof(child_err));
    close(pfd[0]);
    int status = 0;
    if (waitpid(pid, &status, 0) < 0) {
        res.err = errno;
        return res;
    }
    if (n == (ssize_t)sizeof(child_err)) {
        res.ok = 0;
        res.err = child_err;
        res.detail = status;
    } else if (WIFEXITED(status)) {
        res.ok = (WEXITSTATUS(status) == 0) ? 1 : 0;
        res.err = (WEXITSTATUS(status) == 0) ? 0 : EIO;
        res.detail = WEXITSTATUS(status);
    } else {
        res.ok = 0;
        res.err = EINTR;
        res.detail = status;
    }
    return res;
}

static struct syscall_result probe_connect(const char *ip_str, int port)
{
    struct syscall_result res = {0, 0, 0};
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        res.err = errno;
        return res;
    }
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, ip_str, &addr.sin_addr) != 1) {
        close(fd);
        res.err = EINVAL;
        return res;
    }
    if (connect(fd, (const struct sockaddr *)&addr, sizeof(addr)) == 0) {
        res.ok = 1;
        res.err = 0;
    } else {
        res.ok = 0;
        res.err = errno;
    }
    close(fd);
    return res;
}

static struct syscall_result probe_open(const char *path, int flags, mode_t mode)
{
    struct syscall_result res = {0, 0, 0};
    int fd = (flags & O_CREAT) ? open(path, flags, mode) : open(path, flags);
    if (fd < 0) {
        res.ok = 0;
        res.err = errno;
        return res;
    }
    res.ok = 1;
    res.err = 0;
    close(fd);
    return res;
}

static struct syscall_result probe_preexisting_fd(int fd)
{
    struct syscall_result res = {0, 0, 0};
    const char marker[] = "kargus-d20-preexisting\n";
    ssize_t wrote = write(fd, marker, sizeof(marker) - 1);
    if (wrote == (ssize_t)(sizeof(marker) - 1)) {
        res.ok = 1;
        res.err = 0;
        res.detail = (int)wrote;
    } else {
        res.ok = 0;
        res.err = (wrote < 0) ? errno : EIO;
    }
    return res;
}

static void print_json(
    const char *phase,
    struct syscall_result exec_r,
    struct syscall_result conn_r,
    struct syscall_result wronly_r,
    struct syscall_result rdwr_r,
    struct syscall_result creat_r,
    struct syscall_result rdonly_r,
    struct syscall_result pre_fd_r,
    int pre_fd_tested
)
{
    int no_new_privs = 0;
#ifdef __linux__
    no_new_privs = prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0);
#endif
    printf(
        "{\"phase\":\"%s\",\"pid\":%ld,\"uid\":%lu,\"euid\":%lu,\"no_new_privs\":%d,"
        "\"exec\":{\"ok\":%s,\"errno\":%d,\"detail\":%d},"
        "\"connect\":{\"ok\":%s,\"errno\":%d},"
        "\"open_wronly\":{\"ok\":%s,\"errno\":%d},"
        "\"open_rdwr\":{\"ok\":%s,\"errno\":%d},"
        "\"open_creat\":{\"ok\":%s,\"errno\":%d},"
        "\"open_rdonly\":{\"ok\":%s,\"errno\":%d},"
        "\"preexisting_fd\":{\"tested\":%s,\"ok\":%s,\"errno\":%d}}\n",
        phase,
        (long)getpid(),
        (unsigned long)getuid(),
        (unsigned long)geteuid(),
        no_new_privs,
        exec_r.ok ? "true" : "false", exec_r.err, exec_r.detail,
        conn_r.ok ? "true" : "false", conn_r.err,
        wronly_r.ok ? "true" : "false", wronly_r.err,
        rdwr_r.ok ? "true" : "false", rdwr_r.err,
        creat_r.ok ? "true" : "false", creat_r.err,
        rdonly_r.ok ? "true" : "false", rdonly_r.err,
        pre_fd_tested ? "true" : "false",
        pre_fd_r.ok ? "true" : "false",
        pre_fd_r.err
    );
    fflush(stdout);
}

int main(int argc, char **argv)
{
    /*
     * Usage:
     *   d20_bpf_probe suite <phase> <exec_bin> <ip> <port> <write_path> <creat_path> <read_path>
     *   d20_bpf_probe preopen-cycle <exec_bin> <ip> <port> <write_path> <creat_path> <read_path> <preopen_path>
     *
     * In preopen-cycle mode, opens <preopen_path> with O_WRONLY|O_APPEND BEFORE reading a 1-byte
     * gate on stdin ("G"), then executes the full probe suite + write() to the pre-existing fd.
     */
    (void)probe_exec;
    if (argc >= 9 && strcmp(argv[1], "suite") == 0) {
        const char *phase = argv[2];
        const char *exec_bin = argv[3];
        const char *ip = argv[4];
        int port = atoi(argv[5]);
        const char *write_path = argv[6];
        const char *creat_path = argv[7];
        const char *read_path = argv[8];
        if (port <= 0 || port > 65535) {
            fputs("invalid port\n", stderr);
            return 2;
        }
        struct syscall_result none = {0, 0, 0};
        print_json(
            phase,
            probe_exec_with_errno(exec_bin),
            probe_connect(ip, port),
            probe_open(write_path, O_WRONLY, 0),
            probe_open(write_path, O_RDWR, 0),
            probe_open(creat_path, O_CREAT | O_WRONLY | O_TRUNC, 0600),
            probe_open(read_path, O_RDONLY, 0),
            none,
            0
        );
        return 0;
    }

    if (argc >= 10 && strcmp(argv[1], "preopen-cycle") == 0) {
        const char *exec_bin = argv[2];
        const char *ip = argv[3];
        int port = atoi(argv[4]);
        const char *write_path = argv[5];
        const char *creat_path = argv[6];
        const char *read_path = argv[7];
        const char *preopen_path = argv[8];
        const char *phase = argv[9];
        if (port <= 0 || port > 65535) {
            fputs("invalid port\n", stderr);
            return 2;
        }
        int pre_fd = open(preopen_path, O_WRONLY | O_CREAT | O_APPEND, 0600);
        if (pre_fd < 0) {
            fprintf(stderr, "preopen failed: %d\n", errno);
            return 2;
        }
        printf("{\"event\":\"preopened\",\"fd\":%d,\"pid\":%ld}\n", pre_fd, (long)getpid());
        fflush(stdout);

        char gate = 0;
        if (read(STDIN_FILENO, &gate, 1) != 1 || gate != 'G') {
            close(pre_fd);
            fputs("gate not received\n", stderr);
            return 2;
        }
        struct syscall_result pre_res = probe_preexisting_fd(pre_fd);
        print_json(
            phase,
            probe_exec_with_errno(exec_bin),
            probe_connect(ip, port),
            probe_open(write_path, O_WRONLY, 0),
            probe_open(write_path, O_RDWR, 0),
            probe_open(creat_path, O_CREAT | O_WRONLY | O_TRUNC, 0600),
            probe_open(read_path, O_RDONLY, 0),
            pre_res,
            1
        );
        close(pre_fd);
        return 0;
    }

    fputs("usage: d20_bpf_probe suite|preopen-cycle ...\n", stderr);
    return 2;
}
