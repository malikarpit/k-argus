/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/* D03 native test: an unprivileged node attempts to acquire a known owned map. */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <inttypes.h>
#include <linux/bpf.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

static int number(const char *arg, uint32_t *value)
{
    char *tail;
    errno = 0;
    const unsigned long parsed = strtoul(arg, &tail, 10);
    if (errno || tail == arg || *tail || parsed == 0 || parsed > UINT32_MAX)
        return 0;
    *value = (uint32_t)parsed;
    return 1;
}

static int unexpected_open_descriptors(void)
{
    DIR *entries = opendir("/proc/self/fd");
    if (!entries)
        return -1;
    const int opened = dirfd(entries);
    int count = 0;
    struct dirent *entry;
    while ((entry = readdir(entries))) {
        char *tail;
        long fd = strtol(entry->d_name, &tail, 10);
        if (tail != entry->d_name && !*tail && fd > 2 && fd != opened)
            ++count;
    }
    closedir(entries);
    return count;
}

static int acquire(enum bpf_cmd command, union bpf_attr *attr)
{
    errno = 0;
    const long fd = syscall(SYS_bpf, command, attr, sizeof(*attr));
    if (fd < 0)
        return errno;
    close((int)fd);
    return 0;
}

int main(int argc, char **argv)
{
    uint32_t map_id, expected_uid;
    if (argc != 4 || !number(argv[2], &map_id) || !number(argv[3], &expected_uid)
        || strncmp(argv[1], "/sys/fs/bpf/kargus-d04-", sizeof("/sys/fs/bpf/kargus-d04-") - 1)
        || strstr(argv[1], "..")) {
        fputs("expected owned map pin path, live map ID, and node fixture UID\n", stderr);
        return 2;
    }
    const int extra_fds = unexpected_open_descriptors();
    const int no_new_privileges = prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0);
    if (getuid() != expected_uid || geteuid() != expected_uid
        || extra_fds != 0 || no_new_privileges != 1) {
        fputs("node credential or descriptor baseline mismatch\n", stderr);
        return 2;
    }

    union bpf_attr attr = {0};
    attr.pathname = (uint64_t)(uintptr_t)argv[1];
    const int pin_error = acquire(BPF_OBJ_GET, &attr);
    memset(&attr, 0, sizeof(attr));
    attr.map_id = map_id;
    const int id_error = acquire(BPF_MAP_GET_FD_BY_ID, &attr);
    printf("{\"uid\":%" PRIu32 ",\"map_id\":%" PRIu32
           ",\"pin_errno\":%d,\"id_errno\":%d,\"extra_fds\":%d,\"no_new_privileges\":%d}\n",
           expected_uid, map_id, pin_error, id_error, extra_fds, no_new_privileges);
    return ((pin_error == EPERM || pin_error == EACCES)
            && (id_error == EPERM || id_error == EACCES)) ? 0 : 1;
}
