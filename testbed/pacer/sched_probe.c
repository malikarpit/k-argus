// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

#define _GNU_SOURCE
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

int main(int argc, char **argv) {
    (void)argc;
    (void)argv;
#if defined(__linux__)
    int policy = sched_getscheduler(0);
    struct sched_param sp;
    if (sched_getparam(0, &sp) != 0) {
        perror("sched_getparam");
        return 99;
    }
    // SCHED_OTHER is 0 on Linux
    if (policy != SCHED_OTHER || sp.sched_priority != 0) {
        fprintf(stderr, "SCHED POLICY VIOLATION: policy=%d (expected %d), priority=%d (expected 0)\n",
                policy, SCHED_OTHER, sp.sched_priority);
        return 42;
    }
#endif
    return 0;
}
