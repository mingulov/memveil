/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Swap one file for a FIFO right after the program opened it. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

int openat(int dir, const char *path, int flags, ...)
{
    int (*real)(int, const char *, int, ...) = dlsym(RTLD_NEXT, "openat");
    const char *target = getenv("SWAP_AFTER_OPEN");
    static int swapped;
    mode_t mode = 0;
    char saved[4096];
    va_list args;
    int fd;

    va_start(args, flags);
    if (flags & O_CREAT)
        mode = va_arg(args, unsigned);
    va_end(args);
    fd = real(dir, path, flags, mode);
    if (fd >= 0 && target && !swapped && !strcmp(path, target)) {
        swapped = 1;
        snprintf(saved, sizeof(saved), "%s.saved", path);
        if (rename(path, saved) || mkfifo(path, 0600))
            _exit(93);
    }
    return fd;
}
