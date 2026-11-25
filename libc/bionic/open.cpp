/*
 * Copyright (C) 2008 The Android Open Source Project
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *  * Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 *  * Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in
 *    the documentation and/or other materials provided with the
 *    distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS
 * FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 * COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
 * BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS
 * OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED
 * AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
 * OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT
 * OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdlib.h>
#include <unistd.h>

#include "private/bionic_fdtrack.h"
#include "private/bionic_fortify.h"
#include "yasvara_adb_hide.h"
#include "yasvara_policy_hide.h"

extern "C" int __openat(int, const char*, int, int);

static inline bool yasvara_may_intercept_open(int dirfd, const char* pathname) {
  if (__predict_false(!pathname || reinterpret_cast<uintptr_t>(pathname) < 0x1000)) return false;
  char c0 = pathname[0];
  if (c0 == '/') {
    char c1 = pathname[1];
    if (c1 == 'p' || c1 == 's' || c1 == 'v' || c1 == 'o' || c1 == 'e') return true;
    return c1 == 'd' && pathname[2] == 'e' && pathname[3] == 'v' &&
           pathname[4] == '/' && pathname[5] == 's';
  }
  return dirfd != AT_FDCWD && (c0 == 'm' || c0 == 's');
}

// App processes cannot read the SELinux policy documents (see yasvara_policy_hide.h), and the
// init adbd socket surfaces read as absent while the boot story says adbd stopped (see
// yasvara_adb_hide.h).
static inline bool yasvara_policy_denied(const char* pathname, int flags) {
  if (yasvara_policy_should_deny(pathname, flags)) {
    errno = ENOENT;
    return true;
  }
  if (yasvara_adb_open_absent(pathname)) {
    errno = ENOENT;
    return true;
  }
  return false;
}

static inline int force_O_LARGEFILE(int flags) {
#if defined(__LP64__)
  return flags; // No need, and aarch64's strace gets confused.
#else
  return flags | O_LARGEFILE;
#endif
}

static inline bool needs_mode(int flags) {
  return ((flags & O_CREAT) == O_CREAT) || ((flags & O_TMPFILE) == O_TMPFILE);
}

static inline int yasvara_openat_internal(
    int dirfd, const char* pathname, int flags, mode_t mode) {
  if (yasvara_may_intercept_open(dirfd, pathname)) {
    if (yasvara_policy_denied(pathname, flags)) return -1;
  }
  int fd = __openat(dirfd, pathname, force_O_LARGEFILE(flags), mode);
  if (fd != -1) {
    yasvara_adb_open_record(fd, pathname);
    yasvara_policy_open_record(fd, pathname);
  }
  return fd;
}

int creat(const char* pathname, mode_t mode) {
  return open(pathname, O_CREAT | O_TRUNC | O_WRONLY, mode);
}
__strong_alias(creat64, creat);

int open(const char* pathname, int flags, ...) {
  mode_t mode = 0;
  if (needs_mode(flags)) {
    va_list args;
    va_start(args, flags);
    mode = static_cast<mode_t>(va_arg(args, int));
    va_end(args);
  }
  return FDTRACK_CREATE(yasvara_openat_internal(AT_FDCWD, pathname, flags, mode));
}
__strong_alias(open64, open);

int __open_2(const char* pathname, int flags) {
  if (needs_mode(flags)) __fortify_fatal("open: called with O_CREAT/O_TMPFILE but no mode");
  return FDTRACK_CREATE_NAME("open", yasvara_openat_internal(AT_FDCWD, pathname, flags, 0));
}

int openat(int fd, const char *pathname, int flags, ...) {
  mode_t mode = 0;
  if (needs_mode(flags)) {
    va_list args;
    va_start(args, flags);
    mode = static_cast<mode_t>(va_arg(args, int));
    va_end(args);
  }
  return FDTRACK_CREATE_NAME("openat", yasvara_openat_internal(fd, pathname, flags, mode));
}
__strong_alias(openat64, openat);

int __openat_2(int fd, const char* pathname, int flags) {
  if (needs_mode(flags)) __fortify_fatal("open: called with O_CREAT/O_TMPFILE but no mode");
  return FDTRACK_CREATE_NAME("openat", yasvara_openat_internal(fd, pathname, flags, 0));
}

extern "C" __LIBC_HIDDEN__ long __yasvara_syscall_openat(
    int dirfd, const char* pathname, int flags, int mode) {
  return yasvara_openat_internal(dirfd, pathname, flags, static_cast<mode_t>(mode));
}
