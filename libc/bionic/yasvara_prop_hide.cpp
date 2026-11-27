/*
 * SPDX-FileCopyrightText: The Yasvara Project
 * SPDX-License-Identifier: Apache-2.0
 */

#include "yasvara_prop_hide.h"

#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

// Razor-thin Bionic syscall trampoline for #![no_std] Rust (`libyasvara_integrity_bionic`).
// Runs before and during libc init: strictly zero ELF TLS, zero heap allocation, zero locks.
// All property policy, boot story, PIF staging, digest validation, flavor normalization, and
// lock-free interning live in `vendor/yasvara/integrity/crates/integrity-bionic`.

extern "C" int yasvara_bionic_getpid(void) {
  return static_cast<int>(getpid());
}

extern "C" uint32_t yasvara_bionic_getuid(void) {
  return static_cast<uint32_t>(getuid());
}

// Process name from /proc/self/cmdline, truncated at ':' so "pkg:proc" -> "pkg".
extern "C" bool yasvara_bionic_read_cmdline(uint8_t* out, size_t out_size) {
  if (!out || out_size == 0) return false;
  int fd = static_cast<int>(syscall(__NR_openat, AT_FDCWD, "/proc/self/cmdline", O_RDONLY, 0));
  if (fd < 0) return false;
  ssize_t n = syscall(__NR_read, fd, out, out_size - 1);
  syscall(__NR_close, fd);
  if (n <= 0) return false;
  out[n] = '\0';
  char* text = reinterpret_cast<char*>(out);
  if (char* colon = strchr(text, ':')) *colon = '\0';
  return out[0] != '\0';
}
