/*
 * SPDX-FileCopyrightText: The Yasvara Project
 * SPDX-License-Identifier: Apache-2.0
 */

#include "yasvara_adb_hide.h"
#include "yasvara_prop_hide.h"
#if !defined(YASVARA_ADB_STANDALONE_TEST)
#include "yasvara_policy_hide.h"
#endif

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <sys/cdefs.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <unistd.h>

#include <stdatomic.h>

extern "C" int __fdstatat_raw(int, const char*, struct stat*, int);

namespace {

const char kSocketDir[] = "/dev/socket";
const char kJdwpName[] = "jdwp-control";
constexpr size_t kJdwpNameLen = sizeof(kJdwpName) - 1;

#if defined(YASVARA_ADB_STANDALONE_TEST)
int raw_openat(const char* path, int flags) {
  return static_cast<int>(syscall(__NR_openat, AT_FDCWD, path, flags, 0));
}

ssize_t raw_read(int fd, void* buf, size_t count) {
  return syscall(__NR_read, fd, buf, count);
}

void raw_close(int fd) {
  syscall(__NR_close, fd);
}

bool read_process_name(char* out, size_t out_size) {
  if (out_size == 0) return false;
  int fd = raw_openat("/proc/self/cmdline", O_RDONLY);
  if (fd < 0) return false;
  ssize_t n = raw_read(fd, out, out_size - 1);
  raw_close(fd);
  if (n <= 0) return false;
  out[n] = '\0';
  if (char* colon = strchr(out, ':')) *colon = '\0';
  if (out[0] == '\0') return false;
  return true;
}

bool compute_surface_active(bool* resolved) {
  *resolved = false;
  if ((getuid() % 100000) < 10000) return false;
  char name[256];
  if (!read_process_name(name, sizeof(name))) return false;
  if (yasvara_cmdline_is_zygote(name) || yasvara_cmdline_is_placeholder(name)) return false;
  *resolved = true;
  return true;
}
#endif

bool surface_active() {
#if !defined(YASVARA_ADB_STANDALONE_TEST)
  return yasvara_prop_is_app_process();
#else
  static atomic_int cached_pid = -1;
  static atomic_bool cached_active = false;
  pid_t cur = getpid();
  if (atomic_load_explicit(&cached_pid, memory_order_acquire) == cur) {
    return atomic_load_explicit(&cached_active, memory_order_acquire);
  }
  bool resolved = false;
  bool active = compute_surface_active(&resolved);
  if (resolved) {
    atomic_store_explicit(&cached_active, active, memory_order_release);
    atomic_store_explicit(&cached_pid, cur, memory_order_release);
  }
  return active;
#endif
}

bool name_is_hidden_socket(const char* name) {
  if (strncmp(name, "adbd", 4) != 0) return false;
  return name[4] == '\0' || strcmp(name + 4, ".secure") == 0;
}

bool basename_is_hidden_socket(const char* path) {
  const char* last = path;
  for (const char* p = path; *p; ++p) {
    if (*p == '/') last = p + 1;
  }
  return name_is_hidden_socket(last);
}

constexpr size_t kMaxTracked = 8;
atomic_int g_tracked[kMaxTracked] = {-1, -1, -1, -1, -1, -1, -1, -1};
atomic_int g_tracked_live = 0;

void tracked_remove(int fd) {
  if (fd < 0 || atomic_load_explicit(&g_tracked_live, memory_order_relaxed) == 0) return;
  for (size_t i = 0; i < kMaxTracked; ++i) {
    if (atomic_load_explicit(&g_tracked[i], memory_order_relaxed) != fd) continue;
    int expected = fd;
    if (atomic_compare_exchange_strong_explicit(&g_tracked[i], &expected, -1,
                                                memory_order_relaxed, memory_order_relaxed)) {
      atomic_fetch_sub_explicit(&g_tracked_live, 1, memory_order_relaxed);
    }
  }
}

void tracked_add(int fd) {
  for (size_t i = 0; i < kMaxTracked; ++i) {
    int expected = -1;
    if (atomic_compare_exchange_strong_explicit(&g_tracked[i], &expected, fd,
                                                memory_order_relaxed,
                                                memory_order_relaxed)) {
      atomic_fetch_add_explicit(&g_tracked_live, 1, memory_order_relaxed);
      return;
    }
  }
  atomic_store_explicit(&g_tracked[0], fd, memory_order_relaxed);
}

bool tracked_contains(int fd) {
  if (fd < 0 || atomic_load_explicit(&g_tracked_live, memory_order_relaxed) == 0) return false;
  for (size_t i = 0; i < kMaxTracked; ++i) {
    if (atomic_load_explicit(&g_tracked[i], memory_order_relaxed) == fd) return true;
  }
  return false;
}

bool fd_is_socket_dir(int fd) {
  static atomic_int expected_state = 0;  // 0 unknown, 1 valid, 2 unavailable
  static atomic_ullong expected_dev = 0;
  static atomic_ullong expected_ino = 0;
  int state = atomic_load_explicit(&expected_state, memory_order_acquire);
  if (state == 0) {
    struct stat expected;
    if (__fdstatat_raw(AT_FDCWD, kSocketDir, &expected, 0) != 0) {
      atomic_store_explicit(&expected_state, 2, memory_order_release);
      return true;
    }
    atomic_store_explicit(&expected_dev,
                          static_cast<unsigned long long>(expected.st_dev),
                          memory_order_relaxed);
    atomic_store_explicit(&expected_ino,
                          static_cast<unsigned long long>(expected.st_ino),
                          memory_order_relaxed);
    atomic_store_explicit(&expected_state, 1, memory_order_release);
    state = 1;
  }
  if (state == 2) return true;
  struct stat actual;
  if (fstat(fd, &actual) != 0) return true;
  return static_cast<unsigned long long>(actual.st_dev) ==
             atomic_load_explicit(&expected_dev, memory_order_relaxed) &&
         static_cast<unsigned long long>(actual.st_ino) ==
             atomic_load_explicit(&expected_ino, memory_order_relaxed);
}

}  // namespace

bool yasvara_adb_open_absent(const char* pathname) {
  if (__predict_false(!pathname || reinterpret_cast<uintptr_t>(pathname) < 0x1000)) return false;
  if (pathname[0] != '/' || pathname[1] != 'd' || pathname[2] != 'e') return false;
  if (strncmp(pathname, kSocketDir, sizeof(kSocketDir) - 1) != 0) return false;
  if (pathname[sizeof(kSocketDir) - 1] != '/') return false;
  if (!name_is_hidden_socket(pathname + sizeof(kSocketDir))) return false;
  return surface_active();
}

void yasvara_adb_open_record(int fd, const char* pathname) {
  if (fd < 0) return;
  tracked_remove(fd);
  if (!pathname || reinterpret_cast<uintptr_t>(pathname) < 0x1000) return;
  if (pathname[0] == '/' && pathname[1] == 'd' && pathname[2] == 'e' &&
      strcmp(pathname, kSocketDir) == 0 && surface_active()) {
    tracked_add(fd);
  }
}

size_t yasvara_adb_getdents_filter(int fd, void* buf, size_t count) {
  if (!buf || reinterpret_cast<uintptr_t>(buf) < 0x1000) return count;
  constexpr size_t kMinEntry = offsetof(dirent, d_name);
  if (count < kMinEntry) return count;
  if (!tracked_contains(fd)) return count;
  if (!fd_is_socket_dir(fd)) {
    tracked_remove(fd);
    return count;
  }
  if (!surface_active()) return count;

  char* begin = static_cast<char*>(buf);
  char* keep = begin;
  for (size_t consumed = 0; count - consumed >= kMinEntry;) {
    dirent* entry = reinterpret_cast<dirent*>(begin + consumed);
    unsigned short reclen = entry->d_reclen;
    if (reclen < kMinEntry || reclen > count - consumed) break;
    if (!name_is_hidden_socket(entry->d_name)) {
      if (keep != begin + consumed) memmove(keep, entry, reclen);
      keep += reclen;
    }
    consumed += reclen;
  }
  return static_cast<size_t>(keep - begin);
}

bool yasvara_adb_stat_absent(const char* pathname, int dirfd) {
  if (__predict_false(!pathname || reinterpret_cast<uintptr_t>(pathname) < 0x1000)) return false;
  if (pathname[0] == '/') {
    if (pathname[1] != 'd' || pathname[2] != 'e') return false;
    if (strncmp(pathname, kSocketDir, sizeof(kSocketDir) - 1) != 0) return false;
    if (pathname[sizeof(kSocketDir) - 1] != '/') return false;
    if (!name_is_hidden_socket(pathname + sizeof(kSocketDir))) return false;
    return surface_active();
  }
  if (pathname[0] == '\0' || dirfd < 0 || dirfd == AT_FDCWD) return false;
  return tracked_contains(dirfd) && basename_is_hidden_socket(pathname) && surface_active();
}

bool yasvara_adb_connect_refused(const void* addr, size_t addrlen) {
  constexpr size_t kTargetLen = offsetof(sockaddr_un, sun_path) + 1 + kJdwpNameLen;
  if (__predict_true(addrlen != kTargetLen)) return false;
  if (!addr || reinterpret_cast<uintptr_t>(addr) < 0x1000) return false;
  const sockaddr* sa = static_cast<const sockaddr*>(addr);
  if (sa->sa_family != AF_UNIX) return false;
  const sockaddr_un* un = static_cast<const sockaddr_un*>(addr);
  if (un->sun_path[0] != '\0' || memcmp(un->sun_path + 1, kJdwpName, kJdwpNameLen) != 0) {
    return false;
  }
  return surface_active();
}

extern "C" int fstatat(int dirfd, const char* pathname, struct stat* buf, int flags) {
#if !defined(YASVARA_ADB_STANDALONE_TEST)
  if (yasvara_policy_stat_should_deny(pathname)) {
    errno = ENOENT;
    return -1;
  }
#endif
  if (yasvara_adb_stat_absent(pathname, dirfd)) {
    errno = ENOENT;
    return -1;
  }
  return __fdstatat_raw(dirfd, pathname, buf, flags);
}
__strong_alias(fstatat64, fstatat);
