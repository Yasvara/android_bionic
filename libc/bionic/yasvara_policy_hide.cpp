/*
 * SPDX-FileCopyrightText: The Yasvara Project
 * SPDX-License-Identifier: Apache-2.0
 */

#include "yasvara_policy_hide.h"
#include "yasvara_prop_hide.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdatomic.h>
#include <stdint.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

// libc.so only. Called from open(), fstatat(), faccessat(), and readdir(): stays
// strictly free of ELF TLS, heap allocation, and locks. Reuses
// yasvara_prop_is_non_collector_app_process() in libc.so so /proc/self/cmdline is
// never re-opened here.

namespace {

constexpr size_t kPolicyPrefixLen = sizeof("/sys/fs/selinux/policy") - 1;
constexpr size_t kVendorSelinuxDirLen = sizeof("/vendor/etc/selinux/") - 1;
constexpr size_t kOdmSelinuxDirLen = sizeof("/odm/etc/selinux/") - 1;

bool starts_with(const char* s, const char* prefix) {
  return strncmp(s, prefix, strlen(prefix)) == 0;
}

#if defined(getuid) && defined(syscall)
// Standalone host test mode (yasvara_policy_host_test.cpp defines getuid/syscall macros
// and mutates test_uid/test_name in-place without changing pid).
bool standalone_policy_active() {
  if ((getuid() % 100000) < 10000) return false;
  int fd = static_cast<int>(syscall(__NR_openat, AT_FDCWD, "/proc/self/cmdline", O_RDONLY, 0));
  if (fd < 0) return false;
  char name[256];
  ssize_t n = syscall(__NR_read, fd, name, sizeof(name) - 1);
  syscall(__NR_close, fd);
  if (n <= 0) return false;
  name[n] = '\0';
  if (char* colon = strchr(name, ':')) *colon = '\0';
  if (name[0] == '\0') return false;
  if (yasvara_cmdline_is_zygote(name) || yasvara_cmdline_is_placeholder(name) ||
      yasvara_cmdline_is_collector(name)) {
    return false;
  }
  return true;
}
#endif

inline bool policy_surface_active() {
#if defined(getuid) && defined(syscall)
  return standalone_policy_active();
#else
  return yasvara_prop_is_non_collector_app_process();
#endif
}

// Sub-nanosecond prefix trie reject for >99.9% of paths. Strictly sequential left-to-right
// character checks guarantee zero out-of-bounds reads on short paths like "/p" or "/s".
bool matches_hidden_path(const char* pathname) {
  if (__predict_false(!pathname || reinterpret_cast<uintptr_t>(pathname) < 0x1000)) return false;
  if (pathname[0] != '/') return false;

  switch (pathname[1]) {
    case 's': {
      if (pathname[2] != 'y' || pathname[3] != 's') return false;
      if (pathname[4] == '/') {
        if (strncmp(pathname + 5, "fs/selinux/policy", 17) != 0) return false;
        char s = pathname[kPolicyPrefixLen];
        return s == '\0' || s == '.' || s == '-';
      }
      if (pathname[4] != 't' || pathname[5] != 'e' || pathname[6] != 'm') return false;
      const char* rest = pathname + 7;  // after "/system"
      if (*rest == '_') {
        if (strncmp(rest, "_ext/", 5) != 0) return false;
        rest += 5;
        return starts_with(rest, "framework/org.lineageos.platform") ||
               starts_with(rest, "overlay/Lineage") ||
               strcmp(rest, "bin/adb_root") == 0;
      }
      if (*rest != '/') return false;
      ++rest;  // after "/system/"
      switch (rest[0]) {
        case 'a':
          return strncmp(rest, "addon.d", 7) == 0 && (rest[7] == '\0' || rest[7] == '/');
        case 'f':
          if (strncmp(rest, "framework/", 10) != 0) return false;
          rest += 10;
          return starts_with(rest, "org.lineageos.platform") ||
                 (starts_with(rest, "oat/") &&
                  strstr(rest + 4, "org.lineageos.platform") != nullptr);
        case 'e':
          return starts_with(rest, "etc/permissions/org.lineageos.");
        case 'p':
          return starts_with(rest, "product/framework/org.lineageos.platform") ||
                 starts_with(rest, "product/overlay/Lineage");
        case 's':
          if (strncmp(rest, "system_ext/", 11) != 0) return false;
          rest += 11;
          return starts_with(rest, "framework/org.lineageos.platform") ||
                 starts_with(rest, "overlay/Lineage") ||
                 strcmp(rest, "bin/adb_root") == 0;
        default:
          return false;
      }
    }
    case 'v':
      return strncmp(pathname + 2, "endor/etc/selinux/", 18) == 0 &&
             pathname[kVendorSelinuxDirLen] != '\0';
    case 'o':
      return strncmp(pathname + 2, "dm/etc/selinux/", 15) == 0 &&
             pathname[kOdmSelinuxDirLen] != '\0';
    case 'p':
      if (pathname[2] != 'r' || pathname[3] != 'o' || pathname[4] != 'd' ||
          strncmp(pathname + 5, "uct/", 4) != 0) {
        return false;
      }
      return starts_with(pathname + 9, "overlay/Lineage") ||
             starts_with(pathname + 9, "framework/org.lineageos.platform");
    default:
      return false;
  }
}

enum DirKind : int {
  kDirNone = 0,
  kDirSystemRoot = 1,
  kDirSystemFramework = 2,
  kDirSystemPermissions = 3,
  kDirOverlay = 4,
  kDirSelinux = 5,
};

int classify_tracked_dir(const char* pathname) {
  if (__predict_false(!pathname || reinterpret_cast<uintptr_t>(pathname) < 0x1000)) return kDirNone;
  if (pathname[0] != '/') return kDirNone;
  switch (pathname[1]) {
    case 's':
      if (pathname[2] != 'y' || pathname[3] != 's' || pathname[4] != 't') return kDirNone;
      break;
    case 'p':
      if (pathname[2] != 'r' || pathname[3] != 'o' || pathname[4] != 'd') return kDirNone;
      break;
    case 'v':
      if (pathname[2] != 'e' || pathname[3] != 'n' || pathname[4] != 'd') return kDirNone;
      break;
    case 'o':
      if (pathname[2] != 'd' || pathname[3] != 'm' || pathname[4] != '/') return kDirNone;
      break;
    default:
      return kDirNone;
  }

  // Strip trailing slashes for normalization (except "/").
  size_t len = strlen(pathname);
  while (len > 1 && pathname[len - 1] == '/') --len;

  auto eq = [&](const char* lit, size_t lit_len) {
    return lit_len == len && memcmp(pathname, lit, len) == 0;
  };
#define DIR_EQ(lit) eq(lit, sizeof(lit) - 1)

  if (DIR_EQ("/system")) return kDirSystemRoot;
  if (DIR_EQ("/system/framework") || DIR_EQ("/system_ext/framework") ||
      DIR_EQ("/system/system_ext/framework") || DIR_EQ("/product/framework") ||
      DIR_EQ("/system/product/framework")) {
    return kDirSystemFramework;
  }
  if (DIR_EQ("/system/etc/permissions")) return kDirSystemPermissions;
  if (DIR_EQ("/product/overlay") || DIR_EQ("/system/product/overlay") ||
      DIR_EQ("/system_ext/overlay") || DIR_EQ("/system/system_ext/overlay")) {
    return kDirOverlay;
  }
  if (DIR_EQ("/vendor/etc/selinux") || DIR_EQ("/odm/etc/selinux")) {
    return kDirSelinux;
  }
#undef DIR_EQ
  return kDirNone;
}

bool should_hide_dirent_name(int kind, const char* dname) {
  if (!dname || dname[0] == '\0') return false;
  if (dname[0] == '.' && (dname[1] == '\0' || (dname[1] == '.' && dname[2] == '\0'))) {
    return false;
  }
  switch (kind) {
    case kDirSystemRoot:
      return strcmp(dname, "addon.d") == 0;
    case kDirSystemFramework:
      return starts_with(dname, "org.lineageos.platform");
    case kDirSystemPermissions:
      return starts_with(dname, "org.lineageos.");
    case kDirOverlay:
      return starts_with(dname, "Lineage");
    case kDirSelinux:
      return true;
    default:
      return false;
  }
}

constexpr size_t kMaxTrackedDirs = 8;
constexpr uint32_t kMaxTrackableFd = (1u << 24) - 1u;
// Packed as (uint32_t(fd) << 4) | uint32_t(kind). 0u = empty slot (kind is 1..5).
_Atomic(uint32_t) g_dir_entries[kMaxTrackedDirs] = {};
_Atomic(int) g_dir_live = 0;

void tracked_dir_remove(int fd) {
  if (fd < 0 || static_cast<uint32_t>(fd) > kMaxTrackableFd ||
      atomic_load_explicit(&g_dir_live, memory_order_relaxed) == 0) {
    return;
  }
  uint32_t target_fd = static_cast<uint32_t>(fd);
  for (size_t i = 0; i < kMaxTrackedDirs; ++i) {
    uint32_t cur = atomic_load_explicit(&g_dir_entries[i], memory_order_relaxed);
    if (cur == 0u || (cur >> 4) != target_fd) continue;
    if (atomic_compare_exchange_strong_explicit(&g_dir_entries[i], &cur, 0u,
                                                memory_order_relaxed, memory_order_relaxed)) {
      atomic_fetch_sub_explicit(&g_dir_live, 1, memory_order_relaxed);
    }
  }
}

void tracked_dir_add(int fd, int kind) {
  if (fd < 0 || static_cast<uint32_t>(fd) > kMaxTrackableFd || kind == kDirNone) return;
  uint32_t packed = (static_cast<uint32_t>(fd) << 4) | static_cast<uint32_t>(kind & 0xf);
  for (size_t i = 0; i < kMaxTrackedDirs; ++i) {
    uint32_t expected = 0u;
    if (atomic_compare_exchange_strong_explicit(&g_dir_entries[i], &expected, packed,
                                                memory_order_relaxed, memory_order_relaxed)) {
      atomic_fetch_add_explicit(&g_dir_live, 1, memory_order_relaxed);
      return;
    }
  }
  atomic_store_explicit(&g_dir_entries[0], packed, memory_order_relaxed);
}

int tracked_dir_kind(int fd) {
  if (fd < 0 || static_cast<uint32_t>(fd) > kMaxTrackableFd ||
      atomic_load_explicit(&g_dir_live, memory_order_relaxed) == 0) {
    return kDirNone;
  }
  uint32_t target_fd = static_cast<uint32_t>(fd);
  for (size_t i = 0; i < kMaxTrackedDirs; ++i) {
    uint32_t cur = atomic_load_explicit(&g_dir_entries[i], memory_order_relaxed);
    if (cur != 0u && (cur >> 4) == target_fd) {
      return static_cast<int>(cur & 0xfu);
    }
  }
  return kDirNone;
}

}  // namespace

bool yasvara_policy_should_deny(const char* pathname, int flags) {
  if (!matches_hidden_path(pathname)) return false;

  // Write and truncate attempts fall through to the real file and its real error.
  if ((flags & O_ACCMODE) != O_RDONLY) return false;
  if (flags & (O_CREAT | O_TMPFILE | O_TRUNC | O_EXCL)) return false;

  return policy_surface_active();
}

bool yasvara_policy_stat_should_deny(const char* pathname) {
  if (!matches_hidden_path(pathname)) return false;
  return policy_surface_active();
}

void yasvara_policy_open_record(int fd, const char* pathname) {
  if (fd < 0) return;
  tracked_dir_remove(fd);
  int kind = classify_tracked_dir(pathname);
  if (kind != kDirNone && policy_surface_active()) {
    tracked_dir_add(fd, kind);
  }
}

size_t yasvara_policy_getdents_filter(int fd, void* buf, size_t count) {
  if (!buf || reinterpret_cast<uintptr_t>(buf) < 0x1000) return count;
  constexpr size_t kMinEntry = offsetof(dirent, d_name);
  if (count < kMinEntry) return count;
  int kind = tracked_dir_kind(fd);
  if (kind == kDirNone) return count;
  if (!policy_surface_active()) return count;

  char* begin = static_cast<char*>(buf);
  char* keep = begin;
  for (size_t consumed = 0; count - consumed >= kMinEntry;) {
    dirent* entry = reinterpret_cast<dirent*>(begin + consumed);
    unsigned short reclen = entry->d_reclen;
    if (reclen < kMinEntry || reclen > count - consumed) break;
    if (!should_hide_dirent_name(kind, entry->d_name)) {
      if (keep != begin + consumed) memmove(keep, entry, reclen);
      keep += reclen;
    }
    consumed += reclen;
  }
  return static_cast<size_t>(keep - begin);
}
