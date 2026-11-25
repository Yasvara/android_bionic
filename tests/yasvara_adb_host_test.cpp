/*
 * SPDX-FileCopyrightText: The Yasvara Project
 * SPDX-License-Identifier: Apache-2.0
 */

#include <assert.h>
#include <dirent.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <unistd.h>
#include <initializer_list>

// Stub process identity (real getuid/syscall collide with glibc on the host) and the hidden
// syscall entry point the production fstatat() wrapper resolves, then compile the production
// translation unit directly.
static uid_t test_uid = 10000;
static const char* test_name = "example.app";
static pid_t test_pid = 1;
static int raw_openat_calls = 0;
static int raw_read_calls = 0;
static int raw_close_calls = 0;

static void reset_syscall_counts() {
  raw_openat_calls = 0;
  raw_read_calls = 0;
  raw_close_calls = 0;
}

static uid_t host_getuid() {
  return test_uid;
}

static pid_t host_getpid() {
  return test_pid;
}

static void set_identity(uid_t uid, const char* name) {
  test_uid = uid;
  test_name = name;
  ++test_pid;
}

static long host_syscall(long number, ...) {
  va_list args;
  va_start(args, number);
  if (number == __NR_openat) {
    ++raw_openat_calls;
    (void)va_arg(args, int);
    assert(strcmp(va_arg(args, const char*), "/proc/self/cmdline") == 0);
    va_end(args);
    return 123;
  }
  if (number == __NR_read) {
    ++raw_read_calls;
    assert(va_arg(args, int) == 123);
    char* out = va_arg(args, char*);
    size_t size = va_arg(args, size_t);
    size_t len = strlen(test_name) + 1;
    if (len > size) len = size;
    memcpy(out, test_name, len);
    va_end(args);
    return len;
  }
  assert(number == __NR_close);
  ++raw_close_calls;
  va_end(args);
  return 0;
}
#define getuid host_getuid
#define getpid host_getpid
#define syscall host_syscall

extern "C" int __fdstatat_raw(int fd, const char* path, struct stat* buf, int flags) {
  (void)fd;
  (void)path;
  (void)buf;
  (void)flags;
  return 0;
}

#define YASVARA_ADB_STANDALONE_TEST 1
#include "../libc/bionic/yasvara_adb_hide.cpp"
#undef YASVARA_ADB_STANDALONE_TEST
#undef getuid
#undef getpid
#undef syscall

static size_t entry_bytes(const char* name) {
  size_t length = offsetof(dirent, d_name) + strlen(name) + 1;
  return (length + 7) & ~size_t(7);
}

static size_t write_entry(char* buffer, const char* name) {
  size_t length = entry_bytes(name);
  length = (length + 7) & ~size_t(7);
  auto* entry = reinterpret_cast<dirent*>(buffer);
  memset(buffer, 0, length);
  entry->d_ino = 1;
  entry->d_off = 1;
  entry->d_reclen = static_cast<unsigned short>(length);
  entry->d_type = DT_DIR;
  strcpy(entry->d_name, name);
  return length;
}

static void test_open_absent() {
  set_identity(10000, "example.app");
  assert(yasvara_adb_open_absent("/dev/socket/adbd"));
  assert(yasvara_adb_open_absent("/dev/socket/adbd.secure"));
  assert(!yasvara_adb_open_absent("/dev/socket"));
  assert(!yasvara_adb_open_absent("/dev/socket/logd"));
  assert(!yasvara_adb_open_absent("/dev/socket/adbdx"));
  assert(!yasvara_adb_open_absent("/dev/socket/adbd/../logd"));
  assert(!yasvara_adb_open_absent("adbd"));
  assert(!yasvara_adb_open_absent(nullptr));
  assert(!yasvara_adb_open_absent(""));
  printf("PASS: test_open_absent\n");
}

static void test_uid_scope() {
  for (uid_t uid : {uid_t(0), uid_t(1000), uid_t(2000), uid_t(9999)}) {
    set_identity(uid, test_name);
    assert(!yasvara_adb_open_absent("/dev/socket/adbd"));
    assert(!yasvara_adb_stat_absent("/dev/socket/adbd", AT_FDCWD));
  }
  for (uid_t uid : {uid_t(10000), uid_t(15000), uid_t(99999), uid_t(199999)}) {
    set_identity(uid, test_name);
    assert(yasvara_adb_open_absent("/dev/socket/adbd"));
    assert(yasvara_adb_stat_absent("/dev/socket/adbd", AT_FDCWD));
  }
  printf("PASS: test_uid_scope\n");
}

static void test_process_scope() {
  const char* const active[] = {"example.app", "com.google.android.gms.unstable",
                                "com.example.app:worker"};
  for (const char* name : active) {
    set_identity(10000, name);
    assert(yasvara_adb_open_absent("/dev/socket/adbd"));
    assert(yasvara_adb_stat_absent("/dev/socket/adbd", AT_FDCWD));
  }
  const char* const dormant[] = {"zygote", "zygote64", "usap64", "app_process64",
                                 "<pre-initialized>", ""};
  for (const char* name : dormant) {
    set_identity(10000, name);
    assert(!yasvara_adb_open_absent("/dev/socket/adbd"));
    assert(!yasvara_adb_stat_absent("/dev/socket/adbd", AT_FDCWD));
  }
  set_identity(10000, "example.app");
  printf("PASS: test_process_scope\n");
}

static void test_dirents_filter() {
  set_identity(10000, "example.app");

  char buffer[512];
  size_t total = 0;
  total += write_entry(buffer + total, ".");
  total += write_entry(buffer + total, "..");
  total += write_entry(buffer + total, "one");
  total += write_entry(buffer + total, "adbd");
  total += write_entry(buffer + total, "adbd.secure");
  total += write_entry(buffer + total, "two");
  total += write_entry(buffer + total, "init");

  // The probe's own absent_probe_<hex> control name and the adbd flows:
  yasvara_adb_open_record(5, "/dev/socket");
  size_t kept = yasvara_adb_getdents_filter(5, buffer, total);
  assert(kept == total - entry_bytes("adbd") - entry_bytes("adbd.secure"));

  const char* names[] = {".", "..", "one", "two", "init"};
  size_t name_count = sizeof(names) / sizeof(names[0]);
  size_t seen = 0;
  for (size_t offset = 0; offset < kept;) {
    auto* entry = reinterpret_cast<dirent*>(buffer + offset);
    assert(offset + entry->d_reclen <= kept);
    assert(strcmp(entry->d_name, names[seen]) == 0);
    ++seen;
    offset += entry->d_reclen;
  }
  assert(seen == name_count);

  // A descriptor that libc did not open on the hidden directory stays unfiltered.
  total = 0;
  total += write_entry(buffer + total, "one");
  total += write_entry(buffer + total, "adbd");
  assert(yasvara_adb_getdents_filter(6, buffer, total) == total);
  // Re-registering the same descriptor number for a different path clears the registration.
  total = 0;
  total += write_entry(buffer + total, "one");
  total += write_entry(buffer + total, "adbd");
  yasvara_adb_open_record(5, "/data/data");
  assert(yasvara_adb_getdents_filter(5, buffer, total) == total);
  yasvara_adb_open_record(5, "/dev/socket");
  printf("PASS: test_dirents_filter\n");
}

static void test_tracking_eviction() {
  set_identity(10000, "example.app");
  // Prior tests deterministically left fd 5 resident in the first slot; slots fill in order
  // and a full-table add replaces that slot's current resident.
  char buffer[512];
  size_t total = 0;
  total += write_entry(buffer + total, "one");
  total += write_entry(buffer + total, "adbd");

  for (int fd = 20; fd < 27; ++fd) {
    yasvara_adb_open_record(fd, "/dev/socket");  // fills the remaining slots
  }
  yasvara_adb_open_record(27, "/dev/socket");
  assert(yasvara_adb_getdents_filter(5, buffer, total) == total);   // displaced
  assert(yasvara_adb_getdents_filter(20, buffer, total) < total);   // kept
  yasvara_adb_open_record(28, "/dev/socket");
  assert(yasvara_adb_getdents_filter(27, buffer, total) == total);  // displaced
  assert(yasvara_adb_getdents_filter(28, buffer, total) < total);   // kept
  assert(yasvara_adb_getdents_filter(21, buffer, total) < total);   // kept

  // Retire the registrations so later tests do not inherit a full registry.
  for (int fd = 20; fd <= 28; ++fd) {
    yasvara_adb_open_record(fd, "/tmp");
  }
  printf("PASS: test_tracking_eviction\n");
}

static void test_stat_absent() {
  set_identity(10000, "example.app");
  assert(yasvara_adb_stat_absent("/dev/socket/adbd", AT_FDCWD));
  assert(yasvara_adb_stat_absent("/dev/socket/adbd.secure", AT_FDCWD));
  assert(!yasvara_adb_stat_absent("/dev/socket", AT_FDCWD));
  assert(!yasvara_adb_stat_absent("/dev/socket/logd", AT_FDCWD));
  assert(!yasvara_adb_stat_absent("adbd", AT_FDCWD));
  assert(!yasvara_adb_stat_absent(nullptr, AT_FDCWD));
  assert(!yasvara_adb_stat_absent("", AT_FDCWD));

  // Relative to a recorded /dev/socket descriptor, the basename decides; /dev/socket has no
  // subdirs anyway, so a deep adbd reference fails with ENOENT for real and for the story.
  yasvara_adb_open_record(7, "/dev/socket");
  assert(yasvara_adb_stat_absent("adbd", 7));
  assert(yasvara_adb_stat_absent("adbd.secure", 7));
  assert(yasvara_adb_stat_absent("sub/dir/adbd", 7));
  assert(!yasvara_adb_stat_absent("logd", 7));
  assert(!yasvara_adb_stat_absent("adbd", AT_FDCWD));
  yasvara_adb_open_record(7, "/tmp");
  assert(!yasvara_adb_stat_absent("adbd", 7));
  printf("PASS: test_stat_absent\n");
}

static void test_connect_refused() {
  set_identity(10000, "example.app");

  sockaddr_un probe{};
  probe.sun_family = AF_UNIX;
  probe.sun_path[0] = '\0';
  memcpy(probe.sun_path + 1, "jdwp-control", 12);
  const socklen_t probe_len = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + 13);
  assert(yasvara_adb_connect_refused(&probe, probe_len));
  // A full sockaddr_un appends NUL bytes to the abstract name, so it is a different address.
  assert(!yasvara_adb_connect_refused(&probe, sizeof(probe)));

  // Any other abstract address stays reachable: hiding limited to the one listener name.
  sockaddr_un other{};
  other.sun_family = AF_UNIX;
  other.sun_path[0] = '\0';
  memcpy(other.sun_path + 1, "adbd", 4);
  assert(!yasvara_adb_connect_refused(&other, probe_len));  // shorter length must not name it

  sockaddr_un longer{};
  longer.sun_family = AF_UNIX;
  longer.sun_path[0] = '\0';
  memcpy(longer.sun_path + 1, "jdwp-control-extra", 18);
  const socklen_t longer_len =
      static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + 1 + 18);
  assert(!yasvara_adb_connect_refused(&longer, longer_len));

  assert(!yasvara_adb_connect_refused(nullptr, probe_len));
  assert(!yasvara_adb_connect_refused(&probe, probe_len - 1));

  sockaddr inet{};
  inet.sa_family = AF_INET;
  assert(!yasvara_adb_connect_refused(&inet, sizeof(inet)));
  assert(!yasvara_adb_connect_refused(&probe, 1));
  printf("PASS: test_connect_refused\n");
}

static void test_syscall_budget() {
  // Non-candidates must not read /proc/self/cmdline.
  set_identity(10000, "example.app");
  reset_syscall_counts();
  assert(!yasvara_adb_open_absent("/dev/socket/logd"));
  assert(!yasvara_adb_stat_absent("/dev/socket/logd", AT_FDCWD));
  assert(!yasvara_adb_stat_absent("/data/local/tmp", AT_FDCWD));
  sockaddr inet{};
  inet.sa_family = AF_INET;
  assert(!yasvara_adb_connect_refused(&inet, sizeof(inet)));
  assert(raw_openat_calls == 0 && raw_read_calls == 0 && raw_close_calls == 0);

  // A hidden name pays exactly one open/read/close, then the pid cache makes it free.
  assert(yasvara_adb_stat_absent("/dev/socket/adbd", AT_FDCWD));
  assert(raw_openat_calls == 1 && raw_read_calls == 1 && raw_close_calls == 1);
  reset_syscall_counts();
  assert(yasvara_adb_stat_absent("/dev/socket/adbd.secure", AT_FDCWD));
  assert(raw_openat_calls == 0 && raw_read_calls == 0 && raw_close_calls == 0);

  // System uids are rejected before the cmdline read.
  set_identity(1000, "system_server");
  reset_syscall_counts();
  assert(!yasvara_adb_stat_absent("/dev/socket/adbd", AT_FDCWD));
  assert(raw_openat_calls == 0 && raw_read_calls == 0 && raw_close_calls == 0);

  // A placeholder is not cached: the app can be renamed after fork.
  set_identity(10000, "app_process64");
  reset_syscall_counts();
  assert(!yasvara_adb_stat_absent("/dev/socket/adbd", AT_FDCWD));
  assert(raw_openat_calls == 1 && raw_read_calls == 1 && raw_close_calls == 1);
  reset_syscall_counts();
  assert(!yasvara_adb_stat_absent("/dev/socket/adbd", AT_FDCWD));
  assert(raw_openat_calls == 1 && raw_read_calls == 1 && raw_close_calls == 1);

  // The connect probe pays once for a real candidate and nothing for other addresses.
  set_identity(10000, "example.app");
  reset_syscall_counts();
  sockaddr_un probe{};
  probe.sun_family = AF_UNIX;
  probe.sun_path[0] = '\0';
  memcpy(probe.sun_path + 1, "jdwp-control", 12);
  const socklen_t probe_len = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + 13);
  assert(yasvara_adb_connect_refused(&probe, probe_len));
  assert(raw_openat_calls == 1 && raw_read_calls == 1 && raw_close_calls == 1);
  reset_syscall_counts();
  assert(yasvara_adb_connect_refused(&probe, probe_len));
  assert(raw_openat_calls == 0 && raw_read_calls == 0 && raw_close_calls == 0);

  // open_record touches identity only for the hidden directory, and the cache covers repeats.
  set_identity(10000, "example.app");
  reset_syscall_counts();
  yasvara_adb_open_record(9, "/tmp");
  assert(raw_openat_calls == 0 && raw_read_calls == 0 && raw_close_calls == 0);
  yasvara_adb_open_record(9, "/dev/socket");
  assert(raw_openat_calls == 1 && raw_read_calls == 1 && raw_close_calls == 1);
  reset_syscall_counts();
  yasvara_adb_open_record(9, "/dev/socket");
  assert(raw_openat_calls == 0 && raw_read_calls == 0 && raw_close_calls == 0);

  printf("PASS: test_syscall_budget\n");
}

int main() {
  test_open_absent();
  test_uid_scope();
  test_process_scope();
  test_dirents_filter();
  test_tracking_eviction();
  test_stat_absent();
  test_connect_refused();
  test_syscall_budget();
  printf("ALL ADB TESTS PASSED\n");
  return 0;
}
