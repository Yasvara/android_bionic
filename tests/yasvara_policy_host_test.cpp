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
#include <sys/syscall.h>
#include <unistd.h>
#include <initializer_list>

// Stub process identity (real getuid/syscall collide with glibc on the host),
// then compile the production translation unit directly.
static uid_t test_uid = 10000;
static const char* test_name = "example.app";

static uid_t host_getuid() {
  return test_uid;
}
static long host_syscall(long number, ...) {
  va_list args;
  va_start(args, number);
  if (number == __NR_openat) {
    (void)va_arg(args, int);
    assert(strcmp(va_arg(args, const char*), "/proc/self/cmdline") == 0);
    va_end(args);
    return 123;
  }
  if (number == __NR_read) {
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
  va_end(args);
  return 0;
}
#define getuid host_getuid
#define syscall host_syscall
#include "../libc/bionic/yasvara_policy_hide.cpp"
#undef getuid
#undef syscall

static size_t write_dirent(char* buffer, const char* name) {
  size_t length = offsetof(dirent, d_name) + strlen(name) + 1;
  length = (length + 7) & ~size_t(7);
  auto* entry = reinterpret_cast<dirent*>(buffer);
  memset(buffer, 0, length);
  entry->d_ino = 1;
  entry->d_off = 1;
  entry->d_reclen = static_cast<unsigned short>(length);
  entry->d_type = DT_REG;
  strcpy(entry->d_name, name);
  return length;
}

static void test_path_matcher() {
  test_uid = 10000;
  test_name = "example.app";
  assert(yasvara_policy_should_deny("/sys/fs/selinux/policy", O_RDONLY));
  assert(yasvara_policy_should_deny("/sys/fs/selinux/policy.cil", O_RDONLY));
  assert(yasvara_policy_should_deny("/vendor/etc/selinux/vendor_sepolicy.cil", O_RDONLY));
  assert(yasvara_policy_should_deny("/vendor/etc/selinux/plat_pub_versioned.cil", O_RDONLY));
  assert(yasvara_policy_should_deny("/odm/etc/selinux/precompiled_sepolicy", O_RDONLY));
  assert(yasvara_policy_should_deny("/system/addon.d", O_RDONLY));
  assert(yasvara_policy_should_deny("/system/addon.d/50-hosts.sh", O_RDONLY));
  assert(yasvara_policy_should_deny("/system/framework/org.lineageos.platform.jar", O_RDONLY));
  assert(yasvara_policy_should_deny("/system_ext/framework/org.lineageos.platform.jar", O_RDONLY));
  assert(yasvara_policy_should_deny("/product/framework/org.lineageos.platform-res.apk", O_RDONLY));
  assert(yasvara_policy_should_deny("/system/framework/oat/arm64/org.lineageos.platform.odex", O_RDONLY));
  assert(yasvara_policy_should_deny("/system/etc/permissions/org.lineageos.platform.xml", O_RDONLY));
  assert(yasvara_policy_should_deny("/product/overlay/LineageSettingsProviderOverlay.apk", O_RDONLY));
  assert(yasvara_policy_should_deny("/system/product/overlay/LineageSystemUIOverlay.apk", O_RDONLY));
  assert(yasvara_policy_should_deny("/system_ext/overlay/LineageOverlay.apk", O_RDONLY));
  assert(yasvara_policy_should_deny("/system_ext/bin/adb_root", O_RDONLY));

  assert(yasvara_policy_stat_should_deny("/vendor/etc/selinux/vendor_sepolicy.cil"));
  assert(yasvara_policy_stat_should_deny("/system/addon.d"));
  assert(!yasvara_policy_stat_should_deny("/data/user/0/example.app/files/db"));

  assert(!yasvara_policy_should_deny(nullptr, O_RDONLY));
  assert(!yasvara_policy_should_deny("", O_RDONLY));
  assert(!yasvara_policy_should_deny("policy", O_RDONLY));
  assert(!yasvara_policy_should_deny("/sys/fs/selinux/", O_RDONLY));
  assert(!yasvara_policy_should_deny("/vendor/etc/selinux/", O_RDONLY));
  assert(!yasvara_policy_should_deny("/sys/fs/selinux/policyx", O_RDONLY));
  assert(!yasvara_policy_should_deny("/sys/fs/selinux/policies", O_RDONLY));
  assert(!yasvara_policy_should_deny("/system/framework/framework.jar", O_RDONLY));
  assert(!yasvara_policy_should_deny("/product/overlay/NavigationBarMode3ButtonOverlay.apk", O_RDONLY));
  assert(!yasvara_policy_should_deny("/proc/self/cmdline", O_RDONLY));
  printf("PASS: test_path_matcher\n");
}

static void test_uid_scope() {
  for (uid_t uid : {uid_t(0), uid_t(1000), uid_t(2000), uid_t(9999)}) {
    test_uid = uid;
    assert(!yasvara_policy_should_deny("/sys/fs/selinux/policy", O_RDONLY));
    assert(!yasvara_policy_should_deny("/vendor/etc/selinux/vendor_sepolicy.cil", O_RDONLY));
    assert(!yasvara_policy_should_deny("/system/addon.d", O_RDONLY));
  }
  for (uid_t uid : {uid_t(10000), uid_t(15000), uid_t(99999), uid_t(199999)}) {
    test_uid = uid;
    assert(yasvara_policy_should_deny("/sys/fs/selinux/policy", O_RDONLY));
    assert(yasvara_policy_should_deny("/vendor/etc/selinux/vendor_sepolicy.cil", O_RDONLY));
    assert(yasvara_policy_should_deny("/system/addon.d", O_RDONLY));
  }
  printf("PASS: test_uid_scope\n");
}

static void test_flags() {
  test_uid = 10000;
  test_name = "example.app";
  assert(!yasvara_policy_should_deny("/sys/fs/selinux/policy", O_WRONLY));
  assert(!yasvara_policy_should_deny("/sys/fs/selinux/policy", O_RDWR));
  assert(!yasvara_policy_should_deny("/sys/fs/selinux/policy", O_RDONLY | O_CREAT));
  assert(!yasvara_policy_should_deny("/sys/fs/selinux/policy", O_RDONLY | O_TRUNC));
  assert(!yasvara_policy_should_deny("/sys/fs/selinux/policy", O_RDONLY | O_EXCL));
  assert(yasvara_policy_should_deny("/sys/fs/selinux/policy", O_RDONLY));
  assert(yasvara_policy_should_deny("/sys/fs/selinux/policy", O_RDONLY | O_CLOEXEC));
  assert(yasvara_policy_should_deny("/sys/fs/selinux/policy", O_RDONLY | O_NONBLOCK));
  printf("PASS: test_flags\n");
}

static void test_process_scope() {
  test_uid = 10000;
  test_name = "com.google.android.gms.unstable";
  assert(!yasvara_policy_should_deny("/sys/fs/selinux/policy", O_RDONLY));
  test_name = "zygote64";
  assert(!yasvara_policy_should_deny("/sys/fs/selinux/policy", O_RDONLY));
  test_name = "app_process64";
  assert(!yasvara_policy_should_deny("/sys/fs/selinux/policy", O_RDONLY));
  test_name = "usap64";
  assert(!yasvara_policy_should_deny("/sys/fs/selinux/policy", O_RDONLY));
  test_name = "<pre-initialized>";
  assert(!yasvara_policy_should_deny("/sys/fs/selinux/policy", O_RDONLY));
  // Regression: app_zygote (*_zygote) must not fail FileDescriptorInfo::ReopenOrDetach on fork
  test_name = "com.eltavine.duckdetector_zygote";
  assert(!yasvara_policy_should_deny("/system/framework/org.lineageos.platform-res.apk", O_RDONLY));
  assert(!yasvara_policy_stat_should_deny("/system/framework/org.lineageos.platform-res.apk"));
  test_name = "webview_zygote";
  assert(!yasvara_policy_should_deny("/system/framework/org.lineageos.platform-res.apk", O_RDONLY));
  test_name = "app.duck.com";
  assert(yasvara_policy_should_deny("/sys/fs/selinux/policy", O_RDONLY));
  assert(yasvara_policy_should_deny("/vendor/etc/selinux/vendor_sepolicy.cil", O_RDONLY));
  test_name = "com.example.app:worker";
  assert(yasvara_policy_should_deny("/sys/fs/selinux/policy", O_RDONLY));
  test_name = "";
  assert(!yasvara_policy_should_deny("/sys/fs/selinux/policy", O_RDONLY));
  printf("PASS: test_process_scope\n");
}

static void test_getdents_filter() {
  test_uid = 10000;
  test_name = "app.duck.com";

  alignas(dirent) char buf[1024];
  size_t total = 0;
  total += write_dirent(buf + total, ".");
  total += write_dirent(buf + total, "..");
  total += write_dirent(buf + total, "addon.d");
  size_t bin_len = write_dirent(buf + total, "bin");
  total += bin_len;

  yasvara_policy_open_record(42, "/system");
  size_t filtered = yasvara_policy_getdents_filter(42, buf, total);
  assert(filtered < total);
  bool saw_addon = false;
  bool saw_bin = false;
  for (size_t off = 0; off < filtered;) {
    auto* d = reinterpret_cast<dirent*>(buf + off);
    if (strcmp(d->d_name, "addon.d") == 0) saw_addon = true;
    if (strcmp(d->d_name, "bin") == 0) saw_bin = true;
    off += d->d_reclen;
  }
  assert(!saw_addon && saw_bin);

  // Reusing fd 42 for an ordinary directory stops filtering immediately.
  yasvara_policy_open_record(42, "/data/local/tmp");
  total = write_dirent(buf, "addon.d");
  assert(yasvara_policy_getdents_filter(42, buf, total) == total);
  printf("PASS: test_getdents_filter\n");
}

int main() {
  test_path_matcher();
  test_uid_scope();
  test_flags();
  test_process_scope();
  test_getdents_filter();
  printf("ALL POLICY TESTS PASSED\n");
  return 0;
}
