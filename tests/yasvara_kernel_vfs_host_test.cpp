// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
// Standalone host harness exercising the exact kernel VFS/procfs hiding & normalization header
// (kernel/xiaomi/sm8735/include/linux/yasvara_hide.h); run via yasvara_prop_host_test.py.

#include <assert.h>
#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef uint32_t u32;
typedef uint64_t u64;

#define OVERLAYFS_SUPER_MAGIC 0x794c7630UL
#define EROFS_SUPER_MAGIC_V1 0xe0f5e1e2UL
#define TMPFS_MAGIC 0x01021994UL
#define EXT4_SUPER_MAGIC 0xef53UL
#define PROC_SUPER_MAGIC 0x9fa0UL

#define ST_RDONLY 0x0001L
#define ST_NOSUID 0x0002L
#define ST_NOATIME 0x0400L
#define ST_VALID 0x0020L

struct kstatfs {
  long f_type;
  long f_bsize;
  u64 f_blocks;
  u64 f_bfree;
  u64 f_bavail;
  u64 f_files;
  u64 f_ffree;
  struct {
    int val[2];
  } f_fsid;
  long f_namelen;
  long f_frsize;
  long f_flags;
  long f_spare[4];
};

static inline bool host_is_app_uid(uint32_t uid) {
  return (uid % 100000U) >= 10000U;
}

#include "../../kernel/xiaomi/sm8735/include/linux/yasvara_hide.h"

namespace {

void test_uid_gate() {
  assert(!host_is_app_uid(0));       // root
  assert(!host_is_app_uid(1000));    // system_server
  assert(!host_is_app_uid(2000));    // shell
  assert(!host_is_app_uid(9999));    // top system uid
  assert(host_is_app_uid(10000));    // first app uid
  assert(host_is_app_uid(10150));    // typical gms uid (u0_a150)
  assert(host_is_app_uid(90000));    // app_zygote
  assert(host_is_app_uid(99000));    // isolated_app
  assert(!host_is_app_uid(100000));  // secondary user system space 0
  assert(!host_is_app_uid(101000));  // secondary user system
  assert(!host_is_app_uid(109999));  // secondary user max system uid
  assert(host_is_app_uid(110000));   // secondary user first app uid
  assert(host_is_app_uid(110150));   // secondary user app uid
}

void test_vma_marker_matching() {
  const char* forbidden[] = {
      "libxposed_art.so",
      "libLSPOSED.so",
      "/data/local/tmp/lsplant.dex",
      "/memfd:lspatch (deleted)",
      "ChsBufferHook.jar",
      "/data/adb/modules/foo/libDobby.so",
      "libSandHook_arm64.so",
      "LIBPINE.SO",
      "/data/user/0/pkg/cache/xposed_dir/helper.so",
  };
  for (const char* s : forbidden) {
    assert(yasvara_is_forbidden_vma_str_n(s, 4096));
  }

  const char* allowed[] = {
      "libc.so",
      "framework.jar",
      "base.apk",
      "/system/lib64/libart.so",
      "/apex/com.android.runtime/lib64/bionic/libc.so",
      "/data/app/~~abc==/com.google.android.gms-xyz/oat/arm64/base.odex",
      "[vdso]",
      "[anon:dalvik-jit-code-cache]",
      "xpose",      // 1 char too short
      "lspos",      // partial prefix
      "libdobb",    // partial prefix
      "chsbuf",     // partial prefix
      "",
      nullptr,
  };
  for (const char* s : allowed) {
    assert(!yasvara_is_forbidden_vma_str_n(s, 4096));
  }

  // Bounded length must stop cleanly without over-reading.
  const char partial[] = {'x', 'p', 'o', 's', 'e', 'd'};
  assert(!yasvara_is_forbidden_vma_str_n(partial, 5));
  assert(yasvara_is_forbidden_vma_str_n(partial, 6));
  assert(yasvara_is_forbidden_vma_str_n("abcXPOSEDxyz", 32));
}

void test_smap_exec_folding() {
  unsigned long shared_clean = 128;
  unsigned long shared_dirty = 24;
  unsigned long private_clean = 64;
  unsigned long private_dirty = 16;
  unsigned long swap = 12;
  unsigned long swap_shared = 8;
  u64 pss_dirty = 4096ULL << 8;
  u64 swap_pss = 2048ULL << 8;
  unsigned long rss = shared_clean + shared_dirty + private_clean + private_dirty;

  yasvara_fold_exec_smap_fields(&shared_clean, &shared_dirty, &private_clean,
                                &private_dirty, &swap, &swap_shared,
                                &pss_dirty, &swap_pss);

  assert(shared_dirty == 0);
  assert(private_dirty == 0);
  assert(shared_clean == 152);
  assert(private_clean == 80);
  assert(shared_clean + shared_dirty + private_clean + private_dirty == rss);
  assert(swap == 0);
  assert(swap_shared == 0);
  assert(pss_dirty == 0);
  assert(swap_pss == 0);
}

void test_mount_filtering_and_ro() {
  // Overlay fstypes are always hidden for apps.
  assert(yasvara_should_hide_mount_parts("overlay", "/", "/system", "overlay"));
  assert(yasvara_should_hide_mount_parts("overlayfs", "/", "/vendor", "overlayfs"));

  // tmpfs mounted at /sbin is hidden, normal tmpfs mounts remain visible.
  assert(yasvara_should_hide_mount_parts("tmpfs", "/", "/sbin", "tmpfs"));
  assert(yasvara_should_hide_mount_parts("tmpfs", "/", "/sbin/.magisk", "tmpfs"));
  assert(!yasvara_should_hide_mount_parts("tmpfs", "/", "/apex", "tmpfs"));
  assert(!yasvara_should_hide_mount_parts("tmpfs", "/", "/mnt", "tmpfs"));

  // All 11 forbidden mount markers across target / devname / mnt_root.
  assert(yasvara_should_hide_mount_parts("f2fs", "/", "/mnt/scratch", "/dev/block/dm-0"));
  assert(yasvara_should_hide_mount_parts("ext4", "/", "/mnt/rw", "/dev/block/mapper/scratch"));
  assert(yasvara_should_hide_mount_parts("ext4", "/", "/data/local/m", "/dev/block/overlayfs_loop"));
  assert(yasvara_should_hide_mount_parts("ext4", "/", "/debug_ramdisk/m", "/data/adb/modules.img"));
  assert(yasvara_should_hide_mount_parts("f2fs", "/", "/data/adb/modules", "/dev/block/dm-9"));
  assert(yasvara_should_hide_mount_parts("tmpfs", "/", "/dev/Magisk", "magisk"));
  assert(yasvara_should_hide_mount_parts("tmpfs", "/", "/mnt/KernelSU", "KSU"));
  assert(yasvara_should_hide_mount_parts("tmpfs", "/", "/mnt/APatch", "apatch"));
  assert(yasvara_should_hide_mount_parts("tmpfs", "/", "/debug_ramdisk", "tmpfs"));
  assert(yasvara_should_hide_mount_parts("ext4", "/", "/patch_hw", "/dev/block/by-name/patch_hw"));
  assert(yasvara_should_hide_mount_parts("tmpfs", "/", "/dev/meta_hybird_mnt", "tmpfs"));
  // Bind mount sourced from /data/adb/... where /data is its own superblock.
  assert(yasvara_should_hide_mount_parts("f2fs", "/adb/modules/foo/system/lib64",
                                         "/system/lib64/libfoo.so", "/dev/block/dm-9"));

  // Legitimate Android mounts remain visible (including /dev/usb-ffs/adb).
  assert(!yasvara_should_hide_mount_parts("erofs", "/", "/", "/dev/block/dm-3"));
  assert(!yasvara_should_hide_mount_parts("erofs", "/", "/system_ext", "/dev/block/dm-5"));
  assert(!yasvara_should_hide_mount_parts("ext4", "/", "/apex/com.android.art", "/dev/block/dm-48"));
  assert(!yasvara_should_hide_mount_parts("functionfs", "/", "/dev/usb-ffs/adb", "adb"));
  assert(!yasvara_should_hide_mount_parts("f2fs", "/", "/data", "/dev/block/dm-50"));

  // System partition ro normalization targets.
  const char* ro_targets[] = {
      "/", "/system", "/system/apex", "/vendor", "/product",
      "/system_ext", "/odm", "/apex", "/apex/com.android.runtime",
      "/system_dlkm", "/vendor_dlkm",
  };
  for (const char* t : ro_targets) {
    assert(yasvara_is_system_mount_path(t));
  }
  const char* non_ro_targets[] = {
      "/data", "/data/system", "/mnt/vendor", "/sdcard", "/system_other", nullptr, "",
  };
  for (const char* t : non_ro_targets) {
    assert(!yasvara_is_system_mount_path(t));
  }
}

void test_statfs_normalization() {
  struct kstatfs st = {};
  st.f_type = (long)OVERLAYFS_SUPER_MAGIC;
  st.f_bsize = 4096;
  st.f_blocks = 10000;
  st.f_bfree = 4321;
  st.f_bavail = 4000;
  st.f_flags = ST_VALID | ST_NOATIME;

  // Non-app UID sees raw kernel statfs untouched.
  struct kstatfs daemon_copy = st;
  yasvara_normalize_kstatfs(&daemon_copy, false);
  assert((unsigned long)daemon_copy.f_type == OVERLAYFS_SUPER_MAGIC);
  assert(daemon_copy.f_bfree == 4321);
  assert(daemon_copy.f_bavail == 4000);
  assert(daemon_copy.f_flags == (ST_VALID | ST_NOATIME));

  // App UID observes EROFS_SUPER_MAGIC_V1, ST_RDONLY, and zero free/avail blocks.
  struct kstatfs app_copy = st;
  yasvara_normalize_kstatfs(&app_copy, true);
  assert((unsigned long)app_copy.f_type == EROFS_SUPER_MAGIC_V1);
  assert((app_copy.f_flags & ST_RDONLY) != 0);
  assert((app_copy.f_flags & ST_NOATIME) != 0);
  assert(app_copy.f_bfree == 0);
  assert(app_copy.f_bavail == 0);

  // Non-overlay filesystems (ext4, procfs, tmpfs) are unmodified for apps.
  struct kstatfs ext4_st = st;
  ext4_st.f_type = (long)EXT4_SUPER_MAGIC;
  yasvara_normalize_kstatfs(&ext4_st, true);
  assert((unsigned long)ext4_st.f_type == EXT4_SUPER_MAGIC);
  assert(ext4_st.f_bfree == 4321);
  assert(ext4_st.f_bavail == 4000);
  assert(ext4_st.f_flags == (ST_VALID | ST_NOATIME));
}

}  // namespace

int main() {
  test_uid_gate();
  test_vma_marker_matching();
  test_smap_exec_folding();
  test_mount_filtering_and_ro();
  test_statfs_normalization();
  printf("PASS: yasvara_kernel_vfs_host_test\n");
  return 0;
}

