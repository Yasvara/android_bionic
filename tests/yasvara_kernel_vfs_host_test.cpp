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

typedef uint8_t u8;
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
      "/system_ext/lib64/libyasvara_kait.so",
      "/system_ext/framework/yasvara-kait.jar",
      "/system_ext/framework/oat/arm64/yasvara-kait.odex",
      "u:object_r:yasvara_integrity_prop:s0",
      "u:object_r:yasvara_pif_prop:s0",
      "u:object_r:yasvara_akar_gen_prop:s0",
      "u:object_r:custom_version_prop:s0",
      "u:object_r:pentas_prop:s0",
      "u:object_r:alih_scan_prop:s0",
      "u:object_r:lepas_prop:s0",
      "u:object_r:hentak_scan_prop:s0",
      "u:object_r:legal_url_prop:s0",
      "/dev/__properties__/u:object_r:yasvara_integrity_prop:s0",
      "/dev/__properties__/u:object_r:yasvara_pif_prop:s0",
      "/dev/__properties__/u:object_r:custom_version_prop:s0",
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
      "/data/app/~~xyz==/com.shopee.id-1/lib/arm64/libshpssdk_bank.so",
      "/product/overlay/GoogleWebViewOverlay/GoogleWebViewOverlay.apk",
      "/product/overlay/GmsConfigOverlay/GmsConfigOverlay.apk",
      "u:object_r:build_prop:s0",
      "u:object_r:default_prop:s0",
      "/dev/__properties__/u:object_r:build_prop:s0",
      "/dev/__properties__/u:object_r:default_prop:s0",
      "/dev/__properties__/property_info",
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

  // Fast mount-visibility resolution for fdinfo / statx / stat st_dev / maps / mountinfo parent:
  // Mirrors live overlayfs topology on onyx (system=82->59, system_ext=71->70, vendor=75->74,
  // firmware_mnt=143 parent 75->74).
  struct SimMount {
    int mnt_id;
    u64 mnt_id_unique;
    u32 s_dev;
    const char* fstype;
    const char* devname;
    const char* root_name;
    const char* mp_name;
    bool mp_is_parent_root;
    const SimMount* parent;
  };
  auto resolve_visible = [](const SimMount* orig, bool* redirected, bool* same_root) {
    const SimMount* cur = orig;
    *same_root = true;
    for (int depth = 0; depth < 32; ++depth) {
      if (!yasvara_is_mount_hidden_fast(cur->fstype, cur->devname, cur->root_name, cur->mp_name)) {
        break;
      }
      if (!cur->parent || cur->parent == cur) break;
      if (!cur->mp_is_parent_root) *same_root = false;
      cur = cur->parent;
    }
    *redirected = (cur != orig);
    return cur;
  };

  SimMount root_erofs = {59, 5900, 0xfe04, "erofs", "/dev/block/dm-4", "/", "/", true, nullptr};
  root_erofs.parent = &root_erofs;
  SimMount sys_ovl = {82, 8200, 0x0019, "overlay", "overlay", "/", "system", false, &root_erofs};
  SimMount sysext_erofs = {70, 7000, 0xfe05, "erofs", "/dev/block/dm-5", "/", "system_ext", false, &root_erofs};
  SimMount sysext_ovl = {71, 7100, 0x001c, "overlay", "overlay", "/", "system_ext", true, &sysext_erofs};
  SimMount vendor_erofs = {74, 7400, 0xfe06, "erofs", "/dev/block/dm-6", "/", "vendor", false, &root_erofs};
  SimMount vendor_ovl = {75, 7500, 0x0022, "overlay", "overlay", "/", "vendor", true, &vendor_erofs};
  SimMount vendor_fw = {143, 14300, 0x1032b, "vfat", "/dev/block/sde40", "/", "firmware_mnt", false, &vendor_ovl};
  SimMount data_f2fs = {95, 9500, 0xfe32, "f2fs", "/dev/block/dm-50", "/", "data", false, &root_erofs};

  bool redir = false, same_root = false;
  // /system/framework/framework.jar on hidden overlay 82 -> visible root erofs 59 (not mount root).
  const SimMount* vis_sys = resolve_visible(&sys_ovl, &redir, &same_root);
  assert(redir && !same_root && vis_sys->mnt_id == 59 && vis_sys->mnt_id_unique == 5900 && vis_sys->s_dev == 0xfe04);

  // /system_ext/priv-app on hidden overlay 71 -> visible system_ext erofs 70 (still mount root).
  const SimMount* vis_sysext = resolve_visible(&sysext_ovl, &redir, &same_root);
  assert(redir && same_root && vis_sysext->mnt_id == 70 && vis_sysext->s_dev == 0xfe05);

  // /vendor/firmware_mnt (143) itself is visible, while its hidden overlay parent 75 -> 74.
  const SimMount* vis_fw = resolve_visible(&vendor_fw, &redir, &same_root);
  assert(!redir && vis_fw->mnt_id == 143);
  const SimMount* vis_fw_parent = resolve_visible(vendor_fw.parent, &redir, &same_root);
  assert(redir && vis_fw_parent->mnt_id == 74 && vis_fw_parent->mnt_id_unique == 7400);

  // Normal visible /data mount stays untouched.
  const SimMount* vis_data = resolve_visible(&data_f2fs, &redir, &same_root);
  assert(!redir && vis_data->mnt_id == 95 && vis_data->s_dev == 0xfe32);

  // Zygote-lineage SELinux SID matching prevents linker64 (st_dev, st_ino) double-loads
  // of preloaded libraries (e.g. libEGL.so / libEGL_adreno.so in Chrome GPU process):
  // zygote, webview_zygote, zygote_next, and all direct zygote children (system_server,
  // Settings, Phone, Bluetooth) share the app st_dev view while init/adbd/remount keep real dev.
  const u32 sid_zygote = 101;
  const u32 sid_webview_zygote = 102;
  const u32 sid_zygote_next = 103;
  const u32 sid_system_server = 200;
  const u32 sid_adbd = 300;
  const u32 sid_init = 1;
  assert(yasvara_sid_matches_zygote(sid_zygote, sid_zygote, sid_webview_zygote, sid_zygote_next));
  assert(yasvara_sid_matches_zygote(sid_webview_zygote, sid_zygote, sid_webview_zygote, sid_zygote_next));
  assert(yasvara_sid_matches_zygote(sid_zygote_next, sid_zygote, sid_webview_zygote, sid_zygote_next));
  assert(!yasvara_sid_matches_zygote(sid_system_server, sid_zygote, sid_webview_zygote, sid_zygote_next));
  assert(!yasvara_sid_matches_zygote(sid_adbd, sid_zygote, sid_webview_zygote, sid_zygote_next));
  assert(!yasvara_sid_matches_zygote(sid_init, sid_zygote, sid_webview_zygote, sid_zygote_next));
  assert(!yasvara_sid_matches_zygote(0, sid_zygote, sid_webview_zygote, sid_zygote_next));
  // Missing optional zygote_next SID (0) must never match SID 0 or other domains.
  assert(!yasvara_sid_matches_zygote(0, sid_zygote, 0, 0));
  assert(yasvara_sid_matches_zygote(sid_zygote, sid_zygote, 0, 0));

  auto should_norm_dev = [&](uint32_t uid, u32 cur_sid, u32 parent_sid) {
    return host_is_app_uid(uid) ||
           yasvara_sid_matches_zygote(cur_sid, sid_zygote, sid_webview_zygote, sid_zygote_next) ||
           yasvara_sid_matches_zygote(parent_sid, sid_zygote, sid_webview_zygote, sid_zygote_next);
  };
  // Zygote preload (uid 0, u:r:zygote:s0) & Chrome GPU (uid 10098) & system_server (uid 1000, ppid=zygote)
  // MUST all normalize st_dev identically to prevent linker64 double-loading libEGL_adreno.so.
  assert(should_norm_dev(0, sid_zygote, sid_init));
  assert(should_norm_dev(1053, sid_webview_zygote, sid_zygote));
  assert(should_norm_dev(0, sid_zygote_next, sid_init));
  assert(should_norm_dev(1000, sid_system_server, sid_zygote));
  assert(should_norm_dev(10098, 400, sid_zygote));
  // Native root/shell daemons forked from init/adbd keep raw overlay st_dev.
  assert(!should_norm_dev(0, sid_init, sid_init));
  assert(!should_norm_dev(0, sid_adbd, sid_init));
  assert(!should_norm_dev(2000, 301, sid_adbd));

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

// Mirrors yasvara_dentry_maybe_hidden() in kernel/include/linux/yasvara_hide.h:
// proves EVERY path matched by yasvara_match_hidden_path() ALSO passes the kernel RCU
// dentry prefilter (eliminates silent fast-path false-green blind spots!).
bool sim_rcu_prefilter_hidden(const char* path) {
  const char* slash = strrchr(path, '/');
  if (!slash) return false;
  const char* leaf = slash + 1;
  if (yasvara_leaf_name_maybe_hidden_n(leaf, strlen(leaf))) return true;
  // Walk up parent and grandparent component names.
  const char* cur_end = slash;
  for (int depth = 0; depth < 2 && cur_end > path; ++depth) {
    const char* p = cur_end - 1;
    while (p > path && *p != '/') --p;
    const char* comp = (*p == '/') ? p + 1 : p;
    size_t clen = static_cast<size_t>(cur_end - comp);
    if (yasvara_parent_name_maybe_hidden_n(comp, clen)) return true;
    cur_end = p;
  }
  return false;
}

bool sim_rcu_prefilter_hide_dir(const char* path) {
  size_t len = strlen(path);
  while (len > 1 && path[len - 1] == '/') --len;
  size_t start = len;
  while (start > 0 && path[start - 1] != '/') --start;
  return yasvara_dir_name_maybe_hidden_n(path + start, len - start);
}

void test_hidden_paths_and_dirents_and_jdwp() {
  // Policy & ROM paths
  const char* policy_paths[] = {
      "/sys/fs/selinux/policy",
      "/sys/fs/selinux/policy.cil",
      "/sys/fs/selinux/policy-34",
      "/vendor/etc/selinux/vendor_sepolicy.cil",
      "/vendor/etc/selinux/plat_pub_versioned.cil",
      "/system/vendor/etc/selinux/vendor_sepolicy.cil",
      "/odm/etc/selinux/precompiled_sepolicy",
      "/vendor/odm/etc/selinux/precompiled_sepolicy",
      "/system_ext/etc/selinux/system_ext_property_contexts",
      "/system_ext/etc/selinux/system_ext_sepolicy.cil",
      "/system/system_ext/etc/selinux/system_ext_property_contexts",
      "/product/etc/selinux/product_property_contexts",
      "/system/product/etc/selinux/product_sepolicy.cil",
      "/system/addon.d",
      "/system/addon.d/50-yasvara.sh",
      "/system/framework/org.lineageos.platform.jar",
      "/system_ext/framework/org.lineageos.platform.jar",
      "/system/system_ext/framework/org.lineageos.platform.jar",
      "/product/framework/org.lineageos.platform-res.apk",
      "/system/product/framework/org.lineageos.platform-res.apk",
      "/system/framework/oat/arm64/org.lineageos.platform.odex",
      "/system/etc/permissions/org.lineageos.platform.xml",
      "/product/overlay/LineageSettingsProviderOverlay.apk",
      "/system/product/overlay/LineageSystemUIOverlay.apk",
      "/system_ext/overlay/LineageOverlay.apk",
      "/system/system_ext/overlay/LineageOverlay.apk",
      "/system_ext/bin/adb_root",
      "/system/system_ext/bin/adb_root",
      "/sys/kernel/yasvara_hide",
      "/sys/kernel/yasvara_hide/switch",
      "/system_ext/bin/yasvara_zygisk_companion",
      "/system/system_ext/bin/yasvara_zygisk_companion",
      "/system_ext/bin/yasvara_su_bench",
      "/system/system_ext/bin/yasvara_su_bench",
      "/system_ext/lib64/libyasvara_zygisk.so",
      "/system/system_ext/lib64/libyasvara_zygisk.so",
      "/system_ext/etc/init/init.yasvara-system_ext.rc",
      "/system/system_ext/etc/init/init.yasvara-system_ext.rc",
  };
  for (const char* p : policy_paths) {
    assert(yasvara_match_hidden_path(p) == YASVARA_HIDE_PATH_POLICY);
    assert(sim_rcu_prefilter_hidden(p));
  }

  // Kait runtime artifacts hidden from apps on open/stat when Kait/maps switch is idle (L3).
  const char* kait_idle_paths[] = {
      "/system_ext/lib64/libyasvara_kait.so",
      "/system/system_ext/lib64/libyasvara_kait.so",
      "/system_ext/framework/yasvara-kait.jar",
      "/system/system_ext/framework/yasvara-kait.jar",
      "/system_ext/framework/oat/arm64/yasvara-kait.odex",
      "/system/system_ext/framework/oat/arm64/yasvara-kait.vdex",
  };
  for (const char* p : kait_idle_paths) {
    assert(yasvara_match_hidden_path(p) == YASVARA_HIDE_PATH_KAIT_IDLE);
    assert(sim_rcu_prefilter_hidden(p));
  }

  // ADB socket paths
  assert(yasvara_match_hidden_path("/dev/socket/adbd") == YASVARA_HIDE_PATH_ADB);
  assert(sim_rcu_prefilter_hidden("/dev/socket/adbd"));
  assert(yasvara_match_hidden_path("/dev/socket/adbd.secure") == YASVARA_HIDE_PATH_ADB);
  assert(sim_rcu_prefilter_hidden("/dev/socket/adbd.secure"));

  // Legitimate / boundary paths must never match
  const char* visible_paths[] = {
      nullptr,
      "",
      "policy",
      "/sys/fs/selinux/",
      "/sys/fs/selinux/policyvers",
      "/sys/fs/selinux/policy_capabilities",
      "/sys/fs/selinux/policyx",
      "/sys/kernel/notes",
      "/sys/kernel/yasvara_hidex",
      "/vendor/etc/selinux/",
      "/odm/etc/selinux/",
      "/system_ext/etc/selinux/",
      "/product/etc/selinux/",
      "/system/etc/selinux/plat_property_contexts",
      "/dev/socket",
      "/dev/socket/logd",
      "/dev/socket/adbdx",
      "/system/framework/framework.jar",
      "/system_ext/lib64/libgui.so",
      "/system_ext/framework/services.jar",
      "/system_ext/etc/init/hwservicemanager.rc",
      "/product/overlay/NavigationBarMode3ButtonOverlay.apk",
      "/product/overlay/GoogleWebViewOverlay/GoogleWebViewOverlay.apk",
      "/product/overlay/GmsConfigOverlay/GmsConfigOverlay.apk",
      "/data/user/0/com.shopee.id/files/mmkv/shopee_user_session",
      "/proc/self/cmdline",
  };
  for (const char* p : visible_paths) {
    assert(yasvara_match_hidden_path(p) == YASVARA_HIDE_PATH_NONE);
  }

  // Directory classification & bounded (non-NUL-terminated) dirent filtering + RCU dir prefilter
  const char* hide_dirs[] = {
      "/dev/socket", "/dev/socket/", "/dev/__properties__", "/dev/__properties__/",
      "/system", "/vendor/etc/selinux", "/odm/etc/selinux/",
      "/system_ext/etc/selinux", "/system/system_ext/etc/selinux",
      "/product/etc/selinux", "/system/product/etc/selinux",
      "/sys/fs/selinux", "/sys/kernel", "/system_ext/bin", "/system_ext/lib64",
      "/system_ext/framework", "/system_ext/etc/init", "/product/overlay",
      "/system/etc/permissions",
  };
  for (const char* d : hide_dirs) {
    assert(yasvara_classify_hide_dir_path(d) != YASVARA_DIR_NONE);
    assert(sim_rcu_prefilter_hide_dir(d));
  }
  assert(yasvara_classify_hide_dir_path("/dev/socket") == YASVARA_DIR_DEV_SOCKET);
  assert(yasvara_classify_hide_dir_path("/dev/socket/") == YASVARA_DIR_DEV_SOCKET);
  assert(yasvara_classify_hide_dir_path("/system") == YASVARA_DIR_SYSTEM_ROOT);
  assert(yasvara_classify_hide_dir_path("/vendor/etc/selinux") == YASVARA_DIR_SELINUX_ETC);
  assert(yasvara_classify_hide_dir_path("/odm/etc/selinux/") == YASVARA_DIR_SELINUX_ETC);
  assert(yasvara_classify_hide_dir_path("/sys/fs/selinux") == YASVARA_DIR_SELINUX_FS);
  assert(yasvara_classify_hide_dir_path("/sys/kernel") == YASVARA_DIR_SYS_KERNEL);
  assert(yasvara_classify_hide_dir_path("/system_ext/bin") == YASVARA_DIR_SYSTEM_EXT_BIN);
  assert(yasvara_classify_hide_dir_path("/system_ext/lib64") == YASVARA_DIR_SYSTEM_EXT_LIB64);
  assert(yasvara_classify_hide_dir_path("/system_ext/framework") == YASVARA_DIR_FRAMEWORK);
  assert(yasvara_classify_hide_dir_path("/system_ext/etc/init") == YASVARA_DIR_SYSTEM_EXT_INIT);
  assert(yasvara_classify_hide_dir_path("/system_ext/etc/selinux") == YASVARA_DIR_SELINUX_ETC);
  assert(yasvara_classify_hide_dir_path("/product/etc/selinux") == YASVARA_DIR_SELINUX_ETC);
  assert(yasvara_classify_hide_dir_path("/system/etc/selinux") == YASVARA_DIR_NONE);
  assert(yasvara_classify_hide_dir_path("/dev/__properties__") == YASVARA_DIR_DEV_PROPERTIES);
  assert(yasvara_classify_hide_dir_path("/data/local/tmp") == YASVARA_DIR_NONE);

  assert(!yasvara_should_hide_dirent_n(YASVARA_DIR_SELINUX_ETC, ".", 1));
  assert(!yasvara_should_hide_dirent_n(YASVARA_DIR_SELINUX_ETC, "..", 2));
  assert(yasvara_should_hide_dirent_n(YASVARA_DIR_SELINUX_ETC, "vendor_sepolicy.cil", 19));
  assert(yasvara_should_hide_dirent_n(YASVARA_DIR_DEV_SOCKET, "adbdXXX", 4));
  assert(!yasvara_should_hide_dirent_n(YASVARA_DIR_DEV_SOCKET, "adbdx", 5));
  assert(yasvara_should_hide_dirent_n(YASVARA_DIR_DEV_SOCKET, "adbd.secure", 11));
  assert(!yasvara_should_hide_dirent_n(YASVARA_DIR_DEV_SOCKET, "logd", 4));
  assert(yasvara_should_hide_dirent_n(YASVARA_DIR_SYSTEM_ROOT, "addon.d", 7));
  assert(yasvara_should_hide_dirent_n(YASVARA_DIR_SYSTEM_ROOT, "xbin", 4));
  assert(!yasvara_should_hide_dirent_n(YASVARA_DIR_SYSTEM_ROOT, "xbin2", 5));
  assert(!yasvara_should_hide_dirent_n(YASVARA_DIR_SYSTEM_ROOT, "bin", 3));
  assert(yasvara_should_hide_dirent_n(YASVARA_DIR_SELINUX_FS, "policy", 6));
  assert(yasvara_should_hide_dirent_n(YASVARA_DIR_SELINUX_FS, "policy.cil", 10));
  assert(!yasvara_should_hide_dirent_n(YASVARA_DIR_SELINUX_FS, "policyvers", 10));
  assert(!yasvara_should_hide_dirent_n(YASVARA_DIR_SELINUX_FS, "policy_capabilities", 19));
  assert(yasvara_should_hide_dirent_n(YASVARA_DIR_SYS_KERNEL, "yasvara_hide", 12));
  assert(!yasvara_should_hide_dirent_n(YASVARA_DIR_SYS_KERNEL, "kexec_loaded", 12));
  assert(yasvara_should_hide_dirent_n(YASVARA_DIR_SYSTEM_EXT_BIN, "adb_root", 8));
  assert(yasvara_should_hide_dirent_n(YASVARA_DIR_SYSTEM_EXT_BIN, "yasvara_zygisk_companion", 24));
  assert(yasvara_should_hide_dirent_n(YASVARA_DIR_SYSTEM_EXT_BIN, "yasvara_su_bench", 16));
  assert(!yasvara_should_hide_dirent_n(YASVARA_DIR_SYSTEM_EXT_BIN, "sh", 2));
  assert(yasvara_should_hide_dirent_n(YASVARA_DIR_SYSTEM_EXT_LIB64, "libyasvara_zygisk.so", 20));
  assert(yasvara_should_hide_dirent_n(YASVARA_DIR_SYSTEM_EXT_LIB64, "libyasvara_kait.so", 18));
  assert(!yasvara_should_hide_dirent_n(YASVARA_DIR_SYSTEM_EXT_LIB64, "libgui.so", 9));
  assert(yasvara_should_hide_dirent_n(YASVARA_DIR_FRAMEWORK, "yasvara-kait.jar", 16));
  assert(!yasvara_should_hide_dirent_n(YASVARA_DIR_FRAMEWORK, "services.jar", 12));
  assert(yasvara_should_hide_dirent_n(YASVARA_DIR_SYSTEM_EXT_INIT, "init.yasvara-system_ext.rc", 26));
  assert(!yasvara_should_hide_dirent_n(YASVARA_DIR_SYSTEM_EXT_INIT, "hwservicemanager.rc", 19));
  assert(!yasvara_should_hide_dirent_n(YASVARA_DIR_DEV_PROPERTIES, ".", 1));
  assert(!yasvara_should_hide_dirent_n(YASVARA_DIR_DEV_PROPERTIES, "..", 2));
  assert(!yasvara_should_hide_dirent_n(YASVARA_DIR_DEV_PROPERTIES, "property_info", 13));
  assert(!yasvara_should_hide_dirent_n(YASVARA_DIR_DEV_PROPERTIES, "u:object_r:build_prop:s0", 24));
  assert(yasvara_should_hide_dirent_n(YASVARA_DIR_DEV_PROPERTIES, "u:object_r:yasvara_integrity_prop:s0", 36));
  assert(yasvara_should_hide_dirent_n(YASVARA_DIR_DEV_PROPERTIES, "u:object_r:yasvara_pif_prop:s0", 30));
  assert(yasvara_should_hide_dirent_n(YASVARA_DIR_DEV_PROPERTIES, "u:object_r:yasvara_akar_gen_prop:s0", 35));
  assert(yasvara_should_hide_dirent_n(YASVARA_DIR_DEV_PROPERTIES, "u:object_r:custom_version_prop:s0", 33));
  assert(yasvara_should_hide_dirent_n(YASVARA_DIR_DEV_PROPERTIES, "u:object_r:pentas_prop:s0", 25));
  assert(yasvara_should_hide_dirent_n(YASVARA_DIR_DEV_PROPERTIES, "u:object_r:alih_scan_prop:s0", 28));
  assert(yasvara_should_hide_dirent_n(YASVARA_DIR_DEV_PROPERTIES, "u:object_r:lepas_prop:s0", 24));
  assert(yasvara_should_hide_dirent_n(YASVARA_DIR_DEV_PROPERTIES, "u:object_r:hentak_scan_prop:s0", 30));
  assert(yasvara_should_hide_dirent_n(YASVARA_DIR_DEV_PROPERTIES, "u:object_r:legal_url_prop:s0", 28));

  // /data/adb hiding (stat/open/access + may_lookup traversal -> ENOENT for app UIDs)
  assert(yasvara_match_hidden_path("/data/adb") == YASVARA_HIDE_PATH_ADB);
  assert(yasvara_match_hidden_path("/data/adb/") == YASVARA_HIDE_PATH_ADB);
  assert(yasvara_match_hidden_path("/data/adb/modules") == YASVARA_HIDE_PATH_ADB);
  assert(yasvara_match_hidden_path("/data/adb/ksu") == YASVARA_HIDE_PATH_ADB);
  assert(yasvara_match_hidden_path("/data/adbd") == YASVARA_HIDE_PATH_NONE);
  assert(yasvara_match_hidden_path("/data/app") == YASVARA_HIDE_PATH_NONE);
  assert(yasvara_leaf_name_maybe_hidden_n("adb", 3));
  assert(!yasvara_leaf_name_maybe_hidden_n("app", 3));
  assert(yasvara_parent_name_maybe_hidden_n("adb", 3));
  assert(!yasvara_parent_name_maybe_hidden_n("app", 3));

  // /system/xbin hiding (non-enrolled EROFS/overlay -> ENOENT; enrolled tmpfs stays visible)
  assert(yasvara_match_hidden_path("/system/xbin") == YASVARA_HIDE_PATH_XBIN);
  assert(sim_rcu_prefilter_hidden("/system/xbin"));
  assert(yasvara_match_hidden_path("/system/xbin2") == YASVARA_HIDE_PATH_NONE);
  assert(yasvara_match_hidden_path("/system/xbin/su") == YASVARA_HIDE_PATH_NONE);
  assert(yasvara_leaf_name_maybe_hidden_n("xbin", 4));
  assert(!yasvara_leaf_name_maybe_hidden_n("xbin2", 5));
  assert(!yasvara_leaf_name_maybe_hidden_n("xml", 3));

  // /adb_keys & /product/etc/security/adb_keys (userdebug-only) hiding
  assert(yasvara_match_hidden_path("/adb_keys") == YASVARA_HIDE_PATH_ADB);
  assert(sim_rcu_prefilter_hidden("/adb_keys"));
  assert(yasvara_match_hidden_path("/product/etc/security/adb_keys") == YASVARA_HIDE_PATH_ADB);
  assert(sim_rcu_prefilter_hidden("/product/etc/security/adb_keys"));
  assert(yasvara_match_hidden_path("/system/product/etc/security/adb_keys") == YASVARA_HIDE_PATH_ADB);
  assert(sim_rcu_prefilter_hidden("/system/product/etc/security/adb_keys"));
  assert(yasvara_match_hidden_path("/adb_keys2") == YASVARA_HIDE_PATH_NONE);
  assert(yasvara_classify_hide_dir_path("/") == YASVARA_DIR_ROOT);
  assert(yasvara_classify_hide_dir_path("/product/etc/security") == YASVARA_DIR_PRODUCT_SECURITY);
  assert(sim_rcu_prefilter_hide_dir("/product/etc/security"));
  assert(yasvara_should_hide_dirent_n(YASVARA_DIR_ROOT, "adb_keys", 8));
  assert(!yasvara_should_hide_dirent_n(YASVARA_DIR_ROOT, "system", 6));
  assert(yasvara_should_hide_dirent_n(YASVARA_DIR_PRODUCT_SECURITY, "adb_keys", 8));
  assert(!yasvara_should_hide_dirent_n(YASVARA_DIR_PRODUCT_SECURITY, "cacerts", 7));

  // Abstract @jdwp-control AF_UNIX matcher
  const char jdwp[] = "\0jdwp-control";
  const char other[] = "\0jdwp-controX";
  const char longer[] = "\0jdwp-control2";
  assert(yasvara_is_jdwp_control_bytes(1, jdwp, 2 + 13, 2));
  assert(!yasvara_is_jdwp_control_bytes(2, jdwp, 2 + 13, 2));
  assert(!yasvara_is_jdwp_control_bytes(1, jdwp, 2 + 12, 2));
  assert(!yasvara_is_jdwp_control_bytes(1, other, 2 + 13, 2));
  assert(!yasvara_is_jdwp_control_bytes(1, longer, 2 + 14, 2));
  assert(!yasvara_is_jdwp_control_bytes(1, nullptr, 2 + 13, 2));

  // /proc/net/unix socket-path filter for app UIDs
  assert(yasvara_should_hide_unix_proc_path_n(jdwp, 13));
  assert(!yasvara_should_hide_unix_proc_path_n(other, 13));
  assert(!yasvara_should_hide_unix_proc_path_n(longer, 14));
  assert(yasvara_should_hide_unix_proc_path_n("/dev/socket/adbd", 17));
  assert(yasvara_should_hide_unix_proc_path_n("/dev/socket/adbd", 16));
  assert(yasvara_should_hide_unix_proc_path_n("/dev/socket/adbd.secure", 24));
  assert(!yasvara_should_hide_unix_proc_path_n("/dev/socket/adbdx", 18));
  assert(!yasvara_should_hide_unix_proc_path_n("/dev/socket/logd", 17));
  assert(yasvara_should_hide_unix_proc_path_n("/data/misc/yasvara_root/run/ctl.sock", 37));
  assert(yasvara_should_hide_unix_proc_path_n("/data/misc/yasvara_root/events.sock", 36));
  assert(yasvara_should_hide_unix_proc_path_n("/data/misc/yasvara_root", 24));
  assert(!yasvara_should_hide_unix_proc_path_n("/data/misc/yasvara_rootx", 25));
  assert(yasvara_should_hide_unix_proc_path_n("/data/adb/ksu.sock", 19));
  assert(!yasvara_should_hide_unix_proc_path_n("/data/adbd", 11));
  assert(!yasvara_should_hide_unix_proc_path_n("/data/system/ndebugsocket", 26));
  assert(!yasvara_should_hide_unix_proc_path_n(nullptr, 13));
  assert(!yasvara_should_hide_unix_proc_path_n("", 0));
}

}  // namespace

int main() {
  test_uid_gate();
  test_vma_marker_matching();
  test_smap_exec_folding();
  test_mount_filtering_and_ro();
  test_statfs_normalization();
  test_hidden_paths_and_dirents_and_jdwp();
  printf("PASS: yasvara_kernel_vfs_host_test\n");
  return 0;
}

