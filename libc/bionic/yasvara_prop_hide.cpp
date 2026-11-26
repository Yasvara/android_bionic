/*
 * SPDX-FileCopyrightText: The Yasvara Project
 * SPDX-License-Identifier: Apache-2.0
 */

#include "yasvara_prop_hide.h"

#include <fcntl.h>
#include <stdatomic.h>
#include <stdint.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/system_properties.h>
#include <unistd.h>

#include <private/android_filesystem_config.h>

#ifndef AID_WEBVIEW_ZYGOTE
#define AID_WEBVIEW_ZYGOTE 1053
#endif

// libc.so only. Runs before and during libc init, so it must stay free of ELF TLS and of
// anything that allocates: files go through raw syscalls, properties through
// yasvara_prop_raw_get* (never the hooked API, which would recurse).

namespace {

int raw_openat(const char* path, int flags) {
  return static_cast<int>(syscall(__NR_openat, AT_FDCWD, path, flags, 0));
}
ssize_t raw_read(int fd, void* buf, size_t count) {
  return syscall(__NR_read, fd, buf, count);
}
int raw_close(int fd) {
  return static_cast<int>(syscall(__NR_close, fd));
}

// Process name from /proc/self/cmdline, truncated at ':' so "pkg:proc" -> "pkg".
bool read_process_name(char* out, size_t out_size) {
  if (out_size == 0) return false;
  int fd = raw_openat("/proc/self/cmdline", O_RDONLY);
  if (fd < 0) return false;
  ssize_t n = raw_read(fd, out, out_size - 1);
  raw_close(fd);
  if (n <= 0) return false;
  out[n] = '\0';
  if (char* colon = strchr(out, ':')) *colon = '\0';
  return out[0] != '\0';
}

// Staging properties written by the framework from the single active PIF profile.
// Hidden from every app process except the collector, so a plain getprop cannot reveal them.
#define PIF_PREFIX "persist.sys.yasvara.pif."
const char kEnabledProp[] = "persist.sys.yasvara.pif";
const char kTrickyEnabledProp[] = "persist.sys.yasvara.trickystore";
const char kRkpManufacturerProp[] = "persist.sys.yasvara.rkp_manufacturer";

bool is_pif_staging(const char* name) {
  return strncmp(name, PIF_PREFIX, sizeof(PIF_PREFIX) - 1) == 0;
}

bool is_rkp_manufacturer_staging(const char* name) {
  return strcmp(name, kRkpManufacturerProp) == 0;
}

// Bitmask cached per PID: bit 0 = app_process, bit 1 = collector_process, bit 2 = rkp_mfg_exempt.
// Reads /proc/self/cmdline at most ONCE per process lifetime across all Bionic hooks.
enum ProcessRole : int {
  kRoleNone = 0,
  kRoleApp = 1 << 0,
  kRoleCollector = 1 << 1,
  kRoleRkpMfgExempt = 1 << 2,
};

int resolve_process_role() {
  static _Atomic(pid_t) cached_pid = -1;
  static _Atomic(int) cached_role = kRoleNone;

  pid_t cur = getpid();
  if (__predict_true(atomic_load_explicit(&cached_pid, memory_order_acquire) == cur)) {
    return atomic_load_explicit(&cached_role, memory_order_relaxed);
  }

  uid_t app_id = getuid() % AID_USER_OFFSET;
  if (app_id < AID_APP_START) {
    if (cur == 1 || (app_id != 0 && app_id != AID_WEBVIEW_ZYGOTE)) {
      atomic_store_explicit(&cached_role, kRoleNone, memory_order_relaxed);
      atomic_store_explicit(&cached_pid, cur, memory_order_release);
      return kRoleNone;
    }
    char name[256];
    if (read_process_name(name, sizeof(name)) &&
        !yasvara_cmdline_is_zygote(name) && !yasvara_cmdline_is_placeholder(name)) {
      atomic_store_explicit(&cached_role, kRoleNone, memory_order_relaxed);
      atomic_store_explicit(&cached_pid, cur, memory_order_release);
    }
    return kRoleNone;
  }

  char name[256];
  if (!read_process_name(name, sizeof(name))) return kRoleNone;
  if (yasvara_cmdline_is_zygote(name) || yasvara_cmdline_is_placeholder(name)) return kRoleNone;

  int role = kRoleApp | (yasvara_cmdline_is_collector(name) ? kRoleCollector : 0) |
             (yasvara_cmdline_is_rkp_mfg_exempt(name) ? kRoleRkpMfgExempt : 0);
  atomic_store_explicit(&cached_role, role, memory_order_relaxed);
  atomic_store_explicit(&cached_pid, cur, memory_order_release);
  return role;
}

bool spoof_enabled() {
  static _Atomic(int) cached = -1;  // -1 unknown, 0 off, 1 on
  int c = atomic_load_explicit(&cached, memory_order_acquire);
  if (c >= 0) return c != 0;
  char v[PROP_VALUE_MAX];
  int len = yasvara_prop_raw_get(kEnabledProp, v);
  if (len <= 0) {
    // Property not yet loaded or unset: default to enabled (1) without pinning cache.
    return true;
  }
  int on = (v[0] == '0') ? 0 : 1;
  atomic_store_explicit(&cached, on, memory_order_release);
  return on != 0;
}

bool trickystore_enabled() {
  char v[PROP_VALUE_MAX];
  int len = yasvara_prop_raw_get(kTrickyEnabledProp, v);
  if (len <= 0) return true;
  return v[0] != '0';
}

// Name matching with the length computed once per lookup; literal sizes are compile-time,
// so every comparison is a fixed-size memcmp the compiler inlines.
// Templates: declare before use. C++ will not find them later in the namespace.
template <size_t N>
inline bool name_is(const char* name, size_t len, const char (&s)[N]) {
  return len == N - 1 && memcmp(name, s, N - 1) == 0;
}
template <size_t N>
inline bool name_starts(const char* name, size_t len, const char (&s)[N]) {
  return len >= N - 1 && memcmp(name, s, N - 1) == 0;
}
template <size_t N>
inline bool name_ends(const char* name, size_t len, const char (&s)[N]) {
  return len > N - 1 && memcmp(name + len - (N - 1), s, N - 1) == 0;
}

bool is_product_manufacturer_prop(const char* name, size_t len) {
  if (name_is(name, len, "ro.product.manufacturer_for_attestation")) return true;
  if (!name_starts(name, len, "ro.product.")) return false;
  const char* dot = strrchr(name, '.');
  if (!dot) return false;
  const char* field = dot + 1;
  size_t flen = len - static_cast<size_t>(field - name);
  return name_is(field, flen, "manufacturer");
}

struct Str { const char* s; size_t len; };
#define YASVARA_STR(s) {s, sizeof(s) - 1}

inline bool str_is(const char* name, size_t len, const Str& s) {
  return len == s.len && memcmp(name, s.s, len) == 0;
}

struct Fixed { Str name; const char* value; };

#define YASVARA_FIXED(name, value) {YASVARA_STR(name), value},
constexpr Fixed kBootStory[] = {
    YASVARA_BOOT_STORY(YASVARA_FIXED)
};

// ADB runtime state DroidGuard and early-integrity readers use to detect a debugged
// device lives in the boot story; the collector additionally gets a stock build host.
constexpr Fixed kCollectorStory[] = {
    {YASVARA_STR("ro.build.host"), "android-build"},
    {YASVARA_STR("ro.build.user"), "android-build"},
};

// Custom-ROM markers blanked for every app process (our own brand included).
constexpr Str kHiddenPrefixes[] = {
    YASVARA_STR("ro.yasvara"), YASVARA_STR("ro.lineage"), YASVARA_STR("ro.cm"),
    YASVARA_STR("ro.evolution"), YASVARA_STR("persist.yasvara"),
    YASVARA_STR("persist.sys.yasvara"), YASVARA_STR("persist.lineage"),
    YASVARA_STR("sys.yasvara"), YASVARA_STR("init.svc.yasvara"),
    YASVARA_STR("init.svc_debug_pid.yasvara"),
};
constexpr Str kHiddenExact[] = {
    YASVARA_STR("ro.modversion"), YASVARA_STR("ro.build.selinux"),
    YASVARA_STR("init.svc.adb_root"), YASVARA_STR("init.svc_debug_pid.adb_root"),
    YASVARA_STR("service.adb.root"),
};

constexpr char kDigestName[] = "ro.boot.vbmeta.digest";

int find_fixed(const Fixed* table, size_t count, const char* name, size_t len) {
  for (size_t i = 0; i < count; ++i) {
    if (str_is(name, len, table[i].name)) return static_cast<int>(i);
  }
  return -1;
}

int find_boot_story(const char* name, size_t len) {
  return find_fixed(kBootStory, sizeof(kBootStory) / sizeof(kBootStory[0]), name, len);
}

// Build type/tags of every partition read as a user build, and the global debug/secure
// state read as a locked non-debuggable user build. Caller guarantees the "ro." prefix.
const char* build_identity_story(const char* name, size_t len) {
  if (name_is(name, len, "ro.secure")) return "1";
  if (name_is(name, len, "ro.debuggable")) return "0";
  if (name_is(name, len, "ro.adb.secure")) return "1";
  if (name_ends(name, len, ".build.type")) return "user";
  if (name_ends(name, len, ".build.tags")) return "release-keys";
  return nullptr;
}

// Normalize custom-ROM / debuggable build flavor (e.g. "yasvara_onyx-userdebug" -> "onyx-user")
// for app processes when no explicit PIF flavor override is active. Caller guarantees "ro.".
bool normalize_build_flavor_value(const char* name, size_t len, char* out, size_t out_size) {
  if (!name_ends(name, len, ".build.flavor")) return false;

  const char* raw = yasvara_prop_raw_get_ro(name);
  if (!raw || raw[0] == '\0') return false;

  const char* start = raw;
  size_t slen = strlen(raw);
  constexpr Str kRomPrefixes[] = {
      YASVARA_STR("yasvara_"), YASVARA_STR("lineage_"), YASVARA_STR("evolution_"),
  };
  for (const Str& p : kRomPrefixes) {
    if (slen >= p.len && memcmp(start, p.s, p.len) == 0) {
      start += p.len;
      slen -= p.len;
      break;
    }
  }

  size_t stem_len = slen;
  bool rewrite_user = false;
  if (name_ends(start, slen, "-userdebug")) {
    stem_len = slen - 10;
    rewrite_user = true;
  } else if (name_ends(start, slen, "-eng")) {
    stem_len = slen - 4;
    rewrite_user = true;
  }

  if (start == raw && !rewrite_user) return false;
  size_t needed = stem_len + (rewrite_user ? 5 : 0);
  if (needed + 1 > out_size) return false;

  memcpy(out, start, stem_len);
  if (rewrite_user) memcpy(out + stem_len, "-user", 5);
  out[needed] = '\0';
  return true;
}

// system_server publishes this once per boot. Do not cache a missing value: libc may
// be read before publication, including in the zygote before an app is forked.
// Retain the mapped RO value, not scratch storage: CachedProperty keeps this pointer
// after the callback returns, for both SHA-256 and long SHA-512 properties.
const char* canonical_boot_digest() {
  const char* value = yasvara_prop_raw_get_ro("ro.yasvara.boot.digest");
  if (!value) return nullptr;
  size_t len = strnlen(value, YASVARA_PROP_OVERRIDE_MAX);
  if (len != 64 && len != 128) return nullptr;
  bool all_zeros = true;
  for (size_t i = 0; i < len; ++i) {
    char c = value[i];
    if (c != '0') all_zeros = false;
    if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return nullptr;
  }
  if (all_zeros) return nullptr;
  return value;
}

bool is_hidden_marker(const char* name, size_t len) {
  // Public, nonsecret boot SSOT properties must remain readable by app consumers.
  if (name_is(name, len, "ro.yasvara.boot.digest") ||
      name_is(name, len, "ro.yasvara.boot.source")) {
    return false;
  }
  for (const Str& p : kHiddenPrefixes) {
    if (len >= p.len && memcmp(name, p.s, p.len) == 0) return true;
  }
  for (const Str& e : kHiddenExact) {
    if (str_is(name, len, e)) return true;
  }
  return false;
}

// Lock-free append-only .bss string intern pool for dynamic ro.* overrides (PIF and
// normalized .build.flavor). Once an interned string pointer is published with release
// semantics, its bytes are immutable forever—eliminating both stack Use-After-Return
// (when libbase CachedProperty retains the callback pointer) and multithreaded data races.
constexpr size_t kInternPoolBytes = 8192;
constexpr size_t kMaxInternStrings = 128;
char g_intern_pool[kInternPoolBytes];
_Atomic(size_t) g_intern_offset = 0;
_Atomic(const char*) g_intern_ptrs[kMaxInternStrings] = {};

const char* intern_override_string(const char* s) {
  for (size_t i = 0; i < kMaxInternStrings; ++i) {
    const char* cur = atomic_load_explicit(&g_intern_ptrs[i], memory_order_acquire);
    if (!cur) break;
    if (strcmp(cur, s) == 0) return cur;
  }

  size_t len = strlen(s) + 1;
  size_t off = atomic_load_explicit(&g_intern_offset, memory_order_acquire);
  for (;;) {
    if (off > kInternPoolBytes || len > kInternPoolBytes - off) {
      return "";
    }
    if (atomic_compare_exchange_weak_explicit(
            &g_intern_offset, &off, off + len,
            memory_order_acquire, memory_order_relaxed)) {
      break;
    }
  }
  char* dst = g_intern_pool + off;
  memcpy(dst, s, len);

  for (size_t i = 0; i < kMaxInternStrings; ++i) {
    const char* expected = nullptr;
    if (atomic_compare_exchange_strong_explicit(
            &g_intern_ptrs[i], &expected, dst, memory_order_release, memory_order_acquire)) {
      return dst;
    }
    if (expected && strcmp(expected, s) == 0) {
      size_t end_off = off + len;
      atomic_compare_exchange_strong_explicit(
          &g_intern_offset, &end_off, off, memory_order_acq_rel, memory_order_relaxed);
      return expected;
    }
  }
  return "";
}

// Map a read-only property to the PIF staging prop that overrides it (collector only).
// Covers every partition mirror via "<partition>.<field>" and the common suffixes.
// Caller guarantees the "ro." prefix.
const char* staging_for_identity(const char* name, size_t len) {
  if (name_is(name, len, "ro.build.product")) return PIF_PREFIX "device";
  if (name_is(name, len, "ro.build.display.id")) return PIF_PREFIX "build_id";
  // Partition build/version suffixes must run before the ro.product.* branch so
  // ro.product.build.* (fingerprint/id/release/incremental/security_patch/description/flavor)
  // are spoofed rather than dropped as unknown ro.product.* attributes.
  if (name_ends(name, len, ".build.fingerprint")) return PIF_PREFIX "fingerprint";
  if (name_ends(name, len, ".build.id")) return PIF_PREFIX "build_id";
  if (name_ends(name, len, ".security_patch")) return PIF_PREFIX "security_patch";
  if (name_ends(name, len, ".build.version.incremental")) return PIF_PREFIX "incremental";
  if (name_ends(name, len, ".build.version.release")) return PIF_PREFIX "release";
  if (name_ends(name, len, ".build.description")) return PIF_PREFIX "description";
  if (name_ends(name, len, ".build.flavor")) return PIF_PREFIX "flavor";
  if (name_ends(name, len, ".first_api_level")) return PIF_PREFIX "first_api_level";
  if (name_ends(name, len, ".api_level")) return PIF_PREFIX "api_level";
  if (name_starts(name, len, "ro.product.")) {
    const char* field = strrchr(name, '.') + 1;
    size_t flen = len - static_cast<size_t>(field - name);
    if (name_is(field, flen, "manufacturer")) return PIF_PREFIX "manufacturer";
    if (name_is(field, flen, "brand")) return PIF_PREFIX "brand";
    if (name_is(field, flen, "model")) return PIF_PREFIX "model";
    if (name_is(field, flen, "device")) return PIF_PREFIX "device";
    if (name_is(field, flen, "name")) return PIF_PREFIX "name";
    return nullptr;
  }
  return nullptr;
}

// Dynamically assembles the full fingerprint if the staged persist prop was longer than 91 bytes
// and could not be set in a single property. Format: brand/product/device:release/id/incremental:type/tags
bool assemble_pif_fingerprint(char* out, size_t out_size) {
  char brand[32], product[32], device[32], release[16], id[32], inc[64], type[16], tags[32];
  if (yasvara_prop_raw_get(PIF_PREFIX "brand", brand) <= 0) return false;
  if (yasvara_prop_raw_get(PIF_PREFIX "name", product) <= 0) return false;
  if (yasvara_prop_raw_get(PIF_PREFIX "device", device) <= 0) return false;
  if (yasvara_prop_raw_get(PIF_PREFIX "release", release) <= 0) return false;
  if (yasvara_prop_raw_get(PIF_PREFIX "build_id", id) <= 0) return false;
  if (yasvara_prop_raw_get(PIF_PREFIX "incremental", inc) <= 0) return false;
  if (yasvara_prop_raw_get(PIF_PREFIX "build_type", type) <= 0) return false;
  if (yasvara_prop_raw_get(PIF_PREFIX "build_tags", tags) <= 0) return false;

  out[0] = '\0';
  if (strlcat(out, brand, out_size) >= out_size) return false;
  if (strlcat(out, "/", out_size) >= out_size) return false;
  if (strlcat(out, product, out_size) >= out_size) return false;
  if (strlcat(out, "/", out_size) >= out_size) return false;
  if (strlcat(out, device, out_size) >= out_size) return false;
  if (strlcat(out, ":", out_size) >= out_size) return false;
  if (strlcat(out, release, out_size) >= out_size) return false;
  if (strlcat(out, "/", out_size) >= out_size) return false;
  if (strlcat(out, id, out_size) >= out_size) return false;
  if (strlcat(out, "/", out_size) >= out_size) return false;
  if (strlcat(out, inc, out_size) >= out_size) return false;
  if (strlcat(out, ":", out_size) >= out_size) return false;
  if (strlcat(out, type, out_size) >= out_size) return false;
  if (strlcat(out, "/", out_size) >= out_size) return false;
  if (strlcat(out, tags, out_size) >= out_size) return false;
  return true;
}

}  // namespace

bool yasvara_prop_is_app_process() {
  return (resolve_process_role() & kRoleApp) != 0;
}

bool yasvara_prop_is_non_collector_app_process() {
  return (resolve_process_role() & (kRoleApp | kRoleCollector)) == kRoleApp;
}

static inline bool is_collector_process() {
  return (resolve_process_role() & kRoleCollector) != 0;
}

static inline bool is_rkp_mfg_exempt_process() {
  return (resolve_process_role() & kRoleRkpMfgExempt) != 0;
}

namespace {

bool name_valid(const char* name) {
  return name && reinterpret_cast<uintptr_t>(name) >= 0x1000;
}

// Keybox manufacturer for ordinary app processes. Follows TrickyStore, not the PIF
// switch: Java applies the same value whenever TrickyStore is on, including with PIF off.
// Collectors keep the PIF profile; camera, Photos, Snapchat, rkpdapp, and Laras stay real.
const char* rkp_manufacturer_override(const char* name, size_t len, char* buffer, size_t size,
                                     bool intern) {
  if (is_collector_process() || is_rkp_mfg_exempt_process()) return nullptr;
  if (!trickystore_enabled() || !is_product_manufacturer_prop(name, len)) return nullptr;
  char scratch[YASVARA_PROP_OVERRIDE_MAX];
  if (yasvara_prop_raw_get(kRkpManufacturerProp, scratch) <= 0) return nullptr;
  if (buffer) strlcpy(buffer, scratch, size);
  return intern ? intern_override_string(scratch) : buffer;
}

// Fixed and dynamic overrides for a spoofed app read. Dynamic values are formatted into
// local stack `scratch`; when `intern` is true (read_callback/serial), they are interned
// into immutable .bss storage so returned pointers outlive the callback. When `intern` is
// false (legacy get/read), they are copied directly into `buffer` without interning.
const char* story_override(const char* name, size_t len, char* buffer, size_t size, bool intern) {
  int i = find_boot_story(name, len);
  if (i >= 0) return kBootStory[i].value;
  const bool ro = name_starts(name, len, "ro.");
  if (!ro) return nullptr;
  if (const char* v = build_identity_story(name, len)) return v;
  char scratch[YASVARA_PROP_OVERRIDE_MAX];
  if (is_collector_process()) {
    i = find_fixed(kCollectorStory, sizeof(kCollectorStory) / sizeof(kCollectorStory[0]), name,
                   len);
    if (i >= 0) return kCollectorStory[i].value;
    if (name_ends(name, len, ".build.fingerprint")) {
      if (yasvara_prop_raw_get(PIF_PREFIX "fingerprint", scratch) > 0 ||
          assemble_pif_fingerprint(scratch, size)) {
        if (buffer) strlcpy(buffer, scratch, size);
        return intern ? intern_override_string(scratch) : buffer;
      }
    }
    if (const char* staging = staging_for_identity(name, len)) {
      if (yasvara_prop_raw_get(staging, scratch) > 0) {
        if (buffer) strlcpy(buffer, scratch, size);
        return intern ? intern_override_string(scratch) : buffer;
      }
    }
  } else if (const char* v = rkp_manufacturer_override(name, len, buffer, size, intern)) {
    return v;
  }
  if (normalize_build_flavor_value(
          name, len, scratch, size < PROP_VALUE_MAX ? size : PROP_VALUE_MAX)) {
    if (buffer) strlcpy(buffer, scratch, size);
    return intern ? intern_override_string(scratch) : buffer;
  }
  return nullptr;
}

}  // namespace

bool yasvara_prop_should_hide(const char* name) {
  if (!yasvara_prop_may_intercept(name) || !yasvara_prop_is_app_process()) return false;
  if (is_pif_staging(name)) return !is_collector_process();
  // The keybox manufacturer is libc input, not an app-visible property, with or without PIF.
  if (is_rkp_manufacturer_staging(name)) return true;
  if (!spoof_enabled()) return false;
  return is_hidden_marker(name, strlen(name));
}

YasvaraPropVerdict yasvara_prop_resolve(const char* name, char* buffer, const char** value) {
  if (!yasvara_prop_may_intercept(name)) return YASVARA_PROP_REAL;
  // The digest is canonical for every reader and keeps its real serial otherwise.
  if (strcmp(name, kDigestName) == 0) {
    *value = canonical_boot_digest();
    return *value ? YASVARA_PROP_OVERRIDDEN : YASVARA_PROP_REAL;
  }
  if (!yasvara_prop_is_app_process()) return YASVARA_PROP_REAL;
  if (is_pif_staging(name)) {
    return is_collector_process() ? YASVARA_PROP_REAL : YASVARA_PROP_HIDDEN;
  }
  if (is_rkp_manufacturer_staging(name)) return YASVARA_PROP_HIDDEN;
  const size_t len = strlen(name);
  const bool ro = name_starts(name, len, "ro.");
  if (spoof_enabled()) {
    if (is_hidden_marker(name, len)) return YASVARA_PROP_HIDDEN;
    if (const char* v = story_override(name, len, buffer, YASVARA_PROP_OVERRIDE_MAX, true)) {
      *value = v;
      return YASVARA_PROP_OVERRIDDEN;
    }
  } else if (const char* v =
                 rkp_manufacturer_override(name, len, buffer, YASVARA_PROP_OVERRIDE_MAX, true)) {
    *value = v;
    return YASVARA_PROP_OVERRIDDEN;
  }
  return ro ? YASVARA_PROP_REAL_APP_RO : YASVARA_PROP_REAL;
}

bool yasvara_prop_should_spoof(const char* name, char* value) {
  if (!yasvara_prop_may_intercept(name) || !value) return false;
  if (strcmp(name, kDigestName) == 0) {
    const char* v = canonical_boot_digest();
    if (!v) return false;
    // Legacy APIs cannot represent SHA-512. Return absent, not a truncated hash or
    // a different real digest; callers needing it must use read_callback().
    if (strlen(v) >= PROP_VALUE_MAX) {
      value[0] = '\0';
    } else {
      strlcpy(value, v, PROP_VALUE_MAX);
    }
    return true;
  }
  if (!yasvara_prop_is_app_process()) return false;
  if (is_pif_staging(name)) {
    if (is_collector_process()) return false;
    value[0] = '\0';
    return true;
  }
  if (is_rkp_manufacturer_staging(name)) {
    value[0] = '\0';
    return true;
  }
  const size_t len = strlen(name);
  if (!spoof_enabled()) {
    const char* v = rkp_manufacturer_override(name, len, value, PROP_VALUE_MAX, false);
    if (!v) return false;
    if (v != value) strlcpy(value, v, PROP_VALUE_MAX);
    return true;
  }
  if (is_hidden_marker(name, len)) {
    value[0] = '\0';
    return true;
  }
  const char* v = story_override(name, len, value, PROP_VALUE_MAX, false);
  if (!v) return false;
  if (v != value) strlcpy(value, v, PROP_VALUE_MAX);
  return true;
}

const char* yasvara_prop_override(const char* name, char* buffer) {
  if (!buffer) return nullptr;
  const char* value = nullptr;
  return yasvara_prop_resolve(name, buffer, &value) == YASVARA_PROP_OVERRIDDEN ? value : nullptr;
}

int yasvara_prop_synth_absent_index(const char* name) {
  if (!yasvara_prop_may_intercept(name) || !yasvara_prop_is_app_process() || !spoof_enabled()) {
    return -1;
  }
  return find_boot_story(name, strlen(name));
}

const char* yasvara_prop_synth_value(const char* name, char* buffer) {
  if (!name_valid(name) || !buffer || strcmp(name, kDigestName) != 0) return nullptr;
  return canonical_boot_digest();
}
