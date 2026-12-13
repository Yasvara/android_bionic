/* SPDX-License-Identifier: Apache-2.0 */
// Standalone host harness; run with yasvara_prop_host_test.py, not the device suite.
#include <assert.h>
#include <fcntl.h>
#include <stdarg.h>

#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include <atomic>
#include <map>
#include <memory>
#include <new>
#include <string>
#include <thread>
#include <vector>

// Keep this order compatible with both bionic's and Clang's atomic headers.
#include <stdatomic.h>
#include <system_properties/prop_info.h>
#include <system_properties/system_properties.h>

static constexpr char kDigest[] = "ro.boot.vbmeta.digest";
static constexpr char kCanonical[] = "ro.yasvara.boot.digest";
static constexpr char kOldDigest[] = "persist.sys.yasvara.pif.vbmeta_digest";
static constexpr char kLegacyError[] = "Must use __system_property_read_callback() to read";
static std::atomic<int> old_reads{0}, metadata_reads{0}, canonical_legacy_gets{0};

static size_t host_strlcpy(char* out, const char* in, size_t size) {
  size_t len = strlen(in);
  if (size) {
    size_t copy = len < size ? len : size - 1;
    memcpy(out, in, copy);
    out[copy] = '\0';
  }
  return len;
}

// Use the real prop_info layout and constructors, including its long-value offset
// and legacy error message. Only the underlying mapped property area is stubbed.
struct HostProperty {
  alignas(prop_info) unsigned char storage[2048];
  prop_info* info() { return reinterpret_cast<prop_info*>(storage); }
  void set(const std::string& name, const std::string& value) {
    assert(name.size() < 256 && value.size() < 1024);
    if (value.size() >= PROP_VALUE_MAX) {
      new (storage) prop_info(name.c_str(), name.size(), 512);
      memcpy(storage + 512, value.c_str(), value.size() + 1);
    } else {
      new (storage) prop_info(name.c_str(), name.size(), value.c_str(), value.size());
    }
  }
};
static std::map<std::string, std::unique_ptr<HostProperty>> properties;

static void set(const std::string& name, const std::string& value) {
  auto& property = properties[name];
  if (!property) property = std::make_unique<HostProperty>();
  property->set(name, value);
}

const prop_info* SystemProperties::Find(const char* name) {
  if (!name) return nullptr;
  if (strcmp(name, kOldDigest) == 0) ++old_reads;
  if (strcmp(name, "ro.yasvara.boot.digest.source") == 0) ++metadata_reads;
  auto found = properties.find(name);
  return found == properties.end() ? nullptr : found->second->info();
}

int SystemProperties::Read(const prop_info* pi, char* name, char* value) {
  uint32_t serial = atomic_load_explicit(&pi->serial, memory_order_acquire);
  size_t len = serial >> 24;
  assert(len < PROP_VALUE_MAX);
  memcpy(value, pi->value, len + 1);
  if (name) host_strlcpy(name, pi->name, PROP_NAME_MAX);
  return len;
}

void SystemProperties::ReadCallback(const prop_info* pi,
                                    void (*callback)(void*, const char*, const char*, uint32_t),
                                    void* cookie) {
  callback(cookie, pi->name, pi->is_long() ? pi->long_value() : pi->value,
           atomic_load_explicit(&pi->serial, memory_order_acquire));
}

int SystemProperties::Get(const char* name, char* value) {
  if (strcmp(name, kCanonical) == 0) ++canonical_legacy_gets;
  const prop_info* pi = Find(name);
  if (pi) return Read(pi, nullptr, value);
  value[0] = '\0';
  return 0;
}

int SystemProperties::Foreach(void (*callback)(const prop_info*, void*), void* cookie) {
  for (const auto& entry : properties) callback(entry.second->info(), cookie);
  return 0;
}

#if defined(YASVARA_PROP_HOOK)
static uid_t process_uid = 10000;
static pid_t process_generation = 0;
static const char* process_name = "example.app";
static uid_t host_getuid() {
  return process_uid;
}
static pid_t host_getpid() {
  return getpid() + process_generation;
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
    size_t len = strlen(process_name) + 1;
    if (len > size) len = size;
    memcpy(out, process_name, len);
    va_end(args);
    return len;
  }
  assert(number == __NR_close);
  va_end(args);
  return 0;
}
#define getuid host_getuid
#define getpid host_getpid
#define syscall host_syscall
#endif
#define strlcpy host_strlcpy
#if defined(YASVARA_PROP_HOOK)
#include "../libc/bionic/yasvara_prop_hide.cpp"
#endif
#include "../libc/bionic/system_property_api.cpp"
#undef strlcpy
#if defined(YASVARA_PROP_HOOK)
#undef getuid
#undef getpid
#undef syscall
#endif

struct GuardedValue {
  unsigned char bytes[PROP_VALUE_MAX + 16];
  GuardedValue() { memset(bytes, 0xa5, sizeof(bytes)); }
  char* value() { return reinterpret_cast<char*>(bytes + 8); }
  void check() const {
    for (size_t i = 0; i < 8; ++i) {
      assert(bytes[i] == 0xa5 && bytes[PROP_VALUE_MAX + 8 + i] == 0xa5);
    }
  }
};

struct CallbackValue {
  std::string name, value;
  uint32_t serial = 0;
  int calls = 0;
};
static void callback(void* cookie, const char* name, const char* value, uint32_t serial) {
  auto* result = static_cast<CallbackValue*>(cookie);
  result->name = name;
  result->value = value;
  result->serial = serial;
  ++result->calls;
}

static void expect_pointer(const prop_info* pi, const std::string& name, const std::string& modern,
                           const std::string& legacy) {
  assert(pi);
  CallbackValue result;
  __system_property_read_callback(pi, callback, &result);
  assert(result.calls == 1 && result.name == name && result.value == modern);
  assert(result.serial == __system_property_serial(pi));
  GuardedValue value;
  char read_name[PROP_NAME_MAX];
  int len = __system_property_read(pi, read_name, value.value());
  assert(legacy == value.value() && len == static_cast<int>(legacy.size()));
  assert(name.substr(0, PROP_NAME_MAX - 1) == read_name);
  value.check();
  GuardedValue without_name;
  len = __system_property_read(pi, nullptr, without_name.value());
  assert(legacy == without_name.value() && len == static_cast<int>(legacy.size()));
  without_name.check();
}

static void expect_property(const std::string& name, const std::string& modern,
                            const std::string& legacy) {
  GuardedValue value;
  int len = __system_property_get(name.c_str(), value.value());
  assert(legacy == value.value() && len == static_cast<int>(legacy.size()));
  value.check();
  expect_pointer(__system_property_find(name.c_str()), name, modern, legacy);
}

#if defined(YASVARA_PROP_HOOK)
static void process(uid_t uid, const char* name) {
  process_uid = uid;
  process_name = name;
  ++process_generation;
}

// Like libbase CachedProperty, retain the callback pointer without copying its value.
__attribute__((noinline)) static const char* retain_callback_value(const prop_info* pi) {
  struct Context {
    const char* value = nullptr;
    int calls = 0;
  } ctx;
  __system_property_read_callback(
      pi,
      [](void* cookie, const char*, const char* value, uint32_t) {
        auto* ctx = static_cast<Context*>(cookie);
        ctx->value = value;
        ++ctx->calls;
      },
      &ctx);
  assert(ctx.calls == 1);
  return ctx.value;
}

__attribute__((noinline)) static void churn_stack(unsigned depth) {
  volatile unsigned char scratch[4096];
  for (size_t i = 0; i < sizeof(scratch); ++i) {
    scratch[i] = static_cast<unsigned char>(i + depth);
  }
  if (depth != 0) churn_stack(depth - 1);
  assert(scratch[0] == depth);
}

static void canonical_callback_lifetime() {
  set("persist.sys.yasvara.pif", "1");
  for (const char* app : {"example.app", "com.google.android.gms.unstable"}) {
    process(10000, app);
    for (const std::string& digest : {std::string(64, 'a'), std::string(128, 'f')}) {
      set(kCanonical, digest);
      const prop_info* canonical = __system_property_find(kCanonical);
      assert(canonical == system_properties.Find(kCanonical));
      const char* mapped = canonical->is_long() ? canonical->long_value() : canonical->value;
      const char* own_value = retain_callback_value(canonical);
      churn_stack(8);
      assert(strcmp(own_value, digest.c_str()) == 0);
      assert(own_value == mapped);
      for (bool real_alias : {true, false}) {
        if (real_alias)
          set(kDigest, std::string(64, 'b'));
        else
          properties.erase(kDigest);
        const prop_info* alias = __system_property_find(kDigest);
        assert(alias);
        const char* retained = retain_callback_value(alias);
        churn_stack(8);
        // Read only after callback and its stack frame have returned. ASan's
        // use-after-return mode must catch any resolver scratch buffer escaping.
        assert(strcmp(retained, digest.c_str()) == 0);
        assert(retained == mapped);
        char scratch[YASVARA_PROP_OVERRIDE_MAX];
        const char* resolved = nullptr;
        assert(yasvara_prop_resolve(kDigest, scratch, &resolved) == YASVARA_PROP_OVERRIDDEN);
        assert(resolved == mapped);
        assert(yasvara_prop_synth_digest_value(kDigest) == mapped);
      }
    }
  }
  // Verify retained callback pointers for normalized .build.flavor and PIF overrides
  // survive stack frames returning (CachedProperty Use-After-Return regression test).
  set("ro.build.flavor", "yasvara_onyx-userdebug");
  set("ro.vendor.build.flavor", "lineage_onyx-eng");
  set("ro.product.model", "real-model");
  set("persist.sys.yasvara.pif.model", "Pixel 9 Pro");
  process(10000, "com.google.android.gms.unstable");
  const char* retained_model = retain_callback_value(__system_property_find("ro.product.model"));
  const char* retained_flavor = retain_callback_value(__system_property_find("ro.build.flavor"));
  const char* retained_vflavor = retain_callback_value(__system_property_find("ro.vendor.build.flavor"));
  churn_stack(8);
  assert(strcmp(retained_model, "Pixel 9 Pro") == 0);
  assert(strcmp(retained_flavor, "onyx-user") == 0);
  assert(strcmp(retained_vflavor, "onyx-user") == 0);
}

static void expect_resolvers(const std::string& expected, bool valid) {
  char buffer[YASVARA_PROP_OVERRIDE_MAX];
  const char* value = nullptr;
  YasvaraPropVerdict v = yasvara_prop_resolve(kDigest, buffer, &value);
  assert((v == YASVARA_PROP_OVERRIDDEN) == valid);
  if (v == YASVARA_PROP_OVERRIDDEN) assert(value && expected == value);
  value = yasvara_prop_synth_digest_value(kDigest);
  assert((value != nullptr) == valid);
  if (value) assert(expected == value);
  GuardedValue legacy;
  strcpy(legacy.value(), "unchanged");
  assert(yasvara_prop_should_spoof(kDigest, legacy.value()) == valid);
  assert((valid ? (expected.size() == 128 ? "" : expected) : "unchanged") == legacy.value());
  legacy.check();
}

static void validation_and_late_publication() {
  process(10000, "com.google.android.gms.unstable");
  set("persist.sys.yasvara.pif", "1");
  set(kOldDigest, std::string(64, 'd'));
  set("ro.yasvara.boot.digest.source", std::string(64, 'e'));
  const std::string real(64, 'b');
  set(kDigest, real);
  const prop_info* cached = __system_property_find(kDigest);
  expect_property(kDigest, real, real);
  expect_resolvers(real, false);
  // A miss must not be pinned, even when the prop_info was already cached.
  for (const std::string& valid : {std::string(64, 'a'), std::string(128, 'f'),
                                   std::string("0123456789abcdef") + std::string(48, '0')}) {
    set(kCanonical, valid);
    expect_property(kDigest, valid, valid.size() == 128 ? "" : valid);
    expect_pointer(cached, kDigest, valid, valid.size() == 128 ? "" : valid);
    expect_resolvers(valid, true);
    uint32_t serial = __system_property_serial(cached);
    assert(valid.size() == 128 ? (serial & prop_info::kLongFlag) != 0 : serial == (64u << 24));
  }
  // Switching between short and long real/canonical values must not leak the
  // real long-value serial flag or its legacy error string into the override.
  set(kDigest, std::string(128, 'c'));
  set(kCanonical, std::string(64, 'a'));
  expect_property(kDigest, std::string(64, 'a'), std::string(64, 'a'));
  assert(__system_property_serial(cached) == (64u << 24));
  set(kCanonical, std::string(128, 'f'));
  expect_property(kDigest, std::string(128, 'f'), "");
  const char* raw = yasvara_prop_raw_get_ro(kCanonical);
  assert(raw == system_properties.Find(kCanonical)->long_value());
  assert(strcmp(raw, std::string(128, 'f').c_str()) == 0);
  assert(yasvara_prop_raw_get_ro("persist.sys.yasvara.pif") == nullptr);
  assert(yasvara_prop_raw_get_ro("ro.yasvara.boot.missing") == nullptr);
  assert(yasvara_prop_raw_get_ro(nullptr) == nullptr);
  set(kDigest, real);
  const std::vector<std::string> invalid = {
      "",
      std::string(64, '0'),
      std::string(128, '0'),
      std::string(63, 'a'),
      std::string(65, 'a'),
      std::string(91, 'a'),
      std::string(92, 'a'),
      std::string(127, 'a'),
      std::string(129, 'a'),
      std::string(512, 'a'),
      std::string(64, 'A'),
      std::string(128, 'F'),
      std::string(63, 'a') + "g",
      std::string(127, 'f') + "G",
      " " + std::string(63, 'a'),
      std::string(63, 'a') + "\n",
  };
  for (const auto& value : invalid) {
    set(kCanonical, value);
    expect_property(kDigest, real, real);
    expect_resolvers(real, false);
  }
  properties.erase(kCanonical);
  set(kDigest, std::string(128, 'c'));
  expect_property(kDigest, std::string(128, 'c'), kLegacyError);
  assert(__system_property_serial(cached) ==
         atomic_load_explicit(&cached->serial, memory_order_acquire));
  set(kCanonical, "invalid");
  expect_property(kDigest, std::string(128, 'c'), kLegacyError);
  assert(__system_property_serial(cached) ==
         atomic_load_explicit(&cached->serial, memory_order_acquire));
  properties.erase(kDigest);
  assert(__system_property_find(kDigest) == nullptr);
  GuardedValue empty;
  assert(__system_property_get(kDigest, empty.value()) == 0 && empty.value()[0] == '\0');
  empty.check();
}

static void missing_source_and_threads() {
  process(1000, "system_server");
  assert(__system_property_find(kDigest) == nullptr);
  set(kCanonical, std::string(64, '1'));
  const prop_info* cached = __system_property_find(kDigest);
  expect_property(kDigest, std::string(64, '1'), std::string(64, '1'));
  set(kCanonical, std::string(128, '2'));
  expect_pointer(cached, kDigest, std::string(128, '2'), "");
  expect_property(kDigest, std::string(128, '2'), "");
  // More racing readers than the old pool's 24 slots; all must see one immutable handle.
  std::atomic<bool> start{false};
  std::vector<std::thread> readers;
  for (int i = 0; i < 64; ++i) {
    readers.emplace_back([&] {
      while (!start.load(std::memory_order_acquire)) {
      }
      for (int j = 0; j < 200; ++j) {
        assert(__system_property_find(kDigest) == cached);
        expect_pointer(cached, kDigest, std::string(128, '2'), "");
      }
    });
  }
  start.store(true, std::memory_order_release);
  for (auto& reader : readers) reader.join();
  set(kCanonical, "invalid");
  assert(__system_property_find(kDigest) == nullptr);
  expect_pointer(cached, kDigest, "", "");
}

static void process_scope(bool enabled) {
  set("persist.sys.yasvara.pif", enabled ? "1" : "0");
  set(kDigest, std::string(64, '0'));
  set(kCanonical, std::string(128, 'a'));
  set("ro.product.model", "real-model");
  set("persist.sys.yasvara.pif.model", "staged-model");
  set("ro.yasvara.version", "real-marker");
  set("init.svc.adbd", "running");
  set("sys.usb.state", "mtp,adb");
  set("persist.sys.usb.config", "adb");
  struct Mode {
    uid_t uid;
    const char* name;
    bool app;
    bool collector;
    bool vending;
  };
  for (const Mode& mode :
       {Mode{0, "init", false, false, false}, Mode{1000, "system_server", false, false, false},
        Mode{10000, "zygote64", false, false, false}, Mode{10000, "app_process64", false, false, false},
        Mode{10000, "example.app", true, false, false},
        Mode{10000, "com.google.android.gms", true, true, false},
        Mode{10000, "com.google.android.gms.persistent", true, true, false},
        Mode{10000, "com.google.android.gms.unstable", true, true, false},
        Mode{10000, "com.google.android.gmsx", true, false, false},
        Mode{10000, "com.android.vending", true, true, true},
        Mode{10000, "com.android.vending:background", true, true, true},
        Mode{110000, "example.app:worker", true, false, false}}) {
    process(mode.uid, mode.name);
    expect_property(kDigest, std::string(128, 'a'), "");
    expect_resolvers(std::string(128, 'a'), true);
    const char* model = enabled && mode.collector && !mode.vending ? "staged-model" : "real-model";
    expect_property("ro.product.model", model, model);
    const char* adbd = enabled && mode.app ? "stopped" : "running";
    expect_property("init.svc.adbd", adbd, adbd);
    const char* usb = enabled && mode.app ? "mtp" : "mtp,adb";
    expect_property("sys.usb.state", usb, usb);
    const char* usb_config = enabled && mode.app ? "mtp" : "adb";
    expect_property("persist.sys.usb.config", usb_config, usb_config);
    bool hidden = enabled && mode.app;
    assert(yasvara_prop_should_hide("ro.yasvara.version") == hidden);
    if (hidden) {
      assert(__system_property_find("ro.yasvara.version") == nullptr);
      GuardedValue value;
      assert(__system_property_get("ro.yasvara.version", value.value()) == 0);
      assert(value.value()[0] == '\0');
      value.check();
    } else {
      expect_property("ro.yasvara.version", "real-marker", "real-marker");
    }
    assert(yasvara_prop_should_hide("persist.sys.yasvara.pif.model") ==
           (mode.app && !mode.collector));
    assert(!yasvara_prop_should_hide("ro.unrelated.marker"));
  }
}
static void scope_enabled() {
  process_scope(true);
}
static void scope_disabled() {
  process_scope(false);
}

static void public_boot_properties() {
  set("persist.sys.yasvara.pif", "1");
  const std::string real(64, 'b');
  set(kDigest, real);
  set("ro.yasvara.boot.source", "bootloader-vbmeta");
  for (const char* app : {"example.app", "com.google.android.gms.unstable", "example.app:worker"}) {
    process(10000, app);
    for (const std::string& digest :
         {std::string(64, 'a'), std::string(128, 'f'), std::string("invalid-canonical")}) {
      set(kCanonical, digest);
      for (const char* name : {kCanonical, "ro.yasvara.boot.source"}) {
        assert(!yasvara_prop_should_hide(name));
        assert(__system_property_find(name) == system_properties.Find(name));
        char buffer[YASVARA_PROP_OVERRIDE_MAX];
        const char* resolved = nullptr;
        assert(yasvara_prop_resolve(name, buffer, &resolved) != YASVARA_PROP_OVERRIDDEN);
        assert(yasvara_prop_synth_digest_value(name) == nullptr);
        GuardedValue unchanged;
        strcpy(unchanged.value(), "unchanged");
        assert(!yasvara_prop_should_spoof(name, unchanged.value()));
        assert(strcmp(unchanged.value(), "unchanged") == 0);
        unchanged.check();
      }
      expect_property(kCanonical, digest, digest.size() == 128 ? kLegacyError : digest);
      // This public legacy get is intentional; alias resolution must still never
      // read the canonical digest through the legacy getter.
      assert(canonical_legacy_gets.exchange(0) == 1);
      expect_property("ro.yasvara.boot.source", "bootloader-vbmeta", "bootloader-vbmeta");
      bool valid = digest.size() == 64 || digest.size() == 128;
      expect_property(kDigest, valid ? digest : real,
                      valid ? (digest.size() == 128 ? "" : digest) : real);
    }
    for (const char* name :
         {"ro.yasvara.version", "ro.yasvara.boot.digest.extra", "ro.yasvara.boot.source.extra"}) {
      set(name, "private-marker");
      const prop_info* cached = system_properties.Find(name);
      assert(yasvara_prop_should_hide(name));
      assert(__system_property_find(name) == nullptr);
      GuardedValue hidden;
      assert(__system_property_get(name, hidden.value()) == 0 && hidden.value()[0] == '\0');
      hidden.check();
      expect_pointer(cached, name, "", "");
    }
    assert(yasvara_prop_should_hide("ro.yasvara.boot.digest.source"));
  }
}

static void boot_state_story(bool enabled, uid_t uid) {
  const std::pair<const char*, const char*> boot[] = {
      {"ro.boot.verifiedbootstate", "orange"},
      {"vendor.boot.verifiedbootstate", "orange"},
      {"ro.vendor.boot.verifiedbootstate", "orange"},
      {"ro.boot.vbmeta.device_state", "unlocked"},
      {"ro.vendor.boot.vbmeta.device_state", "unlocked"},
      {"vendor.boot.vbmeta.device_state", "unlocked"},
      {"ro.boot.flash.locked", "0"},
      {"ro.boot.veritymode", "disabled"},
      {"ro.secureboot.lockstate", "unlocked"},
      {"ro.crypto.state", "unencrypted"},
      {"init.svc.adbd", "running"},
      {"sys.usb.state", "mtp,adb"},
      {"persist.sys.usb.config", "adb"},
  };
  const std::pair<const char*, const char*> served[] = {
      {"ro.boot.verifiedbootstate", "green"},
      {"vendor.boot.verifiedbootstate", "green"},
      {"ro.vendor.boot.verifiedbootstate", "green"},
      {"ro.boot.vbmeta.device_state", "locked"},
      {"ro.vendor.boot.vbmeta.device_state", "locked"},
      {"vendor.boot.vbmeta.device_state", "locked"},
      {"ro.boot.flash.locked", "1"},
      {"ro.boot.veritymode", "enforcing"},
      {"ro.secureboot.lockstate", "locked"},
      {"ro.crypto.state", "encrypted"},
      {"init.svc.adbd", "stopped"},
      {"sys.usb.state", "mtp"},
      {"persist.sys.usb.config", "mtp"},
  };
  const std::pair<const char*, const char*> real_other[] = {
      {"ro.secure", "0"},
      {"ro.adb.secure", "0"},
      {"ro.debuggable", "1"},
  };
  const std::pair<const char*, const char*> served_other[] = {
      {"ro.secure", "1"},
      {"ro.adb.secure", "1"},
      {"ro.debuggable", "0"},
  };
  for (const auto& entry : boot) set(entry.first, entry.second);
  for (const auto& entry : real_other) set(entry.first, entry.second);
  for (const char* partition : {"", "system.", "vendor.", "product.", "odm.", "system_ext.",
                                "bootimage.", "vendor_dlkm.", "odm_dlkm.", "system_dlkm."}) {
    set(std::string("ro.") + partition + "build.type", "userdebug");
    set(std::string("ro.") + partition + "build.tags", "test-keys");
  }

  if (!enabled) {
    // When unset, spoof defaults to enabled without pinning the cache; once set to "0",
    // apps read the real state, including real absence and build identity.
    properties.erase("persist.sys.yasvara.pif");
    process(uid, "example.app");
    expect_property("ro.boot.verifiedbootstate", "green", "green");

    set("persist.sys.yasvara.pif", "0");
    for (const auto& entry : boot) expect_property(entry.first, entry.second, entry.second);
    for (const auto& entry : properties) {
      const std::string& n = entry.first;
      if (n.find("build.type") == std::string::npos && n.find("build.tags") == std::string::npos) {
        continue;
      }
      auto* pi = entry.second->info();
      expect_property(n, pi->value, pi->value);
    }
    properties.erase("ro.boot.flash.locked");
    assert(__system_property_find("ro.boot.flash.locked") == nullptr);
    return;
  }

  set("persist.sys.yasvara.pif", "1");
  set("persist.sys.yasvara.pif.build_type", "user");
  set("persist.sys.yasvara.pif.build_tags", "release-keys");

  if (uid < 10000) {
    // Native/system uids keep the real state.
    process(uid, "system_server");
    for (const auto& entry : boot) expect_property(entry.first, entry.second, entry.second);
    for (const auto& entry : properties) {
      const std::string& n = entry.first;
      if (n.find("build.type") == std::string::npos && n.find("build.tags") == std::string::npos) {
        continue;
      }
      auto* pi = entry.second->info();
      expect_property(n, pi->value, pi->value);
    }
    properties.erase("ro.boot.flash.locked");
    assert(__system_property_find("ro.boot.flash.locked") == nullptr);
    return;
  }

  // Enabled: app processes (collector included) read green/locked everywhere and
  // the secure/non-debuggable story.
  for (const char* name : {"example.app", "com.google.android.gms.unstable"}) {
    process(uid, name);
    for (const auto& entry : served) expect_property(entry.first, entry.second, entry.second);
    for (const auto& entry : served_other) expect_property(entry.first, entry.second, entry.second);
    for (const auto& entry : properties) {
      const std::string& n = entry.first;
      if (n.find("build.type") == std::string::npos && n.find("build.tags") == std::string::npos) {
        continue;
      }
      const char* want = n.find("build.type") != std::string::npos ? "user" : "release-keys";
      expect_property(n, want, want);
    }
  }

  // Absent real boot-story properties are synthesized for apps; every path must agree.
  process(uid, "example.app");
  for (const auto& entry : served) {
    properties.erase(entry.first);
    expect_property(entry.first, entry.second, entry.second);
  }

  // Build flavor normalization: custom ROM prefixes and userdebug/eng suffixes are scrubbed
  // for ordinary apps while staged PIF flavor takes precedence for the collector.
  set("ro.build.flavor", "yasvara_onyx-userdebug");
  set("ro.system.build.flavor", "lineage_onyx-eng");
  process(uid, "example.app");
  expect_property("ro.build.flavor", "onyx-user", "onyx-user");
  expect_property("ro.system.build.flavor", "onyx-user", "onyx-user");

  set("persist.sys.yasvara.pif.flavor", "husky-user");
  process(uid, "com.google.android.gms.unstable");
  expect_property("ro.build.flavor", "husky-user", "husky-user");
  expect_property("ro.system.build.flavor", "husky-user", "husky-user");
  properties.erase("persist.sys.yasvara.pif.flavor");
  expect_property("ro.build.flavor", "onyx-user", "onyx-user");
}

// Zygote-side code can read properties while the process is still root, before setresuid().
// The same pid then becomes the app; the app classification must follow the current uid.
static void app_identity_after_root_read() {
  set("persist.sys.yasvara.pif", "1");
  set("ro.boot.verifiedbootstate", "orange");
  process_uid = 0;
  process_name = "zygote64";
  GuardedValue real;
  assert(__system_property_get("ro.boot.verifiedbootstate", real.value()) > 0);
  assert(strcmp(real.value(), "orange") == 0);
  real.check();
  process_uid = 10000;
  process_name = "example.app";
  expect_property("ro.boot.verifiedbootstate", "green", "green");
}

static void boot_state_disabled() { boot_state_story(false, 10000); }
static void boot_state_apps() { boot_state_story(true, 10000); }
static void boot_state_system() { boot_state_story(true, 1000); }

static void fork_after_warmup() {
  process(10000, "zygote64");
  set(kDigest, std::string(64, '0'));
  expect_property(kDigest, std::string(64, '0'), std::string(64, '0'));
  const prop_info* cached = __system_property_find(kDigest);
  pid_t child = fork();
  assert(child >= 0);
  if (child == 0) {
    // Publication after the parent's miss, then process-name/uid resolution after fork.
    set(kCanonical, std::string(128, 'f'));
    process(10000, "com.google.android.gms.unstable");
    expect_pointer(cached, kDigest, std::string(128, 'f'), "");
    expect_property(kDigest, std::string(128, 'f'), "");
    _exit(0);
  }
  int status;
  assert(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
  expect_property(kDigest, std::string(64, '0'), std::string(64, '0'));
}

static void expect_absent(const std::string& name) {
  assert(__system_property_find(name.c_str()) == nullptr);
  GuardedValue empty;
  assert(__system_property_get(name.c_str(), empty.value()) == 0 && empty.value()[0] == '\0');
  empty.check();
}

// TrickyStore's keybox manufacturer follows its own switch. PIF off keeps boot state,
// model, and ROM markers real, and still hides the staging property from apps.
static void rkp_manufacturer_independent_of_pif() {
  set("persist.sys.yasvara.pif", "0");
  set("persist.sys.yasvara.rkp_manufacturer", "Google");
  set("ro.product.manufacturer", "Xiaomi");
  set("ro.product.vendor.manufacturer", "Xiaomi");
  set("ro.product.manufacturer_for_attestation", "Xiaomi");
  set("ro.product.model", "onyx");
  set("ro.boot.verifiedbootstate", "orange");
  set("ro.yasvara.version", "real-marker");

  process(10000, "example.app");
  expect_property("ro.product.manufacturer", "Google", "Google");
  expect_property("ro.product.vendor.manufacturer", "Google", "Google");
  expect_property("ro.product.manufacturer_for_attestation", "Google", "Google");
  expect_property("ro.product.model", "onyx", "onyx");
  expect_property("ro.boot.verifiedbootstate", "orange", "orange");
  expect_property("ro.yasvara.version", "real-marker", "real-marker");
  expect_absent("persist.sys.yasvara.rkp_manufacturer");

  for (const char* name : {"com.google.android.gms.unstable", "com.android.rkpdapp",
                           "com.google.android.cameralite", "org.yasvara.laras"}) {
    process(10000, name);
    expect_property("ro.product.manufacturer", "Xiaomi", "Xiaomi");
    expect_property("ro.product.manufacturer_for_attestation", "Xiaomi", "Xiaomi");
  }

  process(10000, "example.app");
  set("persist.sys.yasvara.trickystore", "0");
  expect_property("ro.product.manufacturer", "Xiaomi", "Xiaomi");

  process(1000, "system_server");
  expect_property("ro.product.manufacturer", "Xiaomi", "Xiaomi");
  expect_property("persist.sys.yasvara.rkp_manufacturer", "Google", "Google");
}

static void pif_product_build_and_api_level_and_sys_markers() {
  set("persist.sys.yasvara.pif", "1");
  set("persist.sys.yasvara.pif.fingerprint", "google/caiman/caiman:16/BP22/134:user/release-keys");
  set("persist.sys.yasvara.pif.build_id", "BP22");
  set("persist.sys.yasvara.pif.release", "16");
  set("persist.sys.yasvara.pif.incremental", "134");
  set("persist.sys.yasvara.pif.security_patch", "2025-03-05");
  set("persist.sys.yasvara.pif.description", "caiman-user 16 BP22 134 release-keys");
  set("persist.sys.yasvara.pif.flavor", "caiman-user");
  set("persist.sys.yasvara.pif.first_api_level", "34");
  set("persist.sys.yasvara.pif.api_level", "202404");

  set("ro.product.build.fingerprint", "real/product/fp:15/REL/1:userdebug/test-keys");
  set("ro.product.build.id", "REAL_ID");
  set("ro.product.build.version.release", "15");
  set("ro.product.build.version.incremental", "999");
  set("ro.product.build.version.security_patch", "2024-01-05");
  set("ro.product.build.description", "real-desc");
  set("ro.product.build.flavor", "yasvara_real-userdebug");
  set("ro.vendor.first_api_level", "31");
  set("ro.board.first_api_level", "31");
  set("ro.odm.first_api_level", "31");
  set("ro.vendor.api_level", "202304");
  set("ro.board.api_level", "202304");
  set("ro.llndk.api_level", "202304");
  set("sys.yasvara.sensor_deny_gen", "7");
  set("sys.yasvara.hentak.scan", "active");

  // Collector receives PIF values for ro.product.build.*, correct separation of
  // *.first_api_level (SDK int) vs *.api_level (YYYYMM), and blank sys.yasvara.*.
  process(10000, "com.google.android.gms.unstable");
  expect_property("ro.product.build.fingerprint",
                  "google/caiman/caiman:16/BP22/134:user/release-keys",
                  "google/caiman/caiman:16/BP22/134:user/release-keys");
  expect_property("ro.product.build.id", "BP22", "BP22");
  expect_property("ro.product.build.version.release", "16", "16");
  expect_property("ro.product.build.version.incremental", "134", "134");
  expect_property("ro.product.build.version.security_patch", "2025-03-05", "2025-03-05");
  expect_property("ro.product.build.description", "caiman-user 16 BP22 134 release-keys",
                  "caiman-user 16 BP22 134 release-keys");
  expect_property("ro.product.build.flavor", "caiman-user", "caiman-user");
  expect_property("ro.vendor.first_api_level", "34", "34");
  expect_property("ro.board.first_api_level", "32", "32");
  expect_property("ro.odm.first_api_level", "34", "34");
  expect_property("ro.vendor.api_level", "202404", "202404");
  expect_property("ro.board.api_level", "202404", "202404");
  expect_property("ro.llndk.api_level", "202404", "202404");

  // An empty api_level stays the real host value. Android 15+ ro.board/vendor/llndk
  // .api_level is YYYYMM, so it must not be filled from first_api_level (an SDK int).
  // resolveBoardApiLevel() and mapProp() in YasvaraSpoofEngine follow the same rule.
  // An older profile that really is an SDK int puts that int in api_level explicitly.
  set("persist.sys.yasvara.pif.api_level", "");
  expect_property("ro.vendor.api_level", "202304", "202304");
  expect_property("ro.board.api_level", "202304", "202304");
  expect_property("ro.llndk.api_level", "202304", "202304");
  expect_property("ro.vendor.first_api_level", "34", "34");
  set("persist.sys.yasvara.pif.api_level", "202404");
  expect_property("ro.vendor.api_level", "202404", "202404");
  expect_property("ro.board.api_level", "202404", "202404");
  expect_property("ro.llndk.api_level", "202404", "202404");

  // Android 15+ GRF: first_api_level >= 35 must NOT overwrite 6-digit YYYYMM
  // ro.vendor/odm.first_api_level (while ro.product.first_api_level still updates,
  // and ro.board.first_api_level stays pinned to 32 for PIF collectors).
  set("ro.product.first_api_level", "35");
  set("ro.vendor.first_api_level", "202404");
  set("persist.sys.yasvara.pif.first_api_level", "35");
  expect_property("ro.product.first_api_level", "35", "35");
  expect_property("ro.vendor.first_api_level", "202404", "202404");
  expect_property("ro.board.first_api_level", "32", "32");
  set("ro.vendor.first_api_level", "31");
  set("persist.sys.yasvara.pif.first_api_level", "34");

  expect_absent("sys.yasvara.sensor_deny_gen");
  expect_absent("sys.yasvara.hentak.scan");

  // Ordinary app sees no PIF leak and sys.yasvara.* remains hidden.
  process(10000, "example.app");
  set("ro.product.first_api_level", "35");
  set("ro.vendor.first_api_level", "202404");
  set("persist.sys.yasvara.pif.first_api_level", "35");
  expect_property("ro.product.first_api_level", "35", "35");
  expect_property("ro.vendor.first_api_level", "202404", "202404");
  expect_property("ro.board.first_api_level", "31", "31");
  set("ro.vendor.first_api_level", "31");
  set("persist.sys.yasvara.pif.first_api_level", "34");

  expect_absent("sys.yasvara.sensor_deny_gen");
  expect_absent("sys.yasvara.hentak.scan");
  expect_property("ro.vendor.first_api_level", "31", "31");

  // Oversized (>=92B) same-device PIF fingerprint assembled from components must return
  // the full string via __system_property_read_callback and "" (AOSP kLongFlag) via legacy
  // __system_property_get — never leaking the mismatched real host fingerprint.
  // Same-device PIF also applies to Play Store (com.android.vending) and preserves native
  // GRF ro.board.first_api_level (202404).
  set("ro.product.vendor.device", "onyx");
  set("ro.product.device", "onyx");
  set("ro.board.first_api_level", "202404");
  set("ro.product.first_api_level", "35");
  set("ro.build.fingerprint",
      "POCO/onyx_global/onyx:16/BP2A.250605.031.A3/OS3.0.303.0.WOLMIXM:user/release-keys");
  set("persist.sys.yasvara.pif.fingerprint", "");
  set("persist.sys.yasvara.pif.brand", "POCO");
  set("persist.sys.yasvara.pif.name", "onyx_global");
  set("persist.sys.yasvara.pif.device", "onyx");
  set("persist.sys.yasvara.pif.release", "17");
  set("persist.sys.yasvara.pif.build_id", "CP2A.260605.016");
  set("persist.sys.yasvara.pif.incremental", "17OS4.0.261119.233507133.QCPEGL.S");
  set("persist.sys.yasvara.pif.build_type", "user");
  set("persist.sys.yasvara.pif.build_tags", "release-keys");
  set("persist.sys.yasvara.pif.first_api_level", "35");
  process(10000, "com.google.android.gms.unstable");
  const std::string fp92 =
      "POCO/onyx_global/onyx:17/CP2A.260605.016/17OS4.0.261119.233507133.QCPEGL.S:user/release-keys";
  assert(fp92.size() == 92);
  expect_property("ro.build.fingerprint", fp92, "");
  expect_property("ro.board.first_api_level", "202404", "202404");
  process(10000, "com.android.vending");
  expect_property("ro.build.fingerprint", fp92, "");
  expect_property("ro.board.first_api_level", "202404", "202404");

  // Foreign-device PIF: Play Store (com.android.vending) stays stock-aligned on Build.*/fp
  // (matching Java !isVending) while still serving PIF first_api_level & board.first_api_level=32
  // to Vending's ahbr.java (bxyq).
  set("persist.sys.yasvara.pif.fingerprint",
      "google/bluejay_beta/bluejay:CANARY/ZP11.261016.008/16754936:user/release-keys");
  set("persist.sys.yasvara.pif.device", "bluejay");
  set("persist.sys.yasvara.pif.first_api_level", "32");
  set("persist.sys.yasvara.pif.security_patch", "2026-11-05");
  set("ro.bootloader", "onyx-7.19.0");
  set("ro.product.board", "sun");
  set("ro.hardware", "qcom");
  set("ro.boot.hardware", "qcom");
  set("ro.boot.hardware.sku", "onyx");
  set("ro.boot.product.hardware.sku", "onyx");
  set("ro.build.date.utc", "1797067934");
  set("ro.vendor.build.date.utc", "1797100724");
  set("ro.build.host", "ndiklinuxpc");
  set("ro.build.id", "CQ2A.261015.002");
  process(10000, "com.google.android.gms.unstable");
  expect_property("ro.bootloader", "bluejay-1.0", "bluejay-1.0");
  expect_property("ro.product.board", "bluejay", "bluejay");
  expect_property("ro.hardware", "bluejay", "bluejay");
  expect_property("ro.boot.hardware", "bluejay", "bluejay");
  expect_property("ro.boot.hardware.sku", "bluejay", "bluejay");
  expect_property("ro.boot.product.hardware.sku", "bluejay", "bluejay");
  expect_property("ro.build.date.utc", "1793836800", "1793836800");
  expect_property("ro.vendor.build.date.utc", "1793836800", "1793836800");
  process(10000, "com.android.vending");
  expect_property("ro.build.fingerprint",
                  "POCO/onyx_global/onyx:16/BP2A.250605.031.A3/OS3.0.303.0.WOLMIXM:user/release-keys",
                  "POCO/onyx_global/onyx:16/BP2A.250605.031.A3/OS3.0.303.0.WOLMIXM:user/release-keys");
  expect_property("ro.bootloader", "onyx-7.19.0", "onyx-7.19.0");
  expect_property("ro.product.board", "sun", "sun");
  expect_property("ro.hardware", "qcom", "qcom");
  expect_property("ro.boot.hardware", "qcom", "qcom");
  expect_property("ro.boot.hardware.sku", "onyx", "onyx");
  expect_property("ro.build.host", "android-build", "android-build");
  expect_property("ro.build.id", "BP2A.250605.031.A3", "BP2A.250605.031.A3");
  expect_property("ro.board.first_api_level", "32", "32");
  expect_property("ro.product.first_api_level", "32", "32");

  // System daemon sees real sys.yasvara.* values.
  process(1000, "system_server");
  expect_property("sys.yasvara.sensor_deny_gen", "7", "7");
  expect_property("sys.yasvara.hentak.scan", "active", "active");
}

// Regression test for PIF vs Stealth split-brain: when persist.sys.yasvara.stealth=1 and
// persist.sys.yasvara.pif.enabled=0 (user disabled PIF or Akar claims play_integrity),
// boot/adb/marker stealth MUST remain active while collector PIF profile spoofing yields cleanly.
static void stealth_independent_of_pif_yield() {
  set("persist.sys.yasvara.stealth", "1");
  set("persist.sys.yasvara.pif.enabled", "0");
  set("persist.sys.yasvara.pif.model", "Pixel 9 Pro");
  set("ro.product.model", "real-model");
  set("ro.build.host", "custom-host");
  set("ro.boot.verifiedbootstate", "orange");
  set("init.svc.adbd", "running");
  set("ro.yasvara.version", "17.0");

  process(10000, "com.google.android.gms.unstable");
  // Stealth stays active for collector:
  expect_property("ro.boot.verifiedbootstate", "green", "green");
  expect_property("init.svc.adbd", "stopped", "stopped");
  expect_absent("ro.yasvara.version");
  // Collector PIF identity yields cleanly, while custom builder host stays normalized:
  expect_property("ro.product.model", "real-model", "real-model");
  expect_property("ro.build.host", "android-build", "android-build");
  // Collector can still inspect pif.enabled=0 so framework Java yields consistently:
  expect_property("persist.sys.yasvara.pif.enabled", "0", "0");
  // Enabling PIF takes effect live without stale cache:
  set("persist.sys.yasvara.pif.enabled", "1");
  expect_property("ro.product.model", "Pixel 9 Pro", "Pixel 9 Pro");
  expect_property("ro.build.host", "android-build", "android-build");
}

// Per-app YasvaraSpoofProfiles alignment: packages listed in persist.sys.yasvara.rkp_exempt.0..7
// must NOT have ro.product.*.manufacturer overwritten with rkp_manufacturer, and the staging
// properties themselves must stay hidden from apps even when stealth=0.
static void rkp_manufacturer_per_app_spoof_exemptions() {
  set("persist.sys.yasvara.stealth", "0");
  set("persist.sys.yasvara.trickystore", "1");
  set("persist.sys.yasvara.rkp_manufacturer", "nubia");
  set("persist.sys.yasvara.rkp_exempt.0", "com.mobile.legends,com.netflix.mediaclient");
  set("persist.sys.yasvara.rkp_exempt.1", "com.tencent.ig");
  set("ro.product.manufacturer", "Xiaomi");
  set("ro.product.vendor.manufacturer", "Xiaomi");

  // Assigned game (main + sub-process truncated at ':') stays exempt from rkp_manufacturer.
  process(10123, "com.mobile.legends");
  expect_property("ro.product.manufacturer", "Xiaomi", "Xiaomi");
  expect_property("ro.product.vendor.manufacturer", "Xiaomi", "Xiaomi");
  expect_absent("persist.sys.yasvara.rkp_exempt.0");
  expect_absent("persist.sys.yasvara.rkp_manufacturer");

  process(10124, "com.tencent.ig");
  expect_property("ro.product.manufacturer", "Xiaomi", "Xiaomi");

  // Unassigned normal app still aligns with RKP keybox manufacturer.
  process(10125, "com.example.bank");
  expect_property("ro.product.manufacturer", "nubia", "nubia");
  expect_property("ro.product.vendor.manufacturer", "nubia", "nubia");
  expect_absent("persist.sys.yasvara.rkp_exempt.0");
}

// Realistic Shopee/SeaBank (main + isolated worker u0_i12) and Duck Detector property audit:
// verifies L6 boottime hiding (ro.boottime.adb_root & ro.boottime.yasvara_*) plus full
// green/locked/non-debuggable/RKP-aligned story while system_server keeps real values.
static void shopee_and_duck_detector_boottime_and_stealth_audit() {
  set("persist.sys.yasvara.pif", "1");
  set("persist.sys.yasvara.stealth", "1");
  set("persist.sys.yasvara.trickystore", "1");
  set("persist.sys.yasvara.rkp_manufacturer", "nubia");
  set("ro.product.manufacturer", "Xiaomi");
  set("ro.boot.verifiedbootstate", "orange");
  set("ro.boot.vbmeta.device_state", "unlocked");
  set("ro.boot.flash.locked", "0");
  set("ro.debuggable", "1");
  set("ro.build.tags", "test-keys");
  set("ro.build.flavor", "yasvara_onyx-userdebug");
  set("init.svc.adbd", "running");
  set("init.svc_debug_pid.adbd", "2241");
  set("ro.boottime.adbd", "5160467064");
  set("persist.adb.tls_server.enable", "1");
  set("persist.adb.wifi.guid", "adb-cf49eff5-TCi0xi");
  set("sys.usb.state", "mtp,adb");
  set("sys.usb.ffs.ready", "1");
  set("vendor.usb.config", "adb");
  set("persist.vendor.usb.config", "diag,serial_cdev,rmnet,dpl,qdss,adb");
  set("dev.mnt.blk.mnt.scratch", "sda33");
  set("dev.mnt.dev.mnt.scratch", "dm-7");
  set("dev.mnt.rootdisk.mnt.scratch", "sda");
  set("dev.mnt.blk.data", "sda34");
  set("ro.boottime.init", "410000000");
  set("ro.boottime.zygote", "2100000000");
  set("ro.boottime.adb_root", "2350000000");
  set("ro.boottime.yasvara_sessiond", "2400000000");
  set("ro.boottime.yasvara_rootd", "2450000000");
  set("debug.yasvara.kaca_rt", "1");
  set("debug.atrace.tags.enableflags", "0");
  set("persist.sys.pentas.mode", "1");
  set("yasvara.alih.scan", "1");
  set("init.svc.vendor.yasvara-alsd", "running");
  set("init.svc_debug_pid.vendor.yasvara-alsd", "1234");
  set("ro.boottime.vendor.yasvara-alsd", "2500000000");
  set("init.svc.hentak_scan", "stopped");
  set("init.svc.lepasd", "running");

  struct ProbeProc {
    uid_t uid;
    const char* name;
  };
  for (const ProbeProc& p : {ProbeProc{10342, "com.shopee.id"},
                             ProbeProc{99012, "com.shopee.id:wvvvuvww_bank"},
                             ProbeProc{10205, "com.eltavine.duckdetector"}}) {
    process(p.uid, p.name);
    expect_absent("ro.boottime.adb_root");
    expect_absent("ro.boottime.adbd");
    expect_absent("init.svc_debug_pid.adbd");
    expect_absent("persist.adb.tls_server.enable");
    expect_absent("persist.adb.wifi.guid");
    expect_absent("dev.mnt.blk.mnt.scratch");
    expect_absent("dev.mnt.dev.mnt.scratch");
    expect_absent("dev.mnt.rootdisk.mnt.scratch");
    expect_absent("ro.boottime.yasvara_sessiond");
    expect_absent("ro.boottime.yasvara_rootd");
    expect_absent("debug.yasvara.kaca_rt");
    expect_absent("persist.sys.pentas.mode");
    expect_absent("yasvara.alih.scan");
    expect_absent("init.svc.vendor.yasvara-alsd");
    expect_absent("init.svc_debug_pid.vendor.yasvara-alsd");
    expect_absent("ro.boottime.vendor.yasvara-alsd");
    expect_absent("init.svc.hentak_scan");
    expect_absent("init.svc.lepasd");
    expect_property("debug.atrace.tags.enableflags", "0", "0");
    expect_property("dev.mnt.blk.data", "sda34", "sda34");
    expect_property("ro.boottime.init", "410000000", "410000000");
    expect_property("ro.boottime.zygote", "2100000000", "2100000000");
    expect_property("ro.boot.verifiedbootstate", "green", "green");
    expect_property("ro.boot.vbmeta.device_state", "locked", "locked");
    expect_property("ro.boot.flash.locked", "1", "1");
    expect_property("ro.debuggable", "0", "0");
    expect_property("ro.build.tags", "release-keys", "release-keys");
    expect_property("ro.build.flavor", "onyx-user", "onyx-user");
    expect_property("init.svc.adbd", "stopped", "stopped");
    expect_property("sys.usb.state", "mtp", "mtp");
    expect_property("sys.usb.ffs.ready", "0", "0");
    expect_property("vendor.usb.config", "mtp", "mtp");
    expect_property("persist.vendor.usb.config", "mtp", "mtp");
    expect_property("ro.product.manufacturer", "nubia", "nubia");
  }

  // system_server keeps real boottime, ADB debug pid, scratch, USB & manufacturer values.
  process(1000, "system_server");
  expect_property("ro.boottime.adb_root", "2350000000", "2350000000");
  expect_property("ro.boottime.adbd", "5160467064", "5160467064");
  expect_property("init.svc_debug_pid.adbd", "2241", "2241");
  expect_property("persist.adb.tls_server.enable", "1", "1");
  expect_property("vendor.usb.config", "adb", "adb");
  expect_property("sys.usb.ffs.ready", "1", "1");
  expect_property("dev.mnt.dev.mnt.scratch", "dm-7", "dm-7");
  expect_property("ro.boottime.yasvara_sessiond", "2400000000", "2400000000");
  expect_property("debug.yasvara.kaca_rt", "1", "1");
  expect_property("yasvara.alih.scan", "1", "1");
  expect_property("persist.sys.pentas.mode", "1", "1");
  expect_property("init.svc.vendor.yasvara-alsd", "running", "running");
  expect_property("ro.product.manufacturer", "Xiaomi", "Xiaomi");
}
#endif

static void run(const char* name, void (*test)()) {
  fflush(stdout);
  pid_t child = fork();
  assert(child >= 0);
  if (child == 0) {
    test();
    assert(old_reads == 0 && metadata_reads == 0 && canonical_legacy_gets == 0);
    _exit(0);
  }
  int status;
  assert(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
  printf("PASS: %s\n", name);
}

#if !defined(YASVARA_PROP_HOOK)
static void unhooked() {
  set(kDigest, std::string(64, 'b'));
  set(kCanonical, std::string(128, 'a'));
  set("ro.boot.verifiedbootstate", "orange");
  expect_property(kDigest, std::string(64, 'b'), std::string(64, 'b'));
  expect_property("ro.boot.verifiedbootstate", "orange", "orange");
  set(kDigest, std::string(128, 'c'));
  expect_property(kDigest, std::string(128, 'c'), kLegacyError);
  properties.erase(kDigest);
  assert(__system_property_find(kDigest) == nullptr);
}
#endif

int main() {
#if defined(YASVARA_PROP_HOOK)
  run("retained SHA-256/SHA-512 callback pointers for real and synthetic aliases",
      canonical_callback_lifetime);
  run("validation, legacy limits, real fallback, and late publication",
      validation_and_late_publication);
  run("missing real digest and 64 concurrent find/read callers", missing_source_and_threads);
  run("canonical scope and existing identity/marker behavior (enabled)", scope_enabled);
  run("canonical scope and existing identity/marker behavior (disabled)", scope_disabled);
  run("public canonical digest/source visibility and exact marker exemptions",
      public_boot_properties);
  run("boot state real while spoof disabled", boot_state_disabled);
  run("green boot state, user build type/tags, absent boot props for apps", boot_state_apps);
  run("boot state real for system uids", boot_state_system);
  run("app identity follows uid after a pre-setuid root read", app_identity_after_root_read);
  run("fork after a warmed missing canonical value", fork_after_warmup);
  run("RKP manufacturer follows TrickyStore while PIF is off", rkp_manufacturer_independent_of_pif);
  run("ro.product.build.*, first_api_level vs api_level, and sys.yasvara hiding",
      pif_product_build_and_api_level_and_sys_markers);
  run("stealth remains active when PIF profile yields (pif.enabled=0)",
      stealth_independent_of_pif_yield);
  run("per-app YasvaraSpoofProfiles packages are exempt from Bionic rkp_manufacturer",
      rkp_manufacturer_per_app_spoof_exemptions);
  run("Shopee/SeaBank (main + isolated u0_i12) and Duck Detector boottime + stealth audit",
      shopee_and_duck_detector_boottime_and_stealth_audit);
#else
  run("unhooked static/linker API remains real", unhooked);
#endif
}
