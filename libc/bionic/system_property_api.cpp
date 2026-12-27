/*
 * Copyright (C) 2017 The Android Open Source Project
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

#include <sys/system_properties.h>

#include <stdatomic.h>
#include <stddef.h>
#include <string.h>

#include <async_safe/CHECK.h>
#include <system_properties/prop_area.h>
#include <system_properties/prop_info.h>
#include <system_properties/system_properties.h>

#include "private/bionic_defs.h"
#include "yasvara_prop_hide.h"
#if defined(YASVARA_PROP_HOOK)
#include "pthread_internal.h"
#endif

static SystemProperties system_properties;
static_assert(__is_trivially_constructible(SystemProperties),
              "System Properties must be trivially constructable");

#if defined(YASVARA_PROP_HOOK)
static inline int yasvara_fast_pid(void) {
  pthread_internal_t* self = __get_thread();
  if (__predict_true(self)) {
    pid_t cached_pid;
    if (__predict_true(self->get_cached_pid(&cached_pid))) {
      return static_cast<int>(cached_pid);
    }
  }
  return static_cast<int>(getpid());
}
int yasvara_prop_raw_get(const char* name, char* value) {
  return system_properties.Get(name, value);
}

const char* yasvara_prop_raw_get_ro(const char* name) {
  // Only read-only properties have mapped callback values; mutable reads use a
  // temporary buffer that cannot be retained after ReadCallback returns.
  if (!name || strncmp(name, "ro.", 3) != 0) return nullptr;
  const prop_info* pi = system_properties.Find(name);
  if (!pi) return nullptr;
  const char* value = nullptr;
  system_properties.ReadCallback(
      pi,
      [](void* cookie, const char*, const char* raw, uint32_t) {
        *static_cast<const char**>(cookie) = raw;
      },
      &value);
  return value;
}

uint32_t yasvara_prop_area_serial(void) {
  return system_properties.AreaSerial();
}
#else
bool yasvara_prop_is_app_process() {
  return false;
}
bool yasvara_prop_is_non_collector_app_process() {
  return false;
}
#endif

// This is public because it was exposed in the NDK. As of 2017-01, ~60 apps reference this symbol.
// It is set to nullptr and never modified.
__BIONIC_WEAK_VARIABLE_FOR_NATIVE_BRIDGE
prop_area* __system_property_area__ = nullptr;

__BIONIC_WEAK_FOR_NATIVE_BRIDGE
int __system_properties_init() {
  return system_properties.Init(PROP_DIRNAME) ? 0 : -1;
}

__BIONIC_WEAK_FOR_NATIVE_BRIDGE
int __system_property_set_filename(const char*) {
  return -1;
}

__BIONIC_WEAK_FOR_NATIVE_BRIDGE
int __system_property_area_init() {
  bool fsetxattr_fail = false;
  return system_properties.AreaInit(PROP_DIRNAME, &fsetxattr_fail) && !fsetxattr_fail ? 0 : -1;
}

__BIONIC_WEAK_FOR_NATIVE_BRIDGE
uint32_t __system_property_area_serial() {
  return system_properties.AreaSerial();
}

// prop_info stand-ins for properties the real area lacks. Values are never stored: the
// read hooks resolve them, so the handles are immutable and fork-safe. prop_info's name is
// a flexible array, so each stand-in sizes its name to fit rather than to PROP_NAME_MAX.
template <size_t N>
struct YasvaraSynthProp {
  atomic_uint_least32_t serial;
  char value[PROP_VALUE_MAX];
  char name[N];
};
static_assert(offsetof(YasvaraSynthProp<1>, name) == offsetof(prop_info, name),
              "synthetic prop must mirror prop_info layout");

#if defined(YASVARA_PROP_HOOK)
#define YASVARA_SYNTH_NAME_SIZE(name, value) sizeof(name),
static constexpr size_t kSynthNameSizes[] = {YASVARA_BOOT_STORY(YASVARA_SYNTH_NAME_SIZE)};
static constexpr size_t yasvara_synth_name_size() {
  size_t max = 0;
  for (size_t size : kSynthNameSizes) max = size > max ? size : max;
  return max;
}

// Indexed like YASVARA_BOOT_STORY, so yasvara_prop_synth_absent_index() selects directly.
#define YASVARA_SYNTH_ABSENT(name, value) {static_cast<atomic_uint_least32_t>(0), "", name},
static const YasvaraSynthProp<yasvara_synth_name_size()> kSynthBootProps[] = {
    YASVARA_BOOT_STORY(YASVARA_SYNTH_ABSENT)
};
#endif

static const prop_info* yasvara_synth_find(const char* name) {
  if (!yasvara_prop_may_intercept(name)) return nullptr;
  if (yasvara_prop_synth_digest_value(name)) {
    static const YasvaraSynthProp<sizeof("ro.boot.vbmeta.digest")> digest = {
        static_cast<atomic_uint_least32_t>(0), "", "ro.boot.vbmeta.digest"};
    return reinterpret_cast<const prop_info*>(&digest);
  }
#if defined(YASVARA_PROP_HOOK)
  int i = yasvara_prop_synth_absent_index(name);
  if (i >= 0) return reinterpret_cast<const prop_info*>(&kSynthBootProps[i]);
#endif
  return nullptr;
}

__BIONIC_WEAK_FOR_NATIVE_BRIDGE
const prop_info* __system_property_find(const char* name) {
#if defined(YASVARA_PROP_HOOK)
  if (__predict_false(yasvara_prop_may_intercept(name)) &&
      yasvara_prop_should_hide_fast(name, yasvara_fast_pid(), system_properties.AreaSerial())) {
    return nullptr;
  }
#endif
  const prop_info* pi = system_properties.Find(name);
  if (pi == nullptr && __predict_false(yasvara_prop_may_intercept(name))) {
    return yasvara_synth_find(name);
  }
  return pi;
}

__BIONIC_WEAK_FOR_NATIVE_BRIDGE
int __system_property_read(const prop_info* pi, char* name, char* value) {
  int len = system_properties.Read(pi, name, value);
#if defined(YASVARA_PROP_HOOK)
  if (__predict_false(pi && yasvara_prop_may_intercept(pi->name))) {
    int spoof_len = yasvara_prop_should_spoof_fast(
        pi->name, value, yasvara_fast_pid(), system_properties.AreaSerial());
    if (spoof_len >= 0) return spoof_len;
  }
#endif
  return len;
}

#if defined(YASVARA_PROP_HOOK)
static bool yasvara_is_ro(const char* name) {
  return strncmp(name, "ro.", 3) == 0;
}

// Serial an app sees for a ro.* value of len bytes: length only, long values flagged.
static uint32_t yasvara_ro_serial(uint32_t len) {
  return (len < PROP_VALUE_MAX) ? (len << 24) : ((50u << 24) | (1u << 16));
}

struct YasvaraReadCallbackCtx {
  void (*original_callback)(void* cookie, const char* name, const char* value, uint32_t serial);
  void* original_cookie;
};

static void yasvara_read_callback_intercept(void* cookie, const char* name, const char* value,
                                            uint32_t serial) {
  auto* ctx = static_cast<YasvaraReadCallbackCtx*>(cookie);
  const char* override_val = nullptr;
  switch (yasvara_prop_resolve(name, nullptr, &override_val)) {
    case YASVARA_PROP_REAL:
      break;
    case YASVARA_PROP_REAL_APP_RO:
      serial = (serial & (1u << 16)) ? ((50u << 24) | (1u << 16)) : (serial & 0xff000000);
      break;
    case YASVARA_PROP_HIDDEN:
      value = "";
      serial = yasvara_is_ro(name) ? 0 : (serial & 0xffffff);
      break;
    case YASVARA_PROP_OVERRIDDEN: {
      uint32_t len = strlen(override_val);
      value = override_val;
      serial = yasvara_is_ro(name) ? yasvara_ro_serial(len) : ((serial & 0xffffff) | (len << 24));
      break;
    }
  }
  ctx->original_callback(ctx->original_cookie, name, value, serial);
}
#endif

__BIONIC_WEAK_FOR_NATIVE_BRIDGE
void __system_property_read_callback(const prop_info* pi,
                                     void (*callback)(void* cookie, const char* name,
                                                      const char* value, uint32_t serial),
                                     void* cookie) {
#if defined(YASVARA_PROP_HOOK)
  if (__predict_true(!pi || !yasvara_prop_may_intercept(pi->name))) {
    return system_properties.ReadCallback(pi, callback, cookie);
  }
  YasvaraReadCallbackCtx ctx{callback, cookie};
  return system_properties.ReadCallback(pi, yasvara_read_callback_intercept, &ctx);
#else
  return system_properties.ReadCallback(pi, callback, cookie);
#endif
}

__BIONIC_WEAK_FOR_NATIVE_BRIDGE
int __system_property_get(const char* name, char* value) {
#if defined(YASVARA_PROP_HOOK)
  if (__predict_false(yasvara_prop_may_intercept(name))) {
    int spoof_len = yasvara_prop_should_spoof_fast(
        name, value, yasvara_fast_pid(), system_properties.AreaSerial());
    if (spoof_len >= 0) return spoof_len;
  }
#endif
  return system_properties.Get(name, value);
}

__BIONIC_WEAK_FOR_NATIVE_BRIDGE
int __system_property_update(prop_info* pi, const char* value, unsigned int len) {
  return system_properties.Update(pi, value, len);
}

__BIONIC_WEAK_FOR_NATIVE_BRIDGE
int __system_property_add(const char* name, unsigned int namelen, const char* value,
                          unsigned int valuelen) {
  return system_properties.Add(name, namelen, value, valuelen);
}

__BIONIC_WEAK_FOR_NATIVE_BRIDGE
uint32_t __system_property_serial(const prop_info* pi) {
  if (!pi) return 0;
  uint32_t real_serial = atomic_load_explicit(&pi->serial, memory_order_acquire);
#if defined(YASVARA_PROP_HOOK)
  if (__predict_true(!yasvara_prop_may_intercept(pi->name))) {
    return real_serial;
  }
  const char* override_val = nullptr;
  switch (yasvara_prop_resolve(pi->name, nullptr, &override_val)) {
    case YASVARA_PROP_REAL:
      break;
    case YASVARA_PROP_REAL_APP_RO:
      return (real_serial & (1u << 16)) ? ((50u << 24) | (1u << 16)) : (real_serial & 0xff000000);
    case YASVARA_PROP_HIDDEN:
      return yasvara_is_ro(pi->name) ? 0 : (real_serial & 0xffffff);
    case YASVARA_PROP_OVERRIDDEN: {
      uint32_t len = strlen(override_val);
      return yasvara_is_ro(pi->name) ? yasvara_ro_serial(len)
                                     : ((real_serial & 0xffffff) | (len << 24));
    }
  }
#endif
  return real_serial;
}

__BIONIC_WEAK_FOR_NATIVE_BRIDGE
uint32_t __system_property_wait_any(uint32_t old_serial) {
  return system_properties.WaitAny(old_serial);
}

__BIONIC_WEAK_FOR_NATIVE_BRIDGE
bool __system_property_wait(const prop_info* pi, uint32_t old_serial, uint32_t* new_serial_ptr,
                            const timespec* relative_timeout) {
  return system_properties.Wait(pi, old_serial, new_serial_ptr, relative_timeout);
}

__BIONIC_WEAK_FOR_NATIVE_BRIDGE
const prop_info* __system_property_find_nth(unsigned n) {
  return system_properties.FindNth(n);
}

struct YasvaraForeachCtx {
  void (*original_callback)(const prop_info* pi, void* cookie);
  void* original_cookie;
};

// The name is immutable in the mapped area; no value read is needed to filter.
static void yasvara_foreach_intercept(const prop_info* pi, void* cookie) {
  if (yasvara_prop_should_hide(pi->name)) return;
  auto* ctx = static_cast<YasvaraForeachCtx*>(cookie);
  ctx->original_callback(pi, ctx->original_cookie);
}

__BIONIC_WEAK_FOR_NATIVE_BRIDGE
int __system_property_foreach(void (*propfn)(const prop_info* pi, void* cookie), void* cookie) {
  if (!propfn) return -1;
  if (!yasvara_prop_is_app_process()) {
    return system_properties.Foreach(propfn, cookie);
  }
  YasvaraForeachCtx ctx{propfn, cookie};
  return system_properties.Foreach(yasvara_foreach_intercept, &ctx);
}

__BIONIC_WEAK_FOR_NATIVE_BRIDGE
int __system_properties_zygote_reload(void) {
  CHECK(getpid() == gettid());
  return system_properties.EnableOverrides() ? 0 : -1;
}
