/*
 * SPDX-FileCopyrightText: The Yasvara Project
 * SPDX-License-Identifier: Apache-2.0
 */

#pragma once

#include <sys/cdefs.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifndef __predict_true
#define __predict_true(exp) __builtin_expect((exp) != 0, 1)
#endif
#ifndef __predict_false
#define __predict_false(exp) __builtin_expect((exp) != 0, 0)
#endif

__BEGIN_DECLS

// Built into libc.so alone (YASVARA_PROP_HOOK); static libc and the linker get no-op stubs.
// The canonical per-boot digest applies to all readers when published and valid.
// Other identity/marker behavior stays app-scoped, with identity overrides restricted
// to the collector. App processes read a green/locked verified-boot state, a stopped
// adbd, a secure user build (ro.secure=1, ro.debuggable=0, ro.adb.secure=1, all
// partitions' build type/tags as a user build), and a mtp-only USB state while the
// spoof is enabled; system processes keep their real values.

// Resolver scratch capacity; canonical digests use mapped RO storage, not scratch.
enum { YASVARA_PROP_OVERRIDE_MAX = 128 + 1 };

// True once this process is a non-exempt app process (uid in the app range, not zygote).
// Declared unconditionally so other libc_bionic compilation units can link against it;
// static libc provides a no-op stub returning false.
bool yasvara_prop_is_app_process();

// True when this process is an app process that is NOT the Play Integrity collector
// (used by yasvara_policy_hide.cpp so the collector retains real SELinux policy access).
bool yasvara_prop_is_non_collector_app_process();

// Shared cmdline classification predicates used across libc hooks and standalone tests.
static inline bool yasvara_cmdline_ends_with(const char* s, const char* suffix) {
  size_t slen = strlen(s);
  size_t suflen = strlen(suffix);
  return slen >= suflen && memcmp(s + slen - suflen, suffix, suflen) == 0;
}

static inline bool yasvara_cmdline_is_zygote(const char* n) {
  return strcmp(n, "zygote") == 0 || strcmp(n, "zygote64") == 0 ||
         strcmp(n, "usap32") == 0 || strcmp(n, "usap64") == 0 ||
         strcmp(n, "<pre-initialized>") == 0 ||
         yasvara_cmdline_ends_with(n, "_zygote");
}

static inline bool yasvara_cmdline_is_placeholder(const char* n) {
  return strstr(n, "app_process") != nullptr;
}

static inline bool yasvara_cmdline_is_collector(const char* n) {
  if (strcmp(n, "com.google.android.gms") == 0 ||
      strncmp(n, "com.google.android.gms.", 23) == 0) {
    return true;
  }
  if (strcmp(n, "com.google.android.gsf") == 0 ||
      strncmp(n, "com.google.process.g", 20) == 0) {
    return true;
  }
  return strcmp(n, "com.android.vending") == 0 ||
         strncmp(n, "com.android.vending.", 20) == 0;
}

static inline bool yasvara_cmdline_is_rkp_mfg_exempt(const char* n) {
  return strcmp(n, "com.android.rkpdapp") == 0 ||
         strcmp(n, "org.yasvara.laras") == 0 ||
         strcmp(n, "com.google.android.apps.photos") == 0 ||
         strcmp(n, "com.snapchat.android") == 0 ||
         strncmp(n, "com.android.camera", 18) == 0 ||
         strncmp(n, "com.google.android.GoogleCamera", 31) == 0 ||
         strncmp(n, "com.google.android.cameralite", 29) == 0 ||
         strncmp(n, "com.google.android.apps.cameralite", 34) == 0;
}

// Fast 3-byte prefix filter covering 100% of properties Yasvara ever hides, overrides,
// or normalizes: ro.*, persist.*, init.*, sys.*, service.*, vendor.*.
// Safely short-circuits left-to-right so 1-2 byte strings never read out of bounds.
static inline bool yasvara_prop_may_intercept(const char* name) {
  if (__predict_false(!name || reinterpret_cast<uintptr_t>(name) < 0x1000)) return false;
  switch (name[0]) {
    case 'r': return name[1] == 'o' && name[2] == '.';
    case 'p': return name[1] == 'e' && name[2] == 'r';
    case 'i': return name[1] == 'n' && name[2] == 'i';
    case 's': return (name[1] == 'y' && name[2] == 's') || (name[1] == 'e' && name[2] == 'r');
    case 'v': return name[1] == 'e' && name[2] == 'n';
    default:  return false;
  }
}

#if defined(YASVARA_PROP_HOOK)

// Verified-boot story served to every app process while the spoof is enabled. System
// processes keep the real state. Absent entries are synthesized for apps by find().
#define YASVARA_BOOT_STORY(X)                         \
  X("ro.boot.verifiedbootstate", "green")             \
  X("ro.vendor.boot.verifiedbootstate", "green")      \
  X("vendor.boot.verifiedbootstate", "green")         \
  X("ro.boot.vbmeta.device_state", "locked")          \
  X("ro.vendor.boot.vbmeta.device_state", "locked")   \
  X("vendor.boot.vbmeta.device_state", "locked")      \
  X("ro.boot.flash.locked", "1")                      \
  X("ro.boot.veritymode", "enforcing")                \
  X("ro.secureboot.lockstate", "locked")              \
  X("ro.crypto.state", "encrypted")                   \
  X("init.svc.adbd", "stopped")                       \
  X("sys.usb.state", "mtp")                           \
  X("sys.usb.config", "mtp")                          \
  X("persist.sys.usb.config", "mtp")

// find() path: YASVARA_BOOT_STORY index of an absent property that must exist for this
// process, or -1.
int yasvara_prop_synth_absent_index(const char* name);

// One-pass verdict for read_callback()/serial().
enum YasvaraPropVerdict {
  YASVARA_PROP_REAL,        // real value and serial
  YASVARA_PROP_REAL_APP_RO, // real value; ro.* serial as an app sees it (length only)
  YASVARA_PROP_HIDDEN,      // empty value
  YASVARA_PROP_OVERRIDDEN,  // *value; canonical digests point at mapped RO storage, others
                            // point into immutable interned .bss storage
};
enum YasvaraPropVerdict yasvara_prop_resolve(const char* name, char* buffer, const char** value);

// Raw property read that bypasses the Yasvara hooks. Used by the hooks themselves so
// reading the enable/staging properties can never recurse back into spoof_enabled().
int yasvara_prop_raw_get(const char* name, char* value);

// Unhooked RO accessor, including long values. Returns the immutable mapped value
// pointer, which can outlive the callback, or nullptr if missing/not a ro.* property.
const char* yasvara_prop_raw_get_ro(const char* name);

// get()/read() path: writes at most PROP_VALUE_MAX bytes and returns true on override.
// A canonical SHA-512 digest is unrepresentable here and is returned as empty.
bool yasvara_prop_should_spoof(const char* name, char* value);

// find() path: true when the property must read back as absent.
bool yasvara_prop_should_hide(const char* name);

// read_callback()/serial() path: returns an override or nullptr to keep the real value.
// Canonical digest pointers refer to mapped RO storage and can be retained after the
// callback returns. Other overrides point to immutable interned .bss storage (and copy
// into buffer if non-null) so pointers safely outlive read_callback().
const char* yasvara_prop_override(const char* name, char* buffer);

// find() path for a missing real boot digest: returns the validated canonical mapped
// RO pointer, or nullptr to leave it absent. No digest bytes are copied into buffer.
const char* yasvara_prop_synth_value(const char* name, char* buffer);

#else

// Static executables and the dynamic linker (libc.a, libc_nomalloc.a): no hooks, every read is real.
static inline bool yasvara_prop_should_spoof(const char*, char*) { return false; }
static inline bool yasvara_prop_should_hide(const char*) { return false; }
static inline const char* yasvara_prop_override(const char*, char*) { return nullptr; }
static inline const char* yasvara_prop_synth_value(const char*, char*) { return nullptr; }
static inline int yasvara_prop_synth_absent_index(const char*) { return -1; }

#endif

__END_DECLS
