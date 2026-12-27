/*
 * SPDX-FileCopyrightText: The Yasvara Project
 * SPDX-License-Identifier: Apache-2.0
 */

#pragma once

#include <sys/cdefs.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifndef __predict_true
#define __predict_true(exp) __builtin_expect((exp) != 0, 1)
#endif
#ifndef __predict_false
#define __predict_false(exp) __builtin_expect((exp) != 0, 0)
#endif

// Generated from vendor/yasvara/integrity/crates/integrity-core/src/contract.rs when hooked.
// All property tables, policy rules, canonical digest validation, flavor normalization, and
// lock-free interning live in #![no_std] Rust (`libyasvara_integrity_bionic`).
#if defined(YASVARA_PROP_HOOK)
#include "yasvara_integrity_bionic.h"
#endif

__BEGIN_DECLS

// True once this process is a non-exempt app process (uid in the app range, not zygote).
// Declared unconditionally so libc_bionic compilation units can link against it; static libc
// provides no-op stubs returning false in system_property_api.cpp.
bool yasvara_prop_is_app_process();
bool yasvara_prop_is_non_collector_app_process();

// Sub-nanosecond 3-byte inline prefix reject covering 100% of properties Yasvara ever hides,
// overrides, or normalizes: ro.*, persist.*, init.*, sys.*, service.*, vendor.*, dev.*, debug.*, yasvara.*.
// Safely short-circuits left-to-right so 1-2 byte strings never read out of bounds.
static inline bool yasvara_prop_may_intercept(const char* name) {
  if (__predict_false(!name || reinterpret_cast<uintptr_t>(name) < 0x1000)) return false;
  switch (name[0]) {
    case 'r': return name[1] == 'o' && name[2] == '.';
    case 'p': return name[1] == 'e' && name[2] == 'r';
    case 'i': return name[1] == 'n' && name[2] == 'i';
    case 's': return (name[1] == 'y' && name[2] == 's') || (name[1] == 'e' && name[2] == 'r');
    case 'v': return name[1] == 'e' && name[2] == 'n';
    case 'd': return name[1] == 'e' && (name[2] == 'v' || name[2] == 'b');
    case 'y': return name[1] == 'a' && name[2] == 's';
    default:  return false;
  }
}

#if defined(YASVARA_PROP_HOOK) || defined(YASVARA_HOST_TEST)
int yasvara_prop_should_spoof_len(const char* name, char* value);
int yasvara_prop_should_spoof_fast(const char* name, char* value, int cur_pid,
                                   uint32_t area_serial);
bool yasvara_prop_should_hide_fast(const char* name, int cur_pid, uint32_t area_serial);
bool yasvara_cmdline_is_zygote_ffi(const char* name);
bool yasvara_cmdline_is_placeholder_ffi(const char* name);
bool yasvara_cmdline_is_collector_ffi(const char* name);
bool yasvara_cmdline_is_rkp_mfg_exempt_ffi(const char* name);

static inline bool yasvara_cmdline_is_zygote(const char* n) {
  return yasvara_cmdline_is_zygote_ffi(n);
}
static inline bool yasvara_cmdline_is_placeholder(const char* n) {
  return yasvara_cmdline_is_placeholder_ffi(n);
}
static inline bool yasvara_cmdline_is_collector(const char* n) {
  return yasvara_cmdline_is_collector_ffi(n);
}
static inline bool yasvara_cmdline_is_rkp_mfg_exempt(const char* n) {
  return yasvara_cmdline_is_rkp_mfg_exempt_ffi(n);
}
#endif

#if !defined(YASVARA_PROP_HOOK)
// Static executables and the dynamic linker (libc.a, libc_nomalloc.a): no hooks, every read is real.
static inline bool yasvara_prop_should_spoof(const char*, char*) { return false; }
static inline int yasvara_prop_should_spoof_len(const char*, char*) { return -1; }
static inline int yasvara_prop_should_spoof_fast(const char*, char*, int, uint32_t) { return -1; }
static inline bool yasvara_prop_should_hide(const char*) { return false; }
static inline bool yasvara_prop_should_hide_fast(const char*, int, uint32_t) { return false; }
static inline const char* yasvara_prop_synth_digest_value(const char*) { return nullptr; }
static inline int yasvara_prop_synth_absent_index(const char*) { return -1; }
#endif

__END_DECLS
