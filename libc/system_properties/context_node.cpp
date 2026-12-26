/*
 * Copyright (C) 2008 The Android Open Source Project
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

#include "system_properties/context_node.h"

#include <limits.h>
#include <string.h>
#include <unistd.h>

#if defined(__BIONIC__)
#include <private/android_filesystem_config.h>
#endif

#include <async_safe/log.h>

#include "system_properties/system_properties.h"

// pthread_mutex_lock() calls into system_properties in the case of contention.
// This creates a risk of dead lock if any system_properties functions
// use pthread locks after system_property initialization.
//
// For this reason, the below three functions use a bionic Lock and static
// allocation of memory for each filename.

bool ContextNode::Open(bool access_rw, bool* fsetxattr_failed) {
  lock_.lock();
  if (pa_) {
    lock_.unlock();
    return true;
  }

  PropertiesFilename filename(filename_, context_);
  if (access_rw) {
    pa_ = prop_area::map_prop_area_rw(filename.c_str(), context_, fsetxattr_failed);
  } else {
    pa_ = prop_area::map_prop_area(filename.c_str());
  }
  lock_.unlock();
  return pa_;
}

bool ContextNode::CheckAccessAndOpen() {
  if (!pa_ && !no_access_) {
    if (!CheckAccess() || !Open(false, nullptr)) {
      no_access_ = true;
    }
  }
  return pa_;
}

#if defined(__BIONIC__)
// Must stay in sync with kernel `yasvara_prop_area_is_shadowed()` and rootd `SHADOW_PROP_CONTEXTS`.
// Only shadowed contexts are unmapped on app specialization; contexts like `debug_prop`,
// `timezone_prop`, and `log_tag_prop` may be pinned by CachedProperty/prop_info* across fork.
static bool yasvara_is_shadowed_prop_context(const char* ctx) {
  if (!ctx || strncmp(ctx, "u:object_r:", 11) != 0) return false;
  const char* t = ctx + 11;
  switch (t[0]) {
    case 'b':
      return strcmp(t, "build_prop:s0") == 0 ||
             strcmp(t, "build_bootimage_prop:s0") == 0 ||
             strcmp(t, "build_vendor_prop:s0") == 0 ||
             strcmp(t, "build_odm_prop:s0") == 0 ||
             strcmp(t, "build_attestation_prop:s0") == 0 ||
             strcmp(t, "bootloader_prop:s0") == 0 ||
             strcmp(t, "boottime_prop:s0") == 0;
    case 'd':
      return strcmp(t, "default_prop:s0") == 0;
    case 's':
      return strcmp(t, "system_prop:s0") == 0 ||
             strcmp(t, "shell_prop:s0") == 0 ||
             strcmp(t, "system_adbd_prop:s0") == 0;
    case 'v':
      return strcmp(t, "vold_status_prop:s0") == 0 ||
             strcmp(t, "vendor_usb_prop:s0") == 0 ||
             strcmp(t, "vendor_default_prop:s0") == 0;
    case 'u':
      return strcmp(t, "usb_control_prop:s0") == 0;
    case 'f':
      return strcmp(t, "ffs_control_prop:s0") == 0;
    case 'i':
      return strcmp(t, "init_service_status_prop:s0") == 0 ||
             strcmp(t, "init_svc_debug_prop:s0") == 0;
    case 'a':
      return strcmp(t, "adbd_prop:s0") == 0;
    default:
      return false;
  }
}

// Contexts mapped by zygote64 before fork that app processes must never retain in /proc/self/maps.
static bool yasvara_is_zygote_only_prop_context(const char* ctx) {
  if (!ctx || strncmp(ctx, "u:object_r:", 11) != 0) return false;
  const char* t = ctx + 11;
  return strcmp(t, "yasvara_akar_gen_prop:s0") == 0 ||
         strcmp(t, "init_service_status_private_prop:s0") == 0;
}
#endif

void ContextNode::ResetAccess() {
#if defined(__BIONIC__)
  if ((getuid() % AID_USER_OFFSET) >= AID_APP_START) {
    // Avoid ~350 faccessat() syscalls + SELinux AVC audits on unmapped contexts: only drop
    // zygote-inherited VMAs for shadowed areas (so next access lazily maps the kernel shadow)
    // and zygote-private areas that apps cannot read.
    if (pa_) {
      if (yasvara_is_shadowed_prop_context(context_)) {
        Unmap();
        no_access_ = false;
      } else if (yasvara_is_zygote_only_prop_context(context_)) {
        Unmap();
        no_access_ = true;
      }
    } else {
      no_access_ = false;
    }
    return;
  }
#endif
  const bool no_access = !CheckAccess();

  // Avoid dirtying memory / triggering CoW for shared nodes if the state hasn't changed.
  if (no_access_ != no_access) {
    no_access_ = no_access;
    if (no_access_) {
      Unmap();
    }
  }
}

bool ContextNode::CheckAccess() {
  PropertiesFilename filename(filename_, context_);
  return access(filename.c_str(), R_OK) == 0;
}

void ContextNode::Unmap() {
  prop_area::unmap_prop_area(&pa_);
}
