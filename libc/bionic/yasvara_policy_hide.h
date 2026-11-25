/*
 * SPDX-FileCopyrightText: The Yasvara Project
 * SPDX-License-Identifier: Apache-2.0
 */

#pragma once

#include <stddef.h>
#include <sys/cdefs.h>

#ifndef __predict_true
#define __predict_true(exp) __builtin_expect((exp) != 0, 1)
#endif
#ifndef __predict_false
#define __predict_false(exp) __builtin_expect((exp) != 0, 0)
#endif

__BEGIN_DECLS

// App processes must not read on-disk SELinux policy/contexts documents
// (/sys/fs/selinux/policy*, /vendor/etc/selinux/*, /odm/etc/selinux/*) or custom ROM
// filesystem artifacts (/system/addon.d, org.lineageos.platform*, Lineage* overlays,
// adb_root). Non-app uids and the Play Integrity collector retain real access.
// All checks reject non-matching paths in <= 2 characters (< 1 ns) with zero
// allocation, zero ELF TLS, and zero mutexes.

// True when an open()/openat() from an app process must return ENOENT.
bool yasvara_policy_should_deny(const char* pathname, int flags);

// True when an fstatat()/faccessat() from an app process must return ENOENT.
bool yasvara_policy_stat_should_deny(const char* pathname);

// Record directory fds opened on parent directories containing hidden ROM/SELinux
// entries so getdents64/readdir stays consistent with open()/stat().
void yasvara_policy_open_record(int fd, const char* pathname);

// Scrub hidden ROM/SELinux entries from a getdents64 buffer for tracked directory fds.
size_t yasvara_policy_getdents_filter(int fd, void* buf, size_t count);

__END_DECLS
