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

// App processes see the boot story's stopped-adbd fiction (init.svc.adbd=stopped, sys.usb.state=
// mtp). A live adbd leaves two surfaces init's own lifecycle would have removed, and a scanner
// that contracts both in repeated samples while the story reports stopped answers a dangerous
// contradiction: the /dev/socket/adbd inode init unlinks before publishing stopped, and the
// @jdwp-control abstract listener adbd closes before init reaps it (see
// feature/adbruntime EVIDENCE.md, "init service socket" and "JDWP control socket"). These
// helpers keep the file-system and connect surfaces aligned with the same story:
//
//   - open()/fstatat()/readdir on /dev/socket/adbd and adbd.secure read as absent (ENOENT,
//     dropped listing entries), which is exactly what init's reaping looks like to an app;
//   - connect() to the abstract JDWP control listener is refused with ECONNREFUSED, which is
//     the errno the kernel reports for a missing abstract listener before any SELinux check;
//   - the sibling absent_probe_<hex> control path Duck Detector stats beside the socket is
//     never touched, so its ENOENT stays meaningful.
//
// Scope mirrors yasvara_policy_hide.cpp: app-range uids, not zygote/usap/placeholder processes.
// Only the two socket names and the one listener name are ever filtered; no other /dev/socket
// entry, abstract address, or descriptor is affected. No ELF TLS and no allocation stay in this
// file, mirroring the other hook translation units.

// True when a path-targeted open() must return ENOENT for an app process. Called from open()
// on every path-open before the real syscall. pathname may be nullptr.
bool yasvara_adb_open_absent(const char* pathname);

// Remember that fd was obtained by opening /dev/socket (the hidden-entries directory), and
// forget any earlier registration for the same descriptor number. Called once per successful
// open()/openat() immediately after the real syscall. Never revokes on close: a descriptor
// number is re-registered by the next open through libc, mirroring its reuse.
void yasvara_adb_open_record(int fd, const char* pathname);

// Remove hidden /dev/socket entries from a getdents64 buffer for an app process. buf/count
// describe the syscall result; returns the new byte length, always <= count and usually equal.
size_t yasvara_adb_getdents_filter(int fd, void* buf, size_t count);

// True when an app-facing fstatat() (stat()/lstat() resolve through it) of the init adbd
// socket path must return ENOENT, whether the path is absolute or relative to a recorded
// /dev/socket descriptor. pathname may be nullptr.
bool yasvara_adb_stat_absent(const char* pathname, int dirfd);

// True when an app-facing connect() must be refused with ECONNREFUSED without reaching the
// syscall; currently only the abstract "\0jdwp-control" AF_UNIX address, matched the way the
// kernel compares abstract names (leading NUL byte in sun_path). addr may be nullptr.
bool yasvara_adb_connect_refused(const void* addr, size_t addrlen);

__END_DECLS
