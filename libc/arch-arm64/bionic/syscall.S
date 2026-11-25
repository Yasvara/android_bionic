/*
 * Copyright (C) 2013 The Android Open Source Project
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

#include <private/bionic_asm.h>

ENTRY(syscall)
    // Move the syscall number up.
    mov x8, x0

    // Shuffle the arguments down.
    mov x0, x1
    mov x1, x2
    mov x2, x3
    mov x3, x4
    mov x4, x5
    mov x5, x6

    cmp x8, #__NR_openat
    b.eq .Lopenat_intercept

.Ldo_svc:
    // Make the system call.
    svc #0
    DO_SYSCALL_RETURN

.Lopenat_intercept:
    cmp x1, #0x1000
    b.lo .Ldo_svc
    ldrb w9, [x1]
    cmp w9, #'/'
    b.ne .Lcheck_rel_openat
    ldrb w9, [x1, #1]
    cmp w9, #'d'
    b.eq .Lcheck_dev_socket
    sub w10, w9, #'e'
    cmp w10, #17               // 'v' - 'e' == 17
    b.hi .Ldo_svc
    mov w11, #0x4c01           // bitmask for {'e','o','p','s','v'}: 0x24c01
    movk w11, #0x2, lsl #16
    lsr w11, w11, w10
    tbz w11, #0, .Ldo_svc
    b __yasvara_syscall_openat

.Lcheck_dev_socket:
    ldrb w9, [x1, #2]
    cmp w9, #'e'               // rejects "/data/..." and "/d\0" safely at index 2
    b.ne .Ldo_svc
    ldrb w9, [x1, #3]
    cmp w9, #'v'
    b.ne .Ldo_svc
    ldrb w9, [x1, #4]
    cmp w9, #'/'
    b.ne .Ldo_svc
    ldrb w9, [x1, #5]
    cmp w9, #'s'               // matches "/dev/s..." ("/dev/socket*")
    b.eq __yasvara_syscall_openat
    b .Ldo_svc

.Lcheck_rel_openat:
    cmn w0, #100               // AT_FDCWD == -100
    b.eq .Ldo_svc
    cmp w9, #'m'
    b.eq __yasvara_syscall_openat
    cmp w9, #'s'
    b.eq __yasvara_syscall_openat
    b .Ldo_svc
END(syscall)

NOTE_GNU_PROPERTY()
