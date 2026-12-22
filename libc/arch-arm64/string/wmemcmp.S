// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: BSD-3-Clause-Clear
// Pure AArch64 NEON128 wmemcmp(const wchar_t *s1, const wchar_t *s2, size_t n) — 0 SVE/SVE2.
// Matches OpenBSD/Bionic semantics: signed 32-bit rune_t compare returning -1, 0, or +1.

#include <private/bionic_asm.h>

ENTRY(wmemcmp)
    cbz     x2, L(equal)
    cmp     x2, #4
    b.lo    L(scalar)

L(vec_loop):
    ldr     q0, [x0], #16
    ldr     q1, [x1], #16
    cmeq    v2.4s, v0.4s, v1.4s
    uminv   s3, v2.4s
    fmov    w4, s3
    cbz     w4, L(diff_vec)
    sub     x2, x2, #4
    cmp     x2, #4
    b.hs    L(vec_loop)
    cbz     x2, L(equal)

L(scalar):
    ldr     w4, [x0], #4
    ldr     w5, [x1], #4
    cmp     w4, w5
    b.ne    L(diff)
    subs    x2, x2, #1
    b.ne    L(scalar)

L(equal):
    mov     w0, #0
    ret

L(diff_vec):
    sub     x0, x0, #16
    sub     x1, x1, #16
    ldr     w4, [x0], #4
    ldr     w5, [x1], #4
    cmp     w4, w5
    b.ne    L(diff)
    ldr     w4, [x0], #4
    ldr     w5, [x1], #4
    cmp     w4, w5
    b.ne    L(diff)
    ldr     w4, [x0], #4
    ldr     w5, [x1], #4
    cmp     w4, w5
    b.ne    L(diff)
    ldr     w4, [x0]
    ldr     w5, [x1]
    cmp     w4, w5

L(diff):
    cset    w0, gt
    csinv   w0, w0, wzr, ge
    ret
END(wmemcmp)

NOTE_GNU_PROPERTY()
