// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: BSD-3-Clause-Clear
// Pure AArch64 NEON128 wcsncmp(const wchar_t *s1, const wchar_t *s2, size_t n) — 0 SVE/SVE2.
// Matches OpenBSD/Bionic semantics: returns *(const rune_t *)s1 - *(const rune_t *)s2.

#include <private/bionic_asm.h>

ENTRY(wcsncmp)
    cbz     x2, L(equal)
    and     x3, x0, #15
    and     x4, x1, #15
    cmp     x3, x4
    b.ne    L(scalar)
    tst     x0, #3
    b.ne    L(scalar)

L(align_loop):
    tst     x0, #15
    b.eq    L(vec_entry)
    ldr     w4, [x0], #4
    ldr     w5, [x1], #4
    cmp     w4, w5
    b.ne    L(diff)
    cbz     w4, L(equal)
    subs    x2, x2, #1
    b.ne    L(align_loop)
    mov     w0, #0
    ret

L(vec_entry):
    cmp     x2, #4
    b.lo    L(scalar)

L(vec_loop):
    ldr     q0, [x0], #16
    ldr     q1, [x1], #16
    cmeq    v2.4s, v0.4s, v1.4s
    cmtst   v3.4s, v0.4s, v0.4s
    and     v4.16b, v2.16b, v3.16b
    uminv   s5, v4.4s
    fmov    w6, s5
    cbz     w6, L(found_vec)
    sub     x2, x2, #4
    cmp     x2, #4
    b.hs    L(vec_loop)
    cbz     x2, L(equal)
    b       L(scalar)

L(found_vec):
    sub     x0, x0, #16
    sub     x1, x1, #16

L(scalar):
    ldr     w4, [x0], #4
    ldr     w5, [x1], #4
    cmp     w4, w5
    b.ne    L(diff)
    cbz     w4, L(equal)
    subs    x2, x2, #1
    b.ne    L(scalar)

L(equal):
    mov     w0, #0
    ret

L(diff):
    sub     w0, w4, w5
    ret
END(wcsncmp)

NOTE_GNU_PROPERTY()
