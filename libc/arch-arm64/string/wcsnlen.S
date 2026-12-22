// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: BSD-3-Clause-Clear
// Pure AArch64 NEON128 wcsnlen(const wchar_t *s, size_t maxlen) — 0 SVE/SVE2.

#include <private/bionic_asm.h>

ENTRY(wcsnlen)
    cbz     x1, L(ret_zero)
    mov     x2, x0                  // cur = s
    mov     x3, x1                  // rem = maxlen
    tst     x2, #3
    b.ne    L(scalar)

L(align_loop):
    tst     x2, #15
    b.eq    L(vec_entry)
    ldr     w4, [x2], #4
    cbz     w4, L(found_scalar)
    subs    x3, x3, #1
    b.ne    L(align_loop)
    mov     x0, x1
    ret

L(vec_entry):
    cmp     x3, #4
    b.lo    L(scalar)

L(vec_loop):
    ldr     q0, [x2], #16
    cmeq    v1.4s, v0.4s, #0
    umaxv   s2, v1.4s
    fmov    w4, s2
    cbnz    w4, L(found_vec)
    sub     x3, x3, #4
    cmp     x3, #4
    b.hs    L(vec_loop)
    cbz     x3, L(ret_max)

L(scalar):
    ldr     w4, [x2], #4
    cbz     w4, L(found_scalar)
    subs    x3, x3, #1
    b.ne    L(scalar)

L(ret_max):
    mov     x0, x1
    ret

L(found_vec):
    sub     x2, x2, #16
    ldr     w4, [x2], #4
    cbz     w4, L(found_scalar)
    ldr     w4, [x2], #4
    cbz     w4, L(found_scalar)
    ldr     w4, [x2], #4
    cbz     w4, L(found_scalar)
    add     x2, x2, #4

L(found_scalar):
    sub     x0, x2, x0
    sub     x0, x0, #4
    lsr     x0, x0, #2
    ret

L(ret_zero):
    mov     x0, #0
    ret
END(wcsnlen)

NOTE_GNU_PROPERTY()
