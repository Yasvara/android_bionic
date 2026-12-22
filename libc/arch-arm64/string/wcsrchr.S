// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: BSD-3-Clause-Clear
// Pure AArch64 NEON128 wcsrchr(const wchar_t *s, wchar_t c) — 0 SVE/SVE2.

#include <private/bionic_asm.h>

ENTRY(wcsrchr)
    mov     x3, #0                  // last = NULL
    tst     x0, #3
    b.ne    L(scalar)

L(align_loop):
    tst     x0, #15
    b.eq    L(vec_entry)
    ldr     w2, [x0], #4
    cmp     w2, w1
    sub     x4, x0, #4
    csel    x3, x4, x3, eq
    cbnz    w2, L(align_loop)
    mov     x0, x3
    ret

L(vec_entry):
    dup     v2.4s, w1

L(vec_loop):
    ldr     q0, [x0], #16
    cmeq    v3.4s, v0.4s, v2.4s     // match c
    cmeq    v4.4s, v0.4s, #0        // match NUL
    orr     v5.16b, v3.16b, v4.16b
    umaxv   s6, v5.4s
    fmov    w7, s6
    cbz     w7, L(vec_loop)

    // Hit c and/or NUL inside the 16B block we just loaded.
    sub     x4, x0, #16
    umaxv   s6, v4.4s
    fmov    w7, s6
    cbnz    w7, L(finish_block)

    // Only c matched (no NUL in this block): record last match and keep scanning.
    ldr     w2, [x4]
    cmp     w2, w1
    csel    x3, x4, x3, eq
    add     x5, x4, #4
    ldr     w2, [x5]
    cmp     w2, w1
    csel    x3, x5, x3, eq
    add     x5, x4, #8
    ldr     w2, [x5]
    cmp     w2, w1
    csel    x3, x5, x3, eq
    add     x5, x4, #12
    ldr     w2, [x5]
    cmp     w2, w1
    csel    x3, x5, x3, eq
    b       L(vec_loop)

L(finish_block):
    mov     x0, x4

L(scalar):
    ldr     w2, [x0], #4
    cmp     w2, w1
    sub     x4, x0, #4
    csel    x3, x4, x3, eq
    cbnz    w2, L(scalar)
    mov     x0, x3
    ret
END(wcsrchr)

NOTE_GNU_PROPERTY()
