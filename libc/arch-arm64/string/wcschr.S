// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: BSD-3-Clause-Clear
// Pure AArch64 NEON128 wcschr(const wchar_t *s, wchar_t c) — 0 SVE/SVE2.

#include <private/bionic_asm.h>

ENTRY(wcschr)
    tst     x0, #3
    b.ne    L(scalar)

L(align_loop):
    tst     x0, #15
    b.eq    L(vec_entry)
    ldr     w2, [x0], #4
    cmp     w2, w1
    b.eq    L(found_prev)
    cbnz    w2, L(align_loop)
    mov     x0, #0
    ret

L(vec_entry):
    dup     v2.4s, w1

L(vec_loop):
    ldr     q0, [x0], #16
    cmeq    v3.4s, v0.4s, v2.4s
    cmeq    v4.4s, v0.4s, #0
    orr     v5.16b, v3.16b, v4.16b
    umaxv   s6, v5.4s
    fmov    w7, s6
    cbz     w7, L(vec_loop)

    sub     x0, x0, #16
L(scalar):
    ldr     w2, [x0], #4
    cmp     w2, w1
    b.eq    L(found_prev)
    cbnz    w2, L(scalar)
    mov     x0, #0
    ret

L(found_prev):
    sub     x0, x0, #4
    ret
END(wcschr)

NOTE_GNU_PROPERTY()
