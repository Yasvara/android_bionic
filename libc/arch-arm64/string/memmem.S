// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: BSD-3-Clause-Clear
// Pure AArch64 NEON128 memmem(const void *haystack, size_t hlen,
//                            const void *needle, size_t nlen) — 0 SVE/SVE2.
// Dual-byte (first + last) 16-lane NEON filter with exact byte verification.

#include <private/bionic_asm.h>

ENTRY(memmem)
    cbz     x3, L(ret_haystack)     // empty needle -> haystack
    cmp     x1, x3
    b.lo    L(ret_null)             // hlen < nlen -> NULL

    // Single-byte needle: tail-call NEON memchr(haystack, needle[0], hlen).
    cmp     x3, #1
    b.ne    L(multi_byte)
    mov     x4, x1                  // save hlen
    ldrb    w1, [x2]                // needle[0] -> w1
    mov     x2, x4                  // hlen -> x2
    b       memchr

L(multi_byte):
    // x0 = cur (haystack), x1 = hlen, x2 = needle, x3 = nlen
    sub     x4, x1, x3
    add     x4, x4, #1              // rem = hlen - nlen + 1 (number of start positions)
    sub     x5, x3, #1              // last_off = nlen - 1
    ldrb    w6, [x2]                // first = needle[0]
    ldrb    w7, [x2, x5]            // last  = needle[nlen - 1]
    dup     v0.16b, w6
    dup     v1.16b, w7

    cmp     x4, #16
    b.lo    L(tail_scalar)

L(vec_loop):
    ldr     q2, [x0]                // haystack[i .. i+15]
    ldr     q3, [x0, x5]            // haystack[i+last_off .. i+last_off+15]
    cmeq    v4.16b, v2.16b, v0.16b
    cmeq    v5.16b, v3.16b, v1.16b
    and     v6.16b, v4.16b, v5.16b
    umaxv   b7, v6.16b
    fmov    w8, s7
    cbnz    w8, L(vec_hit)

L(vec_next):
    add     x0, x0, #16
    sub     x4, x4, #16
    cmp     x4, #16
    b.hs    L(vec_loop)
    cbz     x4, L(ret_null)
    b       L(tail_scalar)

L(vec_hit):
    // Check up to 16 candidate positions using byte-level verify on matches.
    mov     x9, #0                  // idx = 0..15
    sub     sp, sp, #16
    .cfi_def_cfa_offset 16
    str     q6, [sp]

L(hit_loop):
    ldrb    w8, [sp, x9]
    cbz     w8, L(hit_next)
    // Candidate at x10 = x0 + x9 (first and last bytes already match).
    add     x10, x0, x9
    cmp     x3, #2
    b.eq    L(hit_found)
    mov     x11, #1                 // k = 1 .. nlen-2
L(hit_cmp):
    ldrb    w12, [x10, x11]
    ldrb    w13, [x2, x11]
    cmp     w12, w13
    b.ne    L(hit_next)
    add     x11, x11, #1
    cmp     x11, x5
    b.lo    L(hit_cmp)

L(hit_found):
    add     sp, sp, #16
    .cfi_def_cfa_offset 0
    mov     x0, x10
    ret

L(hit_next):
    add     x9, x9, #1
    cmp     x9, #16
    b.lo    L(hit_loop)
    add     sp, sp, #16
    .cfi_def_cfa_offset 0
    b       L(vec_next)

L(tail_scalar):
    ldrb    w8, [x0]
    cmp     w8, w6
    b.ne    L(tail_next)
    ldrb    w8, [x0, x5]
    cmp     w8, w7
    b.ne    L(tail_next)
    cmp     x3, #2
    b.eq    L(ret_haystack)
    mov     x11, #1
L(tail_cmp):
    ldrb    w12, [x0, x11]
    ldrb    w13, [x2, x11]
    cmp     w12, w13
    b.ne    L(tail_next)
    add     x11, x11, #1
    cmp     x11, x5
    b.lo    L(tail_cmp)
    ret

L(tail_next):
    add     x0, x0, #1
    subs    x4, x4, #1
    b.ne    L(tail_scalar)

L(ret_null):
    mov     x0, #0
L(ret_haystack):
    ret
END(memmem)

NOTE_GNU_PROPERTY()
