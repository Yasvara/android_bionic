// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: BSD-3-Clause-Clear
// Pure AArch64 NEON128 strstr(const char *haystack, const char *needle) — 0 SVE/SVE2.
// Delegates 1-byte needles to NEON strchr and multi-byte needles to NEON memmem.

#include <private/bionic_asm.h>

ENTRY(strstr)
    ldrb    w2, [x1]
    cbz     w2, L(ret_haystack)     // empty needle -> haystack

    ldrb    w3, [x1, #1]
    cbnz    w3, L(multi_byte)
    // Single-byte needle: tail-call NEON strchr(haystack, needle[0]).
    mov     w1, w2
    b       strchr

L(multi_byte):
    stp     fp, lr, [sp, #-48]!
    .cfi_def_cfa_offset 48
    .cfi_rel_offset fp, 0
    .cfi_rel_offset lr, 8
    mov     fp, sp
    stp     x19, x20, [sp, #16]
    .cfi_rel_offset x19, 16
    .cfi_rel_offset x20, 24
    str     x21, [sp, #32]
    .cfi_rel_offset x21, 32

    mov     x19, x0                 // haystack
    mov     x20, x1                 // needle

    mov     x0, x20
    bl      strlen
    mov     x21, x0                 // nlen

    mov     x0, x19
    bl      strlen
    mov     x1, x0                  // hlen

    mov     x0, x19
    mov     x2, x20
    mov     x3, x21
    ldp     x19, x20, [sp, #16]
    ldr     x21, [sp, #32]
    ldp     fp, lr, [sp], #48
    .cfi_def_cfa_offset 0
    .cfi_restore fp
    .cfi_restore lr
    .cfi_restore x19
    .cfi_restore x20
    .cfi_restore x21
    b       memmem

L(ret_haystack):
    ret
END(strstr)

NOTE_GNU_PROPERTY()
