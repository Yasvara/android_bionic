/*
 * Copyright (C) 2026 The Yasvara Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" AND
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#pragma once

// Linker internals that third-party code finds by name in linker64's .symtab.
//
// App packers (Bangcle/SecNeo libDexHelper, Jiagu, ijiami), Frida, LSPosed and
// Zygisk loaders resolve "__dl_<mangled name>" symbols and then call, hook or
// disassemble them. Under full LTO a function with one caller is inlined and its
// symbol disappears; an internalized one can also lose unused parameters. When
// the lookup fails these tools do not fall back: they decode instructions at a
// garbage address and SIGSEGV inside the app.
//
// Convention: any linker function whose mangled name or signature outside code
// depends on carries LINKER_NAMED_INTERNAL on its declaration. Keep the name,
// parameters and return type identical to AOSP; never rename or refactor one
// of these without checking the tools above. `used` keeps the symbol out of
// LTO internalization, which also stops dead-argument elimination from
// rewriting the signature. The cost is one call instead of an inline body on
// paths that run once per dlopen/dlclose.
//
// After any linker or LTO change, every marked symbol must still be present:
//   llvm-readelf -sW $OUT/apex/com.android.runtime/bin/linker64 | grep -E \
//     '__dl__Z9do_dlopenPKciPK17android_dlextinfoPKv|__dl__Z10do_dlclosePv'
// An app crashing with SEGV in <anonymous:...> code right after start is the
// symptom of a missing one: dump the rwx region and grep it for "__dl_".
#define LINKER_NAMED_INTERNAL __attribute__((noinline, used))
