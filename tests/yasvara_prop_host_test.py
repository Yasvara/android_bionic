#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Compile the real bionic hook/API sources + #![no_std] Rust `integrity-bionic`
against a small in-memory property area.

No Android build, device, or third-party Python/test dependencies are required.
Temporary headers, Rust libraries, and binaries stay under tests/ and are removed on exit.
"""

import argparse
from pathlib import Path
import subprocess
import tempfile


HEADERS = {
    "sys/system_properties.h": r"""
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <unistd.h>
extern "C" size_t strlcpy(char*, const char*, size_t) noexcept;
#define PROP_VALUE_MAX 92
#define PROP_NAME_MAX 32
#define PROP_DIRNAME "/dev/__properties__"
struct prop_info;
""",
    "private/android_filesystem_config.h": "#pragma once\n#define AID_USER_OFFSET 100000\n#define AID_APP_START 10000\n",
    "private/bionic_defs.h": "#pragma once\n#define __BIONIC_WEAK_VARIABLE_FOR_NATIVE_BRIDGE\n#define __BIONIC_WEAK_FOR_NATIVE_BRIDGE\n",
    "platform/bionic/macros.h": "#pragma once\n#define BIONIC_DISALLOW_IMPLICIT_CONSTRUCTORS(Type)\n",
    "async_safe/CHECK.h": "#pragma once\n#include <assert.h>\n#define CHECK(x) assert(x)\n",
    # Host glibc has no __strong_alias; bionic's sys/cdefs.h provides it for the device build.
    "yasvara_host_shim.h": r"""
#pragma once
#ifndef __strong_alias
#define __strong_alias(alias, sym) __asm__(".globl " #alias "\n" #alias " = " #sym)
#endif
#ifndef __predict_true
#define __predict_true(exp) __builtin_expect((exp) != 0, 1)
#endif
#ifndef __predict_false
#define __predict_false(exp) __builtin_expect((exp) != 0, 0)
#endif
""",
    "system_properties/prop_area.h": "#pragma once\nstruct prop_area {};\n",
    "system_properties/system_properties.h": r"""
#pragma once
#include <sys/system_properties.h>
#include <time.h>
class SystemProperties {
 public:
  bool Init(const char*) { return true; }
  bool AreaInit(const char*, bool* failed) { *failed = false; return true; }
  uint32_t AreaSerial() { return 0; }
  const prop_info* Find(const char*);
  int Read(const prop_info*, char*, char*);
  void ReadCallback(const prop_info*, void (*)(void*, const char*, const char*, uint32_t), void*);
  int Get(const char*, char*);
  int Update(prop_info*, const char*, unsigned int) { return -1; }
  int Add(const char*, unsigned int, const char*, unsigned int) { return -1; }
  uint32_t WaitAny(uint32_t) { return 0; }
  bool Wait(const prop_info*, uint32_t, uint32_t*, const timespec*) { return false; }
  const prop_info* FindNth(unsigned) { return nullptr; }
  int Foreach(void (*)(const prop_info*, void*), void*);
  bool EnableOverrides() { return true; }
};
""",
}


def run(command):
    print("+", " ".join(map(str, command)), flush=True)
    subprocess.run(command, check=True, timeout=120)


def build_rust_bionic(integrity_dir: Path, work: Path):
    """Build `#![no_std]` integrity-core + integrity-bionic staticlib and generate C header."""
    core_src = integrity_dir / "crates/integrity-core/src/lib.rs"
    bionic_src = integrity_dir / "crates/integrity-bionic/src/lib.rs"
    codegen_src = integrity_dir / "crates/integrity-codegen/src/main.rs"

    core_rlib = work / "libyasvara_integrity_core.rlib"
    core_alloc_rlib = work / "libyasvara_integrity_core_alloc.rlib"
    bionic_a = work / "libyasvara_integrity_bionic.a"
    bionic_o = work / "yasvara_integrity_bionic.o"
    codegen_bin = work / "yasvara_integrity_codegen"

    # 1. Pure #![no_std] core rlib (zero alloc)
    run(["rustc", "--edition=2021", "-O", "-C", "panic=abort", "--crate-type=rlib",
         "--crate-name=yasvara_integrity_core", str(core_src), "-o", str(core_rlib)])

    # 2. Pure #![no_std] bionic staticlib + object (for symbol audit)
    bionic_flags = ["rustc", "--edition=2021", "-O", "-C", "panic=abort",
                    "--cfg", 'feature="panic_abort"',
                    "--crate-name=yasvara_integrity_bionic",
                    "--extern", f"yasvara_integrity_core={core_rlib}",
                    str(bionic_src)]
    run(bionic_flags + ["--crate-type=staticlib", "-o", str(bionic_a)])
    run(bionic_flags + ["--emit=obj", "--crate-type=lib", "-o", str(bionic_o)])

    # 3. Codegen host binary -> yasvara_integrity_bionic.h
    run(["rustc", "--edition=2021", "-O", "--crate-type=rlib",
         "--cfg", 'feature="alloc"', "--crate-name=yasvara_integrity_core",
         str(core_src), "-o", str(core_alloc_rlib)])
    run(["rustc", "--edition=2021", "-O", "--crate-name=yasvara_integrity_codegen",
         "--extern", f"yasvara_integrity_core={core_alloc_rlib}",
         str(codegen_src), "-o", str(codegen_bin)])
    header = subprocess.check_output([str(codegen_bin), "--c-header"], text=True)
    (work / "yasvara_integrity_bionic.h").write_text(header)
    return bionic_a, bionic_o


def assert_clean_object(obj: Path):
    symbols = subprocess.check_output(["nm", "-u", str(obj)], text=True)
    forbidden = ("__tls_get_addr", "__cxa_guard", "malloc", "calloc", "realloc",
                 " free", "_Zn", "pthread_mutex", "pthread_rwlock")
    assert not any(symbol in symbols for symbol in forbidden), f"{obj}:\n{symbols}"
    elf_symbols = subprocess.check_output(["readelf", "-sW", str(obj)], text=True)
    assert " TLS " not in elf_symbols, f"{obj}:\n{elf_symbols}"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cxx", default="clang++")
    parser.add_argument("--sanitize", choices=("address", "thread", "none"), default="address")
    args = parser.parse_args()
    tests = Path(__file__).resolve().parent
    bionic = tests.parent
    integrity_dir = bionic.parent / "vendor/yasvara/integrity"
    with tempfile.TemporaryDirectory(prefix="yasvara-host-", dir=tests) as temporary:
        work = Path(temporary)
        bionic_a, bionic_o = build_rust_bionic(integrity_dir, work)

        # Exercise the same C++ atomic types as libc, without importing all Android headers.
        (work / "stdatomic.h").write_text((bionic / "libc/include/stdatomic.h").read_text())
        for name, content in HEADERS.items():
            header = work / name
            header.parent.mkdir(parents=True, exist_ok=True)
            header.write_text(content)
        common = [args.cxx, "-std=gnu++17", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
                  "-include", str(work / "yasvara_host_shim.h"),
                  "-I", str(work), "-I", str(bionic / "libc/system_properties/include")]
        sanitizers = [] if args.sanitize == "none" else [
            "-fsanitize=" + ("address,undefined" if args.sanitize == "address" else "thread"),
            "-fno-omit-frame-pointer",
        ]
        if args.sanitize == "address":
            sanitizers.append("-fsanitize-address-use-after-return=always")
        for hooked in (True, False):
            executable = work / ("hooked" if hooked else "unhooked")
            extra = ["-DYASVARA_PROP_HOOK", str(bionic_a)] if hooked else []
            run(common + sanitizers + [
                "-pthread", str(tests / "yasvara_prop_host_test.cpp"),
                str(bionic / "libc/system_properties/prop_info.cpp"),
                *extra, "-o", str(executable),
            ])
            run([str(executable)])

            adb_executable = work / ("adb_hooked" if hooked else "adb_unhooked")
            run(common + sanitizers + ["-DYASVARA_HOST_TEST", "-Wl,--gc-sections",
                "-pthread", str(tests / "yasvara_adb_host_test.cpp"),
                str(bionic_a), "-o", str(adb_executable),
            ])
            run([str(adb_executable)])

        # Hook-independent suites covering policy and shared kernel VFS/procfs matchers.
        for name, sources, extra_link in (
            ("kernel_vfs", [str(tests / "yasvara_kernel_vfs_host_test.cpp")], []),
            ("policy", [str(tests / "yasvara_policy_host_test.cpp")],
             ["-DYASVARA_HOST_TEST", "-Wl,--gc-sections", str(bionic_a)]),
        ):
            executable = work / (name + "_test")
            run(common + sanitizers + ["-pthread", *sources, *extra_link, "-o", str(executable)])
            run([str(executable)])

        # Verify legacy userspace memfd/statfs hooks stay decommissioned in Bionic.
        open_cpp = (bionic / "libc/bionic/open.cpp").read_text(encoding="utf-8")
        statfs_cpp = (bionic / "libc/bionic/sys_statfs.cpp").read_text(encoding="utf-8")
        assert "yasvara_open_filtered_maps" not in open_cpp, "open.cpp still hooks maps"
        assert "yasvara_open_filtered_mounts" not in open_cpp, "open.cpp still hooks mounts"
        assert "yasvara_normalize_statfs" not in statfs_cpp, "sys_statfs.cpp still hooks statfs"

        # Inspect standalone production objects (C++ shims AND #![no_std] Rust bionic object!).
        for source in ("yasvara_prop_hide", "yasvara_policy_hide", "yasvara_adb_hide",
                       "system_property_api"):
            obj = work / (source + ".o")
            run(common + ["-DYASVARA_PROP_HOOK", "-fno-exceptions", "-fno-rtti", "-c",
                          str(bionic / "libc/bionic" / (source + ".cpp")), "-o", str(obj)])
            assert_clean_object(obj)
        assert_clean_object(bionic_o)
        print("PASS: production C++ shims + #![no_std] Rust bionic object have ZERO ELF TLS, allocation, or lock/guard references")


if __name__ == "__main__":
    main()
