"""Run the Ghidra-vs-mini print comparison on a fixture set.

Fixtures are minimal ELFs built with :mod:`make_elf` from keystone-assembled
snippets (AArch64, ARM32, Thumb) plus an x86-64 ELF compiled with gcc, so
both tools discover functions from symbols.  Outputs land in
``/home/user/ghidra_diff/out/``.
"""
from __future__ import annotations

import pathlib
import subprocess
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from compare_print import (  # noqa: E402
    compare,
    run_ghidra_elf,
    run_mini_elf,
)
from make_elf import build_elf  # noqa: E402

from keystone import (  # noqa: E402
    KS_ARCH_ARM,
    KS_ARCH_ARM64,
    KS_MODE_ARM,
    KS_MODE_LITTLE_ENDIAN,
    KS_MODE_THUMB,
    Ks,
)

DIFF = pathlib.Path("/home/user/ghidra_diff")
FIX = DIFF / "fixtures"
BASE = 0x1000


def asm64(text: str) -> bytes:
    ks = Ks(KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN)
    enc, _ = ks.asm(text, BASE)
    return bytes(enc)


def asm32(text: str, thumb: bool = False) -> bytes:
    mode = KS_MODE_THUMB if thumb else KS_MODE_ARM
    ks = Ks(KS_ARCH_ARM, mode | KS_MODE_LITTLE_ENDIAN)
    enc, _ = ks.asm(text, BASE)
    return bytes(enc)


A64_FIXTURES = {
    "a64_compare_hi": (
        "add w8, w0, #2",
        "cmp w8, #0x61",
        "b.hi #0x1018",
        "mov w0, w8",
        "ret",
        "nop",
        "mov w0, #0",
        "ret",
    ),
    "a64_deref_chain": (
        "ldr x8, [x0, #8]",
        "ldr w0, [x8, #16]",
        "ret",
    ),
    "a64_loop": (
        "mov w0, #0",
        "cbz w1, #0x1014",
        "add w0, w0, #1",
        "sub w1, w1, #1",
        "cbnz w1, #0x1008",
        "ret",
    ),
    "a64_call_frame": (
        "stp x29, x30, [sp, #-16]!",
        "mov x29, sp",
        "bl #0x1014",
        "ldp x29, x30, [sp], #16",
        "ret",
        "add w0, w0, #7",
        "ret",
    ),
    "a64_load_store": (
        "ldr x8, [x0]",
        "str x8, [x1, #24]",
        "ldr w9, [x1, #32]",
        "str w9, [x0, #4]",
        "ret",
    ),
    "a64_bitfield": (
        "and w8, w0, #0xff",
        "orr w0, w8, w1, lsl #8",
        "ret",
    ),
}

ARM32_FIXTURES = {
    "arm32_compare": (
        "add r2, r0, #2",
        "cmp r2, #97",
        "movhi r0, #0",
        "addls r0, r2, #0",
        "bx lr",
    ),
}

THUMB_FIXTURES = {
    "thumb_compare": (
        "adds r2, r0, #2",
        "cmp r2, #97",
        "bhi #0x1010",
        "movs r0, r2",
        "bx lr",
        "movs r0, #0",
        "bx lr",
    ),
}

C_SRC = r"""
struct S { long a; int b; char c; };

int f1(int a) {
    if (a + 2 < 0x62) return a * 4;
    return 0;
}

long f2(long *p) {
    return p[1] + *(p + 3);
}

int f3(int n) {
    int s = 0;
    for (int i = 0; i < n; ++i) s += i * 3;
    return s;
}

long f4(struct S *s) {
    return s->b + s->c;
}

int f5(int a, int b) {
    if (a <= b) return a - b;
    return b - a;
}
"""


def build_x86_elf() -> tuple[pathlib.Path, list[int]]:
    src = FIX / "fixture.c"
    src.write_text(C_SRC)
    elf = FIX / "fixture_x86_64"
    subprocess.run(
        ["gcc", "-O1", "-g0", "-fno-inline", "-shared", "-fPIC", "-o", str(elf), str(src)],
        check=True,
    )
    out = subprocess.run(["nm", str(elf)], capture_output=True, text=True).stdout
    addrs = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[2] in {"f1", "f2", "f3", "f4", "f5"}:
            addrs.append(int(parts[0], 16))
    return elf, sorted(addrs)


def main():
    FIX.mkdir(parents=True, exist_ok=True)
    filter_ = sys.argv[1] if len(sys.argv) > 1 else ""

    def want(name: str) -> bool:
        return not filter_ or filter_ in name

    for name, text in A64_FIXTURES.items():
        if not want(name):
            continue
        elf = FIX / f"{name}.elf"
        elf.write_bytes(build_elf("aarch64", BASE, [(name, asm64("\n".join(text)), False)]))
        gh = run_ghidra_elf(name, elf, [BASE])
        mn = run_mini_elf(elf, [BASE])
        compare(name, gh, mn)

    for name, text in ARM32_FIXTURES.items():
        if not want(name):
            continue
        elf = FIX / f"{name}.elf"
        elf.write_bytes(build_elf("arm32", BASE, [(name, asm32("\n".join(text)), False)]))
        gh = run_ghidra_elf(name, elf, [BASE])
        mn = run_mini_elf(elf, [BASE])
        compare(name, gh, mn)

    for name, text in THUMB_FIXTURES.items():
        if not want(name):
            continue
        elf = FIX / f"{name}.elf"
        elf.write_bytes(build_elf("arm32", BASE, [(name, asm32("\n".join(text), thumb=True), True)]))
        gh = run_ghidra_elf(name, elf, [BASE])
        mn = run_mini_elf(elf, [BASE])
        compare(name, gh, mn)

    if want("x86"):
        elf, addrs = build_x86_elf()
        gh = run_ghidra_elf("x86_elf", elf, addrs)
        mn = run_mini_elf(elf, addrs)
        compare("x86_elf", gh, mn)


if __name__ == "__main__":
    main()
