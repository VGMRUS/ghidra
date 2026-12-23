"""Ghidra-vs-mini decompilation comparison driver.

For each fixture (raw machine-code blob or ELF), runs the real Ghidra 12.2
through ``pyghidraRun -H`` with ``dump_decompile.py`` (which prints the
decompiled C of ``DUMP_ADDRS``) and prints mini's ``print_function`` for the
same addresses side by side.  Outputs are also saved under
``/home/user/ghidra_diff/out/`` for textual diffing.

Usage:  .venv/bin/python tools/compare_print.py [name-filter]
"""
from __future__ import annotations

import os
import pathlib
import subprocess
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from minighidra.image import BinaryImage  # noqa: E402
from minighidra.analysis import Analyzer  # noqa: E402

GHIDRA = "/home/user/ghidra_dist/extract/ghidra_12.2_PUBLIC"
JAVA_HOME = (
    "/home/user/ghidra/.venv/lib/python3.11/site-packages/jdk4py/java-runtime"
)
DIFF = pathlib.Path("/home/user/ghidra_diff")
OUT = DIFF / "out"
PROJ = DIFF / "proj"


def _env():
    return dict(
        os.environ,
        JAVA_HOME=JAVA_HOME,
        PATH=JAVA_HOME + "/bin:" + os.environ["PATH"],
    )


def run_ghidra_raw(name: str, proc: str, blob: bytes, addrs: list[int]) -> str:
    p = DIFF / f"fx_{name}.bin"
    p.write_bytes(blob)
    cmd = [
        GHIDRA + "/support/pyghidraRun",
        "-H",
        str(PROJ),
        "Diff",
        "-import",
        str(p),
        "-processor",
        proc,
        "-loader",
        "BinaryLoader",
        "-loader-baseAddr",
        "0x1000",
        "-postScript",
        str(DIFF / "dump_decompile.py"),
        "-deleteProject",
    ]
    r = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=600,
        env=dict(_env(), DUMP_ADDRS=",".join(hex(a) for a in addrs)),
        cwd=GHIDRA,
    )
    return _extract_c(r.stdout + r.stderr, addrs)


def run_ghidra_elf(name: str, elf: pathlib.Path, addrs: list[int]) -> str:
    cmd = [
        GHIDRA + "/support/pyghidraRun",
        "-H",
        str(PROJ),
        "Diff",
        "-import",
        str(elf),
        "-postScript",
        str(DIFF / "dump_decompile.py"),
        "-deleteProject",
    ]
    r = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=600,
        env=dict(_env(), DUMP_ADDRS=",".join(hex(a) for a in addrs)),
        cwd=GHIDRA,
    )
    return _extract_c(r.stdout + r.stderr, addrs)


def _extract_c(out: str, addrs: list[int]) -> str:
    """Keep the dump_decompile sections whose header matches an address.

    dump_decompile prints ``===== 0x<offset> <name> =====`` headers followed
    by the decompiled C; offsets are relative to the image base.  Address
    matching therefore accepts either the absolute address or its offset.
    """
    wanted = {a & 0xFFFFFFFFFFFFFFFF for a in addrs}
    wanted |= {a - 0x1000 for a in addrs}
    sections: list[list[str]] = []
    cur = None
    for line in out.splitlines():
        if line.startswith("====="):
            try:
                off = int(line.split()[1].replace("0x-", "-0x"), 16)
            except (IndexError, ValueError):
                cur = None
                continue
            cur = [line]
            sections.append(cur)
            continue
        if cur is not None:
            cur.append(line)
    if not wanted:
        kept = sections
    else:
        kept = [
            s
            for s in sections
            if int(s[0].split()[1].replace("0x-", "-0x"), 16) in wanted
        ]
        if not kept:
            kept = sections
    return "\n".join("\n".join(s) for s in kept)


def run_mini_raw(name: str, arch: str, blob: bytes, addrs: list[int]) -> str:
    p = DIFF / f"mx_{name}.bin"
    p.write_bytes(blob)
    a = Analyzer(BinaryImage.load(p, raw_arch=arch, base=0x1000))
    return _mini_text(a, addrs)


def run_mini_elf(elf: pathlib.Path, addrs: list[int]) -> str:
    a = Analyzer(BinaryImage.load(elf))
    return _mini_text(a, addrs)


def _mini_text(a: Analyzer, addrs: list[int]) -> str:
    chunks = []
    targets = addrs or sorted(a.functions)
    for raw in targets:
        fn = a.functions.get(raw)
        if fn is None:
            fn = a.function_at(raw)
        chunks.append(f"===== {raw:#x} {fn.name if fn else 'SIN_FUNCION'} =====")
        if fn is not None:
            chunks.append(a.print_function(fn))
    return "\n".join(chunks)


def compare(name, ghidra_text, mini_text):
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / f"{name}.ghidra.txt").write_text(ghidra_text)
    (OUT / f"{name}.mini.txt").write_text(mini_text)
    print(f"\n{'=' * 72}\n### {name}\n--- GHIDRA ---")
    print(ghidra_text)
    print("--- MINI ---")
    print(mini_text)
    print("--- VEREDICTO:", "IDENTICO" if ghidra_text.strip() == mini_text.strip() else "DIFIERE")
