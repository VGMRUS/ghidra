"""Compila las variantes del corpus ARM con zig cc (misma fuente corpus.c).

Uso: python build_variants.py [variante ...]   (sin args: todas)

Variantes:
  corpus_o0.elf    aarch64 -O0 (necesita -fno-sanitize=all: el enlace
                   -O0 pide __ubsan_handle_* si no)
  corpus_o3.elf    aarch64 -O3
  corpus_os.elf    aarch64 -Os
  corpus_be.elf    aarch64_be -O2 (zig emite las palabras de codigo en
                   orden little-endian pese a EI_DATA=2; asi lo lee
                   tambien el loader ELF de Ghidra 12.2, verificado
                   en vivo: un fichero con palabras ya en orden BE
                   da halt_baddata)
  corpus_arm32.elf arm-linux-gnueabihf -O2 (+ stubs32.c)
  corpus_thumb.elf thumb-linux-gnueabihf -O2 (+ stubs32.c)
                   OJO: `-target arm-linux-gnueabihf -mthumb` NO emite
                   Thumb en zig 0.17 (ignora el flag y el resultado es
                   byte-identico al ARM32); el target thumb-* si.
  corpus_pe.dll    aarch64-windows-gnu -O2 -shared
"""
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
ZIG = sys.argv[0] and "/tmp/venv_h5/lib/python3.11/site-packages/ziglang/zig"
SRC = str(HERE / "corpus.c")
STUBS = str(HERE / "stubs32.c")
BASE = ["-g0", "-ffreestanding", "-nostdlib", "-Wl,-e,_start", SRC]
VARIANTS = [
    ("corpus_o0.elf", ["-target", "aarch64-linux-gnu", "-O0", "-fno-sanitize=all"], []),
    ("corpus_o3.elf", ["-target", "aarch64-linux-gnu", "-O3"], []),
    ("corpus_os.elf", ["-target", "aarch64-linux-gnu", "-Os"], []),
    ("corpus_be.elf", ["-target", "aarch64_be-linux-gnu", "-O2"], []),
    ("corpus_arm32.elf", ["-target", "arm-linux-gnueabihf", "-O2"], [STUBS]),
    ("corpus_thumb.elf", ["-target", "thumb-linux-gnueabihf", "-O2"], [STUBS]),
    ("corpus_pe.dll", ["-target", "aarch64-windows-gnu", "-O2", "-shared"], []),
]

only = sys.argv[1:] or None
for name, flags, extra in VARIANTS:
    if only and name not in only:
        continue
    out = str(HERE / name)
    cmd = [ZIG, "cc", *flags, *BASE, *extra, "-o", out]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode == 0:
        size = pathlib.Path(out).stat().st_size
        print(f"OK   {name} ({size} bytes)")
    else:
        print(f"FAIL {name}:")
        print("\n".join((r.stderr or r.stdout).splitlines()[:6]))
