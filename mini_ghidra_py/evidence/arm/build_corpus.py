"""Regenera corpus.elf (AArch64 freestanding) desde corpus.c.

Requiere zig (paquete PyPI `ziglang`): pip install ziglang
EI ELF se construye sin DWARF (-g0) para que Ghidra use nombres
param_N en vez de los nombres de parametros de depuracion.
Uso: python build_corpus.py [salida.elf]
"""
import pathlib, subprocess, sys

HERE = pathlib.Path(__file__).resolve().parent
out = sys.argv[1] if len(sys.argv) > 1 else str(HERE / "corpus.elf")
try:
    import ziglang.paths  # noqa
    zig = str(pathlib.Path(ziglang.paths.__file__).parent / "zig")
except Exception:
    zig = "zig"
cmd = [zig, "cc", "-target", "aarch64-linux-gnu", "-O2", "-g0",
       "-ffreestanding", "-nostdlib", "-no-pie", "-Wl,-e,_start",
       str(HERE / "corpus.c"), "-o", out]
print("+", " ".join(cmd))
subprocess.run(cmd, check=True)
print("built", out)
