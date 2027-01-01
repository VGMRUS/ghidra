"""Modo estandar PyPy: deteccion de interprete y fallback de LIEF.

Bajo PyPy no hay rueda de LIEF, asi que `BinaryImage.load` usa el
shim ELF puro del paquete (`minighidra._lief_shim`). Bajo CPython
se usa LIEF real (modo normal) y la ausencia de LIEF sigue siendo
un LoadError, como antes.
"""

from __future__ import annotations

import os
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from minighidra import _lief_shim
from minighidra.image import BinaryImage, LoadError, is_pypy_runtime, runtime_mode


def _synthetic_elf32_arm() -> bytes:
    """ELF32 LE ARM minimo: cabecera, .text y .shstrtab."""
    text = b"\x00\x00\xa0\xe1" * 2
    shstr = b"\x00.text\x00.shstrtab\x00"
    text_off = 52
    shstr_off = text_off + len(text)
    shoff = (shstr_off + len(shstr) + 3) & ~3
    e_ident = b"\x7fELF" + bytes([1, 1, 1, 0]) + b"\x00" * 8
    ehdr = struct.pack(
        "<16sHHIIIIIHHHHHH",
        e_ident,
        2,  # ET_EXEC
        40,  # EM_ARM
        1,
        0x1000,  # entry
        0,  # phoff
        shoff,
        0x05000000,  # EABI5
        52,
        32,
        0,
        40,
        3,
        2,  # shstrndx
    )
    null_sh = struct.pack("<IIIIIIIIII", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    text_sh = struct.pack(
        "<IIIIIIIIII", 1, 1, 0x6, 0x1000, text_off, len(text), 0, 0, 4, 0
    )
    shstr_sh = struct.pack(
        "<IIIIIIIIII", 7, 3, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0
    )
    blob = bytearray(ehdr + text + shstr)
    blob.extend(b"\x00" * (shoff - len(blob)))
    blob.extend(null_sh + text_sh + shstr_sh)
    return bytes(blob)


class RuntimeDetectionTests(unittest.TestCase):
    def test_mode_matches_interpreter(self) -> None:
        expected_pypy = sys.implementation.name == "pypy"
        with mock.patch.dict(os.environ):
            os.environ.pop("MINGHIDRA_RUNTIME", None)
            self.assertEqual(is_pypy_runtime(), expected_pypy)
            self.assertEqual(
                runtime_mode(), "pypy" if expected_pypy else "cpython"
            )

    def test_forced_modes_via_env(self) -> None:
        detected = "pypy" if sys.implementation.name == "pypy" else "cpython"
        cases = [
            ("pypy", "pypy"),
            ("cpython", "cpython"),
            ("PYPY", "pypy"),
            (" CPython ", "cpython"),
            ("auto", detected),
            ("bogus", detected),
            ("", detected),
        ]
        for value, expected in cases:
            with (
                mock.patch.dict(os.environ, {"MINGHIDRA_RUNTIME": value}),
                self.subTest(value=value),
            ):
                self.assertEqual(runtime_mode(), expected)
                self.assertEqual(is_pypy_runtime(), expected == "pypy")


class LiefShimTests(unittest.TestCase):
    def test_shim_parses_synthetic_elf(self) -> None:
        parsed = _lief_shim.parse(_synthetic_elf32_arm())
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed.header.machine_type, "ARM")
        self.assertEqual(parsed.entrypoint, 0x1000)
        names = [s.name for s in parsed.sections]
        self.assertEqual(names, ["", ".text", ".shstrtab"])
        text = parsed.sections[1]
        self.assertEqual(text.virtual_address, 0x1000)
        self.assertEqual(bytes(text.content), b"\x00\x00\xa0\xe1" * 2)

    def test_shim_rejects_non_elf(self) -> None:
        self.assertIsNone(_lief_shim.parse(b"MZ" + b"\x00" * 64))

    def test_load_synthetic_elf_current_runtime(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "synthetic.elf"
            path.write_bytes(_synthetic_elf32_arm())
            image = BinaryImage.load(path)
        self.assertEqual(image.format, "ELF")
        self.assertEqual(image.architecture, "arm")
        self.assertEqual(image.bits, 32)
        self.assertIn(".text", [s.name for s in image.sections])


def _synthetic_elf32_symtab() -> bytes:
    """ELF32 LE con .symtab: LOCAL/GLOBAL/WEAK y tipos variados."""
    text = b"\x00\x00\xa0\xe1" * 2
    strtab = b"\x00localfunc\x00myfunc\x00weakif\x00notype\x00"
    # offsets en strtab: localfunc=1, myfunc=11, weakif=18, notype=25
    shstr = b"\x00.text\x00.symtab\x00.strtab\x00.shstrtab\x00"
    # offsets en shstr: .text=1, .symtab=7, .strtab=15, .shstrtab=23

    def sym(name_off: int, value: int, size: int, info: int, shndx: int) -> bytes:
        return struct.pack("<IIIBBH", name_off, value, size, info, 0, shndx)

    symtab = b"".join(
        [
            sym(0, 0, 0, 0, 0),
            sym(1, 0x1000, 8, (0 << 4) | 2, 1),  # localfunc LOCAL FUNC
            sym(11, 0x1000, 8, (1 << 4) | 2, 1),  # myfunc GLOBAL FUNC
            sym(18, 0x1000, 8, (2 << 4) | 10, 1),  # weakif WEAK GNU_IFUNC
            sym(25, 0x1000, 0, (1 << 4) | 0, 1),  # notype GLOBAL NOTYPE
        ]
    )
    ehsize = 52
    text_off = ehsize
    symtab_off = text_off + len(text)
    strtab_off = symtab_off + len(symtab)
    shstr_off = strtab_off + len(strtab)
    shoff = (shstr_off + len(shstr) + 3) & ~3
    e_ident = b"\x7fELF" + bytes([1, 1, 1, 0]) + b"\x00" * 8
    ehdr = struct.pack(
        "<16sHHIIIIIHHHHHH",
        e_ident, 2, 40, 1, 0x1000, 0, shoff, 0x05000000,
        ehsize, 32, 0, 40, 5, 4,
    )

    def sh(name, typ, flags, addr, off, size, link, info, align, entsize):
        return struct.pack(
            "<IIIIIIIIII", name, typ, flags, addr, off, size, link, info,
            align, entsize,
        )

    blob = bytearray(ehdr + text + symtab + strtab + shstr)
    blob.extend(b"\x00" * (shoff - len(blob)))
    blob.extend(sh(0, 0, 0, 0, 0, 0, 0, 0, 0, 0))
    blob.extend(sh(1, 1, 0x6, 0x1000, text_off, len(text), 0, 0, 4, 0))
    blob.extend(sh(7, 2, 0, 0, symtab_off, len(symtab), 3, 2, 4, 16))
    blob.extend(sh(15, 3, 0, 0, strtab_off, len(strtab), 0, 0, 1, 0))
    blob.extend(sh(23, 3, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0))
    return bytes(blob)


class LiefExportRuleTests(unittest.TestCase):
    def test_shim_exports_follow_lief_rule(self) -> None:
        parsed = _lief_shim.parse(_synthetic_elf32_symtab())
        self.assertIsNotNone(parsed)
        exported = [s.name for s in parsed.exported_symbols]
        # LIEF: definido + GLOBAL/WEAK + FUNC/OBJECT/IFUNC (sin
        # deduplicar symtab/dynsym); NOTYPE y LOCAL quedan fuera.
        self.assertEqual(exported, ["myfunc", "weakif"])
        names = [s.name for s in parsed.symbols]
        self.assertEqual(names, ["localfunc", "myfunc", "weakif", "notype"])


def _synthetic_elf32_be_with_load() -> bytes:
    """ELF32 BE (MSB) con un PT_LOAD en 0x10000000."""
    e_ident = b"\x7fELF" + bytes([1, 2, 1, 0]) + b"\x00" * 8
    ehdr = struct.pack(
        ">16sHHIIIIIHHHHHH",
        e_ident, 2, 40, 1, 0x10000000, 52, 0, 0x05000000,
        52, 32, 1, 40, 0, 0,
    )
    phdr = struct.pack(
        ">IIIIIIII", 1, 0, 0x10000000, 0x10000000, 84, 84, 5, 0x1000
    )
    return ehdr + phdr


class LiefBigEndianTests(unittest.TestCase):
    def test_shim_big_endian_and_imagebase(self) -> None:
        parsed = _lief_shim.parse(_synthetic_elf32_be_with_load())
        self.assertIsNotNone(parsed)
        self.assertIn("BIG", parsed.header.identity_data)
        self.assertEqual(parsed.imagebase, 0x10000000)


class LiefFallbackTests(unittest.TestCase):
    def _load_with_lief_blocked(self, mode: str) -> BinaryImage:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "synthetic.elf"
            path.write_bytes(_synthetic_elf32_arm())
            with (
                mock.patch.dict(sys.modules, {"lief": None}),
                mock.patch.dict(os.environ, {"MINGHIDRA_RUNTIME": mode}),
            ):
                return BinaryImage.load(path)

    def test_forced_pypy_uses_shim_without_lief(self) -> None:
        image = self._load_with_lief_blocked("pypy")
        self.assertEqual(image.format, "ELF")
        self.assertEqual(image.architecture, "arm")
        self.assertIn(".text", [s.name for s in image.sections])

    def test_forced_cpython_without_lief_keeps_load_error(self) -> None:
        with self.assertRaisesRegex(LoadError, "Falta LIEF"):
            self._load_with_lief_blocked("cpython")

    def test_forced_pypy_rejects_pe(self) -> None:
        # El shim solo cubre ELF: PE cae en formato no reconocido
        # aunque haya LIEF real instalado.
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "fake.pe"
            path.write_bytes(b"MZ" + b"\x00" * 256)
            with mock.patch.dict(
                os.environ, {"MINGHIDRA_RUNTIME": "pypy"}
            ):
                with self.assertRaisesRegex(LoadError, "no reconocido"):
                    BinaryImage.load(path)


if __name__ == "__main__":
    unittest.main()
