"""Minimal ELF builder for decompilation fixtures (no toolchain needed).

Builds ET_EXEC ELFs with a single RX PT_LOAD, ``.text`` plus FUNC symbols,
so both Ghidra and mini discover the functions from the symbol table.
Supports x86-64, AArch64 and ARM32 (ARM or Thumb via the symbol LSB).
"""
from __future__ import annotations

import struct

EM = {"x86_64": 62, "aarch64": 183, "arm32": 40, "x86": 3}

EI_OSABI = 0x03  # Linux
ET_EXEC = 2
SHT_NULL, SHT_PROGBITS, SHT_SYMTAB, SHT_STRTAB = 0, 1, 2, 3
SHF_ALLOC, SHF_EXECINSTR = 0x2, 0x4
STB_GLOBAL, STT_FUNC, STT_SECTION = 1, 2, 3
PT_LOAD, PF_R, PF_X = 1, 4, 1


def _pack_ehdr64(machine: int, entry: int, phoff: int, shoff: int, shnum: int,
                 shstrndx: int) -> bytes:
    e = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF" + bytes([2, 1, 1, EI_OSABI, 0]) + b"\x00" * 7,
        ET_EXEC, machine, 1, entry, phoff, shoff, 0, 64, 56, 1,
        64, shnum, shstrndx,
    )
    assert len(e) == 64
    return e


def _pack_phdr64(off: int, vaddr: int, filesz: int) -> bytes:
    return struct.pack(
        "<IIQQQQQQ", PT_LOAD, PF_R | PF_X, off, vaddr, vaddr,
        filesz, filesz, 0x1000,
    )


def _pack_sym64(name: int, value: int, size: int, info: int, shndx: int) -> bytes:
    return struct.pack("<IBBHQQ", name, info, 0, shndx, value, size)


def _pack_ehdr32(machine: int, entry: int, phoff: int, shoff: int, shnum: int,
                 shstrndx: int) -> bytes:
    e = struct.pack(
        "<16sHHIIIIIHHHHHH",
        b"\x7fELF" + bytes([1, 1, 1, EI_OSABI, 0]) + b"\x00" * 7,
        ET_EXEC, machine, 1, entry, phoff, shoff, 0, 52, 32, 1,
        40, shnum, shstrndx,
    )
    assert len(e) == 52
    return e


def _pack_phdr32(off: int, vaddr: int, filesz: int) -> bytes:
    return struct.pack(
        "<IIIIIIII", PT_LOAD, off, vaddr, vaddr, filesz, filesz,
        PF_R | PF_X, 0x1000,
    )


def _pack_sym32(name: int, value: int, size: int, info: int, shndx: int) -> bytes:
    return struct.pack("<IIIBBH", name, value, size, info, 0, shndx)


def build_elf(arch: str, base: int, funcs: list[tuple[str, bytes, bool]],
              thumb: bool = False) -> bytes:
    """funcs: [(name, code, is_thumb)] laid out consecutively at ``base``."""
    is64 = arch in ("x86_64", "aarch64")  # ELF64 vs ELF32 (x86-32 and ARM32 are ELF32)
    machine = EM[arch]

    code = b""
    layout = []  # (name, offset, size, thumb)
    for name, blob, is_thumb in funcs:
        layout.append((name, len(code), len(blob), is_thumb))
        code += blob

    # -- string tables ------------------------------------------------
    strtab = b"\x00"
    name_off = {}
    for name, _, _, _ in layout:
        name_off[name] = len(strtab)
        strtab += name.encode() + b"\x00"
    shstrtab = b"\x00.text\x00.symtab\x00.strtab\x00.shstrtab\x00"
    shn = {n: shstrtab.index(n.encode()) for n in
           (".text", ".symtab", ".strtab", ".shstrtab")}

    # -- symbol table -------------------------------------------------
    if is64:
        syms = [_pack_sym64(0, 0, 0, 0, 0),
                _pack_sym64(shn[".text"], 0, 0, STT_SECTION, 1)]
    else:
        syms = [_pack_sym32(0, 0, 0, 0, 0),
                _pack_sym32(shn[".text"], 0, 0, STT_SECTION, 1)]
    for name, off, size, is_thumb in layout:
        value = base + off + (1 if is_thumb else 0)
        info = STB_GLOBAL << 4 | STT_FUNC
        if is64:
            syms.append(_pack_sym64(name_off[name], value, size, info, 1))
        else:
            syms.append(_pack_sym32(name_off[name], value, size, info, 1))
    symtab = b"".join(syms)

    # -- layout ------------------------------------------------------
    ehdr_size = 64 if is64 else 52
    phdr_size = 56 if is64 else 32
    shdr_size = 64 if is64 else 40
    code_off = 0x1000  # keep p_vaddr ≡ p_offset (mod 0x1000)
    sym_off = code_off + len(code)
    str_off = sym_off + len(symtab)
    shstr_off = str_off + len(strtab)
    shoff = shstr_off + len(shstrtab)

    shnum = 5
    if is64:
        ehdr = _pack_ehdr64(machine, base + layout[0][1], ehdr_size, shoff,
                            shnum, 4)
        phdr = _pack_phdr64(0, base - code_off, shoff)
        shdrs = b"".join([
            b"\x00" * 64,
            struct.pack("<IIQQQQIIQQ", shn[".text"], SHT_PROGBITS,
                        SHF_ALLOC | SHF_EXECINSTR, base, code_off, len(code),
                        0, 0, 4, 0),
            struct.pack("<IIQQQQIIQQ", shn[".symtab"], SHT_SYMTAB, 0, 0,
                        sym_off, len(symtab), 3, 2, 8, 24),
            struct.pack("<IIQQQQIIQQ", shn[".strtab"], SHT_STRTAB, 0, 0,
                        str_off, len(strtab), 0, 0, 1, 0),
            struct.pack("<IIQQQQIIQQ", shn[".shstrtab"], SHT_STRTAB, 0, 0,
                        shstr_off, len(shstrtab), 0, 0, 1, 0),
        ])
    else:
        entry = base + layout[0][1] + (1 if thumb else 0)
        ehdr = _pack_ehdr32(machine, entry, ehdr_size, shoff, shnum, 4)
        phdr = _pack_phdr32(0, base - code_off, shoff)
        shdrs = b"".join([
            b"\x00" * 40,
            struct.pack("<IIIIIIIIII", shn[".text"], SHT_PROGBITS,
                        SHF_ALLOC | SHF_EXECINSTR, base, code_off, len(code),
                        0, 0, 4, 0),
            struct.pack("<IIIIIIIIII", shn[".symtab"], SHT_SYMTAB, 0, 0,
                        sym_off, len(symtab), 3, 2, 4, 16),
            struct.pack("<IIIIIIIIII", shn[".strtab"], SHT_STRTAB, 0, 0,
                        str_off, len(strtab), 0, 0, 1, 0),
            struct.pack("<IIIIIIIIII", shn[".shstrtab"], SHT_STRTAB, 0, 0,
                        shstr_off, len(shstrtab), 0, 0, 1, 0),
        ])

    pad = b"\x00" * (code_off - ehdr_size - phdr_size)
    return ehdr + phdr + pad + code + symtab + strtab + shstrtab + shdrs


if __name__ == "__main__":
    import sys
    blob = build_elf("aarch64", 0x10000,
                     [("f", bytes.fromhex("c0035fd6"), False)])
    sys.stdout.buffer.write(blob)
