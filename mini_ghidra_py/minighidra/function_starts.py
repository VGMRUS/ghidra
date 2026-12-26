"""Conservative x86 function-start signatures inspired by Ghidra's analyzer.

Ghidra's full implementation uses a language-specific PatternDecisionTree, XML
patterns, pre/post-patterns, code-boundary checks and a pseudo-disassembler.
This module ports a small, architecture-limited subset of that workflow: common
x86 prologues are matched only at decoded instruction boundaries and are gated
by preceding control-flow/padding and optional reachable-instruction checks.

Gates ported from ``FunctionStartAnalyzer.checkAfterName`` (Ghidra
``Features/BytePatterns``).  A candidate at the start of a memory block
always passes (the Java bypass); otherwise:

- ``after="defined"``: an instruction ends at the candidate or a defined
  data item contains the previous byte (``_DataIndex`` ≈
  ``getDefinedDataContaining``; literal-pool words derived from decoded
  ``ldr`` references plus caller ``known_data``).
- ``after="data"``: only a defined data item contains the previous byte.
- ``after="ptr"``: ``pureDataReferencesOnly`` — the candidate appears in
  ``pointer_targets`` (caller's pointer tables) and has no flow or read
  references.
- ``after="function"``: the pattern-pair prepatterns — a function-ending
  form (return, trap such as ``brk``, or unconditional branch) precedes
  the candidate, allowing up to two filler/nop halfwords ("bxlr, nop"
  entries).

Not ported (documented divergences): ``after="ptr"`` reference typing is
approximated by the caller's pointer set; ``after="function"`` does not
consult the function manager (the prepatterns are approximated by the
function-end forms); ``validcode="function"`` is modelled as
``function_only``.  The BE pattern files and the compiler/section scopes
(``patternconstraints.xml``) are ported: ``compiler``/``section_pattern``
filter by Ghidra's compiler ids (windows/borlanddelphi/gcc) and section
regex.
"""

from __future__ import annotations

import re
from bisect import bisect_left, bisect_right
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Iterable, Optional


@dataclass(frozen=True)
class X86StartSignature:
    name: str
    pattern: bytes
    mask: bytes
    bits: int
    min_valid_instructions: int = 0
    label: Optional[str] = None
    require_boundary: bool = True
    arch: str = "x86"
    after: Optional[str] = None
    validcode: int = 0
    validcode_max: Optional[int] = None
    thunk: bool = False
    solid: bool = False
    endian: str = "le"
    function_only: bool = False
    mark_offset: int = 0
    noreturn: bool = False
    compiler: Optional[str] = None
    section_pattern: Optional[str] = None
    # Ghidra pattern-pair prepatterns (``PatternPairSet``): uno de estos
    # patrones de bytes debe coincidir inmediatamente ANTES del inicio de la
    # firma (concatenación pre+post, marca al inicio del post).  La lista ya
    # viene filtrada por el ``totalbits`` del grupo: solo quedan los pre cuyos
    # bits fijos suman con los del post lo exigido
    # (``fixed(pre) + fixed(post) >= totalbits``).
    pre_patterns: tuple[tuple[bytes, bytes], ...] = ()
    # Bits de control de ``PatternPairSet.createFinalPatterns`` (parejas
    # transcritas): (totalbits, postbits) del grupo y bits fijos del post.
    # Un post con ``post_fixed_bits < pair_post_bits`` no genera patrón final
    # (Ghidra lo descarta al parse); se elimina al seleccionar candidatos.
    pair_total_bits: int = 0
    pair_post_bits: int = 0
    post_fixed_bits: int = 0
    # Acción del postpattern: "start" = funcstart/possiblefuncstart plano
    # (G1/G2/A64/delphi); "function" = possiblefuncstart after="function"
    # (grupo "Loosened" 16/8): exige una función que termine justo encima.
    pair_flavor: str = ""

    def matches(self, data: bytes, offset: int) -> bool:
        if offset < 0 or offset + len(self.pattern) > len(data):
            return False
        return all(
            (data[offset + index] & mask) == (expected & mask)
            for index, (expected, mask) in enumerate(zip(self.pattern, self.mask))
        )

    def pre_matches(self, data: bytes, offset: int) -> bool:
        for pattern, mask in self.pre_patterns:
            start = offset - len(pattern)
            if start < 0:
                continue
            if all(
                (data[start + index] & bit_mask) == (expected & bit_mask)
                for index, (expected, bit_mask) in enumerate(zip(pattern, mask))
            ):
                return True
        return False


@dataclass(frozen=True)
class FunctionStartCandidate:
    address: int
    pattern: str
    bits: int
    confidence: str
    label: Optional[str] = None
    thunk: bool = False
    noreturn: bool = False


def _parse_byte_token(token: str) -> tuple[int, int]:
    """Parse one signature token into a (value, mask) byte.

    Supports exact hex ("e5"), nibble wildcards ("d.", ".e"), full
    wildcards ("??", "..") and per-bit strings ("1001....") as used by
    Ghidra's ``patterns/*.xml`` data elements.
    """
    if token in {"??", "..", "**"}:
        return 0, 0
    if len(token) == 8 and all(char in "01." for char in token):
        value = 0
        mask = 0
        for index, char in enumerate(token):
            bit = 0x80 >> index
            if char == ".":
                continue
            if char == "1":
                value |= bit
            mask |= bit
        return value, mask
    if len(token) not in {1, 2}:
        raise ValueError(f"Byte de firma no válido: {token}")
    if len(token) == 1:
        token = f"0{token}"
    value = 0
    mask = 0
    for index, char in enumerate(token.lower()):
        shift = 4 if index == 0 else 0
        if char == ".":
            continue
        try:
            digit = int(char, 16)
        except ValueError as exc:
            raise ValueError(f"Byte de firma no válido: {token}") from exc
        value |= digit << shift
        mask |= 0xF << shift
    return value, mask


def _spec_fixed_bits(spec: str) -> int:
    """Bits no comodín de una especificación de bytes (``"55 8b ec"``)."""
    return sum(bin(_parse_byte_token(token)[1]).count("1") for token in spec.split())


# Prepatterns de los patternpairs de ARM_LE_patterns.xml / AARCH64_LE_patterns.xml
# (grupos "16 bit Thumb", "32 bit ARM" y AARCH64).  Ghidra concatena pre+post:
# el post (prólogo) solo cuenta si uno de estos contextos termina justo antes.
# G1 = grupo 32/16 con ``<funcstart/>`` (o possiblefuncstart plano).
_PRE_THUMB_G1 = (
    ".......0 bd",  # pop
    ".......0 bd 00 00",  # pop; filler
    ".......0 bd 00 bf",  # pop; nop
    ".......0 bd c0 46",  # pop; filler
    "ff ff",  # filler
    "c0 46",  # filler
    "70 47",  # bxlr
    "70 47 00 00",
    "70 47 c0 46",
    "70 47 00 bf",
    "000..... b0 ....0000 bd",  # add sp; pop
    "00 bf",  # nop
    "af f3 00 80",  # nop.w
    "bd e8 ........ 1000....",  # pop.w {rlist, pc !lr !sp !r12}
    "46 f7",  # mov pc,lr
    "5d f8 0....... fb",  # ldr.w pc,[sp],#..
    "5d f8 04 fb",  # pop.w pc
    "bd e8 ........ 100.....",  # pop.w {rlist, pc...}
)
# G3 = grupo "Loosened" 16/8 (possiblefuncstart after="function" validcode=4).
_PRE_THUMB_G3 = (
    ".......0 bd",  # pop
    ".......0 bd 00 bf",  # pop; nop
    "bd e8 ........ 100.....",  # pop.w {pc, ...}
    "70 47",  # bxlr
    "70 47 00 bf",  # bxlr; nop
    "........ 11110... ........ 10.1....",  # b.w long
    "........ 111001..",  # short branch up
)
_PRE_ARM32 = (
    "1. ff 2f e1",  # bx r?
    "1e ff 2f e1 00 00 00 00",  # bx lr; filler
    "1e ff 2f e1 00 00 a0 e1",  # bx lr; mov r0,r0
    ".. .. .. ea",  # b xxx
    ".. 10.0.... 10.11101 e8",  # ldmia sp!,{pc,...}
    ".. 10.0.... 10.11101 e8 00 00 00 00",
    ".. 10.0.... 10.11101 e8 00 00 a0 e1",
    "08 f0 9d e4",  # ldr pc,[sp],#8
    "0e f0 a0 e1",  # mov pc,lr
    "00 f0 20 e3 00 00 a0 e1",  # nop; mov r0,r0
    "00 00 a0 e1",  # mov r0,r0 (filler)
)
_PRE_A64 = (
    "c0 03 5f d6",  # ret
    "c0 03 5f d6 1f 20 03 d5",  # ret; nop
    "c0 03 5f d6 1f 20 03 d5 1f 20 03 d5",  # ret; nop; nop
    "ff 0f 5f d6",  # retab
    "........ ........ ........ 000101..",  # b <xxx>
    "20 00 20 d4",  # brk (bytes literales del XML, pese al comentario "brk #1")
)
# Prepatterns BE (ARM_BE_patterns.xml): cada halfword/word byte-swapped
# respecto del LE, con las desviaciones del propio archivo tal cual.
_PRE_THUMB_BE_G1 = (
    "bd .......0",  # pop
    "bd .......0 00 00",  # pop; filler
    "bd .......0 bf 00",  # pop; filler (nop BE)
    "bd .......0 46 c0",  # pop; filler
    "ff ff",  # filler
    "46 c0",  # filler
    "47 70",  # bxlr
    "47 70 00 00",  # bxlr; filler
    "47 70 46 c0",  # bxlr; filler
    "b0 000..... bd ....0000",  # add; pop
    "00 bf",  # nop (bytes literales del archivo BE)
    "80 00 f3 af",  # nop.w
    "e8 bd 101..... ........",  # pop.w {rlist, pc}
    "f7 46",  # mov pc,lr
    "f8 5d fb 0.......",  # ldr.w pc,[sp],#..
    "f8 5d fb 04",  # pop.w pc
    "e8 bd 100..... ........",  # pop.w {pc, ...}
)
_PRE_THUMB_BE_G3 = (
    "bd .......0",  # pop
    "bd .......0 bf 00",  # pop; nop
    "e8 bd 100..... ........",  # pop.w {pc, ...}
    "47 70",  # bxlr
    "47 70 bf 00",  # bxlr; nop
    "11110... ........ 10.1.... ........",  # b.w long
    "111001.. ........",  # short branch up
)
_PRE_ARM32_BE = (
    "e1 2f ff 1.",  # bx r?
    "e1 2f ff 1e e1 a0 00 00",  # bx lr; filler
    "e1 2f ff 1e 00 00 00 00",  # bx lr; filler
    "ea .. .. ..",  # b xxx
    "e8 10.11101 10.0.... ..",  # ldmia sp!,{pc,...}
    "e8 10.11101 10.0.... .. e1 a0 00 00",  # ldmia; filler
    "e8 10.11101 10.0.... .. 00 00 00 00",  # ldmia; filler
    "e4 9d f0 08",  # ldr pc,[sp],#8
    "e1 a0 f0 0e",  # mov pc,lr
    "e3 20 f0 00 e1 a0 00 00",  # nop; mov r0,r0
    "e1 a0 00 00",  # mov r0,r0 (filler)
)
# Prepatterns de x86delphi_patterns.xml (grupo único, 32/16).
_PRE_DELPHI = (
    "90 90",  # nop; nop
    "c3 90",  # ret; nop
    "5b c3",  # pop ebx; ret
    "c2 0000..00 00",  # ret 4/8
    "c2 0000..00 00 90",  # ret 4/8; nop
    "e8 ........ ........ ........ ........ c3",  # call; ret
    "eb ..",  # jmp small
    "e9 .. .. .. ..",  # jmp xxx
)
# x86win_patterns.xml — G1 (funcstart, 32/16): los pres de int3/nop/ret más
# G2 (jmp), cuyos 5 posts son todos compartidos con G1: la unión de pres con
# el mismo (totalbits, postbits) es exactamente equivalente a los dos grupos.
_PRE_X86WIN_G12 = (
    "cc",  # int3 filler
    "cc cc",  # multiple int3
    "90",  # nop filler
    "c3",  # ret
    "c9 c3",  # leave; ret
    "c2 ......00 00",  # ret imm16 (imm16 < 0x100)
    "e9 ........",  # jmp big (G2)
    "eb ..",  # jmp small (G2)
)
# x86win G3 (possiblefuncstart tras ccs, 32/16).
_PRE_X86WIN_G3 = (
    "cc cc",
    "cc cc cc",
    "cc cc cc cc",
)
# x86win G4 (possiblefuncstart after="defined", 32/16).
_PRE_X86WIN_G4 = (
    "cc",
    "cc cc",
    "90",
    "c3",
    "c9 c3",
    "c2 ......00 00",
    "e9 ........",
    "eb ..",
)
# x86gcc_patterns.xml G1 (codeboundary+possiblefuncstart, 32/16).
_PRE_X86GCC_G1 = (
    "90",  # nop filler
    "c3",  # ret
    "e9 ........",  # jmp big
    "eb ..",  # jmp small
    "89 f6",  # nop (mov esi,esi)
    "8d 76 00",  # nop (lea esi,[esi])
    "8d 74 26 00",
    "8d b6 00 00 00 00",
    "8d bf 00 00 00 00",
    "8d bc 27 00 00 00 00",
    "8d b4 26 00 00 00 00",
)
# x86-64gcc_patterns.xml G1 (funcstart, 40/24).
_PRE_X86_64GCC_G1 = (
    "90 90",  # nop; nop
    "c3 90",  # ret; nop
    "66 90",  # two-byte nop
    "c9 c3",  # leave; ret
    "e9 ........",  # jmp big
    "e9 ........ 90",  # jmp big; nop
    "eb ..",  # jmp small
    "eb .. 90",  # jmp small; nop
    "5d c3",  # pop rbp; ret
    "5b c3",  # pop rbx; ret
    "41 010111.. c3",  # pop r12-15; ret
    "31 c0 c3",  # xor eax,eax; ret
    "48 83 c4 ....1000 c3",  # add rsp,C8; ret
    "66 66 90",  # three-byte nop
    "0f 1f 00",
    "0f 1f 40 00",  # four-byte nop
    "0f 1f 44 00 00",  # five-byte nop
    "66 0f 1f 44 00 00",  # six-byte nop
    "0f 1f 80 00 00 00 00",  # seven-byte nop
    "0f 1f 84 00 00 00 00 00",  # eight-byte nop
    "66 0f 1f 84 00 00 00 00 00",  # nine-byte nop
)
# x86-16_default_patterns.xml (grupo único, 32/24).
_PRE_X86_16 = (
    "c9 c3",  # leave; ret
    "c9 cb",  # leave; retf
    "4d cb",  # dec bp; retf
    "0.011... 1100.011",  # pop bp/bx/ds/si; ret
    "1100.010 .0.....0 00",  # ret imm16
    "1100.010 .0.....0 00 90",  # ret imm16; nop
    "c3 90",  # ret; nop
    "cb 90",  # retf; nop
    "c3",  # ret
)
# (prefijo de nombre, prepatterns, (totalbits, postbits), sabor del post).
# Los nombres "(tras fn)" sin más = grupo de parejas de su XML (ver tabla).
_PRE_BY_NAME_PREFIX = (
    ("thumb (tras fn)", _PRE_THUMB_G3, (16, 8), "function"),
    ("thumb (par)", _PRE_THUMB_G1, (32, 16), "start"),
    ("arm (tras fn)", _PRE_ARM32, (32, 16), "start"),
    ("aarch64 (tras fn)", _PRE_A64, (32, 16), "start"),
    ("thumb (BE, tras fn flojo)", _PRE_THUMB_BE_G3, (16, 8), "function"),
    ("thumb (BE, tras fn)", _PRE_THUMB_BE_G1, (32, 16), "start"),
    ("arm (BE, tras fn)", _PRE_ARM32_BE, (32, 16), "start"),
    ("x86 (delphi, tras fn)", _PRE_DELPHI, (32, 16), "start"),
)


def _signature(
    name: str,
    byte_spec: str,
    bits: int,
    *,
    min_valid_instructions: int = 0,
    label: Optional[str] = None,
    require_boundary: bool = True,
    arch: str = "x86",
    after: Optional[str] = None,
    validcode: int = 0,
    validcode_max: Optional[int] = None,
    thunk: bool = False,
    solid: bool = False,
    endian: str = "le",
    function_only: bool = False,
    mark_offset: int = 0,
    noreturn: bool = False,
    compiler: Optional[str] = None,
    section_pattern: Optional[str] = None,
    pre: Optional[Iterable[str]] = None,
    pair: Optional[tuple[int, int]] = None,
) -> X86StartSignature:
    values = []
    masks = []
    for token in byte_spec.split():
        value, mask = _parse_byte_token(token)
        values.append(value)
        masks.append(mask)
    if not values:
        raise ValueError("La firma no puede estar vacía.")
    post_fixed_bits = sum(bin(mask).count("1") for mask in masks)
    pair_flavor = ""
    if pre is None:
        pre = ()
        for prefix, pre_table, group, flavor in _PRE_BY_NAME_PREFIX:
            if name.startswith(prefix):
                pre = pre_table
                if pair is None:
                    pair = group
                pair_flavor = flavor
                break
    pair_total_bits, pair_post_bits = pair or (0, 0)
    # Filtro de bits de control por pareja: el pre solo arma el par si
    # ``fixed(pre) + fixed(post) >= totalbits``.
    min_pre_fixed = max(0, pair_total_bits - post_fixed_bits)
    pre_patterns = tuple(
        (
            bytes([_parse_byte_token(token)[0] for token in pre_item.split()]),
            bytes([_parse_byte_token(token)[1] for token in pre_item.split()]),
        )
        for pre_item in pre
        if _spec_fixed_bits(pre_item) >= min_pre_fixed
    )
    return X86StartSignature(
        name=name,
        pattern=bytes(values),
        mask=bytes(masks),
        bits=bits,
        min_valid_instructions=min_valid_instructions,
        label=label,
        require_boundary=require_boundary,
        arch=arch,
        after=after,
        validcode=validcode,
        validcode_max=validcode_max,
        thunk=thunk,
        solid=solid,
        endian=endian,
        function_only=function_only,
        mark_offset=mark_offset,
        noreturn=noreturn,
        compiler=compiler,
        section_pattern=section_pattern,
        pre_patterns=pre_patterns,
        pair_total_bits=pair_total_bits,
        pair_post_bits=pair_post_bits,
        post_fixed_bits=post_fixed_bits,
        pair_flavor=pair_flavor,
    )


# Subset of Ghidra x86 pattern data. The names/byte sequences correspond to
# common entries in x86gcc_patterns.xml, x86-64gcc_patterns.xml and
# x86win_patterns.xml. Pattern-pair rules and the complete XML bit-mask syntax
# are intentionally not claimed to be ported.
_SIGNATURES = (
    # 32-bit GCC/MSVC frame and stack-allocation prologues.  Los posts de los
    # patternpairs de x86win/x86gcc se transcriben con sus prepatterns y el
    # filtro de bits del grupo (32/16): el mismo post con scopes distintos
    # lleva su tabla de pres propia.
    _signature("x86: push ebp; mov ebp, esp", "55 89 e5", 32,
        compiler="windows", pre=_PRE_X86WIN_G12, pair=(32, 16),
    ),
    _signature("x86: push ebp; mov ebp, esp", "55 89 e5", 32,
        compiler="gcc", pre=_PRE_X86GCC_G1, pair=(32, 16),
    ),
    # ``55 8b ec`` vive en x86win_patterns.xml (y el twin delphi tiene firma
    # propia): scope windows.
    _signature("x86: push ebp; mov ebp, esp (alternate encoding)", "55 8b ec", 32,
        compiler="windows", pre=_PRE_X86WIN_G12, pair=(32, 16),
    ),
    # Standalone de x86gcc_patterns.xml (codeboundary+possiblefuncstart).
    _signature("x86: frame + small stack allocation", "55 89 e5 83 ec", 32,
        compiler="gcc",
    ),
    _signature("x86: frame + large stack allocation", "55 89 e5 81 ec .. .. 00 00", 32,
        compiler="gcc",
    ),
    _signature("x86: hotpatch nop + frame", "8b ff 55 8b ec", 32,
        compiler="windows", pre=_PRE_X86WIN_G12, pair=(32, 16),
    ),
    _signature("x86: push esi; mov esi, ecx", "56 8b f1", 32,
        compiler="windows", pre=_PRE_X86WIN_G12, pair=(32, 16),
    ),
    _signature("x86: save ebx/esi/edi", "53 56 57", 32,
        compiler="windows", pre=_PRE_X86WIN_G12, pair=(32, 16),
    ),
    _signature("x86: save ebx/ebp/esi", "53 55 56", 32,
        compiler="windows", pre=_PRE_X86WIN_G12, pair=(32, 16),
    ),
    _signature("x86: save ebp/edi/esi/ebx", "55 57 56 53", 32,
        compiler="windows", pre=_PRE_X86WIN_G12, pair=(32, 16),
    ),
    # Post ``83ec 0.....00`` del par G1 de x86win (32/16): con un pre débil
    # (8 bits) el filtro de bits del grupo lo descarta (8+19 < 32).
    _signature("x86: stack allocation after boundary", "83 ec 0.....00", 32,
        compiler="windows", pre=_PRE_X86WIN_G12, pair=(32, 16),
    ),
    _signature("x86: get-pc thunk ax", "8b 04 24 c3", 32, label="__i686.get_pc_thunk.ax",
        compiler="gcc",
    ),
    _signature("x86: get-pc thunk bx", "8b 1c 24 c3", 32, label="__i686.get_pc_thunk.bx",
        compiler="gcc",
    ),
    _signature("x86: get-pc thunk cx", "8b 0c 24 c3", 32, label="__i686.get_pc_thunk.cx",
        compiler="gcc",
    ),
    _signature("x86: get-pc thunk dx", "8b 14 24 c3", 32, label="__i686.get_pc_thunk.dx",
        compiler="gcc",
    ),
    _signature("x86: get-pc thunk si", "8b 34 24 c3", 32, label="__i686.get_pc_thunk.si",
        compiler="gcc",
    ),

    # x86-64 GCC/Windows patterns, including the common CET ENDBR64 prefix.
    # Posts del par G1 de x86-64gcc_patterns.xml (40/24).
    _signature("x86-64: frame pointer", "55 48 89 e5", 64,
        compiler="gcc", pre=_PRE_X86_64GCC_G1, pair=(40, 24),
    ),
    # Post "PUSH RBP; MOV(EBP, ESP) (shared objects)" del par G1 x86-64gcc.
    _signature("x86-64: frame pointer (32-bit form)", "55 89 e5", 64,
        compiler="gcc", pre=_PRE_X86_64GCC_G1, pair=(40, 24),
    ),
    _signature("x86-64: frame + small stack allocation", "55 48 89 e5 48 100000.1 ec .....000", 64,
        compiler="gcc", pre=_PRE_X86_64GCC_G1, pair=(40, 24),
    ),
    _signature("x86-64: push rbx; mov rbx, rdi", "53 48 89 fb", 64,
        compiler="gcc", pre=_PRE_X86_64GCC_G1, pair=(40, 24),
    ),
    _signature("x86-64: push rbp; mov rbp, rdi", "55 48 89 fd", 64,
        compiler="gcc", pre=_PRE_X86_64GCC_G1, pair=(40, 24),
    ),
    _signature("x86-64: push rbx; allocate stack", "53 48 83 ec 0....000", 64,
        compiler="gcc", pre=_PRE_X86_64GCC_G1, pair=(40, 24),
    ),
    _signature("x86-64: push rbx; allocate large stack", "53 48 81 ec .....000 00...... 00", 64,
        compiler="gcc", pre=_PRE_X86_64GCC_G1, pair=(40, 24),
    ),
    _signature("x86-64: save r15/r14/r13", "41 57 41 56 41 55", 64,
        compiler="gcc", pre=_PRE_X86_64GCC_G1, pair=(40, 24),
    ),
    _signature("x86-64: save r14/r13", "41 56 41 55", 64,
        compiler="gcc", pre=_PRE_X86_64GCC_G1, pair=(40, 24),
    ),
    _signature("x86-64: save r13/r12", "41 55 41 54", 64,
        compiler="gcc", pre=_PRE_X86_64GCC_G1, pair=(40, 24),
    ),
    _signature("x86-64: frame + save rbx", "55 48 89 e5 53", 64,
        compiler="gcc", pre=_PRE_X86_64GCC_G1, pair=(40, 24),
    ),
    # Standalone de x86-64gcc (funcstart after="defined"): no es post de par.
    _signature("x86-64: save rbp/rbx + stack", "55 53 48 83 100000.1 ec .....000", 64,
        after="defined", compiler="gcc",
    ),
    _signature("x86-64: ENDBR64 + frame", "f3 0f 1e fa 55 48 89 e5", 64,
        compiler="gcc", pre=_PRE_X86_64GCC_G1, pair=(40, 24),
    ),
    _signature("x86-64: ENDBR64 + rbx prologue", "f3 0f 1e fa 53 48 89 fb", 64,
        compiler="gcc", pre=_PRE_X86_64GCC_G1, pair=(40, 24),
    ),
    # Standalone de x86-64gcc: funcstart after="defined" validcode="10".
    _signature("x86-64: stack allocation + valid body", "48 83 ec .....000", 64,
        after="defined", validcode=10, compiler="gcc",
    ),
    _signature("x86-64: large stack allocation + valid body", "48 81 ec .....000 00...... 00", 64,
        after="defined", validcode=10, compiler="gcc",
    ),
    # ENDBR32 + frame: post del par G1 de x86gcc_patterns.xml (32/16).
    _signature("x86: ENDBR32 + frame", "f3 0f 1e fb 55 89 e5", 32,
        compiler="gcc", pre=_PRE_X86GCC_G1, pair=(32, 16),
    ),
    # Windows compiler patterns (x86win_patterns.xml, compiler=windows;
    # the ``compiler`` scope filters them to windows-detected images).
    # validcode="function" entries use ``function_only``.  Posts de los pares
    # G1/G2 (32/16, funcstart) con la unión de sus prepatterns.
    _signature("x86 (win): push ebx; mov ebx, r32", "53 8b 110110..", 32,
        compiler="windows", pre=_PRE_X86WIN_G12, pair=(32, 16),
    ),
    _signature("x86 (win): push ebx; push esi; push ecx", "53 56 51", 32,
        compiler="windows", pre=_PRE_X86WIN_G12, pair=(32, 16),
    ),
    _signature("x86 (win): push ebx; push esi; mov esi, edx", "53 56 8b f2", 32,
        compiler="windows", pre=_PRE_X86WIN_G12, pair=(32, 16),
    ),
    _signature("x86 (win): push ebx; push esi; mov ebx, eax", "53 56 8b d8", 32,
        compiler="windows", pre=_PRE_X86WIN_G12, pair=(32, 16),
    ),
    _signature("x86 (win): push ebx; push esi; mov esi, ecx", "53 56 8b f1", 32,
        compiler="windows", pre=_PRE_X86WIN_G12, pair=(32, 16),
    ),
    _signature("x86 (win): push ebx; push esi; mov ebx, edx", "53 56 8b da", 32,
        compiler="windows", pre=_PRE_X86WIN_G12, pair=(32, 16),
    ),
    _signature("x86 (win): push ebx; push esi; mov esi, eax", "53 56 8b f0", 32,
        compiler="windows", pre=_PRE_X86WIN_G12, pair=(32, 16),
    ),
    _signature("x86 (win): push esi; push edi; mov edi, ecx", "56 57 8b f9", 32,
        compiler="windows", pre=_PRE_X86WIN_G12, pair=(32, 16),
    ),
    _signature("x86 (win): push esi; push edi; mov esi, ecx", "56 57 8b f1", 32,
        compiler="windows", pre=_PRE_X86WIN_G12, pair=(32, 16),
    ),
    _signature(
        "x86 (win): SEH prologue",
        "6a ff 68 .. .. .. .. 64 a1 00 00 00 00",
        32,
        compiler="windows", pre=_PRE_X86WIN_G12, pair=(32, 16),
    ),
    _signature("x86 (win): mov eax,imm; call", "b8 .. .. .. .. e8", 32,
        compiler="windows", pre=_PRE_X86WIN_G12, pair=(32, 16),
    ),
    _signature(
        "x86 (win): mov eax,imm; call; sub esp",
        "b8 .. .. .. .. e8 .. .. .. .. 100000.1 ec",
        32,
        compiler="windows", pre=_PRE_X86WIN_G12, pair=(32, 16),
    ),
    # Par G4 de x86win (possiblefuncstart after="defined"): además del pre
    # (cc/90/c3/jmp...) el listing debe tener algo definido justo antes.
    _signature(
        "x86 (win): push; mov [esp+#],reg",
        "01010... 8b 01...100 ..100100 000...00",
        32,
        after="defined", compiler="windows", pre=_PRE_X86WIN_G4, pair=(32, 16),
    ),
    # Par G3 de x86win (possiblefuncstart tras varios cc).
    _signature("x86 (win): push imm8; push imm32; call", "6a .. 68 .. .. .. .. e8", 32,
        compiler="windows", pre=_PRE_X86WIN_G3, pair=(32, 16),
    ),
    _signature("x86 (win): __alloca_probe",
        "51 8d 4c 24 04 2b c8 1b c0 f7 d0 23 c8 8b c4 25 00 f0 ff ff "
        "3b c8 72 0a 8b c1 59 94 8b 00 89 04 24 c3 2d 00 10 00 00 85 00 eb e9",
        32,
        label="__alloca_probe",
        compiler="windows",
    ),
    _signature(
        "x86 (win): __alloca_probe_16",
        "51 8d 4c 24 08 2b c8 83 e1 0f 03 c1 1b c9 0b c1 59 e9 .. .. .. ..",
        32,
        label="__alloca_probe_16",
        compiler="windows",
    ),
    _signature(
        "x86 (win): __alloca_probe_8",
        "51 8d 4c 24 08 2b c8 83 e1 07 03 c1 1b c9 0b c1 59 e9 .. .. .. ..",
        32,
        label="__alloca_probe_8",
        compiler="windows",
    ),
    _signature(
        "x86 (win): __EH_epilog3",
        "8b 4d f4 64 89 0d 00 00 00 00 59 5f 5f 5e 5b 8b e5 5d 51 c3",
        32,
        label="__EH_epilog3",
        compiler="windows",
    ),
    _signature(
        "x86 (win): __SEH_epilog4",
        "8b 4d f0 64 89 0d 00 00 00 00 59 5f 5f 5e 5b 8b e5 5d 51 c3",
        32,
        label="__SEH_epilog4",
        compiler="windows",
    ),
    _signature("x86 (win): __break", "cc", 32, label="__break", function_only=True,
        noreturn=True, compiler="windows",
    ),
    _signature(
        "x86 (win): __security_check_cookie",
        "3b 0d .. .. .. .. 75 01 c3 e9",
        32,
        label="__security_check_cookie",
        function_only=True,
        compiler="windows",
    ),
    # after="data" variants from the same file.
    _signature("x86 (win): frame (tras datos)", "55 8b ec", 32, after="data",
        compiler="windows",
    ),
    _signature(
        "x86 (win): hotpatch + frame (tras datos)", "8b ff 55 8b ec", 32, after="data",
        compiler="windows",
    ),
    # x86-64win_patterns.xml: filler prefixes marked with ``*`` in the XML
    # are required context; the candidate is the mark position
    # (mark_offset = prefix length).  The files carry no <align> and end
    # mid-instruction freely (see _signature_is_instruction_aligned).
    _signature("x86-64 (win): nop*3; sub rsp", "90 90 90 48 83 ec", 64, mark_offset=3,
        compiler="windows",
    ),
    _signature(
        "x86-64 (win): nop*3; mov [rsp+#],r64",
        "90 90 90 48 89 01...100 ..100100",
        64,
        mark_offset=3,
        compiler="windows",
    ),
    _signature(
        "x86-64 (win): nop; mov [rsp+#],r64; mov [..],..",
        "90 48 89 01...100 ..100100 .. 48 89",
        64,
        mark_offset=1,
        compiler="windows",
    ),
    _signature(
        "x86-64 (win): nop; mov [rsp+#],r64; push; push",
        "90 48 89 01...100 ..100100 ......00 01010... 01010...",
        64,
        mark_offset=1,
        compiler="windows",
    ),
    _signature(
        "x86-64 (win): ret; mov [rsp+#],r64; push; push",
        "c3 48 89 01...100 ..100100 ......00 01010... 01010...",
        64,
        mark_offset=1,
        compiler="windows",
    ),
    _signature(
        "x86-64 (win): ret; push rbp; lea rbp,[rsp]",
        "c3 55 48 8d 2c 24",
        64,
        mark_offset=1,
        compiler="windows",
    ),
    _signature(
        "x86-64 (win): nop; push rbp; lea rbp,[rsp]",
        "90 55 48 8d 2c 24",
        64,
        mark_offset=1,
        compiler="windows",
    ),
    _signature(
        "x86-64 (win): nop; push; push rbp; lea rbp,[rsp]",
        "90 01010... 55 48 8d 2c 24",
        64,
        mark_offset=1,
        compiler="windows",
    ),
    _signature(
        "x86-64 (win): ret; push; push rbp; lea rbp,[rsp]",
        "c3 01010... 55 48 8d 2c 24",
        64,
        mark_offset=1,
        compiler="windows",
    ),
    _signature("x86-64 (win): nop*3; mov rax,rsp", "90 90 90 48 8b c4", 64, mark_offset=3,
        compiler="windows",
    ),
    _signature(
        "x86-64 (win): nop; push rbp; sub rsp", "90 ff f5 48 83 ec", 64, mark_offset=1,
        compiler="windows",
    ),
    _signature(
        "x86-64 (win): nop; push rbp(55); sub rsp", "90 55 48 83 ec", 64, mark_offset=1,
        compiler="windows",
    ),
    _signature(
        "x86-64 (win): ret; push rbp(55); sub rsp", "c3 55 48 83 ec", 64, mark_offset=1,
        compiler="windows",
    ),
    _signature("x86-64 (win): int3*3; sub rsp", "cc cc cc 48 83 ec", 64, mark_offset=3,
        compiler="windows",
    ),
    _signature(
        "x86-64 (win): int3*3; mov [rsp+#],r64",
        "cc cc cc 48 89 01...100 ..100100",
        64,
        mark_offset=3,
        compiler="windows",
    ),
    _signature("x86-64 (win): int3*3; mov rax,rsp", "cc cc cc 48 8b c4", 64, mark_offset=3,
        compiler="windows",
    ),
    _signature(
        "x86-64 (win): int3; push rbp; sub rsp", "cc ff f5 48 83 ec", 64, mark_offset=1,
        compiler="windows",
    ),
    _signature(
        "x86-64 (win): int3; push rxx; sub rsp",
        "cc 40 01010... 48 83 ec",
        64,
        mark_offset=1,
        compiler="windows",
    ),
    _signature(
        "x86-64 (win): int3; push rbp(55); sub rsp", "cc 55 48 83 ec", 64, mark_offset=1,
        compiler="windows",
    ),
    _signature(
        "x86-64 (win): int3*3; push rbp; mov rbp,..",
        "cc cc cc 40 55 48 8b 11101...",
        64,
        mark_offset=3,
        compiler="windows",
    ),
    _signature(
        "x86-64 (win): int3; mov r64,rsp; sub rsp",
        "cc 4c 8b 11...100 48 83 ec",
        64,
        mark_offset=1,
        compiler="windows",
    ),
    _signature(
        "x86-64 (win): int3*2; mov r64,rsp; mov [r..+#],..",
        "cc cc 4c 8b 11...100 01001.01 89",
        64,
        mark_offset=2,
        compiler="windows",
    ),
    _signature(
        "x86-64 (win): __security_check_cookie",
        "01001... 3b 0d .. .. .. .. 75 10 01001... c1 c1 10 "
        "66 f7 c1 ff ff 75 01 c3 01001... c1 c9 10 e9",
        64,
        label="__security_check_cookie",
        function_only=True,
        compiler="windows",
    ),
    # x86gcc_patterns.xml (compiler=gcc).
    _signature("x86 (gcc): frame; [1-byte]; sub esp", "55 89 e5 .. 83 ec", 32,
        compiler="gcc",
    ),
    _signature("x86 (gcc): frame; [2-byte]; sub esp", "55 89 e5 .. .. 83 ec", 32,
        compiler="gcc",
    ),
    _signature("x86 (gcc): frame; push; push", "55 89 e5 01010... 01010...", 32,
        compiler="gcc",
    ),
    _signature("x86 (gcc): frame; mov reg,[ebp+#]", "55 89 e5 8b 01...101", 32,
        compiler="gcc",
    ),
    _signature(
        "x86 (gcc): sub esp; mov [esp+#],reg",
        "83 ec 0.....00 100010.1 01...100 ..100100 0.....00",
        32,
        after="defined",
        validcode=6,
        compiler="gcc",
    ),
    _signature(
        "x86 (gcc): sub esp,imm32; mov [esp+#],reg",
        "81 ec ......00 0000.... 00 00 100010.1 01...100 ..100100 0.....00",
        32,
        after="defined",
        validcode=6,
        compiler="gcc",
    ),
    _signature(
        "x86 (gcc): push reg; sub esp; mov [esp+#],reg",
        "5. 83 ec 0.....00 100010.1 01...100 ..100100 0.....00",
        32,
        after="defined",
        validcode=6,
        compiler="gcc",
    ),
    _signature(
        "x86 (gcc): push reg; sub esp,imm32",
        "5. 81 ec ......00 0000.... 00 00",
        32,
        after="defined",
        validcode=6,
        compiler="gcc",
    ),
    _signature(
        "x86 (gcc): push; push; sub esp",
        "5. 5. 100000.1 ec ......00",
        32,
        after="defined",
        validcode=6,
        compiler="gcc",
    ),
    _signature(
        "x86 (gcc): push*3; sub esp",
        "5. 5. 5. 100000.1 ec ......00",
        32,
        after="defined",
        validcode=6,
        compiler="gcc",
    ),
    _signature(
        "x86 (gcc): push*4; sub esp",
        "5. 5. 5. 5. 100000.1 ec ......00",
        32,
        after="defined",
        validcode=6,
        compiler="gcc",
    ),
    # x86delphi_patterns.xml (compiler=borlanddelphi).
    _signature("x86 (delphi): push ebx; mov ebx,eax", "53 8b d8", 32,
        compiler="borlanddelphi",
    ),
    _signature("x86 (delphi): push ebx; push esi; test dl,dl", "53 56 84 d2", 32,
        compiler="borlanddelphi",
    ),
    _signature("x86 (delphi): push ebx; push esi; add esp", "53 56 83 c4 1...1.00", 32,
        compiler="borlanddelphi",
    ),
    _signature("x86 (delphi, tras fn): frame", "55 8b ec", 32, after="function",
        compiler="borlanddelphi",
    ),
    _signature("x86 (delphi, tras fn): push ebx; mov ebx,eax", "53 8b d8", 32, after="function",
        compiler="borlanddelphi",
    ),
    _signature("x86 (delphi, tras fn): push ebx; push esi; push edi", "53 56 57", 32, after="function",
        compiler="borlanddelphi",
    ),
    _signature("x86 (delphi, tras fn): push ebx; push esi; mov ebx,eax", "53 56 8b d8", 32, after="function",
        compiler="borlanddelphi",
    ),
    _signature("x86 (delphi, tras fn): push ebx; push esi; mov esi,eax", "53 56 8b f0", 32, after="function",
        compiler="borlanddelphi",
    ),
    _signature("x86 (delphi, tras fn): push ebx; push esi; test dl,dl", "53 56 84 d2", 32, after="function",
        compiler="borlanddelphi",
    ),
    _signature("x86 (delphi, tras fn): push ebx; push esi; add esp", "53 56 83 c4 1...1.00", 32, after="function",
        compiler="borlanddelphi",
    ),
    # x86-64gcc_patterns.xml (compiler=gcc).
    _signature(
        "x86-64 (gcc): mov [rsp+#],rbx; mov [rsp+#],rbp",
        "48 89 5c 24 11...000 48 89 6c 24 11...000",
        64,
        compiler="gcc", pre=_PRE_X86_64GCC_G1, pair=(40, 24),
    ),
    _signature(
        "x86-64 (gcc): mov [rsp+#],rbx; mov [rsp+#],r12",
        "48 89 5c 24 11...000 4c 89 64 24 111..000",
        64,
        compiler="gcc", pre=_PRE_X86_64GCC_G1, pair=(40, 24),
    ),
    _signature(
        "x86-64 (gcc): mov [rsp+#],rbp; mov [rsp+#],r12",
        "48 89 6c 24 11...000 4c 89 64 24 111..000",
        64,
        compiler="gcc", pre=_PRE_X86_64GCC_G1, pair=(40, 24),
    ),
    _signature("x86-64 (gcc): push rbx; sub rsp,imm8", "53 48 83 ec 0....000", 64,
        compiler="gcc", pre=_PRE_X86_64GCC_G1, pair=(40, 24),
    ),
    _signature(
        "x86-64 (gcc): push rbx; sub rsp,imm32",
        "53 48 81 ec .....000 00...... 00",
        64,
        compiler="gcc", pre=_PRE_X86_64GCC_G1, pair=(40, 24),
    ),
    _signature(
        "x86-64 (gcc): push rbp; mov rbp,rsp; sub rsp",
        "55 48 89 e5 48 100000.1 ec .....000",
        64,
        compiler="gcc", pre=_PRE_X86_64GCC_G1, pair=(40, 24),
    ),
    _signature("x86-64 (gcc): push rbp; mov rbp,rsp; push rbx", "55 48 89 e5 53", 64,
        compiler="gcc", pre=_PRE_X86_64GCC_G1, pair=(40, 24),
    ),
    _signature("x86-64 (gcc): push rbp; mov rbp,rdi; push rbx", "55 48 89 fd 53", 64,
        compiler="gcc", pre=_PRE_X86_64GCC_G1, pair=(40, 24),
    ),
    _signature(
        "x86-64 (gcc): push rbp; mov rbp,rsp; mov [rbp-8],rdi",
        "55 48 89 e5 48 89 7d f8",
        64,
        compiler="gcc", pre=_PRE_X86_64GCC_G1, pair=(40, 24),
    ),
    _signature(
        "x86-64 (gcc): push rbx; mov rbx,rdi; call",
        "53 48 89 fb e8 .. .. .. .. .. .. ff ff",
        64,
        compiler="gcc", pre=_PRE_X86_64GCC_G1, pair=(40, 24),
    ),
    _signature(
        "x86-64 (gcc): push r12; push rbp; mov r12..,r..",
        "41 54 55 0100100. 89 11......",
        64,
        compiler="gcc", pre=_PRE_X86_64GCC_G1, pair=(40, 24),
    ),
    _signature(
        "x86-64 (gcc): push r12; push rbp; push rbx; mov r12..,r..",
        "41 54 55 53 0100100. 89 11......",
        64,
        compiler="gcc", pre=_PRE_X86_64GCC_G1, pair=(40, 24),
    ),
    _signature("x86-64 (gcc): push r14; push r13", "41 56 41 55", 64,
        compiler="gcc", pre=_PRE_X86_64GCC_G1, pair=(40, 24),
    ),
    _signature("x86-64 (gcc): push r13; push r12", "41 55 41 54", 64,
        compiler="gcc", pre=_PRE_X86_64GCC_G1, pair=(40, 24),
    ),
    _signature(
        "x86-64 (gcc): push r12..; mov r12..,r..; push rbp",
        "41 010101.. 0100100. 89 11...... 55",
        64,
        compiler="gcc", pre=_PRE_X86_64GCC_G1, pair=(40, 24),
    ),
    _signature("x86-64 (gcc): endbr64 + frame", "f3 0f 1e fa 55 48 89 e5", 64,
        compiler="gcc", pre=_PRE_X86_64GCC_G1, pair=(40, 24),
    ),
    _signature("x86-64 (gcc): endbr64 + push rbx; mov rbx,rdi", "f3 0f 1e fa 53 48 89 fb", 64,
        compiler="gcc", pre=_PRE_X86_64GCC_G1, pair=(40, 24),
    ),
    _signature("x86-64 (gcc): endbr64 + push r15/r14/r13", "f3 0f 1e fa 41 57 41 56 41 55", 64,
        compiler="gcc", pre=_PRE_X86_64GCC_G1, pair=(40, 24),
    ),
    _signature(
        "x86-64 (gcc): endbr64 + frame; sub rsp",
        "f3 0f 1e fa 55 48 89 e5 48 100000.1 ec .....000",
        64,
        compiler="gcc", pre=_PRE_X86_64GCC_G1, pair=(40, 24),
    ),
    _signature("x86-64 (gcc): endbr64 + push rbp; mov rbp,rdi", "f3 0f 1e fa 55 48 89 fd", 64,
        compiler="gcc", pre=_PRE_X86_64GCC_G1, pair=(40, 24),
    ),
    _signature("x86-64 (gcc): endbr64 + push rbx; sub rsp,imm8", "f3 0f 1e fa 53 48 83 ec 0....000", 64,
        compiler="gcc", pre=_PRE_X86_64GCC_G1, pair=(40, 24),
    ),
    _signature(
        "x86-64 (gcc): endbr64 + push rbx; sub rsp,imm32",
        "f3 0f 1e fa 53 48 81 ec .....000 00...... 00",
        64,
        compiler="gcc", pre=_PRE_X86_64GCC_G1, pair=(40, 24),
    ),
    _signature("x86-64 (gcc): endbr64 + frame; push rbx", "f3 0f 1e fa 55 48 89 e5 53", 64,
        compiler="gcc", pre=_PRE_X86_64GCC_G1, pair=(40, 24),
    ),
    _signature("x86-64 (gcc): endbr64 + mov rbp,rdi; push rbx", "f3 0f 1e fa 55 48 89 fd 53", 64,
        compiler="gcc", pre=_PRE_X86_64GCC_G1, pair=(40, 24),
    ),
    _signature(
        "x86-64 (gcc): endbr64 + frame; mov [rbp-8],rdi",
        "f3 0f 1e fa 55 48 89 e5 48 89 7d f8",
        64,
        compiler="gcc", pre=_PRE_X86_64GCC_G1, pair=(40, 24),
    ),
    _signature(
        "x86-64 (gcc): endbr64 + push rbx; mov rbx,rdi; call",
        "f3 0f 1e fa 53 48 89 fb e8 .. .. .. .. .. .. ff ff",
        64,
        compiler="gcc", pre=_PRE_X86_64GCC_G1, pair=(40, 24),
    ),
    _signature(
        "x86-64 (gcc): endbr64 + push r12; push rbp; mov r12..,r..",
        "f3 0f 1e fa 41 54 55 0100100. 89 11......",
        64,
        compiler="gcc", pre=_PRE_X86_64GCC_G1, pair=(40, 24),
    ),
    _signature(
        "x86-64 (gcc): endbr64 + push r12; push rbp; push rbx; mov",
        "f3 0f 1e fa 41 54 55 53 0100100. 89 11......",
        64,
        compiler="gcc", pre=_PRE_X86_64GCC_G1, pair=(40, 24),
    ),
    _signature(
        "x86-64 (gcc): endbr64 + mov [rsp+#],rbx; mov [rsp+#],rbp",
        "f3 0f 1e fa 48 89 5c 24 11...000 48 89 6c 24 11...000",
        64,
        compiler="gcc", pre=_PRE_X86_64GCC_G1, pair=(40, 24),
    ),
    _signature(
        "x86-64 (gcc): endbr64 + mov [rsp+#],rbx; mov [rsp+#],r12",
        "f3 0f 1e fa 48 89 5c 24 11...000 4c 89 64 24 111..000",
        64,
        compiler="gcc", pre=_PRE_X86_64GCC_G1, pair=(40, 24),
    ),
    _signature(
        "x86-64 (gcc): endbr64 + mov [rsp+#],rbp; mov [rsp+#],r12",
        "f3 0f 1e fa 48 89 6c 24 11...000 4c 89 64 24 111..000",
        64,
        compiler="gcc", pre=_PRE_X86_64GCC_G1, pair=(40, 24),
    ),
    _signature("x86-64 (gcc): endbr64 + frame (5589e5)", "f3 0f 1e fa 55 89 e5", 64,
        compiler="gcc", pre=_PRE_X86_64GCC_G1, pair=(40, 24),
    ),
    _signature("x86-64 (gcc): endbr64 + push r14; push r13", "f3 0f 1e fa 41 56 41 55", 64,
        compiler="gcc", pre=_PRE_X86_64GCC_G1, pair=(40, 24),
    ),
    _signature("x86-64 (gcc): endbr64 + push r13; push r12", "f3 0f 1e fa 41 55 41 54", 64,
        compiler="gcc", pre=_PRE_X86_64GCC_G1, pair=(40, 24),
    ),
    _signature(
        "x86-64 (gcc): endbr64 + push r12..; mov; push rbp",
        "f3 0f 1e fa 41 010101.. 0100100. 89 11...... 55",
        64,
        compiler="gcc", pre=_PRE_X86_64GCC_G1, pair=(40, 24),
    ),
    _signature(
        "x86-64 (gcc): endbr64 + push r12..; push r12..; mov",
        "f3 0f 1e fa 41 010101.. 41 010101.. 0100100. 89 11......",
        64,
        compiler="gcc", pre=_PRE_X86_64GCC_G1, pair=(40, 24),
    ),
    # x86-64gcc_patterns.xml standalone group 2 (after="defined"; the
    # push-pair family additionally requires validcode="5").
    _signature(
        "x86-64 (gcc): frame (tras definido)",
        "55 48 89 e5",
        64,
        after="defined",
        compiler="gcc",
    ),
    _signature(
        "x86-64 (gcc): frame; sub rsp (tras definido)",
        "55 48 89 e5 48 100000.1 ec .....000",
        64,
        after="defined",
        compiler="gcc",
    ),
    _signature(
        "x86-64 (gcc): frame; push rbx (tras definido)",
        "55 48 89 e5 53",
        64,
        after="defined",
        compiler="gcc",
    ),
    _signature(
        "x86-64 (gcc): push r15; push r14; push r13 (tras definido)",
        "41 57 41 56 41 55",
        64,
        after="defined",
        validcode=5,
        compiler="gcc",
    ),
    _signature(
        "x86-64 (gcc): push r15; push r14 (tras definido)",
        "41 57 41 56",
        64,
        after="defined",
        validcode=5,
        compiler="gcc",
    ),
    _signature(
        "x86-64 (gcc): push r14; push r13 (tras definido)",
        "41 56 41 55",
        64,
        after="defined",
        validcode=5,
        compiler="gcc",
    ),
    _signature(
        "x86-64 (gcc): push r13; push r12 (tras definido)",
        "41 55 41 54",
        64,
        after="defined",
        validcode=5,
        compiler="gcc",
    ),
    _signature(
        "x86-64 (gcc): push r12..; mov; push rbp (tras definido)",
        "41 010101.. 0100100. 89 11...... 55",
        64,
        after="defined",
        validcode=5,
        compiler="gcc",
    ),
    _signature(
        "x86-64 (gcc): push r12..; push r12..; mov (tras definido)",
        "41 010101.. 41 010101.. 0100100. 89 11......",
        64,
        after="defined",
        validcode=5,
        compiler="gcc",
    ),
    _signature(
        "x86-64 (gcc): sub rsp,imm8 (tras definido)",
        "48 83 ec .....000",
        64,
        after="defined",
        validcode=10,
        compiler="gcc",
    ),
    _signature(
        "x86-64 (gcc): sub rsp,imm32 (tras definido)",
        "48 81 ec .....000 00...... 00",
        64,
        after="defined",
        validcode=10,
        compiler="gcc",
    ),
    # x86gcc_prepatterns.xml: PLT stubs (section=".plt" gate not
    # modelled — they are import thunks wherever they live).
    _signature(
        "x86 (gcc): PLT thunk (jmp [GOT]; push; jmp)",
        "ff 25 .. .. .. .. 68 .. .. .. 00 e9 .. .. .. ff",
        32,
        thunk=True,
        section_pattern=r"(?i)(\.plt)",
        compiler="gcc",
    ),
    _signature(
        "x86-64 (gcc): PLT thunk (endbr64; bnd jmp [rip])",
        "f3 0f 1e fa f2 ff 25",
        64,
        thunk=True,
        section_pattern=r"(?i)(\.plt(\.sec)?)",
        compiler="gcc",
    ),
    # x86win_prepatterns.xml: noreturn attribute not modelled.
    _signature(
        "x86 (win): __CxxThrowException@8",
        "8b ff 55 8b ec 83 ec 20 8b 45 08 56 57 6a 08 59 be .. .. .. .. "
        "8d 7d e0 f3 a5 89 45 f8 8b 45 0c 5f 89 45 fc 5e 85 c0 74 0c "
        "f6 00 08 74 07 c7 45 f4 .. .. .. .. 8d 45 f4 50 ff 75 f0 "
        "ff 75 e4 ff 75 e0 ff 15 .. .. .. .. c9 c2 08 00",
        32,
        label="__CxxThrowException@8",
        noreturn=True,
        compiler="windows",
    ),
    # x86-16_default_patterns.xml: 16-bit prologues after a function
    # ending (the patternpairs' prepatterns are approximated by the
    # after="function" gate, like the 32/64-bit patternpairs).
    _signature(
        "x86-16: push bp; mov bp,sp (8b ec)",
        "55 8b ec",
        16,
        arch="x86",
        pre=_PRE_X86_16, pair=(32, 24),
    ),
    _signature(
        "x86-16: push bp; mov bp,sp (89 e5)",
        "55 89 e5",
        16,
        arch="x86",
        pre=_PRE_X86_16, pair=(32, 24),
    ),
    _signature(
        "x86-16: enter imm,0",
        "c8 000....0 00 00",
        16,
        arch="x86",
        pre=_PRE_X86_16, pair=(32, 24),
    ),
    _signature(
        "x86-16: mov ax,ds; nop; inc bp",
        "8c d8 90 45",
        16,
        arch="x86",
        pre=_PRE_X86_16, pair=(32, 24),
    ),
    _signature(
        "x86-16: mov ax,ss; push bp",
        "8c d0 55",
        16,
        arch="x86",
        pre=_PRE_X86_16, pair=(32, 24),
    ),
)

# ARM/Thumb/A64 standalone patterns ported from Ghidra's
# ARM_LE_patterns.xml / AARCH64_LE_patterns.xml ``<pattern>`` entries with
# ``after="defined"``: the candidate must be preceded by something already
# defined and carry a contiguous run of valid instructions.
_ARM_SIGNATURES = (
    _signature(
        "arm: sub sp; stmdb sp!,{r0+,lr}",
        ".. d. 4d e2 .. 4. 2d e9",
        32,
        arch="arm",
        after="defined",
        validcode=10,
        validcode_max=20,
    ),
    _signature(
        "arm: ldr; stmdb sp!,{r4+,lr}",
        ".. 0....... 1001.... e5 0000.... 0100.... 2d e9",
        32,
        arch="arm",
        after="defined",
        validcode=10,
    ),
    _signature(
        "arm: stmdb sp!,{r0+,lr}",
        ".. 4. 2d e9",
        32,
        arch="arm",
        after="defined",
        validcode=10,
    ),
    # Solid twin (ARM_LE_patterns.xml L120-124: <funcstart> vs the
    # <possiblefuncstart> above with identical bytes).
    _signature(
        "arm: stmdb sp!,{r0+,lr} (solido)",
        ".. 4. 2d e9",
        32,
        arch="arm",
        after="defined",
        validcode=10,
        solid=True,
    ),
    _signature(
        "arm: sub sp; str lr,[sp,#..]",
        ".. d. 4d e2 .. 1110.... 2d e5",
        32,
        arch="arm",
        after="defined",
    ),
    _signature(
        "thumb: push; sub sp",
        ".0 b5 1....... b0",
        32,
        arch="arm",
        after="defined",
        validcode=4,
    ),
    _signature(
        "aarch64: stp x,x,[sp,#-0x.0]!",
        "111..... .1....11 10...... a9",
        64,
        arch="aarch64",
        after="defined",
        validcode=3,
    ),
    _signature(
        "aarch64: str/stp x30,[sp,#-0x.0]!",
        "fe .0001111 1. f8",
        64,
        arch="aarch64",
        after="defined",
        validcode=3,
    ),
    # after="data" prologues (ARM_LE_patterns.xml): the function follows a
    # defined data item (literal pool word), Ghidra's getDefinedDataContaining.
    _signature(
        "arm: str lr,[sp,#..]; sub sp (tras datos)",
        ".. e. 2d e5 .. d. 4d e2",
        32,
        arch="arm",
        after="data",
    ),
    _signature(
        "arm: stmdb {r4+,lr}; <instr>; sub sp (tras datos)",
        "....0000 .1...... 2d e9 ?? ?? ?? ?? .. d. 4d e2",
        32,
        arch="arm",
        after="data",
    ),
    _signature(
        "arm: str lr,[sp,#..]; <instr>; sub sp (tras datos)",
        ".. e. 2d e5 ?? ?? ?? ?? .. d. 4d e2",
        32,
        arch="arm",
        after="data",
        require_boundary=False,
    ),
    # Rare Thumb prologue variants (ARM_LE_patterns.xml standalone
    # ``<pattern>`` entries with after="defined").
    _signature(
        "thumb: push; movs",
        "....0000 b5 00...... 1c",
        32,
        arch="arm",
        after="defined",
        validcode=4,
    ),
    _signature(
        "thumb: push; mov (registro alto)",
        "....0000 b5 .. 46",
        32,
        arch="arm",
        after="defined",
        validcode=4,
    ),
    _signature(
        "thumb: push; ldr (literal)",
        "....0000 b5 .. 01.01...",
        32,
        arch="arm",
        after="defined",
        validcode=4,
    ),
    _signature(
        "thumb: push; ldr [reg]",
        "....0000 b5 .. 68",
        32,
        arch="arm",
        after="defined",
        validcode=4,
    ),
    _signature(
        "thumb: push; ldr; sub sp",
        "....0000 b5 .. 01.01... 10...... b0",
        32,
        arch="arm",
        after="defined",
        validcode=4,
    ),
    _signature(
        "thumb: push r7; add r7,sp,#imm",
        "1...0000 b5 .. af",
        32,
        arch="arm",
        after="defined",
        validcode=4,
    ),
    _signature(
        "thumb: push.w {rlist,lr !pc !sp}",
        "2d e9 .. 010.....",
        32,
        arch="arm",
        after="defined",
        validcode=20,
    ),
    # Solid A64 prologues (AARCH64_LE_patterns.xml: codeboundary only).
    _signature(
        "aarch64: stp x29,x30,[sp,#-0x10]!; mov x29,sp",
        "fd 7b bf a9 fd 03 00 91",
        64,
        arch="aarch64",
    ),
    _signature(
        "aarch64: pacibsp; sub sp,sp,#..",
        "7f 23 03 d5 ff ..000011 00000... d1",
        64,
        arch="aarch64",
    ),
    # Thunk patterns (thunk="true" in the XML).  Ghidra's A64 entry also
    # carries validcode="function" (only re-thunk existing functions); this
    # port fires at new function starts too, where the value lies.
    _signature(
        "arm: thunk adr r12; add r12; ldr pc,[r12,#..]",
        ".. 1100.... 8f e2 .. 1100.... 8c e2 .. f. bc e5",
        32,
        arch="arm",
        after="defined",
        thunk=True,
        solid=True,
    ),
    _signature(
        "thumb: thunk push {r0,r1}; ldr; str; pop {r0,pc}",
        "03 b4 01 48 01 90 01 bd",
        32,
        arch="arm",
        thunk=True,
        solid=True,
    ),
    _signature(
        "thumb: thunk push {r4,lr}; ldr; ldr; str; pop {r4,pc}",
        "10 b5 02 4c 24 68 01 94 10 bd",
        32,
        arch="arm",
        thunk=True,
        solid=True,
    ),
    _signature(
        "aarch64: thunk adrp x16; ldr x17; add x16; br x17",
        "...10000 ........ ........ 1..10000 00010001 ........ 01...... f9 10 ......10 00...... 91 20 02 1f d6",
        64,
        arch="aarch64",
        thunk=True,
        solid=True,
    ),
    _signature(
        "aarch64: thunk bti; adrp x16; ldr x17; add x16; br x17",
        ".1011111 24 03 d5 ...10000 ........ ........ 1..10000 00010001 ........ 01...... f9 10 ......10 00...... 91 20 02 1f d6",
        64,
        arch="aarch64",
        thunk=True,
        solid=True,
    ),
    # funcstart after="ptr" (ARM_LE_patterns.xml): the candidate is pointed
    # at by a pure data pointer (vtable/pointer table) and nothing else.
    _signature(
        "arm: <any>; stmdb {r4+,lr} (tras puntero)",
        ".. .. .. e. 0000.... 0100.... 2d e9",
        32,
        arch="arm",
        after="ptr",
        solid=True,
        validcode=10,
    ),
    _signature(
        "arm: <any 2>; stmdb {r4+,lr} (tras puntero)",
        ".. .. .. e. .. .. .. e. 0000.... 0100.... 2d e9",
        32,
        arch="arm",
        after="ptr",
        solid=True,
        validcode=10,
    ),
    # "Loosened patterns, but MUST come after a function" (patternpairs
    # postpatterns with after="function"): wider Thumb prologues accepted
    # only behind a function-ending form (pop {pc}/bx lr/b).
    _signature(
        "thumb (tras fn): push; sub",
        ".. b5 1....... b0",
        32,
        arch="arm",
        after="function",
        validcode=4,
    ),
    _signature(
        "thumb (tras fn): push; movs",
        ".. b5 00...... 1c",
        32,
        arch="arm",
        after="function",
        validcode=4,
    ),
    _signature(
        "thumb (tras fn): push; mov",
        ".. b5 .. 46",
        32,
        arch="arm",
        after="function",
        validcode=4,
    ),
    _signature(
        "thumb (tras fn): push; ldr literal",
        ".. b5 .. 01.01...",
        32,
        arch="arm",
        after="function",
        validcode=4,
    ),
    _signature(
        "thumb (tras fn): push; ldr [reg]",
        ".. b5 .. 68",
        32,
        arch="arm",
        after="function",
        validcode=4,
    ),
    _signature(
        "thumb (tras fn): push; ldr; sub",
        ".. b5 .. 01.01... 10...... b0",
        32,
        arch="arm",
        after="function",
        validcode=4,
    ),
    _signature(
        "thumb (tras fn): push r7; add r7,sp",
        "1....... b5 .. af",
        32,
        arch="arm",
        after="function",
        validcode=4,
    ),
    _signature(
        "thumb (tras fn): sub; push",
        "100..... b0 ....0000 b5",
        32,
        arch="arm",
        after="function",
        validcode=4,
    ),
    _signature(
        "thumb (tras fn): movs; push",
        "00...... 1c ....0000 b5",
        32,
        arch="arm",
        after="function",
        validcode=4,
    ),
    _signature(
        "thumb (tras fn): ldr literal; push",
        ".. 01.01... ....0000 b5",
        32,
        arch="arm",
        after="function",
        validcode=4,
    ),
    _signature(
        "thumb (tras fn): ldr [reg]; push",
        ".. 68 ....0000 b5",
        32,
        arch="arm",
        after="function",
        validcode=4,
    ),
    _signature(
        "thumb (tras fn): push.w {rlist,lr !sp !pc !r12}",
        "2d e9 .. 0100....",
        32,
        arch="arm",
        after="function",
        validcode=4,
    ),
    _signature(
        "thumb (tras fn): push.w lr",
        "4d f8 04 11101101",
        32,
        arch="arm",
        after="function",
        validcode=4,
    ),
    _signature(
        "thumb (tras fn): push lr,r4",
        "...1.... b5",
        32,
        arch="arm",
        after="function",
        validcode=4,
    ),
    _signature(
        "thumb (tras fn): push sin lr",
        "...1.... b4",
        32,
        arch="arm",
        after="function",
        validcode=4,
    ),
    _signature(
        "thumb (tras fn): push",
        ".......0 b5",
        32,
        arch="arm",
        after="function",
        validcode=4,
    ),
    # G1 LE (32/16, ``<funcstart/>`` plano): los 13 posts reales del primer
    # patternpairs de ARM_LE_patterns.xml.  El gate es el pre de G1 con el
    # filtro totalbits=32 — sin validcode y sin after="function".
    *(
        _signature(
            f"thumb (par): {suffix}",
            spec,
            32,
            arch="arm",
            after="function",
        )
        for suffix, spec in (
            ("push; sub", ".. b5 1....... b0"),
            ("push; movs", ".. b5 00...... 1c"),
            ("push; mov", ".. b5 .. 46"),
            ("push; ldr literal", ".. b5 .. 01.01..."),
            ("push; ldr [reg]", ".. b5 .. 68"),
            ("push; ldr; sub", ".. b5 .. 01.01... 10...... b0"),
            ("pop pushr7 addr7sp", "1....... b5 .. af"),
            ("sub; push", "100..... b0 ....0000 b5"),
            ("movs; push", "00...... 1c ....0000 b5"),
            ("ldr literal; push", ".. 01.01... ....0000 b5"),
            ("ldr [reg]; push", ".. 68 ....0000 b5"),
            ("push.w {rlist,lr !sp !pc !r12}", "2d e9 .. 0100...."),
            ("push.w lr", "4d f8 04 11101101"),
        )
    ),
    # A64 pattern-pair postpatterns (after ret/retab/b/brk).
    _signature(
        "aarch64 (tras fn): stp x29,x30,[sp,#-0x10]!",
        "fd 7b bf a9",
        64,
        arch="aarch64",
        after="function",
    ),
    _signature(
        "aarch64 (tras fn): stp x30,[sp,#-0x.0]!",
        "fe .0001111 1. f8",
        64,
        arch="aarch64",
        after="function",
    ),
    _signature(
        "aarch64 (tras fn): stp x,x,[sp,#-0x.0]!",
        "111..... .1....11 10...... a9",
        64,
        arch="aarch64",
        after="function",
    ),
    _signature(
        "aarch64 (tras fn): stp d,d,[sp,#-0x.0]!",
        "11101..1 001..011 1011.... 6d",
        64,
        arch="aarch64",
        after="function",
    ),
    _signature(
        "aarch64 (tras fn): sub sp,sp,#..",
        "ff ..000011 000..... d1",
        64,
        arch="aarch64",
        after="function",
    ),
    _signature(
        "aarch64 (tras fn): pacibsp",
        "7f 23 03 d5",
        64,
        arch="aarch64",
        after="function",
    ),
    _signature(
        "aarch64 (tras fn): bti c|jc",
        ".1011111 24 03 d5",
        64,
        arch="aarch64",
        after="function",
    ),
    # Windows security-cookie helpers (AARCH64_win_patterns.xml, referenced
    # by prepatternconstraints for the "windows" compiler).  Fixed labels;
    # no after/validcode gates in the XML.
    _signature(
        "aarch64: __security_push_cookie",
        "ff 43 00 d1 ...10001 ........ ........ 1..10000 "
        "00110001 ......10 01...... 11111001 f1 63 31 cb f1 07 00 f9 c0 03 5f d6",
        64,
        arch="aarch64",
        label="__security_push_cookie",
    ),
    _signature(
        "aarch64: __security_pop_cookie",
        "...10001 ........ ........ 1..10000 f0 07 40 f9 "
        "00110001 ......10 01...... 11111001 f0 63 30 cb 1f 02 11 eb "
        "...00001 ........ ........ 01010100 ff 43 00 91 c0 03 5f d6 1f 20 03 d5",
        64,
        arch="aarch64",
        label="__security_pop_cookie",
    ),
    # ARM32 pattern-pair postpatterns (LE patternpairs L60-75): the pair's
    # prepatterns (bx lr / ldmia sp!,{pc} / b / mov pc,lr) are approximated
    # by the after="function" gate.  ``<possiblefuncstart/>`` without
    # validcode; the bare-stmdb entry appears twice in the XML.
    _signature(
        "arm (tras fn): sub sp; stmdb sp!,{r0+,lr}",
        ".. d. 4d e2 .. .10..... 2d e9",
        32,
        arch="arm",
        after="function",
    ),
    _signature(
        "arm (tras fn): stmdb sp!,{r0+,lr}; sub sp",
        ".. 0100.... 2d e9 .. d. 4d e2",
        32,
        arch="arm",
        after="function",
    ),
    _signature(
        "arm (tras fn): stmdb sp!,{r0+,lr}; <instr>; sub sp",
        ".. 0100.... 2d e9 .. .. .. .. .. d. 4d e2",
        32,
        arch="arm",
        after="function",
    ),
    _signature(
        "arm (tras fn): stmdb sp!,{r0+,lr}; mov r4,r0",
        ".. 0100.... 2d e9 0000000. 010.0000 a0 e1",
        32,
        arch="arm",
        after="function",
    ),
    _signature(
        "arm (tras fn): stmdb sp!,{r0+,lr}",
        ".. 0100.... 2d e9",
        32,
        arch="arm",
        after="function",
    ),
    _signature(
        "arm (tras fn): sub sp; str lr,[sp,#..]",
        ".. d. 4d e2 .. 1110.... 2d e5",
        32,
        arch="arm",
        after="function",
    ),
    _signature(
        "arm (tras fn): stmdb sp!,{r0+,!lr}; str lr,[sp,#..]",
        ".. 0000.... 2d e9 ......00 e0 2d e5",
        32,
        arch="arm",
        after="function",
    ),
    _signature(
        "arm (tras fn): str lr,[sp,#..]; sub sp",
        ".. 1110.... 2d e5 .. d. 4d e2",
        32,
        arch="arm",
        after="function",
    ),
    _signature(
        "arm (tras fn): str lr,[sp,#..]; <instr>; sub sp",
        ".. 1110.... 2d e5 .. .. .. .. .. d. 4d e2",
        32,
        arch="arm",
        after="function",
    ),
    _signature(
        "arm (tras fn): str lr,[sp,#-0x8]",
        "08 e0 2d e5",
        32,
        arch="arm",
        after="function",
    ),
    _signature(
        "arm (tras fn): mov ip,sp; stmdb sp!,{}",
        "0d c0 a0 e1 .0 11...... 2. e9",
        32,
        arch="arm",
        after="function",
    ),
)

# Big-endian patterns ported verbatim from Ghidra's ARM_BE_patterns.xml
# (ARM:BE:32 — see patternconstraints.xml).  The file mirrors the LE one
# with each token byte-order swapped per instruction unit (halfword for
# 16-bit Thumb, whole word for ARM32/Thumb-2); where the BE file itself
# deviates from that transform the file's bytes win, as with the LE ports.
# The two Thumb-veneer entries also carry Ghidra's ``validcode="function"``
# constraint (re-thunk existing functions only), handled as in the LE port.
_ARM_BE_SIGNATURES = (
    # ARM32 standalone ``<pattern>`` entries.
    _signature(
        "arm (BE): sub sp; stmdb sp!,{r0+,lr}",
        "e2 4d d. .. e9 2d 4. ..",
        32,
        arch="arm",
        after="defined",
        validcode=10,
        endian="be",
    ),
    _signature(
        "arm (BE): ldr; stmdb sp!,{r4+,lr}",
        "e5 1001.... 0....... .. e9 2d 4. .0",
        32,
        arch="arm",
        after="defined",
        validcode=10,
        endian="be",
    ),
    _signature(
        "arm (BE): stmdb sp!,{r0+,lr}",
        "e9 2d 4. ..",
        32,
        arch="arm",
        after="defined",
        validcode=10,
        solid=True,
        endian="be",
    ),
    _signature(
        "arm (BE): sub sp; str lr,[sp,#..]",
        "e2 4d d. .. e5 2d e. ..",
        32,
        arch="arm",
        after="defined",
        endian="be",
    ),
    _signature(
        "arm (BE): str lr,[sp,#..]; sub sp (tras datos)",
        "e5 2d e. .. e2 4d d. ..",
        32,
        arch="arm",
        after="data",
        endian="be",
    ),
    _signature(
        "arm (BE): stmdb {r4+,lr}; <instr>; sub sp (tras datos)",
        "e9 2d .1...... .0 .. .. .. .. e2 4d d. ..",
        32,
        arch="arm",
        after="data",
        endian="be",
    ),
    _signature(
        "arm (BE): str lr,[sp,#..]; <instr>; sub sp (tras datos)",
        "e5 2d e. .. .. .. .. .. e2 4d d. ..",
        32,
        arch="arm",
        after="data",
        endian="be",
    ),
    _signature(
        "arm (BE): <any>; stmdb {r4+,lr} (tras puntero)",
        "e. .. .. .. e9 2d 4. .0",
        32,
        arch="arm",
        after="ptr",
        validcode=10,
        solid=True,
        endian="be",
    ),
    _signature(
        "arm (BE): <any 2>; stmdb {r4+,lr} (tras puntero)",
        "e. .. .. .. e. .. .. .. e9 2d 4. .0",
        32,
        arch="arm",
        after="ptr",
        validcode=10,
        solid=True,
        endian="be",
    ),
    # Thumb standalone ``<pattern>`` entries (after="defined").
    _signature(
        "thumb (BE): push; sub sp",
        "b5 .0 b0 8.",
        32,
        arch="arm",
        after="defined",
        validcode=4,
        endian="be",
    ),
    _signature(
        "thumb (BE): push.w {rlist,lr !sp !pc !r12}",
        "e9 2d 4. ..",
        32,
        arch="arm",
        after="defined",
        validcode=20,
        endian="be",
    ),
    _signature(
        "thumb (BE): push; movs",
        "b5 .0 1c 00......",
        32,
        arch="arm",
        after="defined",
        validcode=4,
        endian="be",
    ),
    _signature(
        "thumb (BE): push; mov (registro alto)",
        "b5 .0 46 ..",
        32,
        arch="arm",
        after="defined",
        endian="be",
    ),
    _signature(
        "thumb (BE): push; ldr (literal)",
        "b5 .0 01.01... ..",
        32,
        arch="arm",
        after="defined",
        validcode=4,
        endian="be",
    ),
    _signature(
        "thumb (BE): push; ldr [reg]",
        "b5 .0 68 ..",
        32,
        arch="arm",
        after="defined",
        validcode=4,
        endian="be",
    ),
    _signature(
        "thumb (BE): push; ldr; sub sp",
        "b5 .0 01.01... .. b0 10......",
        32,
        arch="arm",
        after="defined",
        validcode=4,
        endian="be",
    ),
    _signature(
        "thumb (BE): push r7; add r7,sp,#imm",
        "b5 1...0000 af ..",
        32,
        arch="arm",
        after="defined",
        validcode=4,
        endian="be",
    ),
    # Thunks (thunk="true").
    _signature(
        "arm (BE): thunk adr r12; add r12; ldr pc,[r12,#..]",
        "e2 8f c. .. e2 8c c. .. e5 bc f. ..",
        32,
        arch="arm",
        after="defined",
        thunk=True,
        solid=True,
        endian="be",
    ),
    _signature(
        "thumb (BE): thunk push {r0,r1}; ldr; str; pop {r0,pc}",
        "b4 03 48 01 90 01 bd 01",
        32,
        arch="arm",
        thunk=True,
        solid=True,
        endian="be",
    ),
    # ARM32 pattern-pair postpatterns (BE, funcstart validcode="3").
    _signature(
        "arm (BE, tras fn): sub sp; stmdb sp!,{r0+,lr}",
        "e2 4d d. .. e9 2d 4. ..",
        32,
        arch="arm",
        after="function",
        validcode=3,
        solid=True,
        endian="be",
    ),
    _signature(
        "arm (BE, tras fn): stmdb sp!,{r0+,lr}; sub sp",
        "e9 2d 4. .. e2 4d d. ..",
        32,
        arch="arm",
        after="function",
        validcode=3,
        solid=True,
        endian="be",
    ),
    _signature(
        "arm (BE, tras fn): stmdb sp!,{r0+,lr}; <instr>; sub sp",
        "e9 2d 4. .. .. .. .. .. e2 4d d. ..",
        32,
        arch="arm",
        after="function",
        validcode=3,
        solid=True,
        endian="be",
    ),
    _signature(
        "arm (BE, tras fn): stmdb sp!,{r0+,lr}; mov r4,r0",
        "e9 2d 4. .. e1 a0 010.0000 0000000.",
        32,
        arch="arm",
        after="function",
        validcode=3,
        solid=True,
        endian="be",
    ),
    _signature(
        "arm (BE, tras fn): stmdb sp!,{r0+,lr}",
        "e9 2d 4. ..",
        32,
        arch="arm",
        after="function",
        validcode=3,
        solid=True,
        endian="be",
    ),
    _signature(
        "arm (BE, tras fn): sub sp; str lr,[sp,#..]",
        "e2 4d d. .. e5 2d e. ..",
        32,
        arch="arm",
        after="function",
        validcode=3,
        solid=True,
        endian="be",
    ),
    _signature(
        "arm (BE, tras fn): stmdb sp!,{r0+,!lr}; str lr,[sp,#..]",
        "e9 2d 0000.... .. e5 2d e0 ......00",
        32,
        arch="arm",
        after="function",
        validcode=3,
        solid=True,
        endian="be",
    ),
    _signature(
        "arm (BE, tras fn): str lr,[sp,#..]; sub sp",
        "e5 2d e. .. e2 4d d. ..",
        32,
        arch="arm",
        after="function",
        validcode=3,
        solid=True,
        endian="be",
    ),
    _signature(
        "arm (BE, tras fn): str lr,[sp,#..]; <instr>; sub sp",
        "e5 2d e. .. .. .. .. .. e2 4d d. ..",
        32,
        arch="arm",
        after="function",
        validcode=3,
        solid=True,
        endian="be",
    ),
    _signature(
        "arm (BE, tras fn): str lr,[sp,#-0x8]",
        "e5 2d e0 08",
        32,
        arch="arm",
        after="function",
        validcode=3,
        solid=True,
        endian="be",
    ),
    _signature(
        "arm (BE, tras fn): mov ip,sp; stmdb sp!,{}",
        "e1 a0 c0 0d e9 2. 11...... .0",
        32,
        arch="arm",
        after="function",
        validcode=3,
        solid=True,
        endian="be",
    ),
    # Thumb pattern-pair postpatterns (BE strong set: bare <funcstart
    # validcode="3"> in ARM_BE_patterns.xml).
    _signature(
        "thumb (BE, tras fn): push; sub",
        "b5 .. b0 8.",
        32,
        arch="arm",
        after="function",
        validcode=3,
        solid=True,
        endian="be",
    ),
    _signature(
        "thumb (BE, tras fn): push; movs",
        "b5 .. 1c 00......",
        32,
        arch="arm",
        after="function",
        validcode=3,
        solid=True,
        endian="be",
    ),
    _signature(
        "thumb (BE, tras fn): push; mov",
        "b5 .. 46 ..",
        32,
        arch="arm",
        after="function",
        validcode=3,
        solid=True,
        endian="be",
    ),
    _signature(
        "thumb (BE, tras fn): push; ldr literal",
        "b5 .. 01.01... ..",
        32,
        arch="arm",
        after="function",
        validcode=3,
        solid=True,
        endian="be",
    ),
    _signature(
        "thumb (BE, tras fn): push; ldr [reg]",
        "b5 .. 68 ..",
        32,
        arch="arm",
        after="function",
        validcode=3,
        solid=True,
        endian="be",
    ),
    _signature(
        "thumb (BE, tras fn): push; ldr; sub",
        "b5 .. 01.01... .. b0 10......",
        32,
        arch="arm",
        after="function",
        validcode=3,
        solid=True,
        endian="be",
    ),
    _signature(
        "thumb (BE, tras fn): pop pushr7 addr7sp",
        "b5 1....... af ..",
        32,
        arch="arm",
        after="function",
        validcode=3,
        solid=True,
        endian="be",
    ),
    _signature(
        "thumb (BE, tras fn): sub; push",
        "b0 8. b5 .0",
        32,
        arch="arm",
        after="function",
        validcode=3,
        solid=True,
        endian="be",
    ),
    _signature(
        "thumb (BE, tras fn): movs; push",
        "1c 00...... b5 .0",
        32,
        arch="arm",
        after="function",
        validcode=3,
        solid=True,
        endian="be",
    ),
    _signature(
        "thumb (BE, tras fn): mov; push",
        "46 .. b5 .0",
        32,
        arch="arm",
        after="function",
        validcode=3,
        solid=True,
        endian="be",
    ),
    _signature(
        "thumb (BE, tras fn): ldr literal; push",
        "01.01... .. b5 .0",
        32,
        arch="arm",
        after="function",
        validcode=3,
        solid=True,
        endian="be",
    ),
    _signature(
        "thumb (BE, tras fn): ldr [reg]; push",
        "68 .. b5 .0",
        32,
        arch="arm",
        after="function",
        validcode=3,
        solid=True,
        endian="be",
    ),
    _signature(
        "thumb (BE, tras fn): push.w {rlist,lr !sp !pc !r12}",
        "e9 2d 4. ..",
        32,
        arch="arm",
        after="function",
        validcode=3,
        solid=True,
        endian="be",
    ),
    # Verbatim from the BE file: the second halfword is byte-swapped
    # within itself (f8 4d ed 04), unlike the whole-word reversals seen
    # in the nop.w prepattern; the file's bytes win.
    _signature(
        "thumb (BE, tras fn): push.w lr",
        "f8 4d ed 04",
        32,
        arch="arm",
        after="function",
        validcode=3,
        solid=True,
        endian="be",
    ),
    _signature(
        "thumb (BE, tras fn flojo): push lr,r4",
        "b5 ...1....",
        32,
        arch="arm",
        after="function",
        validcode=4,
        solid=True,
        endian="be",
    ),
    _signature(
        "thumb (BE, tras fn flojo): push sin lr",
        "b4 ...1....",
        32,
        arch="arm",
        after="function",
        validcode=4,
        solid=True,
        endian="be",
    ),
    _signature(
        "thumb (BE, tras fn flojo): push",
        "b5 .......0",
        32,
        arch="arm",
        after="function",
        validcode=4,
        solid=True,
        endian="be",
    ),
    # G3' BE ("Loosened", 16/8): los 14 posts del grupo G1' repiten aquí con
    # el gate after="function" (possiblefuncstart after="function" validcode=4).
    *(
        _signature(
            f"thumb (BE, tras fn flojo): {suffix}",
            spec,
            32,
            arch="arm",
            after="function",
            validcode=4,
            solid=True,
            endian="be",
        )
        for suffix, spec in (
            ("push; sub", "b5 .. b0 8."),
            ("push; movs", "b5 .. 1c 00......"),
            ("push; mov", "b5 .. 46 .."),
            ("push; ldr literal", "b5 .. 01.01... .."),
            ("push; ldr [reg]", "b5 .. 68 .."),
            ("push; ldr; sub", "b5 .. 01.01... .. b0 10......"),
            ("pop pushr7 addr7sp", "b5 1....... af .."),
            ("sub; push", "b0 8. b5 .0"),
            ("movs; push", "1c 00...... b5 .0"),
            ("mov; push", "46 .. b5 .0"),
            ("ldr literal; push", "01.01... .. b5 .0"),
            ("ldr [reg]; push", "68 .. b5 .0"),
            ("push.w {rlist,lr !sp !pc !r12}", "e9 2d 4. .."),
            ("push.w lr", "f8 4d ed 04"),
        )
    ),
)


class _DataIndex:
    """Merged defined-data intervals, Ghidra's ``getDefinedDataContaining``.

    Ranges describe created data items (literal-pool words, caller-supplied
    items).  ``contains(addr)`` mirrors the Listing query used by the
    ``after="data"``/``after="defined"`` gates in ``FunctionStartAnalyzer``.
    """

    __slots__ = ("_starts", "_ends")

    def __init__(self, ranges: Iterable[tuple[int, int]]) -> None:
        merged: list[list[int]] = []
        for start, end in sorted(ranges):
            if end <= start:
                continue
            if merged and start <= merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], end)
            else:
                merged.append([start, end])
        self._starts = [item[0] for item in merged]
        self._ends = [item[1] for item in merged]

    def contains(self, address: int) -> bool:
        if address < 0 or not self._starts:
            return False
        index = bisect_right(self._starts, address) - 1
        return index >= 0 and address < self._ends[index]


def _literal_item_width(instruction, bits: int) -> int:
    """Byte width of the data item a literal load references."""
    mnemonic = (instruction.mnemonic or "").lower()
    if mnemonic.startswith("adr"):
        # adrp/adr materialize addresses; they do not read literal data.
        return 0
    operand = (instruction.op_str or "").split(",")[0].strip().lower()
    if bits == 64:
        width = {"q": 16, "d": 8, "x": 8, "w": 4, "s": 4}.get(operand[:1], 4)
    else:
        width = {"d": 8, "s": 4}.get(operand[:1], 4)
    if mnemonic.startswith("ldp"):
        width *= 2
    return width


def _literal_data_ranges(image, instructions: dict[int, object]) -> list[tuple[int, int]]:
    """Derive defined-data items from literal-pool references.

    Disassembly of ``ldr ..., [pc, #N]`` (and A64 literal forms) creates data
    references to pool words.  Ghidra's data analysis later defines those words
    as Data items, which is exactly what the ``after="data"`` prologue patterns
    require.  References that land on decoded instructions are code, not data.
    """
    ranges: list[tuple[int, int]] = []
    for instruction in instructions.values():
        mnemonic = (instruction.mnemonic or "").lower()
        if not mnemonic.startswith(("ldr", "vldr", "fld", "ldp")):
            continue
        width = _literal_item_width(instruction, getattr(image, "bits", 32))
        if not width:
            continue
        for reference in getattr(instruction, "memory_references", ()) or ():
            if not isinstance(reference, int) or reference in instructions:
                continue
            ranges.append((reference, reference + width))
    return ranges


def find_function_start_candidates(
    image,
    instructions: dict[int, object],
    *,
    known_starts: Iterable[int] = (),
    known_data: Iterable[tuple[int, int]] = (),
    pointer_targets: Iterable[int] = (),
    compiler_hint: Optional[str] = None,
    function_bodies: Iterable[tuple[int, int]] = (),
) -> list[FunctionStartCandidate]:
    """Find likely, as-yet-unknown x86 function starts in executable sections.

    Ghidra's ``FunctionStartAnalyzer`` first filters by executable memory and
    code boundaries, then validates pattern-specific preconditions. Here the
    already-decoded instruction map provides the code-boundary check, and the
    small signature table replaces Ghidra's XML decision tree.

    ``known_data`` supplies defined-data ranges (``(start, end)`` items) for
    the ``after="data"``/``after="defined"`` gates; literal-pool words derived
    from decoded loads are merged in automatically.  ``pointer_targets`` lists
    addresses referenced by pure data pointers (pointer tables); they enable
    the ``after="ptr"`` gate, Ghidra's ``pureDataReferencesOnly``.
    """
    known = set(known_starts)
    body_ranges = tuple(function_bodies)
    # En una imagen RAW el patrón se busca sobre un listing VACÍO (verificado
    # en el diferencial: el patrón crea la función y el flujo de la entrada se
    # corta después), así que las gates que miran el listing (after="function",
    # defined/data/ptr) no encuentran nada que mirar.
    raw_image = str(getattr(image, "format", "") or "").upper() == "RAW"
    data_index = _DataIndex(
        (*_literal_data_ranges(image, instructions), *known_data)
    )
    pointer_targets = set(pointer_targets)
    # Flow references (calls/jumps) and read references (literal loads)
    # disqualify a "pure data reference" in Ghidra's ReferenceManager sense.
    flow_targets: set[int] = set()
    read_targets: set[int] = set()
    for instruction in instructions.values():
        if instruction.branch_target is not None:
            flow_targets.add(instruction.branch_target)
        for target in getattr(instruction, "computed_targets", ()) or ():
            flow_targets.add(target)
        if not instruction.is_jump and not instruction.is_call:
            for reference in getattr(instruction, "memory_references", ()) or ():
                if isinstance(reference, int):
                    read_targets.add(reference)
    family = _arch_family(getattr(image, "architecture", ""))
    image_endian = (
        "be" if str(getattr(image, "architecture", "")).endswith("_be") else "le"
    )
    signatures = [
        signature
        for signature in (*_SIGNATURES, *_ARM_SIGNATURES, *_ARM_BE_SIGNATURES)
        if signature.bits == image.bits
        and signature.arch == family
        and signature.endian == image_endian
        and (
            signature.compiler is None
            or compiler_hint is None
            or signature.compiler == compiler_hint
        )
        # PatternPairSet.createFinalPatterns: un post con menos bits fijos
        # que el ``postbits`` del grupo no genera patrón final.
        and not (
            signature.pair_post_bits
            and signature.post_fixed_bits < signature.pair_post_bits
        )
    ]
    by_first_byte = defaultdict(list)
    wildcard_first = []
    for signature in signatures:
        if signature.mask and signature.mask[0] == 0xFF:
            by_first_byte[signature.pattern[0]].append(signature)
        else:
            wildcard_first.append(signature)

    found: dict[int, FunctionStartCandidate] = {}
    instruction_addresses = sorted(instructions)
    previous_by_end = {instruction.next_address: instruction for instruction in instructions.values()}
    for section in image.executable_sections:
        first_index = bisect_left(instruction_addresses, section.start)
        last_index = bisect_left(instruction_addresses, section.data_end)
        for address in instruction_addresses[first_index:last_index]:
            offset = address - section.start
            first = section.data[offset]
            for signature in (*by_first_byte.get(first, ()), *wildcard_first):
                # ``*`` in Ghidra's data strings marks the match address
                # (the prefix bytes are required context only).
                start = address + signature.mark_offset
                # validcode="function": only at already-known function
                # starts (label application), never seeding new ones.
                if signature.function_only:
                    if start not in known:
                        continue
                elif start in known:
                    continue
                if not signature.matches(section.data, offset):
                    continue
                if signature.section_pattern and not re.match(
                    signature.section_pattern, section.name or ""
                ):
                    continue
                if not _signature_is_instruction_aligned(address, signature, instructions):
                    continue
                if signature.pair_total_bits:
                    # Pareja transcrita (PatternPairSet): el pre DEBE coincidir
                    # byte a byte justo antes del post (la lista pre_patterns ya
                    # viene filtrada por el totalbits del grupo).  Sin bypass de
                    # comienzo de sección: el patrón concatena pre+post y sin
                    # pre no hay match.  Sabor "function" (possiblefuncstart
                    # after="function" del grupo "Loosened"): además una función
                    # debe terminar justo encima (getFunctionAbove =
                    # getFunctionContaining(addr-1)) sin que el candidato
                    # pertenezca a esa función; en RAW el listing está vacío en
                    # el momento del patrón (verificado en el diferencial), así
                    # que esa gate nunca pasa.
                    if not signature.pre_matches(section.data, offset):
                        continue
                    if signature.pair_flavor == "function":
                        if raw_image:
                            continue
                        above = next(
                            (
                                (body_start, body_end)
                                for body_start, body_end in body_ranges
                                if body_start <= start - 1 <= body_end
                            ),
                            None,
                        )
                        if above is None or above[0] <= start <= above[1]:
                            continue
                    if signature.after in {"defined", "data", "ptr"}:
                        # after del ACTION del post (x86win G4:
                        # possiblefuncstart after="defined"): checkAfterName
                        # sobre el listing, con el bypass de comienzo de bloque.
                        if start != section.start:
                            if signature.after == "data":
                                if raw_image:
                                    continue
                                if not data_index.contains(start - 1):
                                    continue
                            elif signature.after == "ptr":
                                if raw_image:
                                    continue
                                if start not in pointer_targets:
                                    continue
                                if start in flow_targets or start in read_targets:
                                    continue
                            else:  # "defined"
                                if raw_image:
                                    continue
                                if (
                                    previous_by_end.get(start) is None
                                    and not data_index.contains(start - 1)
                                ):
                                    continue
                elif signature.after in {"defined", "data", "ptr", "function"}:
                    # Ghidra FunctionStartAnalyzer.checkAfterName: el
                    # candidato debe seguir a algo definido.  "defined" es una
                    # instrucción o dato definido; "data" solo dato definido;
                    # "ptr" es pureDataReferencesOnly (puntero de datos sin
                    # refs de flujo/lectura).
                    if start != section.start:
                        if signature.after == "data":
                            if raw_image:
                                continue
                            if not data_index.contains(start - 1):
                                continue
                        elif signature.after == "ptr":
                            if raw_image:
                                continue
                            if start not in pointer_targets:
                                continue
                            if start in flow_targets or start in read_targets:
                                continue
                        elif signature.after == "function":
                            # Aproximación legacy (pares x86 sin transcribir):
                            # forma de fin de función + hasta dos rellenos entre
                            # el fin y el candidato ("bxlr, nop", ...).  Es una
                            # aproximación por BYTES de los prepatterns, así
                            # que también vale en raw (el contexto está en los
                            # bytes, no en el listing).
                            previous = previous_by_end.get(start)
                            hops = 0
                            while (
                                previous is not None
                                and hops < 2
                                and _is_nop_or_filler(previous)
                            ):
                                previous = previous_by_end.get(previous.address)
                                hops += 1
                            if previous is None or not (
                                previous.is_return
                                or previous.is_trap
                                or (
                                    previous.is_jump
                                    and not previous.is_conditional_jump
                                )
                            ):
                                continue
                        else:  # "defined"
                            if raw_image:
                                # checkAfterName sobre un listing VACÍO (raw):
                                # ni instrucción previa ni dato definido →
                                # solo el bypass de comienzo de bloque pasa.
                                # Verificado en el diferencial (fixture
                                # "thumb push;sub tras b corto").
                                continue
                            if (
                                previous_by_end.get(start) is None
                                and not data_index.contains(start - 1)
                            ):
                                continue
                elif signature.require_boundary and not _has_code_boundary(section, start, previous_by_end):
                    continue
                if signature.validcode:
                    # Ghidra validcode/contiguous: at least N contiguous
                    # decoded instructions, scanning at most validcodemax.
                    limit = signature.validcode_max or 2 * signature.validcode
                    if _contiguous_instruction_run(start, instructions, limit) < signature.validcode:
                        continue
                if signature.min_valid_instructions and _reachable_instruction_count(
                    start,
                    instructions,
                    known,
                    minimum=signature.min_valid_instructions,
                ) < signature.min_valid_instructions:
                    continue

                confidence = (
                    "alta"
                    if signature.solid
                    or (
                        signature.min_valid_instructions == 0
                        and not signature.validcode
                    )
                    else "media"
                )
                candidate = FunctionStartCandidate(
                    address=start,
                    pattern=signature.name,
                    bits=image.bits,
                    confidence=confidence,
                    label=signature.label,
                    thunk=signature.thunk,
                    noreturn=signature.noreturn,
                )
                current = found.get(start)
                if (
                    current is None
                    or (candidate.label and not current.label)
                    or (
                        candidate.confidence == "alta"
                        and current.confidence != "alta"
                        and not (current.label and not candidate.label)
                    )
                ):
                    found[start] = candidate
    return [found[key] for key in sorted(found)]


def _arch_family(architecture: str) -> str:
    name = (architecture or "").lower()
    if name.startswith("aarch64") or name.startswith("arm64"):
        return "aarch64"
    if name.startswith("arm"):
        return "arm"
    return "x86"


def _contiguous_instruction_run(start: int, instructions: dict[int, object], limit: int) -> int:
    """Count contiguous decoded instructions from ``start``, bounded by limit."""
    count = 0
    address = start
    while count < limit:
        instruction = instructions.get(address)
        if instruction is None:
            break
        count += 1
        address = instruction.next_address
    return count


def _signature_is_instruction_aligned(address: int, signature: X86StartSignature, instructions) -> bool:
    """Require the byte signature to cover complete decoded instructions.

    The walk starts at the mark offset (Ghidra's ``*`` in the data string)
    so filler prefixes need not be decoded.  ARM/A64 patterns tile exactly;
    Ghidra's x86 files carry no ``<align>`` and their bytes routinely end
    mid-instruction, so for x86 the last instruction may overrun the match.
    """
    cursor = address + signature.mark_offset
    target = len(signature.pattern) - signature.mark_offset
    consumed = 0
    while consumed < target:
        instruction = instructions.get(cursor)
        if instruction is None:
            return False
        if (
            signature.arch != "x86"
            and consumed + instruction.size > target
        ):
            return False
        consumed += instruction.size
        cursor = instruction.next_address
    return consumed == target or signature.arch == "x86"


def _is_nop_or_filler(instruction) -> bool:
    """Ghidra's pattern-pair prepattern fillers: nop/nop.w and identity moves."""
    mnemonic = (instruction.mnemonic or "").lower()
    if mnemonic.startswith("nop"):
        return True
    if mnemonic in {"mov", "movs"}:
        operands = [part.strip().lower() for part in (instruction.op_str or "").split(",")]
        return len(operands) == 2 and operands[0] == operands[1]
    return False


def _has_code_boundary(section, address: int, previous_by_end: dict[int, object]) -> bool:
    if address == section.start:
        return True
    previous = previous_by_end.get(address)
    if previous is not None:
        mnemonic = previous.mnemonic.lower()
        if previous.is_return or (previous.is_jump and not previous.is_conditional_jump):
            return True
        if mnemonic in {"nop", "int3", "ud2", "hlt"}:
            return True
        return False

    offset = address - section.start
    # Ghidra's x86 prepatterns recognize code padding and trap-fill bytes.
    return offset > 0 and section.data[offset - 1] in {0x90, 0xCC, 0xC3}


def _reachable_instruction_count(
    start: int,
    instructions: dict[int, object],
    known_starts: set[int],
    *,
    minimum: int,
) -> int:
    """Count valid reachable instructions, following branches but not calls.

    This approximates the valid-code prerequisite used by Ghidra's pseudo
    disassembler. It is bounded so malformed control flow cannot cause an
    unbounded scan.
    """
    pending = deque([start])
    visited = set()
    limit = max(minimum * 4, 64)
    while pending and len(visited) < limit:
        address = pending.popleft()
        while address not in visited and len(visited) < limit:
            if address != start and address in known_starts:
                break
            instruction = instructions.get(address)
            if instruction is None:
                break
            visited.add(address)
            if len(visited) >= minimum:
                return len(visited)
            following = instruction.next_address
            if instruction.is_return:
                break
            if instruction.is_jump:
                target = instruction.branch_target
                if target is not None and target in instructions:
                    pending.append(target)
            if instruction.is_conditional_jump:
                address = following
                continue
                break
            address = following
    return len(visited)


def pattern_pair_context_allows(image, address: int) -> bool:
    """¿Algún patternpair del motor de patrones marcaría ``address``?

    Réplica del requisito de Ghidra: el analizador de patrones solo crea
    inicios de función donde un patternpair casca con su PRE de bytes y
    supera el filtro de bits del grupo (o donde un patrón con contexto
    ``defined``/``data``/``ptr`` aplica).  Se usa para acotar las heurísticas
    de prólogo del backend ARM, cuya aproximación legacy por instrucción
    ("fin de función + hasta dos rellenos") sobre-disparaba frente al
    diferencial (tras ``pop{pc}``/``b`` sin pre válido).  Los pares con
    flavor ``function`` (after="function") se omiten aquí: exigen una función
    terminando justo arriba y los aplica el motor de patrones por su cuenta.
    """
    section = None
    for candidate in image.executable_sections:
        if candidate.start <= address < candidate.start + len(candidate.data):
            section = candidate
            break
    if section is None:
        return False
    offset = address - section.start
    data = section.data
    for signature in (*_SIGNATURES, *_ARM_SIGNATURES, *_ARM_BE_SIGNATURES):
        if not signature.pair_total_bits:
            continue
        if signature.pair_flavor == "function":
            continue
        if not signature.matches(data, offset):
            continue
        if not signature.pre_matches(data, offset):
            continue
        return True
    return False
