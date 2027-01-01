"""Experimental semantic pseudocode recovery for x86 and x86-64.

This module follows the broad stages visible in Ghidra's decompiler source:
instruction semantics are lifted into symbolic values, values are propagated
through the recovered control-flow graph, merge points receive phi values, and
the result is printed as C-like pseudocode. Dedicated lifters handle common
cases; a conservative interpreter also consumes supported per-instruction
SLEIGH p-code for instructions without a dedicated lift. This remains a
partial implementation, not the complete Ghidra decompiler.
"""

from __future__ import annotations

import itertools
import json
import math
import re
import struct
from collections import defaultdict, deque
from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from typing import Any, ClassVar

try:
    from capstone import CS_ARCH_X86, CS_MODE_16, CS_MODE_32, CS_MODE_64, Cs, CsError
    from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG
except ImportError as exc:  # pragma: no cover - declared package dependency
    raise RuntimeError(
        "Falta Capstone. Instálalo con: python -m pip install capstone"
    ) from exc

from .c_ast import (
    CBinary,
    CBlock,
    CCall,
    CCast,
    CCompoundLiteral,
    CConditional,
    CDesignatedInitializer,
    CEmitter,
    CExpression,
    CFloat,
    CFunction,
    CGoto,
    CIdentifier,
    CInitializerList,
    CInteger,
    CMember,
    CParenthesized,
    CRawExpression,
    CString,
    CTranslationUnit,
    CUnary,
    parse_c_declaration,
    parse_c_parameter,
    parse_c_statements,
)
from .abi import (
    CallingConvention,
    abi_argument_registers,
    uses_process_entry_model,
    calling_convention_for,
    callsite_register_writes,
    callsite_stack_writes,
    default_calling_convention,
)
from .model import (
    BasicBlock,
    Function,
    FunctionParameter,
    FunctionSignature,
    Instruction,
)
from .paramid import ParamActive, ParamIDAnalysis, ParamRank, PcodeLikeGraph
from .printlanguage_rpn import PcodeSymbolResolver
from .prototype import PrototypeResolver
from .sleigh import SleighInstruction, SleighTranslator, SleighVarnode
from .ssa import SSAFunction, SSAHeritage, SSAOperand, SSAOperation, SSALocation
from .typesys import StorageLocation, TypeDatabase, TypeKind, type_size_bits

# Patrones de phi precompilados: `_prune_dead_phis` los aplica a cada línea del
# cuerpo y construirlos a mano por cada nombre de phi hacía que el decompilador
# no terminara en funciones grandes (GXSCC FUN_4139E0, 1.592 instrucciones).
_PHI_DEFINITION = re.compile(r"^\s*(phi_[A-Za-z0-9_]+)\s*=\s*phi\(")
_PHI_REFERENCE = re.compile(r"\bphi_[A-Za-z0-9_]+\b")


@dataclass(frozen=True, slots=True)
class _Expr:
    """Small immutable symbolic expression used as the decompiler's IR."""

    kind: str
    value: object = None
    args: tuple[_Expr, ...] = ()
    bits: int = 0


@dataclass(frozen=True, slots=True)
class _Flags:
    kind: str
    left: _Expr | None = None
    right: _Expr | None = None
    result: _Expr | None = None
    bits: int = 0
    carry: _Expr | None = None
    overflow: _Expr | None = None
    parity: _Expr | None = None
    zero: _Expr | None = None
    sign: _Expr | None = None


@dataclass
class _State:
    registers: dict[str, _Expr] = field(default_factory=dict)
    pcode_registers: dict[str, _Expr] = field(default_factory=dict)
    mmx_registers: dict[str, _Expr] = field(default_factory=dict)
    xmm_registers: dict[str, _Expr] = field(default_factory=dict)
    xmm_widths: dict[str, int] = field(default_factory=dict)
    stack: dict[tuple[int, int], _Expr] = field(default_factory=dict)
    memory: dict[tuple[int, int], _Expr] = field(default_factory=dict)
    x87_stack: list[_Expr] = field(default_factory=list)
    x87_flags: _Flags | None = None
    x87_status_flags: _Flags | None = None
    direction_flag: int | None = 0
    stack_delta: int | None = 0
    frame_delta: int | None = None
    flags: _Flags | None = None
    dirty_arguments: set[str] = field(default_factory=set)
    pending_pushes: list[tuple[int | None, _Expr]] = field(default_factory=list)

    def copy(self) -> _State:
        return _State(
            registers=dict(self.registers),
            pcode_registers=dict(self.pcode_registers),
            mmx_registers=dict(self.mmx_registers),
            xmm_registers=dict(self.xmm_registers),
            xmm_widths=dict(self.xmm_widths),
            stack=dict(self.stack),
            memory=dict(self.memory),
            x87_stack=list(self.x87_stack),
            x87_flags=self.x87_flags,
            x87_status_flags=self.x87_status_flags,
            direction_flag=self.direction_flag,
            stack_delta=self.stack_delta,
            frame_delta=self.frame_delta,
            flags=self.flags,
            dirty_arguments=set(self.dirty_arguments),
            pending_pushes=list(self.pending_pushes),
        )


@dataclass
class _SleighExecutionPath:
    pc: int
    state: _State
    scratch: dict[tuple[str, int, int], _Expr]
    flag_updates: dict[str, _Expr]
    condition: _Expr
    steps: int = 0
    nonzero_sources: set[_Expr] = field(default_factory=set)
    zero_sources: set[_Expr] = field(default_factory=set)
    bit_facts: dict[tuple[_Expr, int], bool] = field(default_factory=dict)
    zero_high_from: dict[_Expr, int] = field(default_factory=dict)
    nonzero_high_from: dict[_Expr, int] = field(default_factory=dict)
    inconsistent: bool = False
    memory_stores: list[tuple[_Expr, _Expr, _Expr, int, str]] = field(
        default_factory=list
    )
    memory_epoch: int = 0


@dataclass(frozen=True, slots=True)
class _Operand:
    kind: str
    size: int
    reg: str = ""
    imm: int = 0
    base: str = ""
    index: str = ""
    scale: int = 1
    displacement: int = 0
    segment: str = ""


@dataclass(frozen=True, slots=True)
class _Decoded:
    mnemonic: str
    operands: tuple[_Operand, ...]
    repeat: str = ""


@dataclass(frozen=True, slots=True)
class StatementRecord:
    """One pseudocode statement recovered for a basic block.

    ``address`` is the instruction the statement was lifted from (the backend
    prefixes collected statements with an address comment), which gives the
    printer the same per-statement address association Ghidra gets from the
    ``PcodeOp`` sequence number.
    """

    text: str
    address: int | None = None


@dataclass(frozen=True, slots=True)
class CallRecord:
    """Structural description of a recovered call statement."""

    address: int
    target_text: str
    target_address: int | None
    arguments: tuple[_Expr, ...]
    result: _Expr | None
    no_return: bool
    indirect: bool = False
    target_expr: _Expr | None = None


@dataclass(frozen=True, slots=True)
class TerminatorRecord:
    """Structural description of how a basic block transfers control.

    This is the AST-backend counterpart of the branch ``PcodeOp`` that Ghidra
    keeps as the ``lastOp()`` of a ``BlockBasic``: it carries the condition
    expression, the branch targets and any switch/tail-call information, so the
    printer does not have to re-parse rendered text.
    """

    kind: str
    block: int
    condition: _Expr | None = None
    true_target: int | None = None
    fallthrough: int | None = None
    targets: tuple[int, ...] = ()
    switch_value: _Expr | None = None
    switch_cases: tuple[tuple[int, int], ...] = ()
    indirect: _Expr | None = None
    tail_call: str | None = None
    tail_call_address: int | None = None
    tail_call_no_return: bool = False
    tail_call_statement: bool = False
    text: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class DecompileArtifacts:
    """Everything the Ghidra-style printer needs besides the expression AST.

    ``decompile`` keeps rendering text through the backend's own ``_render``;
    these artifacts expose the same information structurally so
    :mod:`minighidra.printc` can emit a whole function through Ghidra's
    ``Emit``/``PrintLanguage`` machinery.
    """

    function: Function
    analyzer: object
    text: str
    bits: int
    calling_convention: CallingConvention
    signature: FunctionSignature | None
    return_type: str
    parameters: tuple[FunctionParameter, ...]
    parameter_declarations: tuple[str, ...]
    local_declarations: tuple[tuple[str, str], ...]
    blocks: tuple[BasicBlock, ...]
    statements_by_block: dict[int, tuple[StatementRecord, ...]]
    terminators: dict[int, TerminatorRecord]
    calls: dict[int, tuple[CallRecord, ...]]
    render_catalog: dict[str, _Expr]
    structure: object | None
    structured_body: tuple[str, ...]
    is_thunk: bool = False
    # ARM: tabla (offset, ancho_bytes) -> texto ``in_stack_*`` de los slots
    # de stack de entrada (None en x86). Ver arm_print._collect_stack_slots.
    stack_slots: Any = None


# Ops del arbol _Expr con booloutput (comparaciones): su resultado es bool en
# Ghidra (DataTypeAnalysis; la misma lista que boolean_return() en arm_infer).
_BOOL_OUTPUT_OPS = {"eq", "ne", "slt", "sle", "sgt", "sge", "ult", "ule", "ugt", "uge"}


# Aliases de registros enteros x86-64: nombre -> (registro, ancho, offset).
# Se rellena desde SemanticDecompiler._ALIASES_64 mas los alias de escritura
# habituales (eax/ax/al...).
_RETURN_REGISTER_WRITE_BITS = {
    "rax": 64, "eax": 32, "ax": 16, "al": 8,
    "rbx": 64, "ebx": 32, "bx": 16, "bl": 8,
    "rcx": 64, "ecx": 32, "cx": 16, "cl": 8,
    "rdx": 64, "edx": 32, "dx": 16, "dl": 8,
    "rsi": 64, "esi": 32, "si": 16, "sil": 8,
    "rdi": 64, "edi": 32, "di": 16, "dil": 8,
    "r8": 64, "r8d": 32, "r8w": 16, "r8b": 8,
    "r9": 64, "r9d": 32, "r9w": 16, "r9b": 8,
}


def _return_register_write_bits(instructions, return_register: str) -> int:
    """Ancho del registro escrito por la ultima escritura al registro de
    retorno antes del ret.

    Ghidra's DataTypeAnalysis: un resultado escrito en la mitad de 32 bits de
    rax tipa el retorno como `int`, no como `long` (verdad Ghidra 12.2 x86-64:
    `int fsub16(int param_1) { return param_1 + -0x10; }` sobre
    `lea eax, [rdi - 0x10]; ret`).  Se recorre el bloque del ret hacia atras
    buscando la primera instruccion cuyo operando destino es un alias del
    registro de retorno; se devuelve su ancho (eax -> 32, rax -> 64) o 0 si
    no se encuentra.
    """
    import re as _re
    register = (return_register or "").lower()
    if not register:
        return 0
    aliases = {
        register,
        register.replace("r", "e", 1) if register.startswith("r") else register,
    }
    for instruction in reversed(list(instructions or ())):
        op_str = (getattr(instruction, "op_str", "") or "").strip()
        if not op_str:
            continue
        destination = op_str.split(",")[0].strip().lower()
        destination = destination.split()[0] if destination else ""
        destination = destination.lstrip("%")
        if destination in aliases or destination in _RETURN_REGISTER_WRITE_BITS:
            # Solo cuenta si el destino es un alias del registro de retorno.
            if destination in _RETURN_REGISTER_WRITE_BITS:
                family = destination
                # eax/rax comparten familia; comparar por familia del registro
                # de retorno pedido.
                requested = register
                if requested.startswith("r") and len(requested) == 3:
                    requested32 = "e" + requested[1:]
                else:
                    requested32 = requested
                if destination in (requested, requested32):
                    return _RETURN_REGISTER_WRITE_BITS[destination]
                if requested.startswith("r") and destination.startswith("e") and destination[1:] == requested[1:]:
                    return _RETURN_REGISTER_WRITE_BITS[destination]
                if requested.startswith("r") and destination == requested:
                    return _RETURN_REGISTER_WRITE_BITS[destination]
    return 0


def _contains_unsigned_bitop(expression: _Expr) -> bool:
    """True si el arbol contiene and/or/xor/lshr (operacion de tipo unsigned)."""
    stack = [expression]
    while stack:
        node = stack.pop()
        if node.kind == "op" and node.value in {"and", "or", "xor", "lshr"}:
            return True
        stack.extend(arg for arg in node.args if isinstance(arg, _Expr))
    return False


def _mentions_initial_rax(expression: _Expr) -> bool:
    """True si el arbol lee la entrada `in_RAX`/`in_EAX` del registro de retorno."""
    stack = [expression]
    while stack:
        node = stack.pop()
        if node.kind == "var" and str(node.value).lower() in {"in_rax", "in_eax"}:
            return True
        stack.extend(arg for arg in node.args if isinstance(arg, _Expr))
    return False


def _function_uses_x87(instructions) -> bool:
    """True si alguna instruccion es x87 (mnemonico `f...`)."""
    for instruction in instructions or ():
        mnemonic = str(getattr(instruction, "mnemonic", "") or "").lower()
        if mnemonic.startswith("f") and mnemonic not in {"fxch"}:
            return True
    return False


_IMPLICIT_RAX_WRITERS = {
    "call", "mul", "imul", "div", "idiv", "cqo", "cdq", "cwd", "cdqe", "cbw",
    "cwde", "cmpxchg", "cmpxchg8b", "cmpxchg16b", "xadd", "xchg", "syscall",
    "lods", "lodsb", "lodsw", "lodsd", "lodsq", "in", "rdtsc", "cpuid",
    "lahf", "pop",
}
_NO_DEST_MNEMONICS = {"cmp", "test", "push", "ret", "nop", "jmp", "ucomiss", "ucomisd",
    "comiss", "comisd", "bt", "fld", "fst", "fstp", "fucomi", "fucomip", "fcomi", "fcomip",
    "fnstsw", "fistp", "fist", "fnstcw", "fldcw", "fnclex", "fwait", "endbr64"}
_RAX_FAMILY = {"rax", "eax", "ax", "al", "ah"}


def _function_rdx_pair_liveout(instructions) -> bool:
    """Senal de par rdx:rax de 128 bits (vivo, s34): rdx queda escrito y
    vivo a la salida.

    Ultimo write explicito a la familia `rdx` (o `mul/imul` de un
    operando, que escribe el par rdx:rax) sin lectura de la familia como
    fuente despues ni `call` intermedio.

    Verdad Ghidra 12.2 (vivo): `mov rax,rdi; movabs rdx,imm; ret` ->
    `[16]`; `mov rax,rdi; mov edx,5; ret` -> `[16]`; `mov rax,rdi;
    mul rsi; ret` -> `[16]` incluso con una copia posterior sobre rax
    (`mul; mov rax,rcx; ret` tambien `[16]`); `mov rdx,rsi; add rax,rdx;
    ret` -> `long` (rdx se lee: no es mitad alta); `div rcx; ret` ->
    `ulong` (el cociente: `div` no cuenta como write del par y lo mata).
    La forma estrecha anterior (ultimo write = `mov rdx,<reg>`) era el
    caso frecuente en s33 (19/28 `[16]`); los 9 restantes de s33_v81/
    v82/v84/v85 tenian `or/adc/btr/lea/movabs/load` como ultimo write.
    """
    items = list(instructions or ())
    rdx_family = {"rdx", "edx", "dx", "dl", "dh"}
    last_write = None
    for index, instruction in enumerate(items):
        mnemonic = str(
            getattr(instruction, "_mnemonic", None)
            or getattr(instruction, "mnemonic", "")
            or ""
        ).lower()
        token = mnemonic.split()[-1] if mnemonic.split() else ""
        op_str = str(getattr(instruction, "op_str", "") or "").lower()
        ops = [part.strip() for part in op_str.split(",") if part.strip()]
        if token in ("div", "idiv"):
            # `xor edx,edx; div rcx; ret` -> `ulong` (el cociente): el
            # par muere en el div aunque rdx se escribiera antes.
            return False
        if token in ("mul", "imul") and len(ops) == 1:
            last_write = index
            continue
        if (
            ops
            and ops[0] in rdx_family
            and not token.startswith("j")
            and token not in {"push", "cmp", "test", "call"}
        ):
            last_write = index
    if last_write is None:
        return False
    for instruction in items[last_write + 1 :]:
        mnemonic = str(
            getattr(instruction, "_mnemonic", None)
            or getattr(instruction, "mnemonic", "")
            or ""
        ).lower()
        token = mnemonic.split()[-1] if mnemonic.split() else ""
        if token == "call" or token.startswith("call"):
            return False
        op_str = str(getattr(instruction, "op_str", "") or "").lower()
        if op_str and re.search(r"\b(rdx|edx|dx|dl|dh)\b", op_str):
            return False
    return True


def _function_writes_register_family(instructions, family: str) -> bool:
    """True si alguna instruccion escribe la familia `family` de forma explicita
    o implicita. Sin instrucciones: conservador (True)."""
    names = _RAX_FAMILY if family in _RAX_FAMILY else {family}
    items = list(instructions or ())
    if not items:
        return True
    for instruction in items:
        mnemonic = str(getattr(instruction, "mnemonic", "") or "").lower()
        if mnemonic in _IMPLICIT_RAX_WRITERS:
            return True
        if mnemonic.startswith("j") or mnemonic in _NO_DEST_MNEMONICS:
            continue
        op_str = str(getattr(instruction, "op_str", "") or "").strip().lower()
        if not op_str:
            continue
        first = op_str.split(",")[0].strip()
        if "[" in first or not first:
            continue
        if first in names:
            return True
    return False



def _strip_casts(expression: _Expr) -> _Expr:
    """Quita zext/sext/cast exteriores sin tocar la operacion interna."""
    node = expression
    while node.kind in ("zext", "sext", "cast", "trunc") and node.args:
        node = node.args[0]
    return node


def _strip_return_widening(expression: _Expr) -> _Expr:
    """Elide el ensanchado del registro de retorno en el arbol de retorno.

    El IR modela una operacion de N bits (N in {8,16,32}) en un registro de
    retorno mas ancho como zext(sext)(trunc(N, X)) hacia rax/eax: es modelado
    del registro, no semantica, y Ghidra nunca lo imprime (cast.cc: el valor
    de retorno se imprime con su tipo; verdad Ghidra 12.2 x86-64: `int
    fsub16(int param_1) { return param_1 + -0x10; }`).  Solo se elide cuando
    el trunc intermedio es al ancho de un registro de retorno parcial (8, 16
    o 32 bits) -- un truncacion a un ancho mayor sigue siendo semantica."""
    node = expression
    # Quitar zext/sext exteriores (ensanchado al registro de retorno).
    while node.kind in ("zext", "sext") and node.args:
        node = node.args[0]
    # Quitar el trunc al ancho de un registro de retorno parcial: el
    # modelado eax/ax/al -> rax del IR.
    if node.kind == "trunc" and node.bits in (8, 16, 32) and node.args:
        return node.args[0]
    # Quitar tambien los nodos cast de ensanchado puros (zext/sext ya
    # quitados arriba; un cast al propio ancho es identidad).
    if node.kind == "cast" and node.args:
        inner = node.args[0]
        target_bits = 0
        for prefix, bits in (("int8_t", 8), ("uint8_t", 8), ("int16_t", 16),
                             ("uint16_t", 16), ("int32_t", 32), ("uint32_t", 32),
                             ("int64_t", 64), ("uint64_t", 64)):
            if str(node.value) == prefix:
                target_bits = bits
                break
        if target_bits and inner.bits and target_bits >= inner.bits:
            return inner
    return node


class SemanticDecompiler:
    """Translate a recovered function into conservative C-like pseudocode.

    The first implementation handles common integer, data movement, stack,
    call, comparison, and control-flow instructions.  Register and stack values
    are propagated between basic blocks; values that disagree at a CFG join are
    represented with a ``phi(...)`` expression, following Ghidra's heritage /
    SSA merge model.  Simple forward if branches, diamonds, and single-block
    do/while loops are structured; other CFG transfers retain explicit gotos
    rather than claiming complete structuring.
    """

    _ALIASES_64: ClassVar[dict[str, tuple[str, int, int]]] = {
        "rax": ("rax", 64, 0),
        "eax": ("rax", 32, 0),
        "ax": ("rax", 16, 0),
        "al": ("rax", 8, 0),
        "ah": ("rax", 8, 8),
        "rbx": ("rbx", 64, 0),
        "ebx": ("rbx", 32, 0),
        "bx": ("rbx", 16, 0),
        "bl": ("rbx", 8, 0),
        "bh": ("rbx", 8, 8),
        "rcx": ("rcx", 64, 0),
        "ecx": ("rcx", 32, 0),
        "cx": ("rcx", 16, 0),
        "cl": ("rcx", 8, 0),
        "ch": ("rcx", 8, 8),
        "rdx": ("rdx", 64, 0),
        "edx": ("rdx", 32, 0),
        "dx": ("rdx", 16, 0),
        "dl": ("rdx", 8, 0),
        "dh": ("rdx", 8, 8),
        "rsi": ("rsi", 64, 0),
        "esi": ("rsi", 32, 0),
        "si": ("rsi", 16, 0),
        "sil": ("rsi", 8, 0),
        "rdi": ("rdi", 64, 0),
        "edi": ("rdi", 32, 0),
        "di": ("rdi", 16, 0),
        "dil": ("rdi", 8, 0),
        "rbp": ("rbp", 64, 0),
        "ebp": ("rbp", 32, 0),
        "bp": ("rbp", 16, 0),
        "bpl": ("rbp", 8, 0),
        "rsp": ("rsp", 64, 0),
        "esp": ("rsp", 32, 0),
        "sp": ("rsp", 16, 0),
        "spl": ("rsp", 8, 0),
        "rip": ("rip", 64, 0),
        "eip": ("rip", 32, 0),
        "ip": ("rip", 16, 0),
    }
    _ALIASES_32: ClassVar[dict[str, tuple[str, int, int]]] = {
        "eax": ("eax", 32, 0),
        "ax": ("eax", 16, 0),
        "al": ("eax", 8, 0),
        "ah": ("eax", 8, 8),
        "ebx": ("ebx", 32, 0),
        "bx": ("ebx", 16, 0),
        "bl": ("ebx", 8, 0),
        "bh": ("ebx", 8, 8),
        "ecx": ("ecx", 32, 0),
        "cx": ("ecx", 16, 0),
        "cl": ("ecx", 8, 0),
        "ch": ("ecx", 8, 8),
        "edx": ("edx", 32, 0),
        "dx": ("edx", 16, 0),
        "dl": ("edx", 8, 0),
        "dh": ("edx", 8, 8),
        "esi": ("esi", 32, 0),
        "si": ("esi", 16, 0),
        "edi": ("edi", 32, 0),
        "di": ("edi", 16, 0),
        "ebp": ("ebp", 32, 0),
        "bp": ("ebp", 16, 0),
        "esp": ("esp", 32, 0),
        "sp": ("esp", 16, 0),
        "eip": ("eip", 32, 0),
        "ip": ("eip", 16, 0),
    }

    _CONDITION_ALIASES: ClassVar[dict[str, str]] = {
        "je": "eq",
        "jz": "eq",
        "jne": "ne",
        "jnz": "ne",
        "jb": "ult",
        "jnae": "ult",
        "jc": "ult",
        "jbe": "ule",
        "jna": "ule",
        "ja": "ugt",
        "jnbe": "ugt",
        "jae": "uge",
        "jnb": "uge",
        "jnc": "uge",
        "jl": "slt",
        "jnge": "slt",
        "jle": "sle",
        "jng": "sle",
        "jg": "sgt",
        "jnle": "sgt",
        "jge": "sge",
        "jnl": "sge",
        "jo": "of",
        "jno": "nof",
        "jp": "parity",
        "jpe": "parity",
        "jnp": "nparity",
        "jpo": "nparity",
    }

    _BINARY_OPERATORS: ClassVar[dict[str, str]] = {
        "add": "+",
        "sub": "-",
        "mul": "*",
        "imul": "*",
        "udiv": "/",
        "sdiv": "/",
        "fdiv": "/",
        "urem": "%",
        "srem": "%",
        "and": "&",
        "or": "|",
        "xor": "^",
        "shl": "<<",
        "lshr": ">>",
        "ashr": ">>",
        "eq": "==",
        "ne": "!=",
        "ult": "<",
        "ule": "<=",
        "ugt": ">",
        "uge": ">=",
        "slt": "<",
        "sle": "<=",
        "sgt": ">",
        "sge": ">=",
        "land": "&&",
        "lor": "||",
    }
    _SLEIGH_OPCODES: ClassVar[frozenset[str]] = frozenset(
        {
            "IMARK",
            "BRANCH",
            "CBRANCH",
            "CALLOTHER",
            "COPY",
            "INT_ADD",
            "INT_SUB",
            "INT_MULT",
            "INT_DIV",
            "INT_SDIV",
            "INT_REM",
            "INT_SREM",
            "INT_AND",
            "INT_OR",
            "INT_XOR",
            "INT_LEFT",
            "INT_RIGHT",
            "INT_SRIGHT",
            "INT_EQUAL",
            "INT_NOTEQUAL",
            "INT_LESS",
            "INT_LESSEQUAL",
            "INT_SLESS",
            "INT_SLESSEQUAL",
            "INT_2COMP",
            "INT_NEGATE",
            "INT_ZEXT",
            "INT_SEXT",
            "INT_CARRY",
            "INT_SCARRY",
            "INT_SBORROW",
            "PIECE",
            "SUBPIECE",
            "BOOL_NEGATE",
            "BOOL_AND",
            "BOOL_OR",
            "BOOL_XOR",
            "POPCOUNT",
            "LZCOUNT",
            "FLOAT_EQUAL",
            "FLOAT_NOTEQUAL",
            "FLOAT_LESS",
            "FLOAT_LESSEQUAL",
            "FLOAT_NAN",
            "FLOAT_ADD",
            "FLOAT_DIV",
            "FLOAT_MULT",
            "FLOAT_SUB",
            "FLOAT_NEG",
            "FLOAT_ABS",
            "FLOAT_SQRT",
            "FLOAT_INT2FLOAT",
            "FLOAT_FLOAT2FLOAT",
            "FLOAT_TRUNC",
            "FLOAT_CEIL",
            "FLOAT_FLOOR",
            "FLOAT_ROUND",
            "LOAD",
            "STORE",
        }
    )
    _SLEIGH_ARITIES: ClassVar[dict[str, int]] = {
        "BRANCH": 1,
        "CBRANCH": 2,
        "COPY": 1,
        "INT_ADD": 2,
        "INT_SUB": 2,
        "INT_MULT": 2,
        "INT_DIV": 2,
        "INT_SDIV": 2,
        "INT_REM": 2,
        "INT_SREM": 2,
        "INT_AND": 2,
        "INT_OR": 2,
        "INT_XOR": 2,
        "INT_LEFT": 2,
        "INT_RIGHT": 2,
        "INT_SRIGHT": 2,
        "INT_EQUAL": 2,
        "INT_NOTEQUAL": 2,
        "INT_LESS": 2,
        "INT_LESSEQUAL": 2,
        "INT_SLESS": 2,
        "INT_SLESSEQUAL": 2,
        "INT_2COMP": 1,
        "INT_NEGATE": 1,
        "INT_ZEXT": 1,
        "INT_SEXT": 1,
        "INT_CARRY": 2,
        "INT_SCARRY": 2,
        "INT_SBORROW": 2,
        "PIECE": 2,
        "SUBPIECE": 2,
        "BOOL_NEGATE": 1,
        "BOOL_AND": 2,
        "BOOL_OR": 2,
        "BOOL_XOR": 2,
        "POPCOUNT": 1,
        "LZCOUNT": 1,
        "FLOAT_EQUAL": 2,
        "FLOAT_NOTEQUAL": 2,
        "FLOAT_LESS": 2,
        "FLOAT_LESSEQUAL": 2,
        "FLOAT_ADD": 2,
        "FLOAT_DIV": 2,
        "FLOAT_MULT": 2,
        "FLOAT_SUB": 2,
        "FLOAT_NAN": 1,
        "FLOAT_NEG": 1,
        "FLOAT_ABS": 1,
        "FLOAT_SQRT": 1,
        "FLOAT_INT2FLOAT": 1,
        "FLOAT_FLOAT2FLOAT": 1,
        "FLOAT_TRUNC": 1,
        "FLOAT_CEIL": 1,
        "FLOAT_FLOOR": 1,
        "FLOAT_ROUND": 1,
    }
    _PCODE_FLAG_NAMES: ClassVar[frozenset[str]] = frozenset(
        {"cf", "zf", "sf", "of", "pf"}
    )
    _SLEIGH_PRESERVED_FLAG_MNEMONICS: ClassVar[frozenset[str]] = frozenset(
        {"rol", "ror", "rcl", "rcr"}
    )

    def __init__(self, analyzer) -> None:
        self.analyzer = analyzer
        self._c_emitter = CEmitter(expression_mode="rpn")
        self.bits = getattr(getattr(analyzer, "image", None), "bits", None) or getattr(
            analyzer, "bits", 64
        )
        self.pointer_size = self.bits // 8
        self._sleigh_translator = SleighTranslator(self.bits)
        self._sleigh_instructions: tuple[SleighInstruction, ...] = ()
        self._sleigh_instruction_by_address: dict[int, SleighInstruction] = {}
        self._ssa_function: SSAFunction | None = None
        mode = (
            CS_MODE_16
            if self.bits == 16
            else CS_MODE_32
            if self.bits == 32
            else CS_MODE_64
        )
        self._md = Cs(CS_ARCH_X86, mode)
        self._md.detail = True
        self._decoded_cache: dict[int, _Decoded] = {}
        self._function: Function | None = None
        self._return_value_used_by_callers: bool | None = None
        self._saved_register_push_addresses: set[int] = set()
        self._blocks: list[BasicBlock] = []
        self._block_by_start: dict[int, BasicBlock] = {}
        self._predecessors: dict[int, list[int]] = defaultdict(list)
        self._out_states: dict[int, _State] = {}
        self._phi_inputs: dict[tuple[int, str], tuple[_Expr, ...]] = {}
        self._call_results: set[str] = set()
        self._saw_value_return = False
        self._return_type: str | None = None
        self._parameter_types: dict[str, str] = {}
        self._used_parameter_names: set[str] = set()
        self._parameter_evidence: dict[str, set[str]] = defaultdict(set)
        self._parameter_read_widths: dict[str, set[int]] = defaultdict(set)
        self._paramid_graph = PcodeLikeGraph()
        self._paramid_analysis: ParamIDAnalysis | None = None
        self._paramid_active = ParamActive()
        self._paramid_recording_enabled = False
        self._current_instruction: Instruction | None = None
        self._current_pcode_register_versions: dict[str, int] = {}
        self._current_pcode_read_nodes: list[int] = []
        self._declared_signature: FunctionSignature | None = None
        self._pending_declared_signature: FunctionSignature | None = None
        self._variable_type_names: dict[str, str] = {}
        # Ghidra ``processEntry`` prototype state (ElfProgramBuilder
        # processEntryPoints): the entry function of an ELF has a locked
        # prototype whose inputs are one register plus two stack slots.
        self._x86_process_entry = False
        self._entry_return_address_register: str | None = None
        self._return_types: list[str] = []
        self._input_register_names: dict[tuple[str, int], str] = {}
        self._input_register_widths: dict[str, int] = {}
        self._variable_uses: dict[str, set[str]] = defaultdict(set)
        self._pointer_widths: dict[str, int] = {}
        self._declared_return_dropped = False
        self._input_parameter_names_by_register: dict[str, str] = {}
        self._input_parameter_names_by_stack: dict[int, str] = {}
        # Structural capture consumed by the Ghidra-style printer
        # (minighidra.printc); None keeps rendering-only behaviour.
        self._render_catalog: dict[str, _Expr] | None = None
        self._terminators: dict[int, TerminatorRecord] = {}
        self._calls: dict[int, list[CallRecord]] = defaultdict(list)
        self._block_lines: dict[int, tuple[StatementRecord, ...]] = {}
        self._structured_graph: object | None = None
        self._structured_body: tuple[str, ...] = ()
        self._artifact_return_type = "void"
        self._artifact_parameters: tuple[FunctionParameter, ...] = ()
        self._artifact_parameter_declarations: tuple[str, ...] = ()
        self._artifact_local_declarations: tuple[tuple[str, str], ...] = ()
        self._artifact_is_thunk = False
        self._type_database = getattr(analyzer, "type_database", None) or TypeDatabase(
            self.bits, getattr(analyzer.image, "format", "")
        )
        self._prototype_resolver = PrototypeResolver(self._type_database, self.bits)
        self._calling_convention = default_calling_convention(analyzer)
        self._configure_calling_convention(self._calling_convention)
        self._string_by_address = {
            item.address: item.text for item in getattr(analyzer, "strings", ())
        }

    @property
    def paramid_graph(self) -> PcodeLikeGraph:
        """Expose the reduced graph from the most recent decompilation."""
        return self._paramid_graph

    @property
    def paramid_ssa_graph(self) -> PcodeLikeGraph | None:
        """SSA p-code graph consumed by ParamID, if the last run built one."""
        if self._paramid_analysis is None or not self._paramid_analysis.uses_ssa_pcode:
            return None
        return self._paramid_analysis.graph

    @property
    def paramid_trials(self) -> ParamActive:
        """Expose active/selected/final-use trial state for inspection."""
        return self._paramid_active

    @property
    def sleigh_instructions(self) -> tuple[SleighInstruction, ...]:
        """Exact upstream SLEIGH translations from the latest decompilation."""
        return self._sleigh_instructions

    @property
    def ssa_function(self) -> SSAFunction | None:
        """The validated p-code SSA/heritage graph from the latest decompilation."""
        return self._ssa_function

    def emit_pcode_value(self, function: Function, value_id: int) -> str:
        """Render an SSA value by recursively dispatching its original p-code ops."""
        self._ensure_pcode_function(function)
        assert self._ssa_function is not None
        return self._c_emitter.emit_pcode_value(
            self._ssa_function,
            value_id,
            symbols=self._pcode_symbol_resolver(),
        )

    def emit_pcode_operation(self, function: Function, operation_index: int) -> str:
        """Render one original SLEIGH operation through the direct p-code path."""
        self._ensure_pcode_function(function)
        assert self._ssa_function is not None
        return self._c_emitter.emit_pcode_operation(
            self._ssa_function,
            operation_index,
            symbols=self._pcode_symbol_resolver(),
        )

    def emit_pcode_listing(self, function: Function) -> str:
        """Emit every translated SLEIGH operation, including unreachable p-code."""
        self._ensure_pcode_function(function)
        assert self._ssa_function is not None
        symbols = PcodeSymbolResolver(
            address_names=dict(getattr(self.analyzer, "_name_by_address", {})),
            function_addresses=getattr(self.analyzer, "functions", {}).keys(),
            raw_register_names=True,
        )
        ssa_operations = {
            (operation.instruction_address, operation.sequence): operation
            for operation in self._ssa_function.operations
        }
        lines: list[str] = []
        for instruction in self._sleigh_instructions:
            for pcode in instruction.ops:
                operation = ssa_operations.get((pcode.address, pcode.sequence))
                if operation is None:
                    inputs = tuple(
                        SSAOperand(
                            "constant",
                            varnode.size_bits,
                            constant=varnode.offset
                            & ((1 << max(varnode.size_bits, 1)) - 1),
                        )
                        if varnode.space == "const"
                        else SSAOperand(
                            "address"
                            if varnode.space == "ram"
                            and pcode.opcode in {"BRANCH", "CBRANCH", "CALL"}
                            and input_index == 0
                            else "memory"
                            if varnode.space == "ram"
                            else "value",
                            varnode.size_bits,
                            address=varnode.offset if varnode.space == "ram" else None,
                        )
                        for input_index, varnode in enumerate(pcode.inputs)
                    )
                    operation = SSAOperation(
                        index=-1,
                        block_id=-1,
                        instruction_address=pcode.address,
                        instruction_mnemonic=instruction.mnemonic,
                        sequence=pcode.sequence,
                        opcode=pcode.opcode,
                        inputs=inputs,
                        pcode=pcode,
                    )
                expression = self._c_emitter.emit_pcode_operation(
                    self._ssa_function,
                    operation,
                    symbols=symbols,
                    resolve_definitions=False,
                )
                if pcode.opcode == "IMARK":
                    statement = "IMARK"
                elif operation.output_value is not None:
                    statement = f"v{operation.output_value} = {expression}"
                elif pcode.output is not None:
                    output_name = _c_identifier(pcode.output.display)
                    statement = f"out_{output_name} = {expression}"
                else:
                    statement = expression or pcode.opcode.lower()
                lines.append(
                    f"{pcode.address:#x}:{pcode.sequence} "
                    f"{pcode.opcode} {statement}"
                )
        return "\n".join(lines)

    def emit_pcode_operand(
        self, function: Function, operation_index: int, input_index: int
    ) -> str:
        """Render one SSA-resolved operand and preserve its source Varnode identity."""
        self._ensure_pcode_function(function)
        assert self._ssa_function is not None
        operation = next(
            (
                item
                for item in self._ssa_function.operations
                if item.index == operation_index
            ),
            None,
        )
        if operation is None:
            raise KeyError(f"no SSA p-code operation with index {operation_index}")
        if input_index < 0 or input_index >= len(operation.inputs):
            raise IndexError(f"p-code input index {input_index} is out of range")
        varnode = (
            operation.pcode.inputs[input_index]
            if operation.pcode is not None and input_index < len(operation.pcode.inputs)
            else None
        )
        return self._c_emitter.emit_pcode_operand(
            self._ssa_function,
            operation.inputs[input_index],
            varnode=varnode,
            symbols=self._pcode_symbol_resolver(),
        )

    def emit_pcode_value_html(self, function: Function, value_id: int) -> str:
        """Render p-code value tokens with semantic HTML markup classes."""
        self.emit_pcode_value(function, value_id)
        return self._c_emitter.emit_token_markup()

    def _ensure_pcode_function(self, function: Function) -> None:
        if (
            self._ssa_function is None
            or self._function is None
            or self._function.address != function.address
        ):
            self.decompile_ast(function)

    def _pcode_symbol_resolver(self) -> PcodeSymbolResolver:
        input_locations, _widths = self._ssa_paramid_input_locations()
        storage_names = {
            (location.space, location.offset): name
            for location, name in input_locations.items()
        }
        register_names: dict[tuple[str, int, int], str] = {}
        for register, varnode in self._sleigh_translator.registers.items():
            if not varnode.is_register:
                continue
            names = [
                storage_names.get((varnode.space, varnode.offset + index))
                for index in range(varnode.size)
            ]
            name = (
                names[0]
                if names
                and names[0] is not None
                and all(item == names[0] for item in names)
                else f"in_{register.lower()}"
            )
            register_names[(varnode.space, varnode.offset, varnode.size)] = name
        address_names = dict(getattr(self.analyzer, "_name_by_address", {}))
        project_state = getattr(self.analyzer, "project_state", None)
        if project_state is not None:
            address_names.update(project_state.labels)
        for address, target in getattr(self.analyzer, "functions", {}).items():
            address_names.setdefault(address, target.name)
        return PcodeSymbolResolver(
            address_names=address_names,
            register_names=register_names,
            storage_names=storage_names,
            function_addresses=getattr(self.analyzer, "functions", {}).keys(),
        )

    def decompile(self, function: Function) -> str:
        """Return emitted C for a function, using the typed AST as the boundary."""
        return self._c_emitter.emit(self.decompile_ast(function))

    def decompile_ast(self, function: Function) -> CTranslationUnit:
        """Build the function translation-unit AST without emitting source text."""
        self._function = function
        self._calling_convention = calling_convention_for(self.analyzer, function)
        self._configure_calling_convention(self._calling_convention)
        self._return_value_used_by_callers = self._callers_use_return_value(function)
        self._parameter_types = {}
        self._variable_type_names = {}
        self._used_parameter_names = set()
        self._parameter_evidence = defaultdict(set)
        self._parameter_read_widths = defaultdict(set)
        self._paramid_graph = PcodeLikeGraph()
        self._sleigh_instructions = self._sleigh_translator.translate_instructions(
            function.instructions
        )
        self._sleigh_instruction_by_address = {
            item.address: item for item in self._sleigh_instructions
        }
        self._ssa_function = SSAHeritage(
            function,
            self._sleigh_instructions,
            caller_saved_registers=self._calling_convention.caller_saved_registers,
            return_registers=(
                *self._calling_convention.integer_return_registers,
                *self._calling_convention.floating_return_registers,
            ),
            call_argument_registers=abi_argument_registers(
                self._calling_convention
            ),
            no_return_calls=(
                instruction.address
                for instruction in function.instructions
                if self.analyzer._call_is_noreturn(instruction)
                and instruction.branch_target != instruction.next_address
            ),
            registers=self._sleigh_translator.registers,
        ).build()
        self._paramid_graph.attach_sleigh_instructions(self._sleigh_instructions)
        self._paramid_analysis = None
        self._paramid_active = ParamActive()
        self._paramid_recording_enabled = False
        self._current_instruction = None
        self._current_pcode_register_versions = {}
        self._current_pcode_read_nodes = []
        self._declared_signature = None
        self._pending_declared_signature = None
        self._pending_entry_return = None
        self._stack_input_widths = {}
        self._signed_pointee = {}
        self._signed_value_inputs = {}
        self._return_types = []
        self._entry_return_address_register = (
            ("rbp" if self.bits == 64 else "ebp") if self._x86_process_entry else None
        )
        self._input_register_names = {}
        self._input_register_widths = {}
        self._variable_uses = defaultdict(set)
        self._pointer_widths = {}
        self._declared_return_dropped = False
        self._input_parameter_names_by_register = {}
        self._input_parameter_names_by_stack = {}
        self._render_catalog = {}
        self._terminators = {}
        self._calls = defaultdict(list)
        self._block_lines = {}
        self._structured_graph = None
        self._structured_body = ()
        self._artifact_return_type = "void"
        self._artifact_parameters = ()
        self._artifact_parameter_declarations = ()
        self._artifact_local_declarations = ()
        self._artifact_is_thunk = False
        if function.signature is not None and function.signature.locked:
            layout = self._prototype_resolver.resolve(
                function.signature, self._calling_convention
            )
            function.signature = layout.signature
            self._declared_signature = layout.signature
            self._bind_declared_parameters(layout.signature)
        if function.is_thunk:
            return self._decompile_thunk(function)

        self._blocks = sorted(function.blocks, key=lambda block: block.start)
        self._saved_register_push_addresses = self._find_prologue_saved_register_pushes(
            function
        )
        if not self._blocks and function.instructions:
            self._blocks = [
                BasicBlock(
                    function.instructions[0].address, tuple(function.instructions), ()
                )
            ]
        self._block_by_start = {block.start: block for block in self._blocks}
        self._predecessors = defaultdict(list)
        for block in self._blocks:
            for successor in block.successors:
                if successor in self._block_by_start:
                    self._predecessors[successor].append(block.start)
        for incoming in self._predecessors.values():
            incoming.sort()

        self._out_states = {}
        self._phi_inputs = {}
        self._analyze_dataflow()
        self._phi_inputs = {}
        self._paramid_recording_enabled = True
        input_states = {
            block.start: self._input_state_for(block.start, record_phis=True)
            for block in self._blocks
        }

        body: list[str] = []
        self._saw_value_return = False
        self._return_type = None
        self._call_results = set()
        for block in self._blocks:
            body.append(f"loc_{block.start:X}:")
            for (phi_block, location), values in sorted(self._phi_inputs.items()):
                if phi_block != block.start:
                    continue
                phi_name = self._phi_name(block.start, location)
                rendered_values = ", ".join(self._render(value) for value in values)
                body.append(f"  {phi_name} = phi({rendered_values});")

            input_state = input_states.get(block.start) or _State()
            output_state, statements = self._run_block(block, input_state, collect=True)
            body.extend(f"  {line}" for line in statements)
            body.extend(
                f"  {line}" for line in self._render_terminator(block, output_state)
            )

        self._paramid_recording_enabled = False
        body = self._prune_dead_phis(body)
        body = self._drop_unused_call_results(body)
        body = self._structure_control_flow(body)
        body = self._drop_empty_ifs(body)
        body = self._drop_entry_return_used_elsewhere(body)
        if self._declared_signature is not None:
            parameters = list(self._declared_signature.parameters)
            return_type = self._declared_signature.return_type
            signature = self._declared_signature
        else:
            parameters = self._parameter_specs(body)
            return_type = (
                (self._return_type or f"uint{self.bits}_t")
                if self._saw_value_return
                else "void"
            )
            if (
                self._declared_signature is None
                and self._saw_value_return
                and return_type in {"long", "ulong", "uint64_t", "int64_t"}
                and not any(
                    (
                        str(
                            getattr(item, "_mnemonic", "") or item.mnemonic
                        )
                        .lower()
                        .split()
                        or [""]
                    )[-1]
                    == "cmpxchg"
                    for item in (
                        getattr(self._function, "instructions", None) or ()
                    )
                )
                and _function_rdx_pair_liveout(
                    getattr(self._function, "instructions", None)
                )
            ):
                # Senal rdx (ver _function_last_rdx_is_reg_copy): Ghidra usa
                # el par rdx:rax de 128 bits. Un `lock cmpxchg` en bucle
                # tambien deja `mov rdx,rax` como ultimo write a rdx, pero
                # ahi rdx es el valor viejo del CAS (vivo, s34: `ulong`),
                # no la mitad alta de un __int128.
                return_type = "undefined1 [16]"
            signature = FunctionSignature(
                return_type, tuple(parameters), self._calling_convention.name
            )
        parameter_declarations = [
            _parameter_declaration(parameter) for parameter in parameters
        ]
        if signature.variadic:
            parameter_declarations.append("...")
        function.calling_convention = self._calling_convention.name
        resolved_signature = self._prototype_resolver.resolve(
            signature, self._calling_convention
        ).signature
        if self._declared_signature is not None:
            justproto_names = [
                parameter.name for parameter in resolved_signature.parameters
            ]
            if resolved_signature.hidden_return_location is not None:
                justproto_names.append("__hidden_return")
            self._run_paramid_analysis(
                justproto=True,
                input_names=justproto_names,
            )
        if self._paramid_analysis is not None:
            paramid_parameters = list(resolved_signature.parameters)
            if (
                self._declared_signature is not None
                and resolved_signature.hidden_return_location is not None
            ):
                hidden_location = resolved_signature.hidden_return_location
                paramid_parameters.append(
                    FunctionParameter(
                        "__hidden_return",
                        f"{resolved_signature.return_type} *",
                        locations=(hidden_location,),
                        implicit=True,
                    )
                )
            self._paramid_active = self._paramid_analysis.bind_parameters(
                paramid_parameters
            )
            self._paramid_active.finalize_selected_trials()
            resolved_signature = self._annotate_paramid_signature(
                resolved_signature
            )
        if self._declared_signature is None:
            resolved_signature = self._annotate_inferred_signature(
                function, resolved_signature
            )
        function.signature = resolved_signature
        self._variable_type_names = {}
        self._artifact_return_type = return_type
        self._artifact_parameters = tuple(parameters)
        self._artifact_parameter_declarations = tuple(parameter_declarations)
        self._artifact_local_declarations = tuple(self._local_declaration_specs(body))
        self._structured_body = tuple(body)

        c_function = CFunction(
            return_type=return_type,
            name=_c_identifier(function.name),
            parameters=tuple(
                parse_c_parameter(declaration) for declaration in parameter_declarations
            ),
            body=parse_c_statements(body),
            calling_convention=(
                self._calling_convention.name
                if self._calling_convention.print_name
                else ""
            ),
            local_declarations=tuple(
                parse_c_declaration(declaration)
                for declaration in self._local_declarations(body)
            ),
            leading_comments=(
                "/* Experimental semantic pseudocode: symbolic propagation, structured branches, and CFG goto fallback.",
                " * Types, prototypes, and unsupported instruction effects remain conservative guesses;",
                " * this is not a byte-for-byte or feature-complete replacement for Ghidra. */",
            ),
        )
        return CTranslationUnit(functions=(c_function,))

    def decompile_artifacts(self, function: Function) -> DecompileArtifacts:
        """Decompile and return the structural artifacts the printer consumes.

        The rendered pseudocode text is produced by the same backend pipeline as
        :meth:`decompile` (the backend keeps working on its ``_Expr`` AST); this
        method additionally exposes the recovered prototype, per-block
        statements, branch terminators, call sites, collapsed control-flow
        structure and the rendered-text → AST index.
        """
        text = self.decompile(function)
        return DecompileArtifacts(
            function=function,
            analyzer=self.analyzer,
            text=text,
            bits=self.bits,
            calling_convention=self._calling_convention,
            signature=function.signature,
            return_type=self._artifact_return_type,
            parameters=self._artifact_parameters,
            parameter_declarations=self._artifact_parameter_declarations,
            local_declarations=self._artifact_local_declarations,
            blocks=tuple(self._blocks),
            statements_by_block={
                start: tuple(records)
                for start, records in self._block_lines.items()
            },
            terminators=dict(self._terminators),
            calls={address: tuple(records) for address, records in self._calls.items()},
            render_catalog=dict(self._render_catalog or {}),
            structure=self._structured_graph,
            structured_body=self._structured_body,
            is_thunk=self._artifact_is_thunk,
        )


    def _decompile_thunk(self, function: Function) -> CTranslationUnit:
        function.calling_convention = self._calling_convention.name
        signature = self._declared_signature
        if signature is None:
            signature = FunctionSignature("void", (), self._calling_convention.name)
            function.signature = signature
            return_type = "void"
            parameters: tuple[str, ...] = ()
        else:
            parameter_items = [
                _parameter_declaration(parameter) for parameter in signature.parameters
            ]
            if signature.variadic:
                parameter_items.append("...")
            parameters = tuple(parameter_items)
            return_type = signature.return_type
        self._artifact_is_thunk = True
        self._artifact_return_type = return_type
        self._artifact_parameters = tuple(signature.parameters)
        self._artifact_parameter_declarations = tuple(
            _parameter_declaration(parameter) for parameter in signature.parameters
        )
        self._structured_body = (f"  goto {function.thunk_target_name or ''};",)
        if function.thunk_target_name:
            target = _c_identifier(function.thunk_target_name)
        elif function.thunk_target is not None:
            target = f"loc_{function.thunk_target:X}"
        else:
            target = "indirect_target"
        c_function = CFunction(
            return_type=return_type,
            name=_c_identifier(function.name),
            parameters=tuple(parse_c_parameter(parameter) for parameter in parameters),
            body=CBlock((CGoto(target),)),
            calling_convention=(
                self._calling_convention.name
                if self._calling_convention.print_name
                else ""
            ),
            leading_comments=(
                "/* Tail thunk; target forwarding remains represented as a goto. */",
            ),
        )
        return CTranslationUnit(functions=(c_function,))

    def _configure_calling_convention(self, convention: CallingConvention) -> None:
        self._x86_process_entry = bool(
            uses_process_entry_model(convention)
            and str(getattr(self.analyzer.image, "architecture", "")) in {"x86", "x86_64"}
        )
        self._entry_return_address_register = (
            ("rbp" if self.bits == 64 else "ebp") if self._x86_process_entry else None
        )
        argument_registers = (
            convention.process_entry_argument_registers
            if self._x86_process_entry
            and convention.process_entry_argument_registers is not None
            else convention.argument_registers
        )
        self._argument_registers = tuple(argument_registers)
        self._argument_index = {
            name: index for index, name in enumerate(self._argument_registers)
        }
        self._vector_argument_index = {
            name: index
            for index, name in enumerate(convention.vector_argument_registers)
        }
        self._tracked_argument_registers = set(self._argument_registers)
        self._tracked_argument_registers.update(convention.vector_argument_registers)
        if self.bits == 32:
            # Competing x86 models use ECX/EDX (MS fastcall/thiscall) or
            # EAX/EDX/ECX (GCC regparm); track writes for target-specific calls.
            self._tracked_argument_registers.update({"eax", "ecx", "edx"})
        else:
            self._tracked_argument_registers.update(
                {"rdi", "rsi", "rdx", "rcx", "r8", "r9"}
            )
            self._tracked_argument_registers.update(f"xmm{index}" for index in range(8))

    def _bind_declared_parameters(self, signature: FunctionSignature) -> None:
        for parameter in signature.parameters:
            name = _c_identifier(parameter.name)
            self._parameter_types[name] = parameter.type_name
            for location in parameter.locations:
                if location.register:
                    self._input_parameter_names_by_register[location.register] = name
                if location.stack_offset is not None:
                    self._input_parameter_names_by_stack[location.stack_offset] = name
        hidden_location = signature.hidden_return_location
        if hidden_location is not None:
            if hidden_location.register:
                self._input_parameter_names_by_register[hidden_location.register] = (
                    "__hidden_return"
                )
            if hidden_location.stack_offset is not None:
                self._input_parameter_names_by_stack[hidden_location.stack_offset] = (
                    "__hidden_return"
                )

    def _callers_use_return_value(self, function: Function) -> bool | None:
        return_family = self._calling_convention.integer_return_registers[0]
        return self._callers_use_register_before_write(function, return_family)

    def _callers_use_register_before_write(
        self, function: Function, return_family: str
    ) -> bool | None:
        call_sites = [
            xref
            for xref in self.analyzer.xrefs_to(function.address)
            if xref.kind == "call"
        ]
        if not call_sites:
            return None

        def register_families(register_ids: tuple[int, ...] | list[int]) -> set[str]:
            families: set[str] = set()
            for register_id in register_ids:
                name = self._reg_name(register_id)
                alias = self._register_alias(name)
                if alias is not None:
                    families.add(alias[0])
                elif re.fullmatch(r"xmm\d+", name):
                    families.add(name)
            return families

        resolved_sites = 0
        uncertain = False
        for xref in call_sites:
            try:
                caller = self.analyzer.function_at(xref.source)
            except ValueError:
                uncertain = True
                continue
            call_index = next(
                (
                    index
                    for index, instruction in enumerate(caller.instructions)
                    if instruction.address == xref.source
                ),
                None,
            )
            if call_index is None:
                uncertain = True
                continue
            resolved_sites += 1
            for candidate in caller.instructions[call_index + 1 : call_index + 17]:
                if candidate.is_return:
                    if not return_family.startswith("xmm"):
                        return True
                    uncertain = True
                    break
                if candidate.is_jump or candidate.is_trap:
                    uncertain = True
                    break
                try:
                    raw = next(
                        self._md.disasm(candidate.raw, candidate.address, count=1), None
                    )
                    if raw is None:
                        uncertain = True
                        break
                    reads, writes = raw.regs_access()
                except CsError:
                    uncertain = True
                    break
                read_families = register_families(reads)
                write_families = register_families(writes)
                if return_family in read_families:
                    return True
                if candidate.is_call or return_family in write_families:
                    break
            else:
                uncertain = True
        if uncertain or not resolved_sites:
            return None
        return False

    def _callers_use_register_pair_before_write(
        self, function: Function, low_register: str, high_register: str
    ) -> bool | None:
        call_sites = [
            xref
            for xref in self.analyzer.xrefs_to(function.address)
            if xref.kind == "call"
        ]
        if not call_sites:
            return None
        required = {low_register, high_register}
        unresolved = False
        for xref in call_sites:
            try:
                caller = self.analyzer.function_at(xref.source)
            except ValueError:
                unresolved = True
                continue
            call_index = next(
                (
                    index
                    for index, item in enumerate(caller.instructions)
                    if item.address == xref.source
                ),
                None,
            )
            if call_index is None:
                unresolved = True
                continue
            observed: set[str] = set()
            for candidate in caller.instructions[call_index + 1 : call_index + 17]:
                if candidate.is_return or candidate.is_jump or candidate.is_trap:
                    break
                try:
                    raw = next(
                        self._md.disasm(candidate.raw, candidate.address, count=1), None
                    )
                    if raw is None:
                        unresolved = True
                        break
                    reads, writes = raw.regs_access()
                except CsError:
                    unresolved = True
                    break

                def families(register_ids: tuple[int, ...] | list[int]) -> set[str]:
                    result: set[str] = set()
                    for register_id in register_ids:
                        alias = self._register_alias(self._reg_name(register_id))
                        if alias is not None:
                            result.add(alias[0])
                    return result

                read_families = families(reads)
                observed.update(read_families & required)
                if observed == required:
                    return True
                write_families = families(writes)
                if candidate.is_call or (write_families & (required - observed)):
                    break
        return None if unresolved else False

    def _decode(self, instruction: Instruction) -> _Decoded:
        cached = self._decoded_cache.get(instruction.address)
        if cached is not None:
            return cached
        try:
            raw = next(
                self._md.disasm(instruction.raw, instruction.address, count=1), None
            )
        except CsError:
            raw = None
        if raw is None:
            decoded = _Decoded(instruction.mnemonic.lower(), ())
        else:
            operands: list[_Operand] = []
            for operand in raw.operands:
                size = max(1, int(getattr(operand, "size", 0) or self.pointer_size))
                if operand.type == X86_OP_REG:
                    operands.append(
                        _Operand("reg", size, reg=self._reg_name(operand.reg))
                    )
                elif operand.type == X86_OP_IMM:
                    operands.append(_Operand("imm", size, imm=int(operand.imm)))
                elif operand.type == X86_OP_MEM:
                    memory = operand.mem
                    operands.append(
                        _Operand(
                            "mem",
                            size,
                            base=self._reg_name(memory.base),
                            index=self._reg_name(memory.index),
                            scale=int(memory.scale or 1),
                            displacement=int(memory.disp),
                            segment=self._reg_name(memory.segment),
                        )
                    )
                else:
                    operands.append(_Operand("other", size))
            mnemonic = str(raw.mnemonic).lower()
            repeat = ""
            repeat_match = re.match(r"^(rep(?:ne|nz|e|z)?)\s+(.+)$", mnemonic)
            if repeat_match:
                repeat, mnemonic = repeat_match.groups()
            decoded = _Decoded(mnemonic, tuple(operands), repeat)
        self._decoded_cache[instruction.address] = decoded
        return decoded

    def _reg_name(self, register_id: int) -> str:
        if not register_id:
            return ""
        try:
            return str(self._md.reg_name(register_id) or "").lower()
        except CsError:
            return ""

    def _register_alias(self, name: str) -> tuple[str, int, int] | None:
        name = name.lower()
        aliases = self._ALIASES_64 if self.bits == 64 else self._ALIASES_32
        alias = aliases.get(name)
        if alias is not None:
            return alias
        if self.bits == 64:
            match = re.fullmatch(r"r(8|9|1[0-5])(d|w|b)?", name)
            if match:
                family = f"r{match.group(1)}"
                width = {None: 64, "d": 32, "w": 16, "b": 8}[match.group(2)]
                return family, width, 0
        return None

    @staticmethod
    def _sleigh_vector_register_slice(name: str) -> tuple[str, int, int] | None:
        match = re.fullmatch(r"xmm(\d+)_([bwdq])([a-p])", name.lower())
        if match is None:
            return None
        register_index = int(match.group(1))
        lane_kind = match.group(2)
        lane_index = ord(match.group(3)) - ord("a")
        lane_bits, lane_count = {
            "b": (8, 16),
            "w": (16, 8),
            "d": (32, 4),
            "q": (64, 2),
        }[lane_kind]
        if lane_index >= lane_count:
            return None
        return f"xmm{register_index}", lane_index * lane_bits, lane_bits

    def _record_parameter_sources(
        self,
        value: _Expr,
        evidence: str,
        width: int,
        *,
        instruction: Instruction | None = None,
        use_kind: str = "direct",
    ) -> set[str]:
        if self._declared_signature is not None:
            return set()
        sources = {
            name
            for name in _expression_variables(value)
            if re.fullmatch(r"(?:float_)?param_\d+", name)
        }
        if use_kind != "none":
            for name in sources:
                self._used_parameter_names.add(name)
                self._parameter_evidence[name].add(evidence)
                self._parameter_read_widths[name].add(width)
        if self._paramid_recording_enabled and use_kind != "none":
            self._paramid_graph.record_use(
                value,
                role=use_kind,
                source_names=sources,
                address=instruction.address if instruction is not None else None,
                size_bits=width,
                evidence=evidence,
                mnemonic=(
                    instruction.mnemonic.lower() if instruction is not None else None
                ),
            )
        return sources

    def _record_pcode_register_read(
        self,
        register: str,
        value: _Expr,
        width: int,
        instruction: Instruction,
    ) -> int | None:
        if not self._paramid_recording_enabled:
            return None
        node = self._paramid_graph.record_register_read(
            register,
            value,
            address=instruction.address,
            mnemonic=self._decode(instruction).mnemonic,
            size_bits=width,
            source_node=self._current_pcode_register_versions.get(register),
        )
        self._current_pcode_read_nodes.append(node)
        return node

    def _record_pcode_register_definition(
        self,
        register: str,
        value: _Expr,
        width: int,
        instruction: Instruction,
        *,
        input_nodes: tuple[int, ...] | None = None,
    ) -> None:
        if not self._paramid_recording_enabled:
            return
        output = self._paramid_graph.record_register_definition(
            register,
            value,
            address=instruction.address,
            mnemonic=self._decode(instruction).mnemonic,
            size_bits=width,
            input_nodes=(
                tuple(self._current_pcode_read_nodes)
                if input_nodes is None
                else input_nodes
            ),
        )
        self._current_pcode_register_versions[register] = output

    def _record_pcode_memory_load(
        self,
        value: _Expr,
        address_expression: _Expr,
        location: str,
        address_registers: tuple[str, ...],
        instruction: Instruction,
    ) -> None:
        if not self._paramid_recording_enabled:
            return
        output = self._paramid_graph.record_memory_load(
            value,
            address_expression,
            location=location,
            address=instruction.address,
            mnemonic=self._decode(instruction).mnemonic,
            size_bits=max(1, value.bits),
            address_registers=address_registers,
        )
        self._current_pcode_read_nodes.append(output)

    def _record_pcode_memory_store(
        self,
        value: _Expr,
        address_expression: _Expr,
        location: str,
        address_registers: tuple[str, ...],
        instruction: Instruction,
        width: int,
    ) -> None:
        if not self._paramid_recording_enabled:
            return
        self._paramid_graph.record_memory_store(
            value,
            address_expression,
            location=location,
            address=instruction.address,
            mnemonic=self._decode(instruction).mnemonic,
            size_bits=width,
            address_registers=address_registers,
        )

    def _memory_location(
        self, operand: _Operand, state: _State, instruction: Instruction
    ) -> str:
        offset = self._stack_offset(operand, state)
        if offset is not None:
            return f"stack[{offset:+#x}]"
        if operand.base == "rip":
            return f"absolute[{instruction.next_address + operand.displacement:#x}]"
        if not operand.base and not operand.index:
            absolute = operand.displacement & ((1 << self.bits) - 1)
            return f"absolute[{absolute:#x}]"
        parts = [operand.segment] if operand.segment else []
        if operand.base:
            parts.append(operand.base)
        if operand.index:
            parts.append(f"{operand.index}*{operand.scale}")
        if operand.displacement:
            parts.append(f"{operand.displacement:+#x}")
        return "memory[" + "+".join(parts or ["unknown"]) + "]"

    def _memory_address_registers(self, operand: _Operand) -> tuple[str, ...]:
        registers: list[str] = []
        for name in (operand.base, operand.index):
            alias = self._register_alias(name) if name else None
            if alias is not None and alias[0] not in registers:
                registers.append(alias[0])
        return tuple(registers)

    def _initial_register(
        self, family: str, width: int | None = None, register_name: str | None = None
    ) -> _Expr:
        """Live-in value of a register family, named the way Ghidra names it.

        Ghidra names an unparameterised live-in register after the register that
        was actually read, in upper case and at the width of that read (verdad
        Ghidra 12.2: `undefined4 in_EDI`, `undefined8 *in_RDI`, `undefined1
        in_AL`, `undefined4 in_R8D`); a formal parameter keeps `param_N` with
        the width of the read too (`undefined4 param_1` for `mov eax, edx`,
        `long param_1` for `add rax, rdx`).
        """
        width = width or self.bits
        if self._declared_signature is not None:
            parameter_name = self._input_parameter_names_by_register.get(family)
            if parameter_name is not None:
                return _var(parameter_name, width)
            return _var(f"in_{family}", width)
        if (
            self._x86_process_entry
            and self._entry_return_address_register is not None
            and family == self._entry_return_address_register
            and family not in self._argument_index
        ):
            # Ghidra's processEntry cspec sets a fake return address in EBP/RBP
            # (`<returnaddress><register name="EBP"/>`), which PrintC renders as
            # `int unaff_retaddr` and never as a frame pointer (verdad Ghidra
            # 12.2: `undefined4 processEntry entry(void){int unaff_retaddr;
            # return *(undefined4 *)(unaff_retaddr + 8);}`).
            self._input_register_widths["unaff_retaddr"] = width
            return _var("unaff_retaddr", width)
        if self._declared_signature is not None:
            parameter_name = self._input_parameter_names_by_register.get(family)
            if parameter_name is not None:
                return _var(parameter_name, width)
            return _var(f"in_{family}", width)
        if family in self._argument_index:
            index = self._argument_index[family] + 1
            name = f"param_{index}"
            self._input_register_widths[name] = max(
                self._input_register_widths.get(name, 0), width
            )
            return _var(name, width)
        return _var(self._input_register_name(family, width, register_name), width)

    def _input_register_name(
        self, family: str, width: int, register_name: str | None = None
    ) -> str:
        """``in_<REG>`` for a live-in register, as Ghidra's PrintC spells it."""
        key = (family, width)
        cached = self._input_register_names.get(key)
        if cached is not None:
            return cached
        canonical = self._canonical_register_name(family, width, register_name)
        name = f"in_{canonical.upper()}" if canonical else f"in_{_c_identifier(family)}"
        self._input_register_names[key] = name
        self._input_register_widths[name] = width
        return name

    def _canonical_register_name(
        self, family: str, width: int, register_name: str | None = None
    ) -> str | None:
        """Register name of ``family`` at ``width`` bits (`edi`, `dil`, `r8d`)."""
        if register_name:
            alias = self._register_alias(register_name)
            if alias is not None and alias[0] == family and alias[1] == width and alias[2] == 0:
                return register_name.lower()
        aliases = self._ALIASES_64 if self.bits == 64 else self._ALIASES_32
        best: str | None = None
        for alias_name, (target, alias_width, alias_offset) in aliases.items():
            if target != family or alias_width != width or alias_offset != 0:
                continue
            if best is None or (len(alias_name), alias_name) < (len(best), best):
                best = alias_name
        if best is None and self.bits == 64:
            match = re.fullmatch(r"r(8|9|1[0-5])", family)
            if match:
                suffix = {64: "", 32: "d", 16: "w", 8: "b"}.get(width)
                if suffix is not None:
                    best = f"r{match.group(1)}{suffix}"
        return best

    def _initial_xmm_register(self, register: str) -> _Expr:
        if self._declared_signature is not None:
            parameter_name = self._input_parameter_names_by_register.get(register)
            if parameter_name is not None:
                return _var(parameter_name, 128)
            return _var(f"in_{register}", 128)
        parameter_name = self._calling_convention.vector_parameter_name(register)
        if parameter_name is not None:
            return _var(parameter_name, 128)
        return _var(f"in_{register}", 128)

    def _note_vector_parameter_type(
        self,
        register: str,
        instruction: Instruction,
        parameter_name: str | None = None,
    ) -> None:
        if self._declared_signature is not None:
            return
        parameter_name = (
            parameter_name or self._calling_convention.vector_parameter_name(register)
        )
        if parameter_name is None:
            return
        mnemonic = instruction.mnemonic.lower()
        if "ss" in mnemonic:
            type_name = "float"
        elif "sd" in mnemonic:
            type_name = "double"
        elif "pd" in mnemonic:
            type_name = "__m128d"
        elif "ps" in mnemonic or mnemonic.endswith("aps"):
            type_name = "__m128"
        elif mnemonic in {"movdqa", "movdqu", "vmovdqa", "vmovdqu"}:
            type_name = "__m128i"
        else:
            type_name = "__m128"
        previous = self._parameter_types.get(parameter_name)
        if previous is None or previous.startswith("__m128"):
            self._parameter_types[parameter_name] = type_name
        self._parameter_evidence[parameter_name].add(f"vector-type-pattern:{mnemonic}")

    def _initial_stack_value(self, offset: int, bits: int) -> _Expr:
        if bits <= 0 or bits % 8:
            return _var(self._stack_name(offset), bits)
        slot_offset = (offset // self.pointer_size) * self.pointer_size
        slot_bit_offset = (offset - slot_offset) * 8
        if slot_bit_offset == 0 and bits <= self.bits:
            if self._x86_process_entry:
                # Verdad Ghidra 12.2 (`x64 488b442410c3`): el live-in de pila
                # tiene el ancho de la lectura: `undefined8 in_stack_00000010;`.
                if not hasattr(self, "_stack_input_widths"):
                    self._stack_input_widths = {}
                name = self._stack_name(offset)
                self._stack_input_widths[name] = max(
                    bits, self._stack_input_widths.get(name, 0)
                )
            return _var(self._stack_name(offset), bits)
        if slot_bit_offset + bits <= self.bits:
            slot_value = _var(self._stack_name(slot_offset), self.bits)
            return _extract(slot_value, slot_bit_offset, bits)
        byte_values = [
            self._initial_stack_byte(byte_offset)
            for byte_offset in range(offset, offset + bits // 8)
        ]
        result = byte_values[0]
        for byte_value in byte_values[1:]:
            result = _concat(byte_value, result, result.bits)
        return _resize(result, bits)

    def _initial_stack_byte(self, offset: int) -> _Expr:
        slot_offset = (offset // self.pointer_size) * self.pointer_size
        bit_offset = (offset - slot_offset) * 8
        if bit_offset == 0:
            return _var(self._stack_name(slot_offset), 8)
        slot_value = _var(self._stack_name(slot_offset), self.bits)
        return _extract(slot_value, bit_offset, 8)

    @staticmethod
    def _stack_has_written(state: _State, offset: int, bits: int) -> bool:
        if bits <= 0:
            return False
        end = offset + (bits + 7) // 8
        return any(
            stored_offset < end and offset < stored_offset + (stored_bits + 7) // 8
            for stored_offset, stored_bits in state.stack
        )

    def _read_stack_value(self, state: _State, offset: int, bits: int) -> _Expr:
        if bits <= 0 or bits % 8:
            return self._initial_stack_value(offset, bits)
        exact = state.stack.get((offset, bits))
        if exact is not None:
            return _resize(exact, bits)
        end = offset + bits // 8
        for (stored_offset, stored_bits), stored_value in state.stack.items():
            stored_end = stored_offset + stored_bits // 8
            if stored_offset <= offset and stored_end >= end:
                return _extract(stored_value, (offset - stored_offset) * 8, bits)
        if not self._stack_has_written(state, offset, bits):
            return self._initial_stack_value(offset, bits)

        byte_values: list[_Expr] = []
        for byte_offset in range(offset, end):
            stored = next(
                (
                    (stored_offset, value)
                    for (stored_offset, stored_bits), value in state.stack.items()
                    if stored_offset <= byte_offset < stored_offset + stored_bits // 8
                ),
                None,
            )
            if stored is None:
                byte_values.append(self._initial_stack_byte(byte_offset))
            else:
                stored_offset, value = stored
                byte_values.append(
                    _extract(value, (byte_offset - stored_offset) * 8, 8)
                )

        result = byte_values[0]
        for byte_value in byte_values[1:]:
            result = _concat(byte_value, result, result.bits)
        return _resize(result, bits)

    def _write_stack_value(
        self, state: _State, offset: int, bits: int, value: _Expr
    ) -> None:
        value = _resize(value, bits)
        if bits <= 0 or bits % 8:
            state.stack[(offset, bits)] = value
            return
        end = offset + bits // 8
        remaining: dict[tuple[int, int], _Expr] = {}
        for (stored_offset, stored_bits), stored_value in state.stack.items():
            if stored_bits <= 0 or stored_bits % 8:
                remaining[(stored_offset, stored_bits)] = stored_value
                continue
            stored_end = stored_offset + stored_bits // 8
            if stored_end <= offset or stored_offset >= end:
                remaining[(stored_offset, stored_bits)] = stored_value
                continue
            if stored_offset < offset:
                left_bits = (offset - stored_offset) * 8
                remaining[(stored_offset, left_bits)] = _extract(
                    stored_value, 0, left_bits
                )
            if stored_end > end:
                right_offset = (end - stored_offset) * 8
                right_bits = (stored_end - end) * 8
                remaining[(end, right_bits)] = _extract(
                    stored_value, right_offset, right_bits
                )
        remaining[(offset, bits)] = value
        state.stack = remaining

    def _clear_stack_range(self, state: _State, start: int, end: int) -> None:
        if end <= start:
            return
        remaining: dict[tuple[int, int], _Expr] = {}
        for (stored_offset, stored_bits), stored_value in state.stack.items():
            if stored_bits <= 0 or stored_bits % 8:
                remaining[(stored_offset, stored_bits)] = stored_value
                continue
            stored_end = stored_offset + stored_bits // 8
            if stored_end <= start or stored_offset >= end:
                remaining[(stored_offset, stored_bits)] = stored_value
                continue
            if stored_offset < start:
                left_bits = (start - stored_offset) * 8
                remaining[(stored_offset, left_bits)] = _extract(
                    stored_value, 0, left_bits
                )
            if stored_end > end:
                right_offset = (end - stored_offset) * 8
                right_bits = (stored_end - end) * 8
                remaining[(end, right_bits)] = _extract(
                    stored_value, right_offset, right_bits
                )
        state.stack = remaining

    def _absolute_memory_offset(self, address: _Expr) -> int | None:
        if address.kind == "const":
            return int(address.value) & _mask(self.bits)
        if address.kind == "address":
            value = address.value
            if isinstance(value, tuple) and len(value) == 2 and value[0] == "absolute":
                offset = int(value[1])
                if 0 <= offset < 1 << self.bits:
                    return offset
            return None
        if (
            address.kind == "op"
            and address.value in {"add", "sub"}
            and len(address.args) == 2
        ):
            left, right = address.args
            if right.kind == "const":
                offset = self._absolute_memory_offset(left)
                if offset is None:
                    return None
                adjustment = int(right.value)
                if address.value == "sub":
                    adjustment = -adjustment
                return (offset + adjustment) & _mask(self.bits)
            if address.value == "add" and left.kind == "const":
                offset = self._absolute_memory_offset(right)
                if offset is not None:
                    return (offset + int(left.value)) & _mask(self.bits)
        return None

    @staticmethod
    def _memory_has_written(state: _State, offset: int, bits: int) -> bool:
        if bits <= 0:
            return False
        end = offset + (bits + 7) // 8
        return any(
            stored_offset < end and offset < stored_offset + (stored_bits + 7) // 8
            for stored_offset, stored_bits in state.memory
        )

    def _read_absolute_memory(self, state: _State, address: _Expr, bits: int) -> _Expr:
        offset = self._absolute_memory_offset(address)
        if (
            offset is None
            or bits <= 0
            or bits % 8
            or offset + bits // 8 > 1 << self.bits
        ):
            return _Expr("load", args=(address,), bits=bits)
        exact = state.memory.get((offset, bits))
        if exact is not None:
            return _resize(exact, bits)
        end = offset + bits // 8
        for (stored_offset, stored_bits), stored_value in state.memory.items():
            stored_end = stored_offset + stored_bits // 8
            if stored_offset <= offset and stored_end >= end:
                return _extract(stored_value, (offset - stored_offset) * 8, bits)
        if not self._memory_has_written(state, offset, bits):
            return _Expr("load", args=(address,), bits=bits)

        initial = _Expr("load", args=(address,), bits=bits)
        byte_values: list[_Expr] = []
        for byte_offset in range(offset, end):
            stored = next(
                (
                    (stored_offset, value)
                    for (stored_offset, stored_bits), value in state.memory.items()
                    if stored_offset <= byte_offset < stored_offset + stored_bits // 8
                ),
                None,
            )
            if stored is None:
                byte_values.append(_extract(initial, (byte_offset - offset) * 8, 8))
            else:
                stored_offset, value = stored
                byte_values.append(
                    _extract(value, (byte_offset - stored_offset) * 8, 8)
                )

        result = byte_values[0]
        for byte_value in byte_values[1:]:
            result = _concat(byte_value, result, result.bits)
        return _resize(result, bits)

    def _write_absolute_memory(
        self, state: _State, address: _Expr, bits: int, value: _Expr
    ) -> None:
        offset = self._absolute_memory_offset(address)
        if offset is None:
            state.memory.clear()
            state.stack.clear()
            return
        if bits <= 0 or bits % 8 or offset + bits // 8 > 1 << self.bits:
            state.memory.clear()
            return
        value = _resize(value, bits)
        end = offset + bits // 8
        remaining: dict[tuple[int, int], _Expr] = {}
        for (stored_offset, stored_bits), stored_value in state.memory.items():
            if stored_bits <= 0 or stored_bits % 8:
                remaining[(stored_offset, stored_bits)] = stored_value
                continue
            stored_end = stored_offset + stored_bits // 8
            if stored_end <= offset or stored_offset >= end:
                remaining[(stored_offset, stored_bits)] = stored_value
                continue
            if stored_offset < offset:
                left_bits = (offset - stored_offset) * 8
                remaining[(stored_offset, left_bits)] = _extract(
                    stored_value, 0, left_bits
                )
            if stored_end > end:
                right_offset = (end - stored_offset) * 8
                right_bits = (stored_end - end) * 8
                remaining[(end, right_bits)] = _extract(
                    stored_value, right_offset, right_bits
                )
        remaining[(offset, bits)] = value
        state.memory = remaining

    def _stack_name(self, offset: int) -> str:
        if self._declared_signature is not None:
            parameter_name = self._input_parameter_names_by_stack.get(offset)
            if parameter_name is not None:
                return parameter_name
            if offset > 0:
                return f"in_stack_{offset:X}"
        if self._x86_process_entry:
            return self._process_entry_stack_name(offset)
        if offset > 0 and offset % self.pointer_size == 0:
            convention = self._calling_convention
            if (
                convention.home_space_size
                and convention.home_space_start
                <= offset
                < convention.home_space_start + convention.home_space_size
            ):
                slot = (offset - convention.home_space_start) // self.pointer_size + 1
                return f"home_slot_{slot}"
            if offset >= convention.stack_argument_offset:
                slot = (offset - convention.stack_argument_offset) // self.pointer_size
                return f"param_{convention.parameter_register_count + slot + 1}"
        if offset < 0:
            return f"local_{abs(offset):X}"
        if offset == 0:
            return "stack_return_address"
        return f"stack_{offset:X}"

    def _entry_arg_register_read_first(self) -> bool:
        """True if the processEntry argument register (EDX/RDX) feeds a used
        value: its taint reaches the return register, a store or a call, in
        SLEIGH p-code address order (straight-line approximation, no CFG).
        Flag-only consumers and dead copies do not count (Ghidra removes
        them). Experimental s32 rule for stack slot 2."""
        cache = getattr(self, "_entry_arg_read_first_cache", None)
        if cache is not None and cache[0] is self._sleigh_instructions:
            return cache[1]
        name = "rdx" if self.bits == 64 else "edx"
        ret_name = "rax" if self.bits == 64 else "eax"
        registers = self._sleigh_translator.registers
        register = registers.get(name)
        ret = registers.get(ret_name)
        result = False
        if register is not None and register.is_register and ret is not None:
            tainted = {(register.offset, register.size)}
            def hit(value, keys):
                return value.space == "register" and any(
                    value.offset < off + size and off < value.offset + value.size
                    for off, size in keys
                )
            used = False
            temps: set = set()
            sp_name = "rsp" if self.bits == 64 else "esp"
            sp = registers.get(sp_name)
            addr4: set = set()
            for instruction in self._sleigh_instructions or ():
                temps = set()
                for operation in instruction.ops:
                    if operation.output is not None and operation.output.space == "unique":
                        addr4 = {k for k in addr4 if k[0] != operation.output.offset}
                    if sp is not None and operation.opcode == "INT_ADD" and operation.output is not None and operation.output.space == "unique" and len(operation.inputs) == 2 and sorted((operation.inputs[0].space, operation.inputs[1].space)) == ["const", "register"] and any(v.space == "register" and v.offset == sp.offset for v in operation.inputs) and any(v.space == "const" and v.offset == self.pointer_size for v in operation.inputs):
                        addr4.add((operation.output.offset, operation.output.size))
                    slot1_load = (operation.opcode == "LOAD" and len(operation.inputs) == 2 and operation.inputs[1].space == "unique" and any(operation.inputs[1].offset == off for off, _s in addr4))
                    slot0_load = (operation.opcode == "LOAD" and len(operation.inputs) == 2 and sp is not None and operation.inputs[1].space == "register" and operation.inputs[1].offset == sp.offset)
                    reads = slot0_load or slot1_load or any(hit(v, tainted) for v in operation.inputs) or any(
                        v.space == "unique" and any(
                            v.offset < off + size and off < v.offset + v.size
                            for off, size in temps)
                        for v in operation.inputs)
                    out = operation.output
                    if operation.opcode in ("CALL", "CALLIND"):
                        if reads:
                            used = True
                        continue
                    if operation.opcode == "STORE":
                        continue
                    if out is None:
                        continue
                    if out.space == "unique":
                        if reads:
                            temps.add((out.offset, out.size))
                        else:
                            temps.discard((out.offset, out.size))
                        continue
                    if out.space != "register":
                        continue
                    if reads:
                        tainted.add((out.offset, out.size))
                    else:
                        tainted = {k for k in tainted if not (
                            out.offset <= k[0] and k[0] + k[1] <= out.offset + out.size)}
                if used:
                    break
            if not used:
                used = any(hit(ret, tainted) for _ in (0,))
            result = used
        self._entry_arg_read_first_cache = (self._sleigh_instructions, result)
        return result

    def _process_entry_stack_name(self, offset: int) -> str:
        """Ghidra's stack naming inside a ``processEntry`` function.

        The prototype's input is one register plus a stack pentry, so the first
        two stack slots become ``param_2`` and ``param_3`` (register parameters
        come first) and everything further out is a live-in stack variable
        (verdad Ghidra 12.2: `mov eax, [esp]` -> `(undefined4 param_1,
        undefined4 param_2){return param_2;}`, `mov eax, [esp+4]` -> `(undefined4
        param_1, undefined4 param_2, undefined4 param_3){return param_3;}`,
        `mov eax, [esp+8]` -> `(void){undefined4 in_stack_00000008; return
        in_stack_00000008;}`).  Offsets keep Ghidra's 8-digit lower-case hex.
        """
        argument_registers = len(self._argument_registers)
        if offset >= 0 and offset % self.pointer_size == 0:
            slot = offset // self.pointer_size
            if slot < 2:
                return f"param_{argument_registers + slot + 1}"
            if slot == 2 and self._entry_arg_register_read_first():
                return f"param_{argument_registers + slot + 1}"
        if offset > 0:
            return f"in_stack_{offset & 0xFFFFFFFF:08x}"
        if offset < 0:
            return f"local_{abs(offset):X}"
        return "stack_return_address"

    def _stack_offset(self, operand: _Operand, state: _State) -> int | None:
        if operand.kind != "mem" or operand.index:
            return None
        if operand.base in {"rsp", "esp", "sp"}:
            if state.stack_delta is None:
                return None
            return state.stack_delta + operand.displacement
        if operand.base in {"rbp", "ebp", "bp"}:
            if state.frame_delta is None:
                return None
            return state.frame_delta + operand.displacement
        return None

    def _read_register(
        self,
        state: _State,
        name: str,
        instruction: Instruction,
        *,
        use_kind: str = "direct",
    ) -> _Expr:
        if name in {"rip", "eip", "ip"}:
            return _const(instruction.next_address, self.bits)
        alias = self._register_alias(name)
        if alias is None:
            return _var(f"in_{_c_identifier(name or 'reg')}", self.bits)
        family, width, offset = alias
        stack_family = "rsp" if self.bits == 64 else "esp"
        if family == stack_family and state.stack_delta is not None:
            value = _Expr("stack_pointer", state.stack_delta, bits=self.bits)
        else:
            if family in state.registers:
                value = state.registers[family]
            else:
                value = self._initial_register(family, width, name)
            if family in self._argument_index:
                state.dirty_arguments.add(family)
        self._record_pcode_register_read(family, value, width, instruction)
        self._record_parameter_sources(
            value,
            f"register-read:{family}",
            width,
            instruction=instruction,
            use_kind=use_kind,
        )
        if offset:
            return _extract(value, offset, width)
        if width < value.bits:
            return _truncate(value, width)
        if width > value.bits:
            return _zero_extend(value, width)
        return value

    def _write_register(
        self,
        state: _State,
        name: str,
        value: _Expr,
        *,
        mark_argument: bool = True,
    ) -> str | None:
        alias = self._register_alias(name)
        if alias is None:
            return None
        family, width, offset = alias
        value = _resize(value, width)
        native_width = self.bits
        if offset == 0 and width == native_width:
            updated = value
        elif self.bits == 64 and offset == 0 and width == 32:
            # A write to a 32-bit x86-64 register zero-extends into its 64-bit parent.
            updated = _zero_extend(value, 64)
        else:
            old_value = state.registers.get(family, self._initial_register(family))
            if self._current_instruction is not None:
                self._record_pcode_register_read(
                    family,
                    old_value,
                    native_width,
                    self._current_instruction,
                )
            updated = _insert_bits(old_value, value, offset, width, native_width)
        state.registers[family] = updated
        if self._current_instruction is not None:
            self._record_pcode_register_definition(
                family, updated, native_width, self._current_instruction
            )
        if mark_argument and family in self._tracked_argument_registers:
            state.dirty_arguments.add(family)
        return family

    def _read_xmm_register_slice(
        self,
        state: _State,
        register: str,
        offset: int,
        width: int,
        instruction: Instruction,
    ) -> _Expr:
        vector = state.xmm_registers.get(register, self._initial_xmm_register(register))
        value = _extract(vector, offset, width)
        sources = self._record_parameter_sources(
            value,
            f"vector-live-in-read:{register}",
            width,
            instruction=instruction,
        )
        self._record_pcode_register_read(register, value, width, instruction)
        expected_parameter = self._calling_convention.vector_parameter_name(register)
        if expected_parameter is not None:
            state.dirty_arguments.add(register)
            if expected_parameter in sources:
                self._note_vector_parameter_type(
                    register, instruction, expected_parameter
                )
        return value

    def _read_operand(
        self, state: _State, operand: _Operand, instruction: Instruction
    ) -> _Expr:
        width = operand.size * 8
        if operand.kind == "reg":
            if re.fullmatch(r"mm[0-7]", operand.reg):
                value = state.mmx_registers.get(
                    operand.reg, _var(f"in_{operand.reg}", 64)
                )
                self._record_pcode_register_read(operand.reg, value, width, instruction)
                self._record_parameter_sources(
                    value,
                    f"register-read:{operand.reg}",
                    width,
                    instruction=instruction,
                )
                return _resize(value, width)
            if re.fullmatch(r"xmm\d+", operand.reg):
                value = self._read_xmm_register_slice(
                    state, operand.reg, 0, min(width, 128), instruction
                )
                return _resize(value, width)
            return _resize(self._read_register(state, operand.reg, instruction), width)
        if operand.kind == "imm":
            value = _const(operand.imm, width)
            if self._paramid_recording_enabled:
                self._current_pcode_read_nodes.append(
                    self._paramid_graph.record_operand_read(
                        value,
                        address=instruction.address,
                        mnemonic=self._decode(instruction).mnemonic,
                        evidence="immediate-read",
                    )
                )
            return value
        if operand.kind == "mem":
            return self._read_memory(state, operand, instruction)
        return _var(f"unknown_operand_{instruction.address:X}", width)

    def _write_operand(
        self,
        state: _State,
        operand: _Operand,
        value: _Expr,
        instruction: Instruction,
        emitted: list[str],
        *,
        collect: bool,
    ) -> None:
        width = operand.size * 8
        if operand.kind == "reg" and re.fullmatch(r"mm[0-7]", operand.reg):
            updated = _zero_extend(_resize(value, min(width, 64)), 64)
            state.mmx_registers[operand.reg] = updated
            self._record_pcode_register_definition(
                operand.reg, updated, 64, instruction
            )
            return
        if operand.kind == "reg" and re.fullmatch(r"xmm\d+", operand.reg):
            updated = _zero_extend(_resize(value, min(width, 128)), 128)
            state.xmm_registers[operand.reg] = updated
            self._record_pcode_register_definition(
                operand.reg, updated, 128, instruction
            )
            mnemonic = instruction.mnemonic.lower()
            if "ss" in mnemonic:
                state.xmm_widths[operand.reg] = 32
            elif "sd" in mnemonic:
                state.xmm_widths[operand.reg] = 64
            elif mnemonic in {"movd", "vmovd"}:
                state.xmm_widths[operand.reg] = 32
            elif mnemonic in {"movq", "vmovq"}:
                state.xmm_widths[operand.reg] = 64
            else:
                state.xmm_widths[operand.reg] = 128
            if operand.reg in self._tracked_argument_registers:
                state.dirty_arguments.add(operand.reg)
            return
        value = _resize(value, width)
        if operand.kind == "reg":
            self._write_register(state, operand.reg, value)
            return
        if operand.kind != "mem":
            return
        offset = self._stack_offset(operand, state)
        if offset is not None:
            self._write_stack_value(state, offset, width, value)
            if self._paramid_recording_enabled:
                self._record_pcode_memory_store(
                    value,
                    self._memory_address(operand, state, instruction),
                    self._memory_location(operand, state, instruction),
                    self._memory_address_registers(operand),
                    instruction,
                    width,
                )
            return
        if operand.segment in {"fs", "gs"}:
            # Segment-based TEB/SEH setup is not an outgoing call-argument list.
            state.pending_pushes.clear()
        address = self._memory_address(operand, state, instruction)
        self._write_absolute_memory(state, address, width, value)
        if collect or self._paramid_recording_enabled:
            if self._paramid_recording_enabled:
                self._record_pcode_memory_store(
                    value,
                    address,
                    self._memory_location(operand, state, instruction),
                    self._memory_address_registers(operand),
                    instruction,
                    width,
                )
            if collect:
                emitted.append(self._render_store(address, width, value))

    def _carry_flag(self, flags: _Flags | None) -> _Expr:
        if flags is None:
            return _var("flag_cf", 1)
        if flags.carry is not None:
            return flags.carry
        if flags.kind in {"logic", "test"}:
            return _const(0, 1)
        if flags.kind in {"cmp", "sub", "sbb"} and flags.left and flags.right:
            return _binary("ult", flags.left, flags.right, 1)
        return _var("flag_cf", 1)

    def _arithmetic_flags(
        self,
        operation: str,
        left: _Expr,
        right: _Expr,
        result: _Expr,
        bits: int,
        *,
        carry_in: _Expr | None = None,
        preserve_carry: _Expr | None = None,
    ) -> _Flags:
        left = _resize(left, bits)
        right = _resize(right, bits)
        result = _resize(result, bits)
        if operation in {"add", "adc"}:
            wide_bits = bits + 1
            wide_result = _binary(
                "add",
                _zero_extend(left, wide_bits),
                _zero_extend(right, wide_bits),
                wide_bits,
            )
            if carry_in is not None:
                wide_result = _binary(
                    "add", wide_result, _zero_extend(carry_in, wide_bits), wide_bits
                )
            carry = _extract(wide_result, bits, 1)
            same_sign = _unary(
                "boolnot",
                _binary(
                    "xor", _extract(left, bits - 1, 1), _extract(right, bits - 1, 1), 1
                ),
                1,
            )
            overflow = _binary(
                "and",
                same_sign,
                _binary(
                    "xor",
                    _extract(left, bits - 1, 1),
                    _extract(result, bits - 1, 1),
                    1,
                ),
                1,
            )
        else:
            wide_bits = bits + 1
            wide_left = _zero_extend(left, wide_bits)
            wide_right = _zero_extend(right, wide_bits)
            if carry_in is not None:
                wide_right = _binary(
                    "add", wide_right, _zero_extend(carry_in, wide_bits), wide_bits
                )
            carry = _binary("ult", wide_left, wide_right, 1)
            different_sign = _binary(
                "xor", _extract(left, bits - 1, 1), _extract(right, bits - 1, 1), 1
            )
            overflow = _binary(
                "and",
                different_sign,
                _binary(
                    "xor",
                    _extract(left, bits - 1, 1),
                    _extract(result, bits - 1, 1),
                    1,
                ),
                1,
            )
        if preserve_carry is not None:
            carry = preserve_carry
        return _Flags(
            operation,
            left,
            right,
            result,
            bits,
            carry,
            overflow,
            _parity(result),
        )

    def _logical_flags(
        self, kind: str, left: _Expr, right: _Expr, result: _Expr, bits: int
    ) -> _Flags:
        return _Flags(
            kind,
            left,
            right,
            result,
            bits,
            _const(0, 1),
            _const(0, 1),
            _parity(result),
        )

    def _x87_index(self, operand: _Operand) -> int | None:
        if operand.kind != "reg":
            return None
        match = re.fullmatch(r"st(?:\((\d+)\)|(\d+))?", operand.reg)
        if not match:
            return None
        return int(match.group(1) or match.group(2) or 0)

    def _x87_get(self, state: _State, index: int) -> _Expr:
        value = (
            state.x87_stack[index]
            if 0 <= index < len(state.x87_stack)
            else _var(f"unknown_x87_st{index}", 80)
        )
        if self._current_instruction is not None:
            self._record_pcode_register_read(
                f"st{index}", value, 80, self._current_instruction
            )
        return value

    def _x87_set(self, state: _State, index: int, value: _Expr) -> None:
        if index < 0 or index >= 8:
            return
        while len(state.x87_stack) <= index:
            state.x87_stack.append(_var(f"unknown_x87_st{len(state.x87_stack)}", 80))
        updated = _resize(value, 80)
        state.x87_stack[index] = updated
        if self._current_instruction is not None:
            self._record_pcode_register_definition(
                f"st{index}", updated, 80, self._current_instruction
            )

    def _x87_push(self, state: _State, value: _Expr) -> None:
        state.x87_stack.insert(0, _resize(value, 80))
        if len(state.x87_stack) > 8:
            state.x87_stack.pop()
        if self._current_instruction is not None:
            for index, updated in enumerate(state.x87_stack):
                self._record_pcode_register_definition(
                    f"st{index}", updated, 80, self._current_instruction
                )

    def _x87_pop(self, state: _State, count: int = 1) -> None:
        del state.x87_stack[: min(max(count, 0), len(state.x87_stack))]
        if self._current_instruction is not None:
            for index in range(8):
                updated = (
                    state.x87_stack[index]
                    if index < len(state.x87_stack)
                    else _var(f"unknown_x87_st{index}", 80)
                )
                self._record_pcode_register_definition(
                    f"st{index}", updated, 80, self._current_instruction
                )

    def _x87_read(
        self,
        state: _State,
        operand: _Operand,
        instruction: Instruction,
        *,
        integer: bool = False,
    ) -> _Expr:
        index = self._x87_index(operand)
        if index is not None:
            return self._x87_get(state, index)
        if operand.kind == "imm":
            return _fp_const(float(operand.imm))
        if operand.kind != "mem":
            return _var(f"unknown_x87_{instruction.address:X}", 80)
        width = operand.size * 8
        offset = self._stack_offset(operand, state)
        if offset is not None and self._stack_has_written(state, offset, width):
            stored = self._read_stack_value(state, offset, width)
            if integer:
                value = _Expr("fp_from_int", args=(stored,), bits=80)
            elif stored.kind in {
                "fp_const",
                "fp_load",
                "fp_int_load",
                "fp_op",
                "fp_unary",
                "fp_cast",
                "fp_from_int",
            }:
                value = _resize(stored, 80)
            else:
                value = _var(
                    f"unknown_x87_stack_{abs(offset):X}_{instruction.address:X}", 80
                )
            self._record_pcode_memory_load(
                value,
                self._memory_address(operand, state, instruction),
                self._memory_location(operand, state, instruction),
                self._memory_address_registers(operand),
                instruction,
            )
            return value
        address = self._memory_address(operand, state, instruction)
        absolute_offset = self._absolute_memory_offset(address)
        if absolute_offset is not None and self._memory_has_written(
            state, absolute_offset, width
        ):
            stored = self._read_absolute_memory(state, address, width)
            if integer:
                value = _Expr("fp_from_int", args=(stored,), bits=80)
            elif stored.kind in {
                "fp_const",
                "fp_load",
                "fp_int_load",
                "fp_op",
                "fp_unary",
                "fp_cast",
                "fp_from_int",
            }:
                value = _resize(stored, 80)
            else:
                value = _var(
                    f"unknown_x87_memory_{absolute_offset:X}_{instruction.address:X}",
                    80,
                )
            self._record_pcode_memory_load(
                value,
                address,
                self._memory_location(operand, state, instruction),
                self._memory_address_registers(operand),
                instruction,
            )
            return value
        kind = "fp_int_load" if integer else "fp_load"
        value = _Expr(kind, (width, integer), args=(address,), bits=80)
        self._record_pcode_memory_load(
            value,
            address,
            self._memory_location(operand, state, instruction),
            self._memory_address_registers(operand),
            instruction,
        )
        return value

    def _x87_store(
        self,
        state: _State,
        operand: _Operand,
        value: _Expr,
        instruction: Instruction,
        emitted: list[str],
        *,
        collect: bool,
        integer: bool = False,
        truncate: bool = False,
    ) -> None:
        index = self._x87_index(operand)
        if index is not None:
            self._x87_set(state, index, value)
            return
        if operand.kind != "mem":
            return
        width = operand.size * 8
        if integer:
            stored = _Expr("fp_to_int", (width, truncate), args=(value,), bits=width)
        else:
            stored = _Expr("fp_cast", width, args=(value,), bits=width)
        offset = self._stack_offset(operand, state)
        if offset is not None:
            self._write_stack_value(state, offset, width, stored)
            if self._paramid_recording_enabled:
                self._record_pcode_memory_store(
                    stored,
                    self._memory_address(operand, state, instruction),
                    self._memory_location(operand, state, instruction),
                    self._memory_address_registers(operand),
                    instruction,
                    width,
                )
            return
        address = self._memory_address(operand, state, instruction)
        self._write_absolute_memory(state, address, width, stored)
        if collect or self._paramid_recording_enabled:
            if self._paramid_recording_enabled:
                self._record_pcode_memory_store(
                    stored,
                    address,
                    self._memory_location(operand, state, instruction),
                    self._memory_address_registers(operand),
                    instruction,
                    width,
                )
            if collect:
                type_name = _signed_type(width) if integer else _float_type(width)
                emitted.append(
                    f"/* {instruction.address:#x} */ *({type_name} *)({self._render(address)}) = {self._render(stored)};"
                )

    def _execute_x87(
        self,
        state: _State,
        instruction: Instruction,
        decoded: _Decoded,
        emitted: list[str],
        *,
        collect: bool,
    ) -> bool:
        mnemonic = decoded.mnemonic.lower()
        operands = decoded.operands

        def comment(text: str) -> None:
            if collect:
                emitted.append(f"/* {instruction.address:#x} */ /* {text} */")

        if mnemonic in {"wait", "fnop"}:
            return True
        if mnemonic in {"finit", "fninit", "emms"}:
            state.x87_stack.clear()
            if mnemonic == "emms":
                state.mmx_registers.clear()
            state.x87_flags = None
            state.x87_status_flags = None
            return True
        if mnemonic in {"fclex", "fnclex"}:
            state.x87_flags = None
            state.x87_status_flags = None
            return True
        if mnemonic in {
            "fld1",
            "fldz",
            "fldpi",
            "fldl2e",
            "fldl2t",
            "fldlg2",
            "fldln2",
        }:
            value = {
                "fld1": _fp_const(1.0),
                "fldz": _fp_const(0.0),
                "fldpi": _fp_const(math.pi),
                "fldl2e": _fp_const(math.log2(math.e)),
                "fldl2t": _fp_const(math.log2(10.0)),
                "fldlg2": _fp_const(math.log10(2.0)),
                "fldln2": _fp_const(math.log(2.0)),
            }[mnemonic]
            self._x87_push(state, value)
            return True
        if mnemonic == "fld" and operands:
            self._x87_push(state, self._x87_read(state, operands[0], instruction))
            return True
        if mnemonic in {"fst", "fstp"}:
            if operands:
                self._x87_store(
                    state,
                    operands[0],
                    self._x87_get(state, 0),
                    instruction,
                    emitted,
                    collect=collect,
                )
            if mnemonic == "fstp":
                self._x87_pop(state)
            return True
        if mnemonic in {"fist", "fistp", "fisttp"} and operands:
            self._x87_store(
                state,
                operands[0],
                self._x87_get(state, 0),
                instruction,
                emitted,
                collect=collect,
                integer=True,
                truncate=mnemonic == "fisttp",
            )
            if mnemonic in {"fistp", "fisttp"}:
                self._x87_pop(state)
            return True
        if mnemonic == "fild" and operands:
            self._x87_push(
                state, self._x87_read(state, operands[0], instruction, integer=True)
            )
            return True

        arithmetic_names = {
            "fadd",
            "faddp",
            "fiadd",
            "fsub",
            "fsubp",
            "fsubr",
            "fsubrp",
            "fisub",
            "fisubr",
            "fmul",
            "fmulp",
            "fimul",
            "fdiv",
            "fdivp",
            "fdivr",
            "fdivrp",
            "fidiv",
            "fidivr",
        }
        if mnemonic in arithmetic_names:
            pop = mnemonic.endswith("p")
            stem = mnemonic[:-1] if pop else mnemonic
            integer_source = stem.startswith("fi")
            operation_name = stem[2:] if integer_source else stem[1:]
            reverse = operation_name.endswith("r")
            operation_name = operation_name[:-1] if reverse else operation_name
            operation = {"add": "add", "sub": "sub", "mul": "mul", "div": "div"}.get(
                operation_name
            )
            if operation is None:
                return False
            if pop:
                destination = self._x87_index(operands[0]) if operands else 1
                destination = 1 if destination is None else destination
                left = self._x87_get(state, destination)
                right = self._x87_get(state, 0)
                if reverse:
                    left, right = right, left
                self._x87_set(state, destination, _fp_binary(operation, left, right))
                self._x87_pop(state)
            elif len(operands) >= 2 and all(
                item.kind == "reg" for item in operands[:2]
            ):
                destination = self._x87_index(operands[0]) or 0
                left = self._x87_get(state, destination)
                right = self._x87_get(state, self._x87_index(operands[1]) or 0)
                if reverse:
                    left, right = right, left
                self._x87_set(state, destination, _fp_binary(operation, left, right))
            elif operands:
                if operands[0].kind == "reg":
                    right = self._x87_get(state, self._x87_index(operands[0]) or 0)
                else:
                    right = self._x87_read(
                        state, operands[0], instruction, integer=integer_source
                    )
                left = self._x87_get(state, 0)
                if reverse:
                    left, right = right, left
                self._x87_set(state, 0, _fp_binary(operation, left, right))
            state.x87_flags = None
            return True

        if mnemonic in {"fcom", "fcomp", "fcompp", "fucom", "fucomp", "fucompp"}:
            left = self._x87_get(state, 0)
            right = (
                self._x87_read(state, operands[0], instruction)
                if operands
                else self._x87_get(state, 1)
            )
            state.x87_flags = _Flags("fp_compare", left, right, None, 80)
            if mnemonic.endswith("pp"):
                self._x87_pop(state, 2)
            elif mnemonic.endswith("p"):
                self._x87_pop(state)
            return True
        if mnemonic in {"fcomi", "fucomi", "fcomip", "fucomip"}:
            left = self._x87_get(state, 0)
            right = (
                self._x87_read(state, operands[-1], instruction)
                if operands
                else self._x87_get(state, 1)
            )
            state.flags = _Flags("fp_compare", left, right, None, 80)
            if mnemonic.endswith("p"):
                self._x87_pop(state)
            return True
        if mnemonic in {"fnstsw", "fstsw"}:
            state.x87_status_flags = state.x87_flags
            if operands:
                status = _var(f"x87_status_{instruction.address:X}", 16)
                self._write_operand(
                    state,
                    operands[0],
                    status,
                    instruction,
                    emitted,
                    collect=collect,
                )
            return True
        if mnemonic in {"fxch"}:
            index = self._x87_index(operands[0]) if operands else 1
            index = 1 if index is None else index
            left = self._x87_get(state, 0)
            right = self._x87_get(state, index)
            self._x87_set(state, 0, right)
            self._x87_set(state, index, left)
            return True
        if mnemonic in {"ftst"}:
            state.x87_flags = _Flags(
                "fp_compare", self._x87_get(state, 0), _fp_const(0.0), None, 80
            )
            return True
        if mnemonic in {
            "fabs",
            "fchs",
            "fsqrt",
            "fsin",
            "fcos",
            "fptan",
            "frndint",
            "f2xm1",
        }:
            value = self._x87_get(state, 0)
            operation = {
                "fabs": "abs",
                "fchs": "neg",
                "fsqrt": "sqrt",
                "fsin": "sin",
                "fcos": "cos",
                "fptan": "tan",
                "frndint": "round",
                "f2xm1": "exp2m1",
            }[mnemonic]
            result = _fp_unary(operation, value)
            self._x87_set(state, 0, result)
            if mnemonic == "fptan":
                self._x87_push(state, _fp_const(1.0))
            state.x87_flags = None
            return True
        if mnemonic in {"fyl2x", "fyl2xp1"}:
            x = self._x87_get(state, 0)
            y = self._x87_get(state, 1)
            if mnemonic == "fyl2xp1":
                x = _fp_binary("add", x, _fp_const(1.0))
            result = _Expr("fp_func", mnemonic, args=(y, x), bits=80)
            self._x87_set(state, 1, result)
            self._x87_pop(state)
            return True
        if mnemonic == "fpatan":
            result = _Expr(
                "fp_func",
                mnemonic,
                args=(self._x87_get(state, 1), self._x87_get(state, 0)),
                bits=80,
            )
            self._x87_set(state, 1, result)
            self._x87_pop(state)
            return True
        if mnemonic in {"fprem", "fprem1"}:
            self._x87_set(
                state,
                0,
                _Expr(
                    "fp_func",
                    mnemonic,
                    args=(self._x87_get(state, 0), self._x87_get(state, 1)),
                    bits=80,
                ),
            )
            return True
        if mnemonic == "fscale":
            self._x87_set(
                state,
                0,
                _Expr(
                    "fp_func",
                    mnemonic,
                    args=(self._x87_get(state, 0), self._x87_get(state, 1)),
                    bits=80,
                ),
            )
            return True
        if mnemonic in {"fincstp", "fdecstp"}:
            if state.x87_stack:
                amount = 1 if mnemonic == "fincstp" else -1
                state.x87_stack = state.x87_stack[amount:] + state.x87_stack[:amount]
            return True
        if mnemonic in {"fldcw", "fnstcw", "fstcw", "fldenv", "fnstenv", "fstenv"}:
            comment("x87 control/environment state is not fully modeled")
            return True
        if mnemonic in {"fnsave", "fsave", "frstor"}:
            comment("x87 save/restore image is not fully modeled")
            state.x87_stack = (
                []
                if mnemonic in {"fnsave", "fsave"}
                else [
                    _var(f"unknown_x87_st{index}_{instruction.address:X}", 80)
                    for index in range(8)
                ]
            )
            state.x87_flags = None
            state.x87_status_flags = None
            return True
        return False

    def _execute_mmx(
        self,
        state: _State,
        instruction: Instruction,
        decoded: _Decoded,
        emitted: list[str],
        *,
        collect: bool,
    ) -> bool:
        mnemonic = decoded.mnemonic
        operands = decoded.operands
        if any(
            operand.kind == "reg" and re.fullmatch(r"xmm\d+", operand.reg)
            for operand in operands
        ):
            return False

        if mnemonic == "cpuid":
            for register in ("eax", "ebx", "ecx", "edx"):
                self._write_register(
                    state,
                    register,
                    _var(f"cpuid_{instruction.address:X}_{register}", 32),
                    mark_argument=False,
                )
            if collect:
                emitted.append(
                    f"/* {instruction.address:#x} */ /* cpuid outputs are unknown */"
                )
            return True
        if mnemonic in {"rdtsc", "rdtscp"}:
            for register in ("eax", "edx"):
                self._write_register(
                    state,
                    register,
                    _var(f"{mnemonic}_{instruction.address:X}_{register}", 32),
                    mark_argument=False,
                )
            if mnemonic == "rdtscp":
                self._write_register(
                    state,
                    "ecx",
                    _var(f"rdtscp_{instruction.address:X}_ecx", 32),
                    mark_argument=False,
                )
            return True

        if mnemonic in {"movd", "movq"} and len(operands) >= 2:
            value = self._read_operand(state, operands[1], instruction)
            if mnemonic == "movd":
                if operands[0].kind == "reg" and re.fullmatch(
                    r"mm[0-7]", operands[0].reg
                ):
                    value = _zero_extend(value, 64)
                elif operands[1].kind == "reg" and re.fullmatch(
                    r"mm[0-7]", operands[1].reg
                ):
                    value = _truncate(value, 32)
            self._write_operand(
                state, operands[0], value, instruction, emitted, collect=collect
            )
            return True

        if mnemonic == "punpckldq" and len(operands) >= 2:
            left = self._read_operand(state, operands[0], instruction)
            right = self._read_operand(state, operands[1], instruction)
            result = _concat(_truncate(right, 32), _truncate(left, 32), 32)
            self._write_operand(
                state, operands[0], result, instruction, emitted, collect=collect
            )
            return True

        if mnemonic in {"pand", "pandn", "por", "pxor"} and len(operands) >= 2:
            left = self._read_operand(state, operands[0], instruction)
            right = self._read_operand(state, operands[1], instruction)
            operation = {"pand": "and", "pandn": "and", "por": "or", "pxor": "xor"}[
                mnemonic
            ]
            if mnemonic == "pandn":
                left = _unary("bitnot", left, 64)
                left, right = right, left
            result = _binary(operation, left, right, 64)
            self._write_operand(
                state, operands[0], result, instruction, emitted, collect=collect
            )
            return True

        lane_arithmetic = {
            "paddb": ("add", 8),
            "paddw": ("add", 16),
            "paddd": ("add", 32),
            "psubb": ("sub", 8),
            "psubw": ("sub", 16),
            "psubd": ("sub", 32),
            "pmullw": ("mul", 16),
        }
        if mnemonic in lane_arithmetic and len(operands) >= 2:
            operation, lane_width = lane_arithmetic[mnemonic]
            left = self._read_operand(state, operands[0], instruction)
            right = self._read_operand(state, operands[1], instruction)
            result = _mmx_lane_binary(operation, left, right, lane_width)
            self._write_operand(
                state, operands[0], result, instruction, emitted, collect=collect
            )
            return True

        lane_shifts = {
            "psllw": ("shl", 16),
            "pslld": ("shl", 32),
            "psllq": ("shl", 64),
            "psrlw": ("lshr", 16),
            "psrld": ("lshr", 32),
            "psrlq": ("lshr", 64),
            "psraw": ("ashr", 16),
            "psrad": ("ashr", 32),
        }
        if mnemonic in lane_shifts and len(operands) >= 2:
            operation, lane_width = lane_shifts[mnemonic]
            value = self._read_operand(state, operands[0], instruction)
            count = self._read_operand(state, operands[1], instruction)
            result = _mmx_lane_shift(operation, value, count, lane_width)
            self._write_operand(
                state, operands[0], result, instruction, emitted, collect=collect
            )
            return True
        return False

    def _execute_simd(
        self,
        state: _State,
        instruction: Instruction,
        decoded: _Decoded,
        emitted: list[str],
        *,
        collect: bool,
    ) -> bool:
        mnemonic = decoded.mnemonic
        operands = decoded.operands
        if not any(
            operand.kind == "reg" and re.fullmatch(r"xmm\d+", operand.reg)
            for operand in operands
        ):
            return False
        if any(operand.size * 8 > 128 for operand in operands):
            return False

        move_instructions = {
            "movaps",
            "movups",
            "movapd",
            "movupd",
            "movdqa",
            "movdqu",
            "vmovaps",
            "vmovups",
            "vmovapd",
            "vmovupd",
            "vmovdqa",
            "vmovdqu",
        }
        if mnemonic in move_instructions and len(operands) >= 2:
            source = self._read_operand(state, operands[1], instruction)
            self._write_operand(
                state, operands[0], source, instruction, emitted, collect=collect
            )
            return True

        if mnemonic == "cvtdq2pd" and len(operands) >= 2:
            source = self._read_operand(state, operands[-1], instruction)
            value = _simd_cvtdq2pd(source)
            self._write_operand(
                state, operands[0], value, instruction, emitted, collect=collect
            )
            return True

        int_to_float = {
            "cvtsi2ss": 32,
            "cvtsi2sd": 64,
            "vcvtsi2ss": 32,
            "vcvtsi2sd": 64,
        }
        if mnemonic in int_to_float and len(operands) >= 2:
            output_bits = int_to_float[mnemonic]
            source = self._read_operand(state, operands[-1], instruction)
            old_destination = self._read_operand(
                state, operands[1] if len(operands) >= 3 else operands[0], instruction
            )
            value = _simd_convert_int_to_fp(
                source, operands[-1].size * 8, output_bits, old_destination
            )
            self._write_operand(
                state, operands[0], value, instruction, emitted, collect=collect
            )
            return True

        float_conversions = {
            "cvtsd2ss": (64, 32),
            "cvtss2sd": (32, 64),
            "vcvtsd2ss": (64, 32),
            "vcvtss2sd": (32, 64),
        }
        if mnemonic in float_conversions and len(operands) >= 2:
            input_bits, output_bits = float_conversions[mnemonic]
            source = self._read_operand(state, operands[-1], instruction)
            old_destination = self._read_operand(
                state, operands[1] if len(operands) >= 3 else operands[0], instruction
            )
            value = _simd_convert_fp(source, input_bits, output_bits, old_destination)
            self._write_operand(
                state, operands[0], value, instruction, emitted, collect=collect
            )
            return True

        if mnemonic in {"minsd", "maxsd", "vminsd", "vmaxsd"} and len(operands) >= 2:
            operation = "min" if "min" in mnemonic else "max"
            if len(operands) >= 3:
                left_operand, right_operand = operands[-2], operands[-1]
                old_destination = self._read_operand(state, operands[1], instruction)
            else:
                left_operand, right_operand = operands[0], operands[1]
                old_destination = self._read_operand(state, operands[0], instruction)
            value = _simd_scalar_minmax(
                operation,
                self._read_operand(state, left_operand, instruction),
                self._read_operand(state, right_operand, instruction),
                old_destination,
            )
            self._write_operand(
                state, operands[0], value, instruction, emitted, collect=collect
            )
            return True

        scalar_float_ops = {
            "addss": ("add", 32),
            "subss": ("sub", 32),
            "mulss": ("mul", 32),
            "divss": ("div", 32),
            "addsd": ("add", 64),
            "subsd": ("sub", 64),
            "mulsd": ("mul", 64),
            "divsd": ("div", 64),
            "vaddss": ("add", 32),
            "vsubss": ("sub", 32),
            "vmulss": ("mul", 32),
            "vdivss": ("div", 32),
            "vaddsd": ("add", 64),
            "vsubsd": ("sub", 64),
            "vmulsd": ("mul", 64),
            "vdivsd": ("div", 64),
        }
        if mnemonic in scalar_float_ops and len(operands) >= 2:
            operation, scalar_bits = scalar_float_ops[mnemonic]
            if len(operands) >= 3:
                left_operand, right_operand = operands[-2], operands[-1]
                old_destination = self._read_operand(state, operands[1], instruction)
            else:
                left_operand, right_operand = operands[0], operands[1]
                old_destination = self._read_operand(state, operands[0], instruction)
            left = self._read_operand(state, left_operand, instruction)
            right = self._read_operand(state, right_operand, instruction)
            value = _simd_scalar_binary(
                operation, left, right, old_destination, scalar_bits
            )
            self._write_operand(
                state, operands[0], value, instruction, emitted, collect=collect
            )
            return True

        if (
            mnemonic in {"comiss", "ucomiss", "comisd", "ucomisd"}
            and len(operands) >= 2
        ):
            scalar_bits = 32 if mnemonic.endswith("ss") else 64
            left = _simd_float(
                self._read_operand(state, operands[0], instruction), scalar_bits
            )
            right = _simd_float(
                self._read_operand(state, operands[1], instruction), scalar_bits
            )
            state.flags = _Flags("fp_compare", left, right, None, 80)
            return True

        if mnemonic in {"cvttsd2si", "cvttss2si"} and len(operands) >= 2:
            input_bits = 32 if mnemonic == "cvttss2si" else 64
            source = self._read_operand(state, operands[-1], instruction)
            value = _simd_cvtt_to_int(
                source, operands[0].size * 8, input_bits=input_bits
            )
            self._write_operand(
                state, operands[0], value, instruction, emitted, collect=collect
            )
            return True

        if mnemonic in {"movd", "movq"} and len(operands) >= 2:
            low_bits = 32 if mnemonic == "movd" else 64
            source_operand = operands[1]
            source_is_xmm = source_operand.kind == "reg" and re.fullmatch(
                r"xmm\d+", source_operand.reg
            )
            if source_is_xmm:
                source = self._read_xmm_register_slice(
                    state, source_operand.reg, 0, low_bits, instruction
                )
            else:
                source = self._read_operand(state, source_operand, instruction)
            if operands[0].kind == "reg" and re.fullmatch(r"xmm\d+", operands[0].reg):
                value = _zero_extend(_truncate(source, low_bits), 128)
            elif source_is_xmm:
                value = _truncate(source, low_bits)
            else:
                return False
            self._write_operand(
                state, operands[0], value, instruction, emitted, collect=collect
            )
            return True

        if mnemonic in {"movss", "movsd"} and len(operands) >= 2:
            scalar_bits = 32 if mnemonic == "movss" else 64
            source = self._read_operand(state, operands[1], instruction)
            if operands[0].kind == "reg" and re.fullmatch(r"xmm\d+", operands[0].reg):
                if operands[1].kind == "reg" and re.fullmatch(
                    r"xmm\d+", operands[1].reg
                ):
                    old = self._read_operand(state, operands[0], instruction)
                    value = _insert_bits(
                        old, _truncate(source, scalar_bits), 0, scalar_bits, 128
                    )
                else:
                    value = _zero_extend(_truncate(source, scalar_bits), 128)
                self._write_operand(
                    state, operands[0], value, instruction, emitted, collect=collect
                )
            elif operands[0].kind == "mem":
                self._write_operand(
                    state,
                    operands[0],
                    _truncate(source, scalar_bits),
                    instruction,
                    emitted,
                    collect=collect,
                )
            return True

        if (
            mnemonic
            in {
                "xorps",
                "xorpd",
                "andps",
                "andpd",
                "andnps",
                "andnpd",
                "orps",
                "orpd",
                "pxor",
                "pand",
                "pandn",
                "por",
            }
            and len(operands) >= 2
        ):
            if len(operands) >= 3:
                left_operand, right_operand = operands[-2], operands[-1]
            else:
                left_operand, right_operand = operands[0], operands[1]
            left = self._read_operand(state, left_operand, instruction)
            right = self._read_operand(state, right_operand, instruction)
            if mnemonic in {"andnps", "andnpd", "pandn"}:
                left = _unary("bitnot", left, 128)
                left, right = right, left
                operation = "and"
            else:
                operation = (
                    "xor"
                    if mnemonic in {"xorps", "xorpd", "pxor"}
                    else "and"
                    if mnemonic in {"andps", "andpd", "pand"}
                    else "or"
                )
            value = _binary(operation, left, right, 128)
            self._write_operand(
                state, operands[0], value, instruction, emitted, collect=collect
            )
            return True

        lane_operations = {
            "paddb": ("add", 8),
            "paddw": ("add", 16),
            "paddd": ("add", 32),
            "paddq": ("add", 64),
            "psubb": ("sub", 8),
            "psubw": ("sub", 16),
            "psubd": ("sub", 32),
            "psubq": ("sub", 64),
            "pmullw": ("mul", 16),
            "pcmpeqb": ("eq", 8),
            "pcmpeqw": ("eq", 16),
            "pcmpeqd": ("eq", 32),
            "pcmpeqq": ("eq", 64),
            "pminsb": ("smin", 8),
            "pminsw": ("smin", 16),
            "pminsd": ("smin", 32),
            "pmaxsb": ("smax", 8),
            "pmaxsw": ("smax", 16),
            "pmaxsd": ("smax", 32),
        }
        if mnemonic in lane_operations and len(operands) >= 2:
            operation, lane_width = lane_operations[mnemonic]
            if len(operands) >= 3:
                left_operand, right_operand = operands[-2], operands[-1]
            else:
                left_operand, right_operand = operands[0], operands[1]
            left = self._read_operand(state, left_operand, instruction)
            right = self._read_operand(state, right_operand, instruction)
            value = _simd_lane_binary(operation, left, right, lane_width)
            self._write_operand(
                state, operands[0], value, instruction, emitted, collect=collect
            )
            return True

        if mnemonic in {"pshufd", "vpshufd"} and len(operands) >= 3:
            source = self._read_operand(state, operands[-2], instruction)
            immediate = self._read_operand(state, operands[-1], instruction)
            value = _simd_shuffle_dwords(source, immediate)
            self._write_operand(
                state, operands[0], value, instruction, emitted, collect=collect
            )
            return True

        if mnemonic in {"psrldq", "pslldq"} and len(operands) >= 2:
            source = self._read_operand(state, operands[0], instruction)
            immediate = self._read_operand(state, operands[1], instruction)
            value = _simd_shift_bytes(source, immediate, left=mnemonic == "pslldq")
            self._write_operand(
                state, operands[0], value, instruction, emitted, collect=collect
            )
            return True
        return False

    def _execute_string(
        self,
        state: _State,
        instruction: Instruction,
        decoded: _Decoded,
        emitted: list[str],
        *,
        collect: bool,
    ) -> bool:
        mnemonic = decoded.mnemonic
        if any(
            operand.kind == "reg" and re.fullmatch(r"xmm\d+", operand.reg)
            for operand in decoded.operands
        ):
            return False
        sizes = {"b": 1, "w": 2, "d": 4, "q": 8}
        operation = next(
            (
                prefix
                for prefix in ("movs", "stos", "lods", "cmps", "scas")
                if mnemonic.startswith(prefix)
            ),
            None,
        )
        if operation is None:
            return False
        suffix = mnemonic[len(operation) :]
        if suffix not in sizes:
            return False
        repeated = bool(decoded.repeat)
        if not repeated and not any(
            operand.kind == "mem" for operand in decoded.operands
        ):
            return False

        size = sizes[suffix]
        width = size * 8
        type_name = _unsigned_type(width)
        source_register = "rsi" if self.bits == 64 else "esi"
        destination_register = "rdi" if self.bits == 64 else "edi"
        count_register = "rcx" if self.bits == 64 else "ecx"
        source = self._read_register(state, source_register, instruction)
        destination = self._read_register(state, destination_register, instruction)
        count = self._read_register(state, count_register, instruction)
        direction = state.direction_flag
        delta = (
            _binary("mul", count, _const(size, self.bits), self.bits)
            if repeated
            else _const(size, self.bits)
        )
        direction_sign = -1 if direction == 1 else 1

        def emit(text: str) -> None:
            if collect:
                emitted.append(f"/* {instruction.address:#x} */ {text}")

        def advance(register: str, pointer: _Expr, amount: _Expr) -> None:
            if direction is None:
                value = _var(
                    f"after_string_{instruction.address:X}_{register}", self.bits
                )
            elif direction_sign < 0:
                value = _binary("sub", pointer, amount, self.bits)
            else:
                value = _binary("add", pointer, amount, self.bits)
            self._write_register(state, register, value, mark_argument=False)

        def read_memory(pointer: _Expr, register: str) -> _Expr:
            address = self._sleigh_address(pointer)
            stack_offset = self._sleigh_stack_offset(address)
            value = (
                self._read_stack_value(state, stack_offset, width)
                if stack_offset is not None
                else self._read_absolute_memory(state, address, width)
            )
            if self._paramid_recording_enabled:
                self._record_pcode_memory_load(
                    value,
                    address,
                    f"memory[{register}]",
                    (register,),
                    instruction,
                )
            return value

        def write_memory(value: _Expr, pointer: _Expr, register: str) -> None:
            if repeated and count.kind == "const" and int(count.value) == 0:
                return
            address = self._sleigh_address(pointer)
            if repeated and count.kind != "const":
                state.memory.clear()
                state.stack.clear()
            else:
                stack_offset = self._sleigh_stack_offset(address)
                if stack_offset is not None:
                    self._write_stack_value(state, stack_offset, width, value)
                else:
                    self._write_absolute_memory(state, address, width, value)
            self._record_pcode_memory_store(
                value,
                address,
                f"memory[{register}]",
                (register,),
                instruction,
                width,
            )

        if operation == "movs":
            loaded = read_memory(source, source_register)
            write_memory(loaded, destination, destination_register)
            if repeated and direction is not None:
                index = f"rep_i_{instruction.address:X}"
                sign = "-" if direction == 1 else ""
                emit(
                    f"for (uint32_t {index} = 0; {index} < {self._render(count)}; ++{index}) "
                    f"(({type_name} *)({self._render(destination)}))[{sign}{index}] = "
                    f"((const {type_name} *)({self._render(source)}))[{sign}{index}];"
                )
            elif repeated:
                emit("/* repeated string copy; direction flag is unknown */")
            else:
                emit(
                    f"*({type_name} *)({self._render(destination)}) = {self._render(loaded)};"
                )
            advance(source_register, source, delta)
            advance(destination_register, destination, delta)
            if repeated:
                self._write_register(
                    state, count_register, _const(0, self.bits), mark_argument=False
                )
            return True

        if operation == "stos":
            accumulator = {8: "al", 16: "ax", 32: "eax", 64: "rax"}[width]
            value = self._read_register(state, accumulator, instruction)
            write_memory(value, destination, destination_register)
            if repeated and direction is None:
                emit("/* repeated stos; direction flag is unknown */")
            elif repeated:
                index = f"rep_i_{instruction.address:X}"
                sign = "-" if direction == 1 else ""
                emit(
                    f"for (uint32_t {index} = 0; {index} < {self._render(count)}; ++{index}) "
                    f"(({type_name} *)({self._render(destination)}))[{sign}{index}] = "
                    f"({_unsigned_type(width)})({self._render(value)});"
                )
            else:
                emit(
                    f"*({type_name} *)({self._render(destination)}) = "
                    f"({_unsigned_type(width)})({self._render(value)});"
                )
            advance(destination_register, destination, delta)
            if repeated:
                self._write_register(
                    state, count_register, _const(0, self.bits), mark_argument=False
                )
            return True

        if operation == "lods":
            accumulator = {8: "al", 16: "ax", 32: "eax", 64: "rax"}[width]
            if repeated:
                value = _var(f"rep_lods_result_{instruction.address:X}", width)
                if self._paramid_recording_enabled:
                    self._record_pcode_memory_load(
                        value,
                        source,
                        f"memory[{source_register}]",
                        (source_register,),
                        instruction,
                    )
                self._write_register(state, accumulator, value, mark_argument=False)
                self._write_register(
                    state, count_register, _const(0, self.bits), mark_argument=False
                )
            else:
                value = read_memory(source, source_register)
                self._write_register(state, accumulator, value, mark_argument=False)
            advance(source_register, source, delta)
            if repeated:
                emit("/* repeated lods result is represented symbolically */")
            return True

        if operation in {"cmps", "scas"}:
            if operation == "cmps":
                left = read_memory(source, source_register)
                right = read_memory(destination, destination_register)
            else:
                accumulator = {8: "al", 16: "ax", 32: "eax", 64: "rax"}[width]
                left = self._read_register(state, accumulator, instruction)
                right = read_memory(destination, destination_register)
            if repeated:
                left = _var(f"rep_{operation}_left_{instruction.address:X}", width)
                right = _var(f"rep_{operation}_right_{instruction.address:X}", width)
                count_after = _var(
                    f"rep_{operation}_count_{instruction.address:X}", self.bits
                )
                self._write_register(
                    state, count_register, count_after, mark_argument=False
                )
                emit(
                    f"/* {decoded.repeat} {mnemonic}: final comparison and remaining count are symbolic */"
                )
            elif operation == "cmps":
                advance(source_register, source, delta)
                advance(destination_register, destination, delta)
            else:
                advance(destination_register, destination, delta)
            difference = _binary("sub", left, right, width)
            arithmetic_flags = self._arithmetic_flags(
                "sub", left, right, difference, width
            )
            state.flags = _Flags(
                "cmp",
                left,
                right,
                difference,
                width,
                arithmetic_flags.carry,
                arithmetic_flags.overflow,
                arithmetic_flags.parity,
            )
            if repeated and operation == "cmps":
                self._write_register(
                    state,
                    source_register,
                    _var(f"rep_cmps_src_{instruction.address:X}", self.bits),
                    mark_argument=False,
                )
                self._write_register(
                    state,
                    destination_register,
                    _var(f"rep_cmps_dst_{instruction.address:X}", self.bits),
                    mark_argument=False,
                )
            elif repeated and operation == "scas":
                self._write_register(
                    state,
                    destination_register,
                    _var(f"rep_scas_dst_{instruction.address:X}", self.bits),
                    mark_argument=False,
                )
            return True
        return False

    def _read_memory(
        self, state: _State, operand: _Operand, instruction: Instruction
    ) -> _Expr:
        width = operand.size * 8
        offset = self._stack_offset(operand, state)
        if offset is not None:
            value = self._read_stack_value(state, offset, width)
            self._record_parameter_sources(
                value,
                f"stack-live-in-read:{offset:+#x}",
                width,
                instruction=instruction,
            )
            if self._paramid_recording_enabled:
                self._record_pcode_memory_load(
                    value,
                    self._memory_address(operand, state, instruction),
                    self._memory_location(operand, state, instruction),
                    self._memory_address_registers(operand),
                    instruction,
                )
            return value
        address = self._memory_address(operand, state, instruction)
        value = self._read_absolute_memory(state, address, width)
        if self._paramid_recording_enabled:
            self._record_pcode_memory_load(
                value,
                address,
                self._memory_location(operand, state, instruction),
                self._memory_address_registers(operand),
                instruction,
            )
        return value

    def _memory_address(
        self, operand: _Operand, state: _State, instruction: Instruction
    ) -> _Expr:
        offset = self._stack_offset(operand, state)
        if offset is not None:
            return _Expr(
                "address", value=("stack", self._stack_name(offset)), bits=self.bits
            )
        if operand.base == "rip":
            address = _Expr(
                "address",
                value=("absolute", instruction.next_address + operand.displacement),
                bits=self.bits,
            )
            if operand.segment:
                return _Expr(
                    "segment_address",
                    value=operand.segment,
                    args=(address,),
                    bits=self.bits,
                )
            return address
        if not operand.base and not operand.index:
            address = _Expr(
                "address",
                value=("absolute", operand.displacement & ((1 << self.bits) - 1)),
                bits=self.bits,
            )
            if operand.segment:
                return _Expr(
                    "segment_address",
                    value=operand.segment,
                    args=(address,),
                    bits=self.bits,
                )
            return address

        parts: list[_Expr] = []
        if operand.base:
            parts.append(
                self._read_register(
                    state, operand.base, instruction, use_kind="indirect"
                )
            )
        if operand.index:
            index = self._read_register(
                state, operand.index, instruction, use_kind="indirect"
            )
            if operand.scale != 1:
                index = _binary(
                    "mul", index, _const(operand.scale, self.bits), self.bits
                )
            parts.append(index)
        if operand.displacement:
            parts.append(_const(operand.displacement, self.bits))
        address = parts[0] if parts else _const(operand.displacement, self.bits)
        for part in parts[1:]:
            address = _binary("add", address, part, self.bits)
        if operand.segment:
            address = _Expr(
                "segment_address",
                value=operand.segment,
                args=(address,),
                bits=self.bits,
            )
        return address

    @staticmethod
    def _sleigh_lock_userop_name(operation) -> str | None:
        """Name the LOCK/UNLOCK userops in the packaged x86 SLEIGH specs.

        The local x86 and x86-64 languages assign these userops indices 0x11
        and 0x12. Other CALLOTHER operations are rejected unless a narrowly
        modeled local userop handler recognizes them.
        """
        if (
            operation.opcode != "CALLOTHER"
            or operation.output is not None
            or not operation.inputs
            or operation.inputs[0].space != "const"
        ):
            return None
        return {0x11: "LOCK", 0x12: "UNLOCK"}.get(operation.inputs[0].offset)

    @staticmethod
    def _sleigh_syscall_userop(operation) -> bool:
        """True for the x86-64 `syscall` userop (index 5 in the packaged SLEIGH).

        Verdad Ghidra 12.2 (corpus libc, s33): `syscall(); return 0xba;`. It is a
        plain statement, not a LOCK/UNLOCK marker, so it must not enter
        `_sleigh_lock_userop_name` (that set requires exactly LOCK and UNLOCK).
        """
        return (
            operation.opcode == "CALLOTHER"
            and operation.output is None
            and bool(operation.inputs)
            and operation.inputs[0].space == "const"
            and operation.inputs[0].offset == 5
        )

    @staticmethod
    def _sleigh_round_userop_name(operation) -> str | None:
        if (
            operation.opcode != "CALLOTHER"
            or not operation.inputs
            or operation.inputs[0].space != "const"
        ):
            return None
        return {
            0xE7: "roundps",
            0xE8: "roundss",
            0xE9: "roundpd",
            0xEA: "roundsd",
        }.get(operation.inputs[0].offset)

    @classmethod
    def _sleigh_lock_marker_positions(
        cls, operations: tuple
    ) -> tuple[int, int] | tuple[()] | None:
        """Validate the paired LOCK/UNLOCK delimiters in an atomic p-code op."""
        markers = [
            (index, name)
            for index, operation in enumerate(operations)
            if (name := cls._sleigh_lock_userop_name(operation)) is not None
        ]
        if not markers:
            return ()
        non_marker_ops = [
            index
            for index, operation in enumerate(operations)
            if operation.opcode != "IMARK"
        ]
        if (
            len(markers) != 2
            or [name for _index, name in markers] != ["LOCK", "UNLOCK"]
            or not non_marker_ops
            or markers[0][0] != non_marker_ops[0]
            or markers[1][0] != non_marker_ops[-1]
        ):
            return None
        return markers[0][0], markers[1][0]

    def _execute_sleigh_semantics(
        self,
        state: _State,
        instruction: Instruction,
        emitted: list[str],
        *,
        collect: bool,
    ) -> bool:
        """Lift a supported SLEIGH p-code sequence into symbolic state.

        The handwritten lifters above remain preferable for ABI-sensitive
        cases such as calls, returns, and x87. This interpreter handles generic
        integer p-code, ordinary memory operations, and bounded internal control
        flow for instructions that do not have a dedicated semantic lifter yet.
        """
        sleigh = self._sleigh_instruction_by_address.get(instruction.address)
        if sleigh is None or sleigh.error or not sleigh.ops:
            return False
        operations = sleigh.ops
        if any(
            operation.opcode not in self._SLEIGH_OPCODES for operation in operations
        ):
            return False
        for operation in operations:
            if operation.opcode == "CALLOTHER":
                if self._sleigh_lock_userop_name(operation) is not None:
                    continue
                if self._sleigh_syscall_userop(operation):
                    continue
                round_name = self._sleigh_round_userop_name(operation)
                if (
                    round_name is None
                    or len(operation.inputs) != 4
                    or operation.output is None
                    or operation.output.space != "register"
                    or not re.fullmatch(r"xmm\d+", operation.output.display.lower())
                    or operation.output.size_bits != 128
                    or operation.inputs[3].space != "const"
                    or operation.inputs[3].offset & 0x4
                ):
                    return False
                continue
            expected_arity = self._SLEIGH_ARITIES.get(operation.opcode)
            if expected_arity is not None and len(operation.inputs) != expected_arity:
                return False
            if operation.opcode == "LOAD":
                if (
                    len(operation.inputs) != 2
                    or operation.inputs[0].space != "const"
                    or operation.output is None
                ):
                    return False
            elif operation.opcode == "STORE":
                if (
                    len(operation.inputs) != 3
                    or operation.inputs[0].space != "const"
                    or operation.output is not None
                ):
                    return False
            elif operation.opcode == "SUBPIECE":
                if len(operation.inputs) != 2 or operation.inputs[1].space != "const":
                    return False
            elif operation.opcode in {"BRANCH", "CBRANCH"}:
                target = operation.inputs[0]
                if (
                    operation.output is not None
                    or target.space not in {"const", "ram"}
                    or (
                        target.space == "ram"
                        and target.offset != instruction.next_address
                    )
                ):
                    return False
            elif (
                operation.opcode not in {"IMARK", "CALLOTHER"}
                and operation.output is None
            ):
                return False

        lock_markers = self._sleigh_lock_marker_positions(operations)
        if lock_markers is None:
            return False
        if any(operation.opcode in {"BRANCH", "CBRANCH"} for operation in operations):
            if lock_markers:
                lock_index, unlock_index = lock_markers
                for index, operation in enumerate(operations):
                    if operation.opcode not in {"BRANCH", "CBRANCH"}:
                        continue
                    target = index + _signed_value(
                        operation.inputs[0].offset,
                        operation.inputs[0].size_bits,
                    )
                    if not lock_index < target <= unlock_index:
                        return False
            return self._execute_branched_sleigh_semantics(
                state,
                instruction,
                operations,
                emitted,
                collect=collect,
                lock_markers=lock_markers,
            )

        scratch: dict[tuple[str, int, int], _Expr] = {}
        flag_updates: dict[str, _Expr] = {}
        load_temps: dict[tuple[_Expr, int], _Expr] = {}
        previous_flags = state.flags
        for operation in operations:
            opcode = operation.opcode
            if opcode == "IMARK":
                continue
            if opcode == "CALLOTHER":
                if self._sleigh_syscall_userop(operation):
                    if collect:
                        emitted.append("syscall();")
                    continue
                marker = self._sleigh_lock_userop_name(operation)
                if marker is not None:
                    if collect:
                        emitted.append(f"/* {instruction.address:#x} */ {marker}();")
                    continue
                round_name = self._sleigh_round_userop_name(operation)
                if round_name is None or operation.output is None:
                    return False
                values = self._read_sleigh_round_userop_values(
                    state, operation, scratch, instruction, round_name
                )
                value = self._evaluate_sleigh_round_userop(
                    round_name, values, operation.output.size_bits
                )
                if value is None:
                    return False
            elif opcode == "STORE":
                load_temps.clear()
                address = self._read_sleigh_varnode(
                    state, operation.inputs[1], scratch, instruction
                )
                value = self._read_sleigh_varnode(
                    state, operation.inputs[2], scratch, instruction
                )
                self._sleigh_store(
                    state,
                    address,
                    value,
                    operation.inputs[2].size_bits,
                    instruction,
                    emitted,
                    collect=collect,
                )
                continue
            elif opcode == "LOAD":
                address = self._read_sleigh_varnode(
                    state, operation.inputs[1], scratch, instruction
                )
                assert operation.output is not None
                value = self._sleigh_load(
                    state,
                    address,
                    operation.output.size_bits,
                    instruction,
                )
                stack_offset = self._sleigh_stack_offset(address)
                if collect and stack_offset is None:
                    size_bits = operation.output.size_bits
                    cached = load_temps.get((address, size_bits))
                    if cached is not None:
                        # Same address and size already materialized in this
                        # instruction with no intervening store: the p-code
                        # reads the same memory value.
                        value = cached
                    else:
                        source = self._render(value)
                        name = (
                            f"pcode_load_{size_bits}_{instruction.address:X}_"
                            f"{operation.sequence}"
                        )
                        emitted.append(f"{name} = {source};")
                        value = _var(name, size_bits)
                        load_temps[(address, size_bits)] = value
            else:
                values = tuple(
                    self._read_sleigh_varnode(state, varnode, scratch, instruction)
                    for varnode in operation.inputs
                )
                assert operation.output is not None
                value = self._evaluate_sleigh_operation(
                    opcode, values, operation.output.size_bits
                )
                if value is None:
                    return False
            output = operation.output
            assert output is not None
            value = _resize(value, output.size_bits)
            self._write_sleigh_varnode_scratch(scratch, output, value)
            if output.space == "register":
                register_name = output.display.lower()
                if register_name in self._PCODE_FLAG_NAMES:
                    flag_updates[register_name] = value
                    self._record_pcode_register_definition(
                        register_name, value, output.size_bits, instruction
                    )
                else:
                    self._write_sleigh_register(
                        state, register_name, value, output.size_bits, instruction
                    )
            elif output.space == "ram":
                self._sleigh_store(
                    state,
                    _const(output.offset, self.bits),
                    value,
                    output.size_bits,
                    instruction,
                    emitted,
                    collect=collect,
                )

        if flag_updates:
            state.flags = self._sleigh_flags_after_pcode(
                previous_flags, flag_updates, instruction
            )
        return True

    def _execute_branched_sleigh_semantics(
        self,
        state: _State,
        instruction: Instruction,
        operations: tuple,
        emitted: list[str],
        *,
        collect: bool,
        lock_markers: tuple[int, ...] = (),
    ) -> bool:
        """Interpret internal p-code branches with bounded symbolic path splitting.

        This covers control flow *inside one SLEIGH translation* (for example
        the bit-scan loops used by BSF/BSR). Machine-level branches remain the
        recovered CFG's responsibility. Memory effects are staged per path and
        committed to the output only after every path completes successfully.
        """
        for operation in operations:
            if operation.opcode == "IMARK":
                continue
            for index, varnode in enumerate(operation.inputs):
                if (
                    varnode.space == "ram"
                    and operation.opcode in {"BRANCH", "CBRANCH"}
                    and index == 0
                    and varnode.offset != instruction.next_address
                ):
                    return False
            if operation.output is not None and operation.output.space not in {
                "unique",
                "register",
                "ram",
            }:
                return False

        initial = state.copy()
        original_recording = self._paramid_recording_enabled
        used_before = set(self._used_parameter_names)
        evidence_before = {
            name: set(evidence) for name, evidence in self._parameter_evidence.items()
        }
        widths_before = {
            name: set(widths) for name, widths in self._parameter_read_widths.items()
        }
        self._paramid_recording_enabled = False
        worklist = [_SleighExecutionPath(0, initial.copy(), {}, {}, _const(1, 1))]
        completed: list[_SleighExecutionPath] = []
        memory_reads: dict[tuple[_Expr, _Expr], tuple[_Expr, _Expr, str]] = {}
        load_snapshots: list[tuple[_Expr, _Expr, _Expr, _Expr, int, str]] = []
        load_snapshot_indices: dict[tuple[_Expr, _Expr, int, int], int] = {}
        load_index = 0
        max_paths = max(128, self.bits + 16)
        max_steps = max(4096, len(operations) * (self.bits + 1) * 8)
        failed = False

        try:
            while worklist and not failed:
                path = worklist.pop()
                while path.pc < len(operations):
                    if path.steps >= max_steps:
                        failed = True
                        break
                    operation = operations[path.pc]
                    index = path.pc
                    path.pc += 1
                    path.steps += 1
                    opcode = operation.opcode
                    if opcode == "IMARK":
                        continue
                    if opcode == "CALLOTHER":
                        if self._sleigh_lock_userop_name(operation) is not None:
                            continue
                        if self._sleigh_syscall_userop(operation):
                            continue
                        round_name = self._sleigh_round_userop_name(operation)
                        if round_name is None or operation.output is None:
                            failed = True
                            break
                        values = self._read_sleigh_round_userop_values(
                            path.state,
                            operation,
                            path.scratch,
                            instruction,
                            round_name,
                        )
                        value = self._evaluate_sleigh_round_userop(
                            round_name, values, operation.output.size_bits
                        )
                        if value is None:
                            failed = True
                            break
                        output = operation.output
                        value = _resize(value, output.size_bits)
                        self._write_sleigh_varnode_scratch(path.scratch, output, value)
                        if output.space == "register":
                            self._write_sleigh_register(
                                path.state,
                                output.display.lower(),
                                value,
                                output.size_bits,
                                instruction,
                            )
                        continue
                    if opcode in {"BRANCH", "CBRANCH"}:
                        branch_target = operation.inputs[0]
                        if branch_target.space == "ram":
                            if branch_target.offset != instruction.next_address:
                                failed = True
                                break
                            target = len(operations)
                        else:
                            branch_offset = _signed_value(
                                branch_target.offset, branch_target.size_bits
                            )
                            target = index + branch_offset
                        if target < 0 or target > len(operations):
                            failed = True
                            break
                        if opcode == "BRANCH":
                            path.pc = target
                            continue

                        raw_condition = self._read_sleigh_varnode(
                            path.state,
                            operation.inputs[1],
                            path.scratch,
                            instruction,
                        )
                        raw_condition = _unwrap_sleigh_boolean(raw_condition)
                        condition = _binary(
                            "ne", raw_condition, _const(0, raw_condition.bits), 1
                        )
                        if condition.kind == "const":
                            if int(condition.value) != 0:
                                path.pc = target
                            continue

                        true_condition = _combine_sleigh_path_condition(
                            path.condition, condition
                        )
                        false_condition = _combine_sleigh_path_condition(
                            path.condition, _unary("boolnot", condition, 1)
                        )
                        true_path = _copy_sleigh_execution_path(
                            path, target, true_condition
                        )
                        false_path = _copy_sleigh_execution_path(
                            path, path.pc, false_condition
                        )
                        _add_sleigh_branch_fact(true_path, condition, True)
                        _add_sleigh_branch_fact(false_path, condition, False)
                        if _sleigh_path_constraints_consistent(false_path):
                            worklist.append(false_path)
                        if _sleigh_path_constraints_consistent(true_path):
                            worklist.append(true_path)
                        if len(worklist) + len(completed) > max_paths:
                            failed = True
                        break

                    if opcode == "STORE":
                        address = self._read_sleigh_varnode(
                            path.state,
                            operation.inputs[1],
                            path.scratch,
                            instruction,
                        )
                        stored_value = self._read_sleigh_varnode(
                            path.state,
                            operation.inputs[2],
                            path.scratch,
                            instruction,
                        )
                        size_bits = operation.inputs[2].size_bits
                        stack_offset = self._sleigh_stack_offset(address)
                        self._sleigh_store(
                            path.state,
                            address,
                            stored_value,
                            size_bits,
                            instruction,
                            [],
                            collect=False,
                        )
                        path.memory_epoch += 1
                        store_address = (
                            address
                            if stack_offset is not None
                            else self._sleigh_address(address)
                        )
                        location = (
                            f"stack[{stack_offset:+#x}]"
                            if stack_offset is not None
                            else f"memory[{self._render(store_address)}]"
                        )
                        path.memory_stores.append(
                            (
                                path.condition,
                                store_address,
                                _resize(stored_value, size_bits),
                                size_bits,
                                location,
                            )
                        )
                        continue

                    if opcode == "LOAD":
                        assert operation.output is not None
                        address = self._read_sleigh_varnode(
                            path.state,
                            operation.inputs[1],
                            path.scratch,
                            instruction,
                        )
                        value = self._sleigh_load(
                            path.state,
                            address,
                            operation.output.size_bits,
                            instruction,
                        )
                        stack_offset = self._sleigh_stack_offset(address)
                        load_address = (
                            address
                            if stack_offset is not None
                            else self._sleigh_address(address)
                        )
                        location = (
                            f"stack[{stack_offset:+#x}]"
                            if stack_offset is not None
                            else f"memory[{self._render(load_address)}]"
                        )
                        memory_reads[(load_address, value)] = (
                            load_address,
                            value,
                            location,
                        )
                        if collect and stack_offset is None:
                            snapshot_key = (
                                load_address,
                                value,
                                operation.output.size_bits,
                                path.memory_epoch,
                            )
                            snapshot_index = load_snapshot_indices.get(snapshot_key)
                            if snapshot_index is None:
                                name = (
                                    f"pcode_load_{operation.output.size_bits}_"
                                    f"{instruction.address:X}_{load_index}"
                                )
                                load_index += 1
                                temporary = _var(name, operation.output.size_bits)
                                load_snapshot_indices[snapshot_key] = len(
                                    load_snapshots
                                )
                                load_snapshots.append(
                                    (
                                        path.condition,
                                        load_address,
                                        value,
                                        temporary,
                                        operation.output.size_bits,
                                        location,
                                    )
                                )
                            else:
                                snapshot = load_snapshots[snapshot_index]
                                temporary = snapshot[3]
                                load_snapshots[snapshot_index] = (
                                    _combine_sleigh_path_condition_or(
                                        snapshot[0], path.condition
                                    ),
                                    *snapshot[1:],
                                )
                            value = temporary
                    else:
                        values_list = []
                        for varnode in operation.inputs:
                            operand_value = self._read_sleigh_varnode(
                                path.state, varnode, path.scratch, instruction
                            )
                            if varnode.space == "ram":
                                address = self._sleigh_address(
                                    _const(varnode.offset, self.bits)
                                )
                                location = f"memory[{self._render(address)}]"
                                memory_reads[(address, operand_value)] = (
                                    address,
                                    operand_value,
                                    location,
                                )
                                if collect:
                                    snapshot_key = (
                                        address,
                                        operand_value,
                                        varnode.size_bits,
                                        path.memory_epoch,
                                    )
                                    snapshot_index = load_snapshot_indices.get(
                                        snapshot_key
                                    )
                                    if snapshot_index is None:
                                        name = (
                                            f"pcode_load_{varnode.size_bits}_"
                                            f"{instruction.address:X}_{load_index}"
                                        )
                                        load_index += 1
                                        temporary = _var(name, varnode.size_bits)
                                        load_snapshot_indices[snapshot_key] = len(
                                            load_snapshots
                                        )
                                        load_snapshots.append(
                                            (
                                                path.condition,
                                                address,
                                                operand_value,
                                                temporary,
                                                varnode.size_bits,
                                                location,
                                            )
                                        )
                                    else:
                                        snapshot = load_snapshots[snapshot_index]
                                        temporary = snapshot[3]
                                        load_snapshots[snapshot_index] = (
                                            _combine_sleigh_path_condition_or(
                                                snapshot[0], path.condition
                                            ),
                                            *snapshot[1:],
                                        )
                                    operand_value = temporary
                            values_list.append(operand_value)
                        assert operation.output is not None
                        value = self._evaluate_sleigh_operation(
                            opcode, tuple(values_list), operation.output.size_bits
                        )
                    if value is None:
                        failed = True
                        break
                    output = operation.output
                    value = _resize(value, output.size_bits)
                    self._write_sleigh_varnode_scratch(path.scratch, output, value)
                    if output.space == "ram":
                        address = _const(output.offset, self.bits)
                        self._sleigh_store(
                            path.state,
                            address,
                            value,
                            output.size_bits,
                            instruction,
                            [],
                            collect=False,
                        )
                        path.memory_epoch += 1
                        stack_offset = self._sleigh_stack_offset(address)
                        store_address = (
                            address
                            if stack_offset is not None
                            else self._sleigh_address(address)
                        )
                        location = (
                            f"stack[{stack_offset:+#x}]"
                            if stack_offset is not None
                            else f"memory[{self._render(store_address)}]"
                        )
                        path.memory_stores.append(
                            (
                                path.condition,
                                store_address,
                                _resize(value, output.size_bits),
                                output.size_bits,
                                location,
                            )
                        )
                        continue
                    if output.space == "register":
                        register_name = output.display.lower()
                        if register_name in self._PCODE_FLAG_NAMES:
                            path.flag_updates[register_name] = value
                        else:
                            self._write_sleigh_register(
                                path.state,
                                register_name,
                                value,
                                output.size_bits,
                                instruction,
                            )
                if failed:
                    break
                if path.pc >= len(operations):
                    path.state.flags = self._sleigh_flags_after_pcode(
                        initial.flags, path.flag_updates, instruction
                    )
                    completed.append(path)
                    if len(completed) > max_paths:
                        failed = True

            if not completed:
                failed = True
            if failed:
                self._used_parameter_names = used_before
                self._parameter_evidence = defaultdict(set, evidence_before)
                self._parameter_read_widths = defaultdict(set, widths_before)
                return False
        finally:
            self._paramid_recording_enabled = original_recording

        memory_writes = {
            store: store for path in completed for store in path.memory_stores
        }
        merged = self._merge_sleigh_execution_paths(initial, completed, instruction)
        self._summarize_sleigh_bit_scan(merged, initial, instruction, load_snapshots)
        state.__dict__.update(merged.__dict__)
        if original_recording:
            self._record_branched_sleigh_register_effects(
                initial,
                state,
                operations,
                instruction,
                tuple(memory_reads.values()),
                tuple(memory_writes.values()),
            )
        if collect:
            if lock_markers:
                emitted.append(f"/* {instruction.address:#x} */ LOCK();")
            for (
                condition,
                _address,
                loaded_value,
                temporary,
                _size_bits,
                _location,
            ) in load_snapshots:
                if condition.kind == "const" and int(condition.value) == 0:
                    continue
                source = self._render(loaded_value)
                assignment = f"{temporary.value} = {source};"
                if condition.kind != "const":
                    assignment = f"if ({self._render(condition)}) {assignment}"
                emitted.append(assignment)
            for (
                condition,
                address,
                value,
                size_bits,
                location,
            ) in memory_writes.values():
                if location.startswith("stack[") or (
                    condition.kind == "const" and int(condition.value) == 0
                ):
                    continue
                store = self._render_store(address, size_bits, value)
                if condition.kind != "const":
                    store = f"if ({self._render(condition)}) {store}"
                emitted.append(store)
            if lock_markers:
                emitted.append(f"/* {instruction.address:#x} */ UNLOCK();")
        return True

    def _merge_sleigh_execution_paths(
        self,
        initial: _State,
        paths: list[_SleighExecutionPath],
        instruction: Instruction,
    ) -> _State:
        merged = initial.copy()

        def merge_expression(get_value, fallback: _Expr) -> _Expr:
            result = fallback
            for path in reversed(paths):
                candidate = get_value(path.state)
                result = _select(
                    path.condition,
                    candidate,
                    result,
                    max(1, candidate.bits, result.bits),
                )
            return result

        def merge_mapping(name: str, fallback_for) -> None:
            initial_mapping = getattr(initial, name)
            merged_mapping = getattr(merged, name)
            keys = set(initial_mapping).union(
                *(getattr(path.state, name).keys() for path in paths)
            )
            for key in keys:
                fallback = initial_mapping.get(key)
                if fallback is None:
                    fallback = fallback_for(key, paths)
                base_value = getattr(paths[0].state, name).get(key, fallback)
                value = merge_expression(
                    lambda path_state, key=key, fallback=fallback: getattr(
                        path_state, name
                    ).get(key, fallback),
                    base_value,
                )
                if key in initial_mapping or value != fallback:
                    merged_mapping[key] = value
                else:
                    merged_mapping.pop(key, None)

        merge_mapping(
            "registers",
            lambda family, _paths: self._initial_register(family),
        )
        merge_mapping(
            "pcode_registers",
            lambda name, path_list: _var(
                f"in_{_c_identifier(name)}",
                next(
                    (
                        value.bits
                        for path in path_list
                        if (value := path.state.pcode_registers.get(name)) is not None
                    ),
                    self.bits,
                ),
            ),
        )
        merge_mapping(
            "mmx_registers",
            lambda name, _paths: _var(f"in_{name}", 64),
        )
        merge_mapping(
            "xmm_registers",
            lambda name, _paths: self._initial_xmm_register(name),
        )

        stack_boundaries = {
            boundary
            for candidate in (initial, *(path.state for path in paths))
            for offset, width in candidate.stack
            for boundary in (offset, offset + (width + 7) // 8)
        }
        ordered_boundaries = sorted(stack_boundaries)
        for start, end in itertools.pairwise(ordered_boundaries):
            if end <= start:
                continue
            width = (end - start) * 8
            fallback = self._read_stack_value(initial, start, width)
            if not any(
                self._stack_has_written(candidate, start, width)
                for candidate in (initial, *(path.state for path in paths))
            ):
                continue
            value = fallback
            for path in reversed(paths):
                candidate = self._read_stack_value(path.state, start, width)
                value = _select(
                    path.condition,
                    candidate,
                    value,
                    max(1, candidate.bits, value.bits),
                )
            self._write_stack_value(merged, start, width, value)

        memory_states = (initial, *(path.state for path in paths))
        memory_boundaries = {
            boundary
            for candidate in memory_states
            for offset, width in candidate.memory
            for boundary in (offset, offset + (width + 7) // 8)
        }
        for start, end in itertools.pairwise(sorted(memory_boundaries)):
            if end <= start:
                continue
            width = (end - start) * 8
            if not any(
                self._memory_has_written(candidate, start, width)
                for candidate in memory_states
            ):
                continue
            address = _Expr("address", value=("absolute", start), bits=self.bits)
            fallback = self._read_absolute_memory(initial, address, width)
            value = fallback
            for path in reversed(paths):
                candidate = self._read_absolute_memory(path.state, address, width)
                value = _select(
                    path.condition,
                    candidate,
                    value,
                    max(1, candidate.bits, value.bits),
                )
            self._write_absolute_memory(merged, address, width, value)

        xmm_names = set(initial.xmm_widths).union(
            *(path.state.xmm_widths.keys() for path in paths)
        )
        for name in xmm_names:
            widths = {path.state.xmm_widths.get(name, 128) for path in paths}
            merged.xmm_widths[name] = widths.pop() if len(widths) == 1 else 128

        flags = [path.state.flags for path in paths]
        if all(flag == flags[0] for flag in flags):
            merged.flags = flags[0]
        elif any(flag is not None for flag in flags):

            def merge_flag(name: str) -> _Expr:
                fallback = self._sleigh_flag_value(paths[0].state.flags, name)
                return merge_expression(
                    lambda path_state: self._sleigh_flag_value(path_state.flags, name),
                    fallback,
                )

            merged.flags = _Flags(
                "pcode",
                bits=self.bits,
                carry=merge_flag("cf"),
                zero=merge_flag("zf"),
                sign=merge_flag("sf"),
                overflow=merge_flag("of"),
                parity=merge_flag("pf"),
            )

        x87_depths = {len(path.state.x87_stack) for path in paths}
        if len(x87_depths) == 1:
            merged.x87_stack = [
                merge_expression(
                    lambda path_state, index=index: path_state.x87_stack[index],
                    paths[0].state.x87_stack[index],
                )
                for index in range(next(iter(x87_depths)))
            ]
        else:
            merged.x87_stack = [
                _var(f"unknown_x87_st{index}_loc_{instruction.address:X}", 80)
                for index in range(max(x87_depths, default=0))
            ]
        merged.x87_flags = (
            paths[0].state.x87_flags
            if all(path.state.x87_flags == paths[0].state.x87_flags for path in paths)
            else None
        )
        merged.x87_status_flags = (
            paths[0].state.x87_status_flags
            if all(
                path.state.x87_status_flags == paths[0].state.x87_status_flags
                for path in paths
            )
            else None
        )
        for attribute in ("direction_flag", "stack_delta", "frame_delta"):
            values = {getattr(path.state, attribute) for path in paths}
            setattr(merged, attribute, values.pop() if len(values) == 1 else None)
        pending_pushes = {tuple(path.state.pending_pushes) for path in paths}
        merged.pending_pushes = (
            list(pending_pushes.pop()) if len(pending_pushes) == 1 else []
        )
        merged.dirty_arguments = set().union(
            *(path.state.dirty_arguments for path in paths)
        )
        return merged

    def _summarize_sleigh_bit_scan(
        self,
        state: _State,
        initial: _State,
        instruction: Instruction,
        load_snapshots: list[tuple[_Expr, _Expr, _Expr, _Expr, int, str]],
    ) -> None:
        decoded = self._decode(instruction)
        if (
            decoded.mnemonic not in {"bsf", "bsr"}
            or len(decoded.operands) != 2
            or decoded.operands[0].kind != "reg"
            or decoded.operands[1].kind not in {"reg", "mem"}
        ):
            return
        original_recording = self._paramid_recording_enabled
        original_instruction = self._current_instruction
        self._paramid_recording_enabled = False
        self._current_instruction = None
        try:
            source_snapshot = next(
                (
                    snapshot[3]
                    for snapshot in load_snapshots
                    if decoded.operands[1].kind == "mem"
                    and snapshot[4] == decoded.operands[1].size * 8
                ),
                None,
            )
            source = source_snapshot or self._read_operand(
                initial.copy(), decoded.operands[1], instruction
            )
            if source.kind == "const":
                return
            result = _Expr(
                "pcode_builtin",
                decoded.mnemonic,
                args=(source,),
                bits=decoded.operands[0].size * 8,
            )
            self._write_sleigh_register(
                state,
                decoded.operands[0].reg,
                result,
                decoded.operands[0].size * 8,
                instruction,
            )
        finally:
            self._paramid_recording_enabled = original_recording
            self._current_instruction = original_instruction

    def _record_branched_sleigh_register_effects(
        self,
        initial: _State,
        final: _State,
        operations: tuple,
        instruction: Instruction,
        memory_reads: tuple[tuple[_Expr, _Expr, str], ...],
        memory_writes: tuple[tuple[_Expr, _Expr, _Expr, int, str], ...],
    ) -> None:
        written_registers: set[tuple[str, int, int]] = set()
        read_registers: dict[tuple[str, int, int], SleighVarnode] = {}
        for operation in operations:
            if operation.opcode == "IMARK":
                continue
            for varnode in operation.inputs:
                key = _sleigh_varnode_key(varnode)
                if varnode.space == "register" and key not in written_registers:
                    read_registers.setdefault(key, varnode)
            if operation.output is not None and operation.output.space == "register":
                written_registers.add(_sleigh_varnode_key(operation.output))
        self._current_pcode_read_nodes.clear()
        for address, value, location in memory_reads:
            self._record_pcode_memory_load(value, address, location, (), instruction)
        for varnode in read_registers.values():
            self._read_sleigh_varnode(initial, varnode, {}, instruction)
        inputs = tuple(self._current_pcode_read_nodes)
        for _, address, value, size_bits, location in memory_writes:
            self._record_pcode_memory_store(
                value, address, location, (), instruction, size_bits
            )

        for family in set(initial.registers).union(final.registers):
            old = initial.registers.get(family, self._initial_register(family))
            value = final.registers.get(family, self._initial_register(family))
            if value != old:
                self._record_pcode_register_definition(
                    family, value, value.bits, instruction, input_nodes=inputs
                )
        for name in set(initial.pcode_registers).union(final.pcode_registers):
            old = initial.pcode_registers.get(name)
            value = final.pcode_registers.get(name)
            if value is not None and value != old:
                self._record_pcode_register_definition(
                    name, value, value.bits, instruction, input_nodes=inputs
                )
        for name in set(initial.mmx_registers).union(final.mmx_registers):
            old = initial.mmx_registers.get(name, _var(f"in_{name}", 64))
            value = final.mmx_registers.get(name, _var(f"in_{name}", 64))
            if value != old:
                self._record_pcode_register_definition(
                    name, value, value.bits, instruction, input_nodes=inputs
                )
        for name in set(initial.xmm_registers).union(final.xmm_registers):
            old = initial.xmm_registers.get(name, self._initial_xmm_register(name))
            value = final.xmm_registers.get(name, self._initial_xmm_register(name))
            if value != old:
                self._record_pcode_register_definition(
                    name, value, value.bits, instruction, input_nodes=inputs
                )
        flag_names = {"cf", "zf", "sf", "of", "pf"}
        for name in flag_names:
            old = self._sleigh_flag_value(initial.flags, name)
            value = self._sleigh_flag_value(final.flags, name)
            if value != old:
                self._record_pcode_register_definition(
                    name, value, 1, instruction, input_nodes=inputs
                )
        self._current_pcode_read_nodes.clear()

    def _sleigh_flags_after_pcode(
        self,
        previous_flags: _Flags | None,
        flag_updates: dict[str, _Expr],
        instruction: Instruction,
    ) -> _Flags | None:
        if not flag_updates:
            return previous_flags
        preserve_unwritten = (
            self._decode(instruction).mnemonic in self._SLEIGH_PRESERVED_FLAG_MNEMONICS
        )

        def updated_flag(name: str) -> _Expr:
            value = flag_updates.get(name)
            if value is not None:
                return value
            if preserve_unwritten:
                return self._sleigh_flag_value(previous_flags, name)
            return _var(f"flag_{name}_{instruction.address:X}", 1)

        return _Flags(
            "pcode",
            bits=self.bits,
            carry=updated_flag("cf"),
            zero=updated_flag("zf"),
            sign=updated_flag("sf"),
            overflow=updated_flag("of"),
            parity=updated_flag("pf"),
        )

    def _read_sleigh_round_userop_values(
        self,
        state: _State,
        operation,
        scratch: dict[tuple[str, int, int], _Expr],
        instruction: Instruction,
        name: str,
    ) -> tuple[_Expr, ...]:
        values = []
        scalar = name.endswith(("ss", "sd"))
        for index, varnode in enumerate(operation.inputs[1:]):
            if index == 0 and not scalar:
                # Packed ROUND* replaces every lane; its destination is not read.
                values.append(_const(0, varnode.size_bits))
                continue
            # Scalar ROUND* preserves the high destination lanes.  Do not
            # count that implementation-only read as a live-in unless a later
            # instruction actually consumes those preserved lanes.
            value = self._read_sleigh_varnode(
                state,
                varnode,
                scratch,
                instruction,
                track_parameter_sources=index != 0,
            )
            values.append(value)
        return tuple(values)

    def _evaluate_sleigh_round_userop(
        self, name: str, values: tuple[_Expr, ...], output_bits: int
    ) -> _Expr | None:
        if len(values) != 3 or output_bits != 128 or values[2].kind != "const":
            return None
        destination, source, immediate = values
        control = int(immediate.value)
        if control & 0x4:
            return None
        mode = {0: "round", 1: "floor", 2: "ceil", 3: "trunc"}[control & 0x3]
        lane_bits = 32 if name.endswith(("ps", "ss")) else 64
        scalar = name.endswith(("ss", "sd"))
        if destination.bits < 128:
            return None
        result = _resize(destination, 128) if scalar else _const(0, 128)
        lane_count = 1 if scalar else 128 // lane_bits
        if source.bits < lane_count * lane_bits:
            return None
        for lane in range(lane_count):
            offset = lane * lane_bits
            lane_value = _extract(source, offset, lane_bits)
            floating = _simd_float(lane_value, lane_bits)
            rounded = _fp_unary(mode, floating)
            raw_result = _fp_to_bits(rounded, lane_bits)
            result = _insert_bits(result, raw_result, offset, lane_bits, 128)
        return result

    def _evaluate_sleigh_operation(
        self, opcode: str, values: tuple[_Expr, ...], output_bits: int
    ) -> _Expr | None:
        if opcode in {"COPY", "INT_ZEXT", "INT_SEXT"} and len(values) == 1:
            if opcode == "INT_SEXT":
                return _sign_extend(values[0], output_bits)
            if opcode == "INT_ZEXT":
                return _zero_extend(values[0], output_bits)
            return _resize(values[0], output_bits)
        if opcode in {"INT_2COMP", "INT_NEGATE", "BOOL_NEGATE"} and len(values) == 1:
            operator = {
                "INT_2COMP": "neg",
                "INT_NEGATE": "bitnot",
                "BOOL_NEGATE": "boolnot",
            }[opcode]
            return _unary(operator, values[0], output_bits)
        if opcode == "SUBPIECE" and len(values) == 2:
            return _extract(values[0], int(values[1].value) * 8, output_bits)
        if opcode == "PIECE" and len(values) == 2:
            return _concat(values[0], values[1], values[1].bits)
        if opcode in {"POPCOUNT", "LZCOUNT"} and len(values) == 1:
            source = values[0]
            if source.kind == "const":
                raw = int(source.value) & _mask(source.bits)
                result = (
                    raw.bit_count()
                    if opcode == "POPCOUNT"
                    else source.bits - raw.bit_length()
                )
                return _const(result, output_bits)
            return _Expr(
                "pcode_builtin",
                "popcount" if opcode == "POPCOUNT" else "lzcount",
                args=(source,),
                bits=output_bits,
            )
        if (
            opcode
            in {
                "FLOAT_EQUAL",
                "FLOAT_NOTEQUAL",
                "FLOAT_LESS",
                "FLOAT_LESSEQUAL",
            }
            and len(values) == 2
        ):
            if any(value.bits not in {32, 64} for value in values):
                return None
            comparison = {
                "FLOAT_EQUAL": "eq",
                "FLOAT_NOTEQUAL": "ne",
                "FLOAT_LESS": "lt",
                "FLOAT_LESSEQUAL": "le",
            }[opcode]
            left, right = (_simd_float(value, value.bits) for value in values)
            return _fp_compare(comparison, left, right)
        if opcode in {"FLOAT_ADD", "FLOAT_DIV", "FLOAT_MULT", "FLOAT_SUB"}:
            if (
                len(values) != 2
                or output_bits not in {32, 64, 80}
                or any(value.bits not in {32, 64, 80} for value in values)
            ):
                return None
            operation = {
                "FLOAT_ADD": "add",
                "FLOAT_DIV": "div",
                "FLOAT_MULT": "mul",
                "FLOAT_SUB": "sub",
            }[opcode]
            left, right = (_simd_float(value, value.bits) for value in values)
            return _fp_to_bits(_fp_binary(operation, left, right), output_bits)
        if opcode == "FLOAT_NAN" and len(values) == 1:
            if values[0].bits not in {32, 64, 80}:
                return None
            return _fp_is_nan(_simd_float(values[0], values[0].bits))
        if opcode in {"FLOAT_NEG", "FLOAT_ABS", "FLOAT_SQRT"} and len(values) == 1:
            if values[0].bits not in {32, 64, 80} or output_bits not in {32, 64, 80}:
                return None
            operation = {
                "FLOAT_NEG": "neg",
                "FLOAT_ABS": "abs",
                "FLOAT_SQRT": "sqrt",
            }[opcode]
            source = _simd_float(values[0], values[0].bits)
            return _fp_to_bits(_fp_unary(operation, source), output_bits)
        if opcode == "FLOAT_INT2FLOAT" and len(values) == 1:
            if values[0].bits > 64 or output_bits not in {32, 64, 80}:
                return None
            return _fp_to_bits(_fp_from_integer(values[0]), output_bits)
        if opcode == "FLOAT_FLOAT2FLOAT" and len(values) == 1:
            if values[0].bits not in {32, 64, 80} or output_bits not in {32, 64, 80}:
                return None
            source = _simd_float(values[0], values[0].bits)
            cast = _Expr("fp_cast", output_bits, args=(source,), bits=80)
            return _fp_to_bits(cast, output_bits)
        if opcode == "FLOAT_TRUNC" and len(values) == 1:
            if values[0].bits not in {32, 64, 80} or output_bits not in {8, 16, 32, 64}:
                return None
            return _simd_cvtt_to_int(values[0], output_bits, input_bits=values[0].bits)
        if opcode in {"FLOAT_CEIL", "FLOAT_FLOOR", "FLOAT_ROUND"} and len(values) == 1:
            if values[0].bits not in {32, 64, 80} or output_bits not in {32, 64, 80}:
                return None
            operation = {
                "FLOAT_CEIL": "ceil",
                "FLOAT_FLOOR": "floor",
                "FLOAT_ROUND": "round",
            }[opcode]
            source = _simd_float(values[0], values[0].bits)
            return _fp_to_bits(_fp_unary(operation, source), output_bits)

        binary = {
            "INT_ADD": "add",
            "INT_SUB": "sub",
            "INT_MULT": "mul",
            "INT_DIV": "udiv",
            "INT_SDIV": "sdiv",
            "INT_REM": "urem",
            "INT_SREM": "srem",
            "INT_AND": "and",
            "INT_OR": "or",
            "INT_XOR": "xor",
            "INT_LEFT": "shl",
            "INT_RIGHT": "lshr",
            "INT_SRIGHT": "ashr",
            "INT_EQUAL": "eq",
            "INT_NOTEQUAL": "ne",
            "INT_LESS": "ult",
            "INT_LESSEQUAL": "ule",
            "INT_SLESS": "slt",
            "INT_SLESSEQUAL": "sle",
            "BOOL_AND": "land",
            "BOOL_OR": "lor",
            "BOOL_XOR": "xor",
        }
        if opcode in {"INT_LEFT", "INT_RIGHT", "INT_SRIGHT"} and len(values) == 2:
            source, amount = values
            if amount.kind == "const":
                shift = int(amount.value)
                if shift >= source.bits:
                    if opcode == "INT_SRIGHT":
                        sign = _binary("slt", source, _const(0, source.bits), 1)
                        return _unary("neg", _resize(sign, output_bits), output_bits)
                    return _const(0, output_bits)
                return _binary(binary[opcode], source, amount, output_bits)
            shifted = _binary(binary[opcode], source, amount, output_bits)
            in_range = _binary("ult", amount, _const(source.bits, amount.bits), 1)
            if opcode == "INT_SRIGHT":
                sign = _binary("slt", source, _const(0, source.bits), 1)
                too_large = _unary("neg", _resize(sign, output_bits), output_bits)
            else:
                too_large = _const(0, output_bits)
            return _select(in_range, shifted, too_large, output_bits)
        if opcode in binary and len(values) == 2:
            return _binary(binary[opcode], values[0], values[1], output_bits)
        if opcode in {"INT_CARRY", "INT_SCARRY", "INT_SBORROW"} and len(values) == 2:
            bits = max(values[0].bits, values[1].bits)
            kind = "sub" if opcode == "INT_SBORROW" else "add"
            result = _binary(kind, values[0], values[1], bits)
            if opcode == "INT_CARRY":
                wide_bits = bits + 1
                wide_result = _binary(
                    "add",
                    _zero_extend(values[0], wide_bits),
                    _zero_extend(values[1], wide_bits),
                    wide_bits,
                )
                return _extract(wide_result, bits, output_bits)
            flags = self._arithmetic_flags(kind, values[0], values[1], result, bits)
            return flags.overflow or _var("flag_of", output_bits)
        return None

    def _read_sleigh_unique(
        self,
        scratch: dict[tuple[str, int, int], _Expr],
        varnode: SleighVarnode,
        instruction: Instruction,
    ) -> _Expr:
        offset = varnode.offset
        size_bytes = varnode.size
        end = offset + size_bytes
        exact = scratch.get(_sleigh_varnode_key(varnode))
        if exact is not None:
            return _resize(exact, varnode.size_bits)
        for (space, stored_offset, stored_size), stored_value in scratch.items():
            if (
                space == "unique"
                and stored_offset <= offset
                and stored_offset + stored_size >= end
            ):
                return _extract(
                    stored_value,
                    (offset - stored_offset) * 8,
                    varnode.size_bits,
                )
        byte_values: list[_Expr] = []
        for byte_offset in range(offset, end):
            stored = next(
                (
                    (stored_offset, stored_size, value)
                    for (space, stored_offset, stored_size), value in scratch.items()
                    if space == "unique"
                    and stored_offset <= byte_offset < stored_offset + stored_size
                ),
                None,
            )
            if stored is None:
                byte_values.append(
                    _var(f"pcode_tmp_{instruction.address:X}_{byte_offset:X}", 8)
                )
            else:
                stored_offset, _stored_size, value = stored
                byte_values.append(
                    _extract(value, (byte_offset - stored_offset) * 8, 8)
                )
        value = byte_values[-1]
        for byte_value in reversed(byte_values[:-1]):
            value = _concat(value, byte_value, byte_value.bits)
        self._write_sleigh_varnode_scratch(scratch, varnode, value)
        return _resize(value, varnode.size_bits)

    @staticmethod
    def _write_sleigh_varnode_scratch(
        scratch: dict[tuple[str, int, int], _Expr],
        varnode: SleighVarnode,
        value: _Expr,
    ) -> None:
        key = _sleigh_varnode_key(varnode)
        value = _resize(value, varnode.size_bits)
        if varnode.space != "unique":
            scratch[key] = value
            return
        offset = varnode.offset
        end = offset + varnode.size
        remaining: dict[tuple[str, int, int], _Expr] = {}
        for (space, stored_offset, stored_size), stored_value in scratch.items():
            stored_end = stored_offset + stored_size
            if space != "unique" or stored_end <= offset or stored_offset >= end:
                remaining[(space, stored_offset, stored_size)] = stored_value
                continue
            if stored_offset < offset:
                left_size = offset - stored_offset
                remaining[(space, stored_offset, left_size)] = _extract(
                    stored_value, 0, left_size * 8
                )
            if stored_end > end:
                right_offset = end
                right_size = stored_end - end
                remaining[(space, right_offset, right_size)] = _extract(
                    stored_value,
                    (right_offset - stored_offset) * 8,
                    right_size * 8,
                )
        remaining[key] = value
        scratch.clear()
        scratch.update(remaining)

    def _read_sleigh_varnode(
        self,
        state: _State,
        varnode: SleighVarnode,
        scratch: dict[tuple[str, int, int], _Expr],
        instruction: Instruction,
        *,
        track_parameter_sources: bool = True,
    ) -> _Expr:
        size_bits = max(1, varnode.size_bits)
        if varnode.space == "const":
            return _const(varnode.offset, size_bits)
        key = _sleigh_varnode_key(varnode)
        if varnode.space in {"register", "ram"} and key in scratch:
            value = scratch[key]
            if varnode.space == "register":
                name = varnode.display.lower()
                alias = self._register_alias(name)
                vector_slice = self._sleigh_vector_register_slice(name)
                register = (
                    alias[0]
                    if alias is not None
                    else vector_slice[0]
                    if vector_slice is not None
                    else name
                )
                if track_parameter_sources:
                    self._record_pcode_register_read(
                        register, value, size_bits, instruction
                    )
            return _resize(value, size_bits)
        if varnode.space == "unique":
            return self._read_sleigh_unique(scratch, varnode, instruction)
        if varnode.space == "register":
            name = varnode.display.lower()
            if name in self._PCODE_FLAG_NAMES:
                return self._sleigh_flag_value(state.flags, name)
            if self._register_alias(name) is not None:
                return _resize(self._read_register(state, name, instruction), size_bits)
            vector_slice = self._sleigh_vector_register_slice(name)
            if vector_slice is not None:
                register, offset, slice_bits = vector_slice
                vector = state.xmm_registers.get(
                    register, self._initial_xmm_register(register)
                )
                value = _extract(vector, offset, min(slice_bits, size_bits))
                sources = self._record_parameter_sources(
                    value,
                    f"vector-live-in-read:{register}",
                    size_bits,
                    instruction=instruction,
                    use_kind="direct" if track_parameter_sources else "none",
                )
                if track_parameter_sources:
                    self._record_pcode_register_read(
                        register, value, size_bits, instruction
                    )
                expected = self._calling_convention.vector_parameter_name(register)
                if expected is not None and track_parameter_sources:
                    state.dirty_arguments.add(register)
                    if expected in sources:
                        self._note_vector_parameter_type(
                            register, instruction, expected
                        )
                return _resize(value, size_bits)
            if re.fullmatch(r"mm[0-7]", name):
                value = state.mmx_registers.get(name, _var(f"in_{name}", 64))
                self._record_pcode_register_read(name, value, size_bits, instruction)
                self._record_parameter_sources(
                    value,
                    f"register-read:{name}",
                    size_bits,
                    instruction=instruction,
                )
                return _resize(value, size_bits)
            if re.fullmatch(r"xmm\d+", name):
                value = state.xmm_registers.get(name, self._initial_xmm_register(name))
                sources = self._record_parameter_sources(
                    value,
                    f"vector-live-in-read:{name}",
                    size_bits,
                    instruction=instruction,
                    use_kind="direct" if track_parameter_sources else "none",
                )
                if track_parameter_sources:
                    self._record_pcode_register_read(
                        name, value, size_bits, instruction
                    )
                expected = self._calling_convention.vector_parameter_name(name)
                if (
                    track_parameter_sources
                    and expected is not None
                    and expected in sources
                ):
                    state.dirty_arguments.add(name)
                    self._note_vector_parameter_type(name, instruction, expected)
                return _resize(value, size_bits)
            if re.fullmatch(r"ymm\d+", name):
                value = state.pcode_registers.get(name)
                if value is None:
                    xmm_name = "xmm" + name[3:]
                    low = state.xmm_registers.get(
                        xmm_name, self._initial_xmm_register(xmm_name)
                    )
                    high_bits = max(1, size_bits - low.bits)
                    high = _var(f"in_{name}_hi", high_bits)
                    value = _concat(high, low, low.bits)
                self._record_pcode_register_read(name, value, size_bits, instruction)
                return _resize(value, size_bits)
            value = state.pcode_registers.get(
                name, _var(f"in_{_c_identifier(name)}", size_bits)
            )
            self._record_pcode_register_read(name, value, size_bits, instruction)
            return _resize(value, size_bits)
        if varnode.space == "ram":
            return self._sleigh_load(
                state, _const(varnode.offset, self.bits), size_bits, instruction
            )
        return _var(f"unknown_{varnode.space}_{varnode.offset:X}", size_bits)

    def _write_sleigh_register(
        self,
        state: _State,
        name: str,
        value: _Expr,
        size_bits: int,
        instruction: Instruction,
    ) -> None:
        alias = self._register_alias(name)
        if alias is not None:
            family = alias[0]
            old_stack_delta = state.stack_delta
            self._write_register(state, name, value)
            stack_family = "rsp" if self.bits == 64 else "esp"
            if family == stack_family:
                new_delta = self._sleigh_stack_offset(value)
                state.stack_delta = new_delta
                if new_delta is None or old_stack_delta != new_delta:
                    state.pending_pushes.clear()
            elif family == ("rbp" if self.bits == 64 else "ebp"):
                state.frame_delta = self._sleigh_stack_offset(value)
            return
        vector_slice = self._sleigh_vector_register_slice(name)
        if vector_slice is not None:
            register, offset, slice_bits = vector_slice
            old_value = state.xmm_registers.get(
                register, self._initial_xmm_register(register)
            )
            width = min(slice_bits, size_bits)
            updated = _insert_bits(old_value, value, offset, width, 128)
            state.xmm_registers[register] = updated
            state.xmm_widths[register] = max(
                state.xmm_widths.get(register, 0), offset + width
            )
            if register in self._tracked_argument_registers:
                state.dirty_arguments.add(register)
            self._record_pcode_register_definition(register, updated, 128, instruction)
            return
        if re.fullmatch(r"mm[0-7]", name):
            state.mmx_registers[name] = _resize(value, 64)
            self._record_pcode_register_definition(
                name, state.mmx_registers[name], 64, instruction
            )
            return
        if re.fullmatch(r"xmm\d+", name):
            old_value = state.xmm_registers.get(name, self._initial_xmm_register(name))
            if size_bits < 128:
                updated = _insert_bits(old_value, value, 0, size_bits, 128)
            else:
                updated = _resize(value, 128)
            state.xmm_registers[name] = updated
            state.xmm_widths[name] = min(size_bits, 128)
            if name in self._tracked_argument_registers:
                state.dirty_arguments.add(name)
            self._record_pcode_register_definition(name, updated, 128, instruction)
            return
        if re.fullmatch(r"ymm\d+", name) and size_bits >= 256:
            state.pcode_registers[name] = _resize(value, size_bits)
            xmm_name = "xmm" + name[3:]
            state.xmm_registers[xmm_name] = _extract(value, 0, 128)
            state.xmm_widths[xmm_name] = 128
            self._record_pcode_register_definition(
                name, state.pcode_registers[name], size_bits, instruction
            )
            return
        state.pcode_registers[name] = _resize(value, size_bits)
        self._record_pcode_register_definition(
            name, state.pcode_registers[name], size_bits, instruction
        )

    def _sleigh_stack_offset(self, expression: _Expr) -> int | None:
        if expression.kind == "stack_pointer":
            return int(expression.value)
        if expression.kind != "op" or len(expression.args) != 2:
            return None
        operation = str(expression.value)
        left, right = expression.args
        if operation == "add":
            if left.kind == "stack_pointer" and right.kind == "const":
                return int(left.value) + int(right.value)
            if right.kind == "stack_pointer" and left.kind == "const":
                return int(right.value) + int(left.value)
        if (
            operation == "sub"
            and left.kind == "stack_pointer"
            and right.kind == "const"
        ):
            return int(left.value) - int(right.value)
        return None

    def _sleigh_address(self, expression: _Expr) -> _Expr:
        if expression.kind == "const":
            return _Expr(
                "address",
                value=("absolute", int(expression.value) & _mask(self.bits)),
                bits=self.bits,
            )
        return expression

    def _sleigh_load(
        self,
        state: _State,
        address: _Expr,
        size_bits: int,
        instruction: Instruction,
    ) -> _Expr:
        offset = self._sleigh_stack_offset(address)
        if offset is not None:
            value = self._read_stack_value(state, offset, size_bits)
            location = f"stack[{offset:+#x}]"
            self._record_parameter_sources(
                value,
                f"stack-live-in-read:{offset:+#x}",
                size_bits,
                instruction=instruction,
                use_kind="direct",
            )
        else:
            address = self._sleigh_address(address)
            value = self._read_absolute_memory(state, address, size_bits)
            location = f"memory[{self._render(address)}]"
            self._record_parameter_sources(
                address,
                "sleigh-memory-address",
                self.bits,
                instruction=instruction,
                use_kind="indirect",
            )
        self._record_pcode_memory_load(value, address, location, (), instruction)
        return _resize(value, size_bits)

    def _sleigh_store(
        self,
        state: _State,
        address: _Expr,
        value: _Expr,
        size_bits: int,
        instruction: Instruction,
        emitted: list[str],
        *,
        collect: bool,
    ) -> None:
        value = _resize(value, size_bits)
        offset = self._sleigh_stack_offset(address)
        self._record_parameter_sources(
            value,
            "sleigh-memory-store-value",
            size_bits,
            instruction=instruction,
            use_kind="direct",
        )
        if offset is not None:
            self._write_stack_value(state, offset, size_bits, value)
            self._record_pcode_memory_store(
                value,
                address,
                f"stack[{offset:+#x}]",
                (),
                instruction,
                size_bits,
            )
            return
        address = self._sleigh_address(address)
        self._write_absolute_memory(state, address, size_bits, value)
        location = f"memory[{self._render(address)}]"
        self._record_pcode_memory_store(
            value, address, location, (), instruction, size_bits
        )
        if collect:
            emitted.append(self._render_store(address, size_bits, value))

    def _sleigh_flag_value(self, flags: _Flags | None, name: str) -> _Expr:
        name = name.lower()
        if flags is None:
            return _var(f"flag_{name}", 1)
        pcode_field = {
            "cf": flags.carry,
            "zf": flags.zero,
            "sf": flags.sign,
            "of": flags.overflow,
            "pf": flags.parity,
        }.get(name)
        if flags.kind == "pcode" and pcode_field is not None:
            return pcode_field
        if name == "cf":
            return self._carry_flag(flags)
        if name == "of":
            return flags.overflow or _var("flag_of", 1)
        if name == "pf":
            if flags.parity is not None:
                return flags.parity
            return (
                _parity(flags.result)
                if flags.result is not None
                else _var("flag_pf", 1)
            )
        if name == "zf":
            if (
                flags.kind == "cmp"
                and flags.left is not None
                and flags.right is not None
            ):
                return _binary("eq", flags.left, flags.right, 1)
            if flags.result is not None:
                return _binary("eq", flags.result, _const(0, flags.bits), 1)
        if name == "sf" and flags.result is not None:
            return _binary("slt", flags.result, _const(0, flags.bits), 1)
        return _var(f"flag_{name}", 1)

    def _execute_instruction(
        self,
        state: _State,
        instruction: Instruction,
        *,
        collect: bool,
    ) -> list[str]:
        decoded = self._decode(instruction)
        mnemonic = decoded.mnemonic
        operands = decoded.operands
        emitted: list[str] = []

        def emit(text: str) -> None:
            if collect:
                emitted.append(f"/* {instruction.address:#x} */ {text}")

        if mnemonic in {"nop", "endbr32", "endbr64", "fnop"}:
            return emitted

        if instruction.is_return or mnemonic.startswith("ret"):
            return_family = self._calling_convention.integer_return_registers[0]
            initial_result = self._initial_register(return_family, self.bits)
            result = state.registers.get(return_family, initial_result)
            if self._x86_process_entry:
                return self._emit_entry_return(
                    state, return_family, result, initial_result, instruction, emitted, collect
                )
            call_result = (
                result.kind == "var"
                and re.fullmatch(r"call_result_[0-9A-F]+", str(result.value))
                and self._return_value_used_by_callers is False
            )
            xmm_result = None
            xmm_type = None
            if self.bits == 64:
                xmm_value = state.xmm_registers.get("xmm0")
                if (
                    xmm_value is not None
                    and xmm_value != self._initial_xmm_register("xmm0")
                    and not (
                        xmm_value.kind == "var"
                        and str(xmm_value.value).startswith("after_call_")
                    )
                    and (
                        self._callers_use_register_before_write(self._function, "xmm0")
                        is True
                        or (
                            self._callers_use_register_before_write(self._function, "xmm0")
                            is None
                            and result == initial_result
                            and state.xmm_widths.get("xmm0", 128) in {32, 64}
                        )
                    )
                ):
                    xmm_width = state.xmm_widths.get("xmm0", 128)
                    if xmm_width in {32, 64}:
                        xmm_result = _simd_float(
                            _extract(xmm_value, 0, xmm_width), xmm_width
                        )
                        xmm_type = "float" if xmm_width == 32 else "double"
                    else:
                        xmm_result = xmm_value
                        xmm_type = "__m128"
            wide_result = None
            wide_type = None
            if result != initial_result and not call_result:
                high_register = next(
                    (
                        register
                        for register in self._calling_convention.integer_return_registers[
                            1:
                        ]
                        if register in {"edx", "rdx"}
                    ),
                    None,
                )
                if high_register is not None:
                    # Verdad Ghidra 12.2 (corpus libc, s33, h006/C): comprobar si
                    # el registro alto fue escrito NO debe registrar una lectura
                    # de 64 bits de la entrada (`param_3` pasaba a `long`). Sin
                    # escritura no hay entrada en `state.registers`.
                    high_value = state.registers.get(high_register)
                    if (
                        high_value is not None
                        and self._callers_use_register_pair_before_write(
                            self._function, return_family, high_register
                        )
                        is True
                    ):
                        low_bits = self.bits
                        wide_result = _concat(high_value, result, low_bits)
                        wide_type = "uint64_t" if self.bits == 32 else "__uint128_t"
            if xmm_result is not None:
                self._record_pcode_register_read(
                    "xmm0", xmm_result, max(1, xmm_result.bits), instruction
                )
                self._record_parameter_sources(
                    xmm_result,
                    "returned-from-function",
                    xmm_result.bits,
                    instruction=instruction,
                    use_kind="return",
                )
                emit(f"return {self._render(xmm_result)};")
                if collect:
                    self._saw_value_return = True
                    self._return_type = xmm_type
            elif wide_result is not None:
                self._record_pcode_register_read(
                    return_family, result, max(1, result.bits), instruction
                )
                if high_register is not None:
                    self._record_pcode_register_read(
                        high_register, high_value, max(1, high_value.bits), instruction
                    )
                self._record_parameter_sources(
                    wide_result,
                    "returned-from-function",
                    wide_result.bits,
                    instruction=instruction,
                    use_kind="return",
                )
                emit(f"return {self._render(wide_result)};")
                if collect:
                    self._saw_value_return = True
                    self._return_type = wide_type
            elif (
                result != initial_result
                and not call_result
                and not (
                    _mentions_initial_rax(result)
                    and _function_uses_x87(getattr(self._function, "instructions", None))
                )
                and _function_writes_register_family(
                    getattr(self._function, "instructions", None), return_family
                )
            ):
                # Verdad Ghidra 12.2 (libm, x87): una funcion con x87 cuyo
                # registro de retorno solo contiene la entrada `in_RAX` (escrituras
                # parciales de ax tras fnstsw) no devuelve valor: `void fn(void)`.
                self._record_pcode_register_read(
                    return_family, result, max(1, result.bits), instruction
                )
                self._record_parameter_sources(
                    result,
                    "returned-from-function",
                    result.bits,
                    instruction=instruction,
                    use_kind="return",
                )
                return_tree = _strip_return_widening(result)
                emit(f"return {self._render(return_tree)};")
                if not getattr(self, "_x86_process_entry", False):
                    self._pending_entry_return = self._render(return_tree)
                if collect:
                    self._saw_value_return = True
                    # Ghidra's DataTypeAnalysis: un valor devuelto producido
                    # por un op booloutput (comparaciones) tipa el registro de
                    # retorno como bool (verdad Ghidra 12.2: `bool processEntry
                    # entry(void) { ... return in_RDI == 0; }`, el mismo
                    # boolean_return() ya portado para ARM).
                    if (
                        return_tree.kind == "op"
                        and str(return_tree.value) in _BOOL_OUTPUT_OPS
                    ) or (
                        # Verdad Ghidra 12.2 (corpus libc, s33, c096):
                        # `bVar1 = true; if (p != 0) bVar1 = (*p == 0); return
                        # bVar1;` es `bool`: un phi de constantes 0/1 con una
                        # comparacion en una rama.
                        not getattr(self, "_x86_process_entry", False)
                        and self._bool_phi_return(return_tree)
                    ):
                        self._return_type = "bool"
                    else:
                        # Width of the returned value, not the register bank
                        # (Ghidra's DataTypeAnalysis returns int for a 4-byte
                        # eax result on x86-64).  El ancho real de la escritura
                        # al registro de retorno manda: `lea eax, [rdi - 0x10];
                        # ret` tipa el retorno como `int` (verdad Ghidra 12.2:
                        # `int fsub16(int param_1) { return param_1 + -0x10;
                        # }`).  El tipo entero por defecto de Ghidra es CON
                        # SIGNO (`int`/`long`); `uint`/`ulong` solo cuando el
                        # uso es unsigned.
                        write_bits = _return_register_write_bits(
                            getattr(self._function, "instructions", None),
                            return_family,
                        )
                        ret_bits = write_bits or result.bits or self.bits
                        def _narrow16(node):
                            while node.kind in ("zext", "sext", "cast") and node.args:
                                node = node.args[0]
                            return node.bits == 16 or (
                                node.kind == "load" and getattr(node, "bits", 0) == 16
                            )
                        if (
                            return_tree.kind == "op"
                            and return_tree.value == "and"
                            and ret_bits == 32
                            and len(return_tree.args) == 2
                            and any(
                                a.kind == "const" and int(a.value) <= 0xFFFF
                                for a in return_tree.args
                            )
                            and any(
                                _narrow16(a) for a in return_tree.args
                                if a.kind != "const"
                            )
                            and not getattr(self, "_x86_process_entry", False)
                        ):
                            # Verdad Ghidra 12.2 (corpus libc, s33): `movzx eax,
                            # word [..]; and eax,0x800; ret` -> `ushort fn(...)`.
                            # Si otro retorno ya fijo un tipo de 32 bits, Ghidra
                            # unifica en `uint` (libm/wcfuncs_l: `uint fn(...)`).
                            if str(getattr(self, "_return_type", "") or "") not in {"uint", "int", "ulong", "long"}:
                                self._return_type = "ushort"
                        elif (
                            ret_bits == 64
                            and not getattr(self, "_x86_process_entry", False)
                            and (
                                _contains_unsigned_bitop(return_tree)
                                or (
                                    return_tree.kind == "unary"
                                    and return_tree.value == "bitnot"
                                )
                            )
                        ):
                            # Verdad Ghidra 12.2 (corpus libc, s33, c043/c089):
                            # un retorno de 64 bits con and/or/xor/desplazamiento
                            # logico es `ulong`, no `long`. Vivo (s34):
                            # `not rax; ret` -> `ulong fn(ulong)` tambien.
                            self._return_type = "ulong"
                        elif (
                            (
                                return_tree.kind == "op"
                                and return_tree.value in {"and", "or", "xor", "lshr"}
                                or return_tree.kind == "select"
                                and len(return_tree.args) == 3
                                and any(
                                    _contains_unsigned_bitop(a)
                                    for a in return_tree.args[1:]
                                )
                                or any(
                                    _strip_casts(a).kind == "op"
                                    and _strip_casts(a).value in {"and", "or", "xor", "lshr"}
                                    for a in (self._phi_values(return_tree) or ())
                                )
                            )
                            and ret_bits == 32
                            and not getattr(self, "_x86_process_entry", False)
                        ):
                            # Verdad Ghidra 12.2 (corpus libc, s33): el resultado
                            # bit a bit o de desplazamiento logico es `uint` (`and
                            # eax,0x100f; ret` -> `uint fn(...)`), no `int`.
                            self._return_type = "uint"
                        elif (
                            return_tree.kind == "unary"
                            and return_tree.value == "bitnot"
                            and ret_bits == 32
                            and not getattr(self, "_x86_process_entry", False)
                        ):
                            # Verdad Ghidra 12.2 (vivo, s34): `not eax; ret`
                            # -> `uint fn(uint)` y `~(a & b)` -> `uint`, no
                            # `int` (gemelo de 64 bits arriba).
                            self._return_type = "uint"
                        elif (
                            return_tree.kind == "op"
                            and return_tree.value in {"div", "udiv", "sdiv"}
                            and ret_bits in (32, 64)
                            and not getattr(self, "_x86_process_entry", False)
                            and not _mentions_initial_rax(return_tree)
                        ):
                            # Verdad Ghidra 12.2 (vivo, s34): a 64 bits el
                            # cociente de `div` es `ulong` (`xor edx,edx;
                            # mov rax,rdi; div rcx; ret`) y el de `idiv`
                            # es `long`; a 32 bits Ghidra modela el par
                            # edx:eax (cociente:resto) como `[16]` tanto
                            # para `div` como para `idiv`.
                            if ret_bits == 32:
                                self._return_type = "undefined1 [16]"
                            elif return_tree.value in {"div", "udiv"}:
                                self._return_type = "ulong"
                            else:
                                self._return_type = "long"
                        elif (
                            return_tree.kind == "load"
                            and ret_bits in (32, 64)
                            and not getattr(self, "_x86_process_entry", False)
                            and self._return_register_dedicated_final_copy()
                            and self._atomic_cmpxchg_signedness() is not None
                        ):
                            # Verdad Ghidra 12.2 (vivo, s34): en un bucle CAS
                            # el valor devuelto es el viejo leido de memoria;
                            # su signo es el de la operacion del bucle
                            # (`or`/`and`/`xor`/`not` -> ulong/uint,
                            # `add` via lea -> long). Sin el bucle, un load
                            # pelado sigue siendo `undefinedN` (abajo).
                            unsigned = self._atomic_cmpxchg_signedness()
                            if ret_bits == 64:
                                self._return_type = "ulong" if unsigned else "long"
                            else:
                                self._return_type = "uint" if unsigned else "int"
                        elif (
                            self._movzx_return_source_bits() in (8, 16)
                            and not getattr(self, "_x86_process_entry", False)
                        ):
                            # Verdad Ghidra 12.2 (vivo, s34): un retorno por
                            # `movzx` desde 8/16 bits es `undefined1/2`
                            # (el ancho de la fuente manda sobre el destino
                            # de 32/64 bits: `movzx rax,dil; ret`).
                            self._return_type = _ghidra_undefined_type(
                                self._movzx_return_source_bits()
                            )
                        elif (
                            return_tree.kind == "var"
                            and ret_bits in (32, 64)
                            and not getattr(self, "_x86_process_entry", False)
                            and self._bare_mov_copy_return()
                            and not _function_rdx_pair_liveout(
                                getattr(self._function, "instructions", None)
                                or ()
                            )
                        ):
                            # Verdad Ghidra 12.2 (vivo, s34): una copia
                            # pelada `mov rax,<reg>; ret` devuelve el
                            # registro sin tipo (`undefined8`/`undefined4`),
                            # aunque el registro fuente se use despues
                            # (`add rsi,1`, `cmp rax,0` no consumen).
                            self._return_type = _ghidra_undefined_type(ret_bits)
                        elif (
                            return_tree.kind == "load"
                            and return_tree.bits in (8, 16, 32, 64)
                            and not getattr(self, "_x86_process_entry", False)
                        ):
                            # Verdad Ghidra 12.2 (corpus libc, s33, c185/c188):
                            # `return *(undefined4 *)(...)` sin operacion sobre el
                            # valor es `undefined4 fn(...)`, no `int`.
                            self._return_type = _ghidra_undefined_type(return_tree.bits)
                        elif (
                            return_tree.kind == "const"
                            or self._phi_all_const(return_tree)
                            # Verdad Ghidra 12.2 (corpus libc, s33, c193/c114):
                            # un ternario de constantes (`cond ? 0 : 0x10`) no
                            # tiene tipo propio: `undefined8 fn(...)`.
                            or (
                                return_tree.kind == "select"
                                and len(return_tree.args) == 3
                                and return_tree.bits != 1
                                and all(
                                    _strip_casts(arm).kind == "const"
                                    for arm in return_tree.args[1:]
                                )
                            )
                        ) and not getattr(self, "_x86_process_entry", False):
                            if (
                                ret_bits == 32
                                and getattr(self, "_saw_value_return", False)
                                and str(getattr(self, "_return_type", "") or "")
                                in {"int", "uint", "short", "ushort", "int16_t", "uint16_t"}
                            ):
                                # Verdad Ghidra 12.2 (corpus libc, s33, c248/c251):
                                # una constante de 32 bits no tiene tipo propio;
                                # al unirse con otro `return` de 32 bits (`a - b`)
                                # el tipo es el del otro: `int fn(...)`.
                                keep_prior_return_type = True
                            else:
                                keep_prior_return_type = False
                            # Verdad Ghidra 12.2 (corpus libc, s33): un retorno
                            # constante, o un phi solo de constantes (`mov eax,
                            # 0x16` / `xor eax,eax` en ramas), no tiene tipo propio:
                            # `undefined8 fn(...)` (c026).
                            # Verdad Ghidra 12.2 (corpus libc, s33): un retorno
                            # constante (`xor eax,eax; ret`, `mov eax,0x16; ret`)
                            # no tiene tipo propio; el registro de retorno se
                            # imprime con su ancho completo: `undefined8 fn(...)`.
                            if not keep_prior_return_type:
                                self._return_type = f"undefined{self.pointer_size}"
                        elif ret_bits in (8, 16, 32) and ret_bits < self.bits:
                            # Otra ruta de retorno ya fijo `uint` (bitops): Ghidra
                            # unifica en `uint`, no `int` (inet_netof).
                            if not (
                                ret_bits == 32
                                and str(getattr(self, "_return_type", "") or "") == "uint"
                            ):
                                self._return_type = "int" if ret_bits == 32 else f"int{ret_bits}_t"
                        elif write_bits == 64:
                            self._return_type = "long"
                        else:
                            self._return_type = f"uint{self.bits}_t"
            elif self.bits == 32 and state.x87_stack:
                self._record_pcode_register_read(
                    "st0", state.x87_stack[0], state.x87_stack[0].bits, instruction
                )
                self._record_parameter_sources(
                    state.x87_stack[0],
                    "returned-from-function",
                    state.x87_stack[0].bits,
                    instruction=instruction,
                    use_kind="return",
                )
                emit(f"return {self._render(state.x87_stack[0])};")
                if collect:
                    self._saw_value_return = True
                    self._return_type = "long double"
            else:
                emit("return;")
            return emitted

        if instruction.is_trap or mnemonic in {"ud2", "int3", "hlt"}:
            emit("__builtin_trap();")
            return emitted

        if self._execute_x87(state, instruction, decoded, emitted, collect=collect):
            if collect:
                for i, val in enumerate(state.x87_stack):
                    if val.kind not in {"var", "const"}:
                        name = f"fpu_st{i}_{instruction.address:X}"
                        emitted.append(f"double {name} = {self._render(val)};")
                        state.x87_stack[i] = _var(name, 80)
            return emitted
        if self._execute_string(state, instruction, decoded, emitted, collect=collect):
            return emitted
        if self._execute_mmx(state, instruction, decoded, emitted, collect=collect):
            return emitted
        if self._execute_simd(state, instruction, decoded, emitted, collect=collect):
            return emitted

        if instruction.is_call:
            # call $+5 / call next is a common PC-acquisition idiom, not a real call.
            if instruction.branch_target == instruction.next_address:
                self._push(state, _const(instruction.next_address, self.bits))
                return emitted
            target_function = (
                self.analyzer.functions.get(instruction.branch_target)
                if instruction.branch_target is not None
                else None
            )
            call_convention = (
                calling_convention_for(self.analyzer, target_function)
                if target_function is not None
                else default_calling_convention(self.analyzer)
            )
            arguments = self._call_arguments(
                state, instruction, instruction.branch_target
            )
            if any(_expression_contains_stack_pointer(arg) for arg in arguments) or any(
                _expression_contains_stack_pointer(value)
                for value in state.memory.values()
            ):
                state.stack.clear()
            target, target_value = self._call_target(instruction, operands, state)
            call = f"{target}({', '.join(self._render(arg) for arg in arguments)})"
            no_return = bool(self.analyzer._call_is_noreturn(instruction))
            result_name = f"call_result_{instruction.address:X}"
            result = None if no_return else _var(result_name, self.bits)
            if collect and self._calls is not None:
                self._calls[instruction.address].append(
                    CallRecord(
                        address=instruction.address,
                        target_text=target,
                        target_address=(
                            instruction.branch_target
                            if target_value is None
                            else None
                        ),
                        arguments=tuple(arguments),
                        result=result,
                        no_return=no_return,
                        indirect=target_value is not None,
                        target_expr=target_value,
                    )
                )
            if self._paramid_recording_enabled:
                self._paramid_graph.record_call(
                    arguments,
                    target=target_value,
                    result=result,
                    address=instruction.address,
                    mnemonic=mnemonic,
                    direct_target_address=instruction.branch_target,
                    call_target_name=target if target_value is None else None,
                    evidence=(
                        f"direct-target:{instruction.branch_target:#x}"
                        if instruction.branch_target is not None
                        else "indirect-or-import-target"
                    ),
                )
            self._current_pcode_read_nodes.clear()
            if no_return:
                emit(f"{call}; /* no retorna */")
            else:
                emit(f"{result_name} = {call};")
                if collect:
                    self._call_results.add(result_name)
                return_family = call_convention.integer_return_registers[0]
                self._write_register(state, return_family, result, mark_argument=False)
            caller_saved = call_convention.caller_saved_registers
            return_family = call_convention.integer_return_registers[0]
            for family in caller_saved:
                if family.startswith("xmm"):
                    clobbered = _var(
                        f"after_call_{instruction.address:X}_{family}", 128
                    )
                    state.xmm_registers[family] = clobbered
                    state.xmm_widths[family] = 128
                    self._record_pcode_register_definition(
                        family, clobbered, 128, instruction
                    )
                elif family != return_family:
                    self._write_register(
                        state,
                        family,
                        _var(f"after_call_{instruction.address:X}_{family}", self.bits),
                        mark_argument=False,
                    )
            if "ftol" in target.lower():
                self._x87_pop(state)
            else:
                state.x87_stack.clear()
                state.x87_flags = None
                state.x87_status_flags = None
            state.mmx_registers.clear()
            state.flags = None
            state.memory.clear()
            state.dirty_arguments.clear()
            purge_size = None
            if instruction.branch_target is not None:
                callee = self.analyzer.functions.get(instruction.branch_target)
                if callee is not None:
                    purge_size = callee.stack_purge_size
                    if (
                        purge_size is None
                        and callee.is_thunk
                        and callee.thunk_target is not None
                    ):
                        target_function = self.analyzer.functions.get(
                            callee.thunk_target
                        )
                        if target_function is not None:
                            purge_size = target_function.stack_purge_size
            if purge_size and state.stack_delta is not None:
                old_delta = state.stack_delta
                state.stack_delta += purge_size
                self._clear_stack_range(state, old_delta, state.stack_delta)
            state.pending_pushes.clear()
            return emitted

        if mnemonic in {"push", "pushf", "pushfd", "pushfq"}:
            value = (
                self._read_operand(state, operands[0], instruction)
                if operands
                else _var("flags", self.bits)
            )
            push_offset = (
                state.stack_delta - self.pointer_size
                if state.stack_delta is not None
                else None
            )
            self._push(state, value)
            is_saved_register = (
                instruction.address in self._saved_register_push_addresses
            )
            if not is_saved_register:
                state.pending_pushes.append((push_offset, value))
            return emitted

        if mnemonic in {"pop", "popf", "popfd", "popfq"}:
            pop_offset = state.stack_delta
            value = self._pop(state)
            for index in range(len(state.pending_pushes) - 1, -1, -1):
                pushed_offset, _pushed_value = state.pending_pushes[index]
                if pop_offset is None or pushed_offset == pop_offset:
                    state.pending_pushes.pop(index)
                    break
            if operands:
                self._write_operand(
                    state, operands[0], value, instruction, emitted, collect=collect
                )
            return emitted

        if mnemonic == "leave":
            if state.frame_delta is not None:
                state.stack_delta = state.frame_delta
            restored = self._pop(state)
            self._write_register(
                state,
                "rbp" if self.bits == 64 else "ebp",
                restored,
                mark_argument=False,
            )
            state.frame_delta = None
            return emitted

        if mnemonic in {"mov", "movabs"} and len(operands) >= 2:
            value = self._read_operand(state, operands[1], instruction)
            self._write_operand(
                state, operands[0], value, instruction, emitted, collect=collect
            )
            self._update_frame_pointer(state, operands[0], operands[1])
            self._update_stack_pointer_move(state, operands[0], operands[1], value)
            return emitted

        if mnemonic in {"movzx", "movzb", "movzw"} and len(operands) >= 2:
            value = self._read_operand(state, operands[1], instruction)
            value = _zero_extend(value, operands[0].size * 8)
            self._write_operand(
                state, operands[0], value, instruction, emitted, collect=collect
            )
            return emitted

        if (
            mnemonic in {"movsx", "movsxd", "movsb", "movsw", "movsl"}
            and len(operands) >= 2
        ):
            value = self._read_operand(state, operands[1], instruction)
            value = _sign_extend(value, operands[0].size * 8)
            self._write_operand(
                state, operands[0], value, instruction, emitted, collect=collect
            )
            return emitted

        if mnemonic == "lea" and len(operands) >= 2 and operands[1].kind == "mem":
            address = None
            # Verdad Ghidra 12.2 (corpus libc, s33, h015): `lea eax, [rdi+9]` lee
            # solo EDI (ancho del destino, 32 bits); `int param_1`, no `long`.
            dest_alias = (
                self._register_alias(operands[0].reg)
                if operands[0].kind == "reg"
                else None
            )
            base_reg = operands[1].base or ""
            if (
                self.bits == 64
                and dest_alias is not None
                and dest_alias[1] == 32
                and re.fullmatch(r"r(?:[abcd]x|[sd]i|[89]|1[0-5])", base_reg)
                and not operands[1].index
                and not operands[1].segment
                and base_reg not in {"rsp", "rbp", "rip"}
            ):
                legacy = base_reg[1:] if base_reg[1:] in {"ax", "bx", "cx", "dx", "si", "di"} else None
                base32 = ("e" + legacy) if legacy else base_reg + "d"
                value = self._read_register(state, base32, instruction, use_kind="indirect")
                if operands[1].displacement:
                    value = _binary("add", value, _const(operands[1].displacement, 32), 32)
                address = value
            if address is None:
                address = self._memory_address(operands[1], state, instruction)
            self._write_operand(
                state, operands[0], address, instruction, emitted, collect=collect
            )
            destination = (
                self._register_alias(operands[0].reg)
                if operands[0].kind == "reg"
                else None
            )
            if destination and destination[0] == ("rsp" if self.bits == 64 else "esp"):
                state.stack_delta = self._stack_offset(operands[1], state)
            elif destination and destination[0] == (
                "rbp" if self.bits == 64 else "ebp"
            ):
                state.frame_delta = self._stack_offset(operands[1], state)
            return emitted

        if mnemonic in {"cdqe", "cltq", "cwde", "cbw"}:
            if mnemonic in {"cdqe", "cltq"}:
                value = _sign_extend(self._read_register(state, "eax", instruction), 64)
                self._write_register(state, "rax", value)
            elif mnemonic == "cwde":
                value = _sign_extend(self._read_register(state, "ax", instruction), 32)
                self._write_register(state, "eax", value)
            else:
                value = _sign_extend(self._read_register(state, "al", instruction), 16)
                self._write_register(state, "ax", value)
            return emitted

        if mnemonic in {"cwd", "cdq", "cqo"}:
            low_reg, high_reg, width = {
                "cwd": ("ax", "dx", 16),
                "cdq": ("eax", "edx", 32),
                "cqo": ("rax", "rdx", 64),
            }[mnemonic]
            low_value = self._read_register(state, low_reg, instruction)
            negative = _binary("slt", low_value, _const(0, width), 1)
            high_value = _select(
                negative, _const(_mask(width), width), _const(0, width), width
            )
            self._write_register(state, high_reg, high_value)
            return emitted

        if mnemonic in {"div", "idiv"} or (
            mnemonic in {"mul", "imul"} and len(operands) == 1
        ):
            if not operands:
                return emitted
            width = operands[0].size * 8
            if width <= 8:
                low_reg, high_reg = "al", "ah"
            elif width <= 16:
                low_reg, high_reg = "ax", "dx"
            elif width <= 32:
                low_reg, high_reg = "eax", "edx"
            else:
                low_reg, high_reg = "rax", "rdx"
            operand = self._read_operand(state, operands[0], instruction)
            if mnemonic in {"mul", "imul"}:
                accumulator = self._read_register(state, low_reg, instruction)
                if mnemonic == "imul":
                    lhs = _sign_extend(accumulator, width * 2)
                    rhs = _sign_extend(operand, width * 2)
                else:
                    lhs = _zero_extend(accumulator, width * 2)
                    rhs = _zero_extend(operand, width * 2)
                product = _binary("mul", lhs, rhs, width * 2)
                low = _truncate(product, width)
                high = _extract(product, width, width)
                self._write_register(state, low_reg, low)
                self._write_register(state, high_reg, high)
                if mnemonic == "imul":
                    expected_high = _select(
                        _extract(low, width - 1, 1),
                        _const(_mask(width), width),
                        _const(0, width),
                        width,
                    )
                    overflow = _binary("ne", high, expected_high, 1)
                else:
                    overflow = _binary("ne", high, _const(0, width), 1)
                state.flags = _Flags(
                    "mul", accumulator, operand, low, width, overflow, overflow
                )
            else:
                low = self._read_register(state, low_reg, instruction)
                high = self._read_register(state, high_reg, instruction)
                dividend = _concat(high, low, width)
                if mnemonic == "idiv":
                    divisor = _sign_extend(operand, width * 2)
                    operation = "sdiv"
                    remainder_operation = "srem"
                else:
                    divisor = _zero_extend(operand, width * 2)
                    operation = "udiv"
                    remainder_operation = "urem"
                quotient = _binary(operation, dividend, divisor, width)
                remainder = _binary(remainder_operation, dividend, divisor, width)
                self._write_register(state, low_reg, quotient)
                self._write_register(state, high_reg, remainder)
                state.flags = None
            return emitted

        if mnemonic == "cmp" and len(operands) >= 2:
            left = self._read_operand(state, operands[0], instruction)
            right = self._read_operand(state, operands[1], instruction)
            width = operands[0].size * 8
            result = _binary("sub", left, right, width)
            arithmetic_flags = self._arithmetic_flags("sub", left, right, result, width)
            state.flags = _Flags(
                "cmp",
                left,
                right,
                result,
                width,
                arithmetic_flags.carry,
                arithmetic_flags.overflow,
                arithmetic_flags.parity,
            )
            return emitted

        if mnemonic == "test" and len(operands) >= 2:
            left = self._read_operand(state, operands[0], instruction)
            right = self._read_operand(state, operands[1], instruction)
            width = operands[0].size * 8
            result = _binary("and", left, right, width)
            state.flags = self._logical_flags("test", left, right, result, width)
            return emitted

        if mnemonic in {"adc", "sbb"} and len(operands) >= 2:
            left = self._read_operand(state, operands[0], instruction)
            right = self._read_operand(state, operands[1], instruction)
            carry_in = self._carry_flag(state.flags)
            width = operands[0].size * 8
            operation = "add" if mnemonic == "adc" else "sub"
            partial = _binary(operation, left, right, width)
            result = _binary(operation, partial, carry_in, width)
            self._write_operand(
                state, operands[0], result, instruction, emitted, collect=collect
            )
            state.flags = self._arithmetic_flags(
                mnemonic, left, right, result, width, carry_in=carry_in
            )
            alias = (
                self._register_alias(operands[0].reg)
                if operands[0].kind == "reg"
                else None
            )
            stack_family = "rsp" if self.bits == 64 else "esp"
            if alias is not None and alias[0] == stack_family:
                if carry_in.kind == "const":
                    adjustment = _binary(operation, right, carry_in, width)
                    self._update_stack_pointer(
                        state, operands[0], operation, adjustment
                    )
                else:
                    state.stack_delta = None
                    state.pending_pushes.clear()
            return emitted

        if mnemonic in {"inc", "dec", "neg", "not"} and operands:
            old = self._read_operand(state, operands[0], instruction)
            width = operands[0].size * 8
            if mnemonic == "inc":
                one = _const(1, width)
                result = _binary("add", old, one, width)
                state.flags = self._arithmetic_flags(
                    "add",
                    old,
                    one,
                    result,
                    width,
                    preserve_carry=self._carry_flag(state.flags),
                )
            elif mnemonic == "dec":
                one = _const(1, width)
                result = _binary("sub", old, one, width)
                state.flags = self._arithmetic_flags(
                    "sub",
                    old,
                    one,
                    result,
                    width,
                    preserve_carry=self._carry_flag(state.flags),
                )
            elif mnemonic == "neg":
                result = _unary("neg", old, width)
                arithmetic_flags = self._arithmetic_flags(
                    "sub", _const(0, width), old, result, width
                )
                state.flags = _Flags(
                    "neg",
                    _const(0, width),
                    old,
                    result,
                    width,
                    _binary("ne", old, _const(0, width), 1),
                    _binary("eq", old, _const(1 << (width - 1), width), 1),
                    arithmetic_flags.parity,
                )
            else:
                result = _unary("bitnot", old, width)
            self._write_operand(
                state, operands[0], result, instruction, emitted, collect=collect
            )
            return emitted

        arithmetic = {
            "add": "add",
            "sub": "sub",
            "and": "and",
            "or": "or",
            "xor": "xor",
            "imul": "mul",
            "mul": "mul",
            "shl": "shl",
            "sal": "shl",
            "shr": "lshr",
            "sar": "ashr",
        }
        if mnemonic in arithmetic and len(operands) >= 2:
            width = operands[0].size * 8
            if mnemonic == "imul" and len(operands) >= 3:
                left = self._read_operand(state, operands[1], instruction)
                right = self._read_operand(state, operands[2], instruction)
            else:
                left = self._read_operand(state, operands[0], instruction)
                right = self._read_operand(state, operands[1], instruction)
            operation = arithmetic[mnemonic]
            result = _binary(operation, left, right, width)
            self._write_operand(
                state, operands[0], result, instruction, emitted, collect=collect
            )
            if operation in {"add", "sub"}:
                state.flags = self._arithmetic_flags(
                    operation, left, right, result, width
                )
            elif mnemonic == "imul":
                wide_left = _sign_extend(left, width * 2)
                wide_right = _sign_extend(right, width * 2)
                product = _binary("mul", wide_left, wide_right, width * 2)
                high = _extract(product, width, width)
                expected_high = _select(
                    _extract(result, width - 1, 1),
                    _const(_mask(width), width),
                    _const(0, width),
                    width,
                )
                overflow = _binary("ne", high, expected_high, 1)
                state.flags = _Flags(
                    "mul", left, right, result, width, overflow, overflow
                )
            else:
                state.flags = self._logical_flags("logic", left, right, result, width)
            self._update_stack_pointer(state, operands[0], operation, right)
            return emitted

        if mnemonic.startswith("cmov") and len(operands) >= 2:
            condition_name = "j" + mnemonic[4:]
            condition = self._condition_expression(
                condition_name, state.flags, state, instruction
            )
            old = self._read_operand(state, operands[0], instruction)
            value = self._read_operand(state, operands[1], instruction)
            self._write_operand(
                state,
                operands[0],
                _select(condition, value, old, operands[0].size * 8),
                instruction,
                emitted,
                collect=collect,
            )
            return emitted

        if mnemonic.startswith("set") and len(operands) == 1:
            condition = self._condition_expression(
                "j" + mnemonic[3:], state.flags, state, instruction
            )
            self._write_operand(
                state, operands[0], condition, instruction, emitted, collect=collect
            )
            return emitted

        if mnemonic in {
            "loop",
            "loope",
            "loopz",
            "loopne",
            "loopnz",
            "jrcxz",
            "jecxz",
            "jcxz",
        }:
            counter = "rcx" if self.bits == 64 else "ecx"
            if mnemonic.startswith("loop"):
                old = self._read_register(state, counter, instruction)
                new = _binary("sub", old, _const(1, self.bits), self.bits)
                self._write_register(state, counter, new)
            return emitted

        # Branches are emitted after the block has been evaluated, so the
        # condition can use the final flag expression from its predecessor ops.
        if instruction.is_jump:
            return emitted

        if mnemonic == "cld":
            state.direction_flag = 0
            return emitted
        if mnemonic == "std":
            state.direction_flag = 1
            return emitted
        if mnemonic == "lahf":
            self._write_register(
                state,
                "ah",
                _var(f"flags_ah_{instruction.address:X}", 8),
                mark_argument=False,
            )
            return emitted
        if mnemonic == "sahf":
            state.flags = state.x87_status_flags
            state.x87_status_flags = None
            return emitted

        # Use the local Ghidra SLEIGH semantics before conceding that an
        # instruction is unsupported by the higher-level lifters.
        if self._execute_sleigh_semantics(state, instruction, emitted, collect=collect):
            return emitted

        # Explicitly invalidate an unsupported destination instead of silently
        # reusing a stale symbolic value.  The comment is a deliberate boundary
        # between known semantics and instructions awaiting a future lift.
        state.flags = None
        if operands:
            destination = operands[0]
            unknown = _var(
                f"unknown_{mnemonic}_{instruction.address:X}", destination.size * 8
            )
            if destination.kind == "reg":
                self._write_operand(
                    state, destination, unknown, instruction, emitted, collect=False
                )
            elif destination.kind == "mem":
                offset = self._stack_offset(destination, state)
                if offset is not None:
                    self._write_stack_value(
                        state, offset, destination.size * 8, unknown
                    )
                else:
                    address = self._memory_address(destination, state, instruction)
                    self._write_absolute_memory(
                        state, address, destination.size * 8, unknown
                    )
        if collect:
            emit(
                f"/* unsupported x86 instruction: {mnemonic} {instruction.op_str}; effects are approximate */"
            )
        return emitted

    def _run_block(
        self, block: BasicBlock, input_state: _State, *, collect: bool
    ) -> tuple[_State, list[str]]:
        state = input_state.copy()
        statements: list[str] = []
        recording = collect and self._paramid_recording_enabled
        if recording:
            # Register versions are local to this straight-line block. Values
            # entering a block are represented by their symbolic expression or
            # its MULTIEQUAL node rather than an arbitrary predecessor version.
            self._current_pcode_register_versions = {}
        for instruction in block.instructions:
            if recording:
                mnemonic = self._decode(instruction).mnemonic
                self._current_instruction = instruction
                self._current_pcode_read_nodes = []
                self._paramid_graph.begin_instruction(instruction.address, mnemonic)
            else:
                self._current_instruction = None
            try:
                statements.extend(
                    self._execute_instruction(state, instruction, collect=collect)
                )
            finally:
                self._current_instruction = None
                self._current_pcode_read_nodes = []
        return state, statements

    def _analyze_dataflow(self) -> None:
        if not self._blocks:
            return
        queued: set[int] = set()
        worklist: deque[int] = deque()

        def enqueue(start: int) -> None:
            if start in self._block_by_start and start not in queued:
                queued.add(start)
                worklist.append(start)

        entry = self._function.address if self._function else self._blocks[0].start
        enqueue(entry)
        for block in self._blocks:
            if not self._predecessors.get(block.start):
                enqueue(block.start)

        max_updates = max(256, len(self._blocks) * 128)
        updates = 0
        while worklist and updates < max_updates:
            start = worklist.popleft()
            queued.discard(start)
            block = self._block_by_start[start]
            input_state = self._input_state_for(start, record_phis=False)
            if input_state is None:
                continue
            output_state, _ = self._run_block(block, input_state, collect=False)
            previous = self._out_states.get(start)
            if previous == output_state:
                continue
            self._out_states[start] = output_state
            updates += 1
            for successor in block.successors:
                enqueue(successor)

        # Bodies can include a disconnected recovery fragment. Analyze it as a
        # fresh root rather than leaving it with no symbolic state.
        for block in self._blocks:
            if block.start in self._out_states:
                continue
            input_state = self._input_state_for(block.start, record_phis=False)
            if input_state is None:
                input_state = _State()
            output_state, _ = self._run_block(block, input_state, collect=False)
            self._out_states[block.start] = output_state

    def _input_state_for(self, start: int, *, record_phis: bool) -> _State | None:
        sources: list[_State] = []
        if self._function is not None and start == self._function.address:
            sources.append(_State())
        sources.extend(
            self._out_states[pred]
            for pred in self._predecessors.get(start, ())
            if pred in self._out_states
        )
        if not sources:
            if not self._predecessors.get(start):
                sources.append(_State())
            else:
                return None
        if len(sources) == 1:
            return sources[0].copy()
        return self._merge_states(start, sources, record_phis=record_phis)

    def _merge_states(
        self, block_start: int, sources: list[_State], *, record_phis: bool
    ) -> _State:
        merged = _State()
        register_names = set().union(*(source.registers.keys() for source in sources))
        for family in sorted(register_names):
            values = tuple(
                source.registers.get(family, self._initial_register(family))
                for source in sources
            )
            merged.registers[family] = self._merge_value(
                block_start, family, values, record_phis=record_phis
            )

        pcode_register_names = set().union(
            *(source.pcode_registers.keys() for source in sources)
        )
        for name in sorted(pcode_register_names):
            fallback_bits = next(
                (
                    value.bits
                    for source in sources
                    if (value := source.pcode_registers.get(name)) is not None
                ),
                self.bits,
            )
            values = tuple(
                source.pcode_registers.get(name, _var(f"in_{name}", fallback_bits))
                for source in sources
            )
            merged.pcode_registers[name] = self._merge_value(
                block_start, name, values, record_phis=record_phis
            )

        stack_boundaries = {
            boundary
            for source in sources
            for offset, width in source.stack
            for boundary in (offset, offset + (width + 7) // 8)
        }
        ordered_boundaries = sorted(stack_boundaries)
        for start, end in itertools.pairwise(ordered_boundaries):
            if end <= start:
                continue
            width = (end - start) * 8
            if not any(
                self._stack_has_written(source, start, width) for source in sources
            ):
                continue
            values = tuple(
                self._read_stack_value(source, start, width) for source in sources
            )
            location = f"stack_{start:+X}_{width}"
            value = self._merge_value(
                block_start, location, values, record_phis=record_phis
            )
            self._write_stack_value(merged, start, width, value)

        memory_boundaries = {
            boundary
            for source in sources
            for offset, width in source.memory
            for boundary in (offset, offset + (width + 7) // 8)
        }
        for start, end in itertools.pairwise(sorted(memory_boundaries)):
            if end <= start:
                continue
            width = (end - start) * 8
            if not any(
                self._memory_has_written(source, start, width) for source in sources
            ):
                continue
            address = _Expr("address", value=("absolute", start), bits=self.bits)
            values = tuple(
                self._read_absolute_memory(source, address, width) for source in sources
            )
            location = f"memory_{start:X}_{width}"
            merged.memory[(start, width)] = self._merge_value(
                block_start, location, values, record_phis=record_phis
            )

        mmx_names = set().union(*(source.mmx_registers.keys() for source in sources))
        for name in sorted(mmx_names):
            values = tuple(
                source.mmx_registers.get(name, _var(f"in_{name}", 64))
                for source in sources
            )
            merged.mmx_registers[name] = self._merge_value(
                block_start, name, values, record_phis=record_phis
            )

        xmm_names = set().union(*(source.xmm_registers.keys() for source in sources))
        for name in sorted(xmm_names):
            values = tuple(
                source.xmm_registers.get(name, self._initial_xmm_register(name))
                for source in sources
            )
            merged.xmm_registers[name] = self._merge_value(
                block_start, name, values, record_phis=record_phis
            )
            widths = {source.xmm_widths.get(name, 128) for source in sources}
            merged.xmm_widths[name] = widths.pop() if len(widths) == 1 else 128

        x87_depths = {len(source.x87_stack) for source in sources}
        if len(x87_depths) == 1:
            for index in range(next(iter(x87_depths))):
                values = tuple(source.x87_stack[index] for source in sources)
                merged.x87_stack.append(
                    self._merge_value(
                        block_start,
                        f"x87_st{index}",
                        values,
                        record_phis=record_phis,
                    )
                )
        else:
            depth = max(x87_depths, default=0)
            merged.x87_stack = [
                _var(f"unknown_x87_st{index}_loc_{block_start:X}", 80)
                for index in range(depth)
            ]
        x87_flags = {source.x87_flags for source in sources}
        merged.x87_flags = x87_flags.pop() if len(x87_flags) == 1 else None
        x87_status_flags = {source.x87_status_flags for source in sources}
        merged.x87_status_flags = (
            x87_status_flags.pop() if len(x87_status_flags) == 1 else None
        )
        direction_flags = {source.direction_flag for source in sources}
        merged.direction_flag = (
            direction_flags.pop() if len(direction_flags) == 1 else None
        )

        stack_deltas = {source.stack_delta for source in sources}
        merged.stack_delta = stack_deltas.pop() if len(stack_deltas) == 1 else None
        frame_deltas = {source.frame_delta for source in sources}
        merged.frame_delta = frame_deltas.pop() if len(frame_deltas) == 1 else None
        flags = {source.flags for source in sources}
        merged.flags = flags.pop() if len(flags) == 1 else None
        merged.dirty_arguments = set().union(
            *(source.dirty_arguments for source in sources)
        )
        pending = [tuple(source.pending_pushes) for source in sources]
        if all(len(values) == len(pending[0]) for values in pending):
            merged_pending: list[tuple[int | None, _Expr]] = []
            for index in range(len(pending[0])):
                offsets = [values[index][0] for values in pending]
                if any(offset != offsets[0] for offset in offsets[1:]):
                    merged_pending = []
                    break
                values = tuple(source.pending_pushes[index][1] for source in sources)
                if all(value == values[0] for value in values[1:]):
                    value = values[0]
                else:
                    value = self._merge_value(
                        block_start,
                        f"pending_push_{index}",
                        values,
                        record_phis=record_phis,
                    )
                merged_pending.append((offsets[0], value))
            merged.pending_pushes = merged_pending
        else:
            merged.pending_pushes = []
        return merged

    def _merge_value(
        self,
        block_start: int,
        location: str,
        values: tuple[_Expr, ...],
        *,
        record_phis: bool,
    ) -> _Expr:
        if not values or all(value == values[0] for value in values[1:]):
            return values[0] if values else _var("undefined", self.bits)
        name = self._phi_name(block_start, location)
        size_bits = max((value.bits for value in values), default=self.bits)
        if record_phis:
            self._phi_inputs[(block_start, location)] = values
            if self._paramid_recording_enabled:
                self._paramid_graph.record_phi(
                    name, values, size_bits, address=block_start
                )
        return _var(name, size_bits)

    def _phi_name(self, block_start: int, location: str) -> str:
        safe = _c_identifier(location)
        return f"phi_{safe}_loc_{block_start:X}"

    def _block_start_for(self, address: int) -> int | None:
        """Bloque plano que contiene ``address`` (``flow.target`` →
        ``getParent`` de Ghidra)."""
        for raw in self._blocks:
            instructions = getattr(raw, "instructions", None)
            if not instructions:
                continue
            lo = instructions[0].address
            hi = instructions[-1].next_address
            if lo <= address < hi:
                return raw.start
        return None

    def _install_switch_defaults(self, graph: Any) -> None:
        """``Funcdata::installSwitchDefaults`` (funcdata_block.cc:706).

        Por cada tabla de saltos, la arista ``default`` del bloque que
        contiene el ``BRANCHIND`` es la que la tabla referencia más veces
        (``JumpTable::switchOver``, jumptable.cc:2572: máximo estricto con al
        menos dos entradas). Se marca sobre el grafo copiado, justo antes del
        colapso, para que ``ruleBlockSwitch``/``checkSwitchSkips`` y la
        impresión de casos vean el caso por omisión como en Ghidra.
        """
        from .block import switch_default_position

        by_source: dict[int, list[int]] = {}
        for table in getattr(self.analyzer, "address_tables", ()):
            for src in table.jump_sources:
                by_source.setdefault(src, []).extend(table.targets)
        if not by_source:
            return
        for raw, fb in zip(self._blocks, graph.blocks):
            instructions = getattr(raw, "instructions", None)
            last = instructions[-1] if instructions else None
            if last is None:
                continue
            targets = by_source.get(last.address)
            if not targets:
                continue
            edge_targets = [getattr(out, "start_addr", None) for out in fb.out_edges]
            pos = switch_default_position(targets, edge_targets)
            if pos != -1:
                fb.set_default_switch(pos)
            # Etiquetas de caso (JumpBasic::buildLabels): valores originales
            # de la variable del switch (backup2Switch) si el modelo de
            # normalización los recuperó; si no, posiciones de la tabla
            # (normalización identidad).  Se asocian al bloque que CONTIENE
            # el destino (Ghidra mapea por ``flow.target(addr)->getParent()``
            # en JumpTable::switchOver).
            label_by_target: dict[Any, list[int]] = {}
            model_labels = getattr(
                self.analyzer, "_switch_label_by_target", {}
            ).get(last.address)
            if model_labels:
                for target, labels in model_labels.items():
                    block_start = self._block_start_for(target)
                    key = target if block_start is None else block_start
                    label_by_target.setdefault(key, []).extend(labels)
            else:
                for index, target in enumerate(targets):
                    block_start = self._block_start_for(target)
                    key = target if block_start is None else block_start
                    label_by_target.setdefault(key, []).append(index)
            fb.switch_label_by_target = label_by_target

    def _attach_complexity(self, graph: Any) -> None:
        """``BlockBasic::isComplex`` (block.cc:2417) sobre la capa SSA.

        El análisis de sentencias se hace con los ops p-code (``SSAOperation``)
        que caen en el rango de instrucciones del bloque y un índice de usos
        por valor; ver ``block.statement_complexity``.  Antes se podan los ops
        muertos como ``ActionDeadCode`` (coreaction.cc:3753).
        """
        from .block import prune_dead_ops, statement_complexity

        ssa = getattr(self, "_ssa_function", None)
        if ssa is None or not getattr(ssa, "operations", None):
            return
        live_ops, uses_by_value = prune_dead_ops(ssa.operations)
        for raw, fb in zip(self._blocks, graph.blocks):
            instructions = getattr(raw, "instructions", None)
            if not instructions:
                continue
            addr_lo = instructions[0].address
            addr_hi = instructions[-1].next_address
            block_ops = [
                op
                for op in live_ops
                if addr_lo <= (op.instruction_address or -1) < addr_hi
            ]
            out_count = len(getattr(raw, "successors", ()))

            def check(
                ops: Any = block_ops,
                lo: int = addr_lo,
                hi: int = addr_hi,
                out: int = out_count,
            ) -> bool:
                return statement_complexity(ops, uses_by_value, lo, hi, out)

            fb.complexity_check = check

    def _prune_constant_branch_blocks(self):
        """Copias de los bloques basicos sin las aristas muertas por
        ramas de condicion constante y sin los bloques inalcanzables
        resultantes (espejo de `ActionDeadCode` + `ActionUnreachable`
        de Ghidra: el bloque `ram,0x1010cdc` de atomic_cas desaparece
        porque el `tbz` sobre el `mov w0,#0` es constante).  Devuelve
        None si no hay nada que podar (el grafo se construye de los
        bloques originales)."""
        terminators = self._terminators or {}
        blocks = getattr(self, "_blocks", None) or []
        dead: dict[int, set[int]] = {}
        for raw in blocks:
            term = terminators.get(getattr(raw, "start", None))
            if term is None or term.kind != "cbranch":
                continue
            cond = term.condition
            if cond is None or cond.kind != "const":
                continue
            succs = list(getattr(raw, "successors", ()) or ())
            if term.true_target is None or len(succs) < 2:
                continue
            if int(cond.value or 0):
                dead_targets = {s for s in succs if s != term.true_target}
            else:
                dead_targets = {term.true_target}
            if dead_targets:
                dead[raw.start] = dead_targets
        if not dead:
            return None
        from dataclasses import replace as _dc_replace

        # El terminador de un bloque podado deja de ser una rama: con
        # un solo sucesor vivo el impresor no debe emitir su
        # `if (1) goto ...` (en Ghidra la rama constante ya no existe
        # tras `ActionDeadCode`).
        if self._terminators is not None:
            for start, dead_targets in dead.items():
                record = self._terminators.get(start)
                if record is None:
                    continue
                remaining = [
                    s
                    for s in (record.targets or ())
                    if s not in dead_targets
                ]
                self._terminators[start] = _dc_replace(
                    record,
                    kind="none",
                    condition=None,
                    text=(),
                    targets=tuple(remaining),
                    true_target=remaining[0] if remaining else None,
                    fallthrough=None,
                )

        pruned = []
        succ_by_start: dict[int, list[int]] = {}
        for raw in blocks:
            succs = [
                s
                for s in (getattr(raw, "successors", ()) or ())
                if s not in dead.get(raw.start, ())
            ]
            succ_by_start[raw.start] = succs
            if raw.start in dead:
                raw = _dc_replace(raw, successors=tuple(succs))
            pruned.append(raw)
        starts = {b.start for b in pruned}
        # La alcanzabilidad se mide desde el bloque de entrada (como
        # `ActionUnreachable`): un bloque cuya unica arista entrante
        # era la muerta queda huerfano aunque no tenga predecesores.
        func_addr = getattr(getattr(self, "_function", None), "address", None)
        if func_addr in starts:
            entry_start = func_addr
        elif pruned:
            entry_start = pruned[0].start
        else:
            entry_start = None
        stack = [entry_start] if entry_start is not None else []
        reachable: set[int] = set()
        while stack:
            current = stack.pop()
            if current in reachable:
                continue
            reachable.add(current)
            stack.extend(succ_by_start.get(current, ()))
        result = [b for b in pruned if b.start in reachable]
        # `_blocks` alimenta el documento de printc
        # (`emit_uncovered_blocks`): los bloques inalcanzables por la
        # poda no deben salir ni alli ni como destino de un goto.
        if len(result) < len(pruned) and blocks:
            blocks[:] = result
        return result or None

    def _stamp_halt_types(self, graph) -> None:
        """Sella `halt_type` (bits de `PcodeOp`) y la condicion del
        terminador en los `BlockBasic` del grafo desde los registros de
        terminador: el primero para el desempate de
        `BlockIfNoExit::preferComplement` (`FlowBlock::getHaltType`) y la
        segunda para `flipInPlaceTest` (`Funcdata::opFlipInPlaceTest`
        sobre la op que alimenta al CBRANCH)."""
        terms = self._terminators or {}
        if not terms:
            return
        from .block import BlockBasic

        stack = [graph]
        while stack:
            cur = stack.pop()
            for child in getattr(cur, "blocks", ()):
                if isinstance(child, BlockBasic):
                    rec = terms.get(getattr(child, "start_addr", None))
                    kind = getattr(rec, "kind", None)
                    if kind == "return":
                        child.halt_type = 0x200000  # PcodeOp::halt
                    elif kind == "noreturn_call":
                        child.halt_type = 0x1000000  # PcodeOp::noreturn
                    if rec is not None and getattr(rec, "condition", None) is not None:
                        child.branch_condition = rec.condition
                else:
                    stack.append(child)

    def _return_block_splittable(self, start) -> bool:
        """``ActionReturnSplit::isSplittable`` (blockaction.cc:2246) sobre
        las líneas ya impresas: el bloque RETURN solo puede contener
        ``return`` y MULTIEQUAL (líneas ``x = phi(...);``). Los COPY de
        Ghidra no se distinguen en texto; una asignación ordinaria hace
        el bloque no divisible (conservador)."""
        import re

        lines = getattr(self, "_block_lines", {}).get(start) or ()
        if not lines:
            return False
        for line in lines:
            text = str(getattr(line, "text", line)).strip()
            if re.match(r"return(\s|;|$)", text):
                # Un phi dentro del retorno se resuelve por arista en la
                # capa ARM (strchr2: `return phi(param_1, 0);`); al
                # duplicar la hoja con el mismo start la resolución se
                # pierde y ambos clones imprimirían el phi crudo. En
                # Ghidra el clon reescribe los inputs del MULTIEQUAL;
                # aquí ese bloque no se parte.
                if "phi(" in text:
                    return False
                continue
            if re.match(r".*=\s*phi\(", text):
                continue
            return False
        return True

    def _return_split(self, graph, source_blocks):
        """``ActionReturnSplit`` (blockaction.cc:2209) +
        ``Funcdata::nodeSplit`` (funcdata_block.cc:864).

        Por cada bloque RETURN con más de una arista entrante, marca los
        ``BlockGoto``/``BlockIfGoto`` de la primera estructura que saltan
        a ese bloque y duplica el bloque básico por cada arista marcada
        (salvo una). Sobre el grafo plano ya partido, el equivalente a
        ``structureReset`` reconstruye la estructura: las guardias se
        cierran como ``BlockIfNoExit`` y cada clon imprime su propio
        ``return;``. Devuelve el grafo reestructurado o ``None`` si no
        hay nada que partir.
        """
        from .block import (
            BlockBasic,
            BlockGoto,
            BlockGraph,
            BlockIfGoto,
            F_ENTRY_POINT,
        )
        from .collapse import CollapseStructure

        terms = getattr(self, "_terminators", None) or {}
        if not terms:
            return None
        leaf_by_start = {}
        stack = [graph]
        while stack:
            cur = stack.pop()
            if isinstance(cur, BlockBasic):
                leaf_by_start.setdefault(cur.start_addr, cur)
            stack.extend(getattr(cur, "blocks", ()) or ())

        def first_leaf(bl):
            while bl is not None and not isinstance(bl, BlockBasic):
                bl = bl.sub_block(0)
            return bl

        def chain_contains(leaf, marked):
            node = leaf
            while node is not None:
                if id(node) in marked:
                    return True
                node = getattr(node, "parent", None)
            return False

        flat = BlockGraph()
        flat.build_copy(source_blocks)
        splits = []
        for parent in list(flat.blocks):
            if not isinstance(parent, BlockBasic):
                continue
            start = parent.start_addr
            rec = terms.get(start)
            if rec is None or getattr(rec, "kind", None) != "return":
                continue
            if parent.size_in() <= 1:
                continue
            if not self._return_block_splittable(start):
                continue
            ret_leaf = leaf_by_start.get(start)
            if ret_leaf is None:
                continue
            marked = set()
            for pred in parent.in_edges:
                node = leaf_by_start.get(pred.start_addr)
                while node is not None:
                    target = None
                    if isinstance(node, BlockIfGoto):
                        target = node.get_goto_target()
                    elif isinstance(node, BlockGoto) and node.goto_prints():
                        target = node.get_goto_target()
                    if target is not None and first_leaf(target) is ret_leaf:
                        marked.add(id(node))
                    node = getattr(node, "parent", None)
            if not marked:
                continue
            parent_splits = []
            for i in range(parent.size_in() - 1, -1, -1):
                leaf = leaf_by_start.get(parent.in_edges[i].start_addr)
                if leaf is not None and chain_contains(leaf, marked):
                    parent_splits.append(i)
            if len(parent_splits) == parent.size_in():
                parent_splits.pop()
            splits.extend((parent, i) for i in parent_splits)
        if not splits:
            return None
        for parent, i in splits:
            pred = parent.in_edges[i]
            clone = BlockBasic(parent.start_addr)
            clone.name = getattr(parent, "name", "")
            clone.statement_count = getattr(parent, "statement_count", 1)
            clone.last_instruction = getattr(parent, "last_instruction", None)
            clone.leaf_count = 1
            clone.index = parent.index
            clone.flags |= getattr(parent, "flags", 0)
            if hasattr(parent, "complexity_check"):
                clone.complexity_check = parent.complexity_check
            flat.add_block(clone)
            pred._replace_out_edge(parent.in_rev[i], clone)
        # structureReset: índices en orden post-inverso y dominadores
        # sobre el grafo ya partido.
        rootlist = flat.structure_loops()
        flat.calc_forward_dominator(rootlist)
        flat.clear_visit_count()
        if rootlist:
            rootlist[0]._set_flag(F_ENTRY_POINT)
        flat.edge_size = sum(len(bl.out_edges) for bl in flat.blocks)
        self._install_switch_defaults(flat)
        self._attach_complexity(flat)
        self._stamp_halt_types(flat)
        collapse = CollapseStructure(flat)
        collapse.collapse_all()
        flat.order_blocks()
        flat.finalize_printing()
        flat.scope_break(-1, -1)
        flat.mark_unstructured()
        flat.mark_label_bump_up(False)
        return flat

    def _structure_control_flow(self, body: list[str]) -> list[str]:
        from .block import (
            BlockGraph,
            FlowBlock,
            BlockBasic,
            BlockList,
            BlockIf,
            BlockIfElse,
            BlockWhileDo,
            BlockDoWhile,
            BlockInfLoop,
            BlockSwitch,
            BlockIfNoExit,
            BlockCondition,
            BlockGoto,
            BlockIfGoto,
            BlockMultiGoto,
            StructureError,
            F_BREAK_GOTO,
            F_CONTINUE_GOTO,
        )
        from .collapse import CollapseStructure
        import re

        block_lines: dict[int, list[str]] = {}
        current_start: int | None = None
        for line in body:
            label = re.fullmatch(r"loc_([0-9A-Fa-f]+):", line)
            if label is not None:
                current_start = int(label.group(1), 16)
                block_lines[current_start] = []
            elif current_start is not None:
                block_lines[current_start].append(line)

        self._block_lines = {
            start: tuple(
                _parse_statement_line(line)
                for line in _strip_terminator_lines(
                    lines, self._terminators.get(start)
                )
            )
            for start, lines in block_lines.items()
        }

        # Precondiciones reales del estructurador: el grafo de bloques, el
        # texto por bloque y los registros de terminador.  El backend x86 y
        # el constructor de artefactos ARM (arm_print) los pueblan ambos;
        # el antiguo guard sobre _ssa_function desactivaba la estructuracion
        # para ARM, cuando ActionStructure de Ghidra corre para toda
        # arquitectura.
        if not getattr(self, "_blocks", None):
            return body

        # Build graph
        graph = BlockGraph()
        source_blocks = self._prune_constant_branch_blocks() or self._blocks
        try:
            graph.build_copy(source_blocks)
            self._install_switch_defaults(graph)
            self._attach_complexity(graph)
            self._stamp_halt_types(graph)
            collapse = CollapseStructure(graph)
            collapse.collapse_all()
            # ActionFinalStructure::apply (blockaction.cc:2195): orden
            # final, marcas de break y gotos.
            graph.order_blocks()
            graph.finalize_printing()
            graph.scope_break(-1, -1)
            graph.mark_unstructured()
            graph.mark_label_bump_up(False)
            # ActionReturnSplit (blockaction.cc:2209): si hay guardias con
            # goto a un RETURN compartido, nodeSplit duplica el bloque y
            # se re-estructura el grafo partido (structureReset).
            split_graph = self._return_split(graph, source_blocks)
            if split_graph is not None:
                graph = split_graph
        except (StructureError, RecursionError):
            # Ghidra lanza LowlevelError cuando no puede terminar de colapsar la
            # estructura; aquí se vuelve a la impresion plana con etiquetas/goto
            # (el mismo ``body`` que ya genera el trazado plano del CFG).
            self._structured_graph = None
            self._structure_fallback = "structure-error"
            return body
        self._structured_graph = graph

        self._structure_fallback = None

        def extract_condition(lines: list[str]) -> tuple[str, list[str]]:
            """Condicion del ultimo salto condicional + resto de sentencias.

            Solo se retira esa ultima linea: las llaves y los ``goto`` de los
            nodos interiores forman parte del codigo y deben conservarse.
            """
            pattern = re.compile(r"^\s*if \(.*\) goto .+;\s*$")
            deciding = -1
            for index, line in enumerate(lines):
                if pattern.match(line):
                    deciding = index
            cond = "true"
            new_lines: list[str] = []
            for index, line in enumerate(lines):
                if index == deciding:
                    match = re.search(r"if \((.*)\) goto", line)
                    cond = match.group(1) if match else "true"
                else:
                    new_lines.append(line)
            return cond, new_lines

        def indent(lines: list[str], spaces: int = 4) -> list[str]:
            prefix = " " * spaces
            return [prefix + line for line in lines]

        def label_for(addr: int | None) -> str:
            return f"loc_{addr:X}" if isinstance(addr, int) else "loc_unknown"

        def leaves_of(bl: FlowBlock | None) -> list[FlowBlock]:
            """Hojas ``basic`` de un nodo estructurado, en orden de emision."""
            if bl is None:
                return []
            if isinstance(bl, BlockBasic):
                return [bl]
            out: list[FlowBlock] = []
            for child in getattr(bl, "blocks", None) or ():
                out.extend(leaves_of(child))
            return out

        def front_addr(bl: FlowBlock | None) -> int | None:
            leaves = leaves_of(bl)
            return leaves[0].start_addr if leaves else None

        def goto_statement(block: FlowBlock, target: FlowBlock | None) -> str:
            """``emitGotoStatement`` (printc.cc:2393): según ``gototype``
            imprime ``break;``/``continue;``/``goto``."""
            gototype = getattr(block, "gototype", 0)
            if gototype == F_BREAK_GOTO:
                return "break;"
            if gototype == F_CONTINUE_GOTO:
                return "continue;"
            addr = front_addr(target if isinstance(target, FlowBlock) else None)
            if addr is None:
                return ""
            return f"goto {label_for(addr)};"

        def deciding_leaf(bl: FlowBlock | None) -> FlowBlock | None:
            """Hoja cuyo salto condicional decide la salida de ``bl``.

            Ghidra imprime la condicion del ultimo CBRANCH del bloque
            condicional y deduce de el la polaridad; un bloque condicional
            puede ser un ``BlockList`` o un ``BlockCondition`` completos.
            """
            leaves = leaves_of(bl)
            for leaf in reversed(leaves):
                term = self._terminators.get(leaf.start_addr)
                if term is not None and term.kind in ("cbranch", "cbranch_indirect"):
                    return leaf
            return leaves[-1] if leaves else None

        def needs_negation(cond_block: FlowBlock | None, entry: int | None) -> bool:
            """``isFallthruTrue``: la rama estructurada es la caida, no el salto."""
            leaf = deciding_leaf(cond_block)
            if leaf is None or entry is None:
                return False
            term = self._terminators.get(leaf.start_addr)
            if term is None or term.kind not in ("cbranch", "cbranch_indirect"):
                return False
            if getattr(term, "true_target", None) == entry:
                return False
            return getattr(term, "fallthrough", None) == entry

        def negate_text(text: str) -> str:
            """Negacion textual: invierte el comparador o envuelve en ``!(...)``.

            Equivale al ``negatetoken``/``check_print_negation`` de PrintC.
            """
            complement = {
                "<=": ">",
                ">=": "<",
                "<": ">=",
                ">": "<=",
                "==": "!=",
                "!=": "==",
            }
            stripped = text.strip()
            if stripped.startswith("!(") and stripped.endswith(")"):
                # !(!(x)) == x: se retira la negacion exterior si cierra todo.
                depth = 0
                for index, char in enumerate(stripped[1:], start=1):
                    if char == "(":
                        depth += 1
                    elif char == ")":
                        depth -= 1
                        if depth == 0:
                            if index == len(stripped) - 1:
                                return stripped[2:index]
                            break
            depth = 0
            found: tuple[int, str] | None = None
            compound = False
            index = 0
            length = len(text)
            while index < length:
                char = text[index]
                if char in "([":
                    depth += 1
                elif char in ")]":
                    depth -= 1
                elif depth == 0:
                    if text.startswith("&&", index) or text.startswith("||", index):
                        # !(a || b) no es !(a) || !(b): hay que negar todo.
                        compound = True
                        index += 1
                    elif text.startswith("?", index):
                        compound = True
                    else:
                        previous = text[index - 1] if index else " "
                        for op in ("<=", ">=", "==", "!=", "<", ">"):
                            if not text.startswith(op, index):
                                continue
                            following = text[index + len(op) : index + len(op) + 1]
                            if previous in "<>=!&|" or following in "<>=&|":
                                break  # desplazamientos u operadores compuestos
                            found = (index, op)
                            index += len(op) - 1
                            break
                index += 1
            if found is not None and not compound:
                start, op = found
                return text[:start] + complement[op] + text[start + len(op) :]
            return f"!({text})"

        def branch_condition(
            cond_block: FlowBlock | None, entry: int | None
        ) -> tuple[str, list[str]]:
            """Condicion orientada a la rama estructurada + sentencias previas."""
            cond, statements = extract_condition(render_block(cond_block))
            negated = needs_negation(cond_block, entry)
            # Ghidra niega y canonicaliza la condicion a nivel de p-code
            # (get_booleanflip con reordenacion de operandos + las reglas
            # RuleIntLessEqual/replaceLessequal): la condicion impresa es ya
            # la de la rama estructurada.  El registro de terminador conserva
            # la expresion original; se rehace el texto desde ella.
            expression = None
            leaf = deciding_leaf(cond_block)
            if leaf is not None:
                term = self._terminators.get(leaf.start_addr)
                if term is not None:
                    expression = getattr(term, "condition", None)
            if expression is not None:
                if negated:
                    expression = _negate_condition(expression)
                cond = self._render(_canonicalize_condition(expression))
            elif negated:
                cond = negate_text(cond)
            return cond, statements

        def render_block(b: FlowBlock) -> list[str]:
            if isinstance(b, BlockBasic):
                if b.start_addr not in block_lines:
                    return []
                # Remove trailing gotos as they will be handled by the structure
                lines = block_lines[b.start_addr]
                return [line for line in lines if not line.strip().startswith("goto ")]
            elif isinstance(b, BlockList):
                res = []
                for child in b.blocks:
                    res.extend(render_block(child))
                return res
            elif isinstance(b, BlockMultiGoto):
                # BlockGoto con varias aristas no estructuradas: se imprimen las
                # sentencias del bloque y un goto por cada arista (PrintC hace lo
                # mismo en emitBlockMultiGoto).
                res = []
                for child in b.blocks:
                    res.extend(render_block(child))
                seen: set[int] = set()
                for target in list(getattr(b, "gotoedges", None) or ()):
                    addr = front_addr(target)
                    if addr is None or addr in seen:
                        continue
                    seen.add(addr)
                    res.append(f"goto {label_for(addr)};")
                return res
            elif isinstance(b, BlockGoto):
                res = []
                for child in b.blocks:
                    res.extend(render_block(child))
                # emitBlockGoto (printc.cc:2909): no se imprime el goto si es
                # el siguiente bloque que se emitirá (gotoPrints).
                if b.goto_prints():
                    target = getattr(b, "gototarget", None)
                    line = goto_statement(b, target)
                    if line:
                        res.append(line)
                return res
            elif isinstance(b, BlockIfGoto):
                # Debe comprobarse antes que BlockIf (BlockIfGoto lo hereda).
                target = getattr(b, "gototarget", None)
                addr = front_addr(target if isinstance(target, FlowBlock) else None)
                cond, body_stmts = branch_condition(b.cond_block, addr)
                res = body_stmts
                if getattr(b, "gototype", 0) == F_BREAK_GOTO:
                    res.append(f"if ({cond}) break;")
                elif getattr(b, "gototype", 0) == F_CONTINUE_GOTO:
                    res.append(f"if ({cond}) continue;")
                else:
                    res.append(f"if ({cond}) goto {label_for(addr)};")
                return res
            elif isinstance(b, BlockIfElse):
                # Debe comprobarse antes que BlockIf (BlockIfElse lo hereda).
                cond, body_stmts = branch_condition(
                    b.cond_block, front_addr(b.true_block)
                )
                res = body_stmts
                res.append(f"if ({cond}) {{")
                res.extend(indent(render_block(b.true_block)))
                res.append("} else {")
                res.extend(indent(render_block(b.false_block)))
                res.append("}")
                return res
            elif isinstance(b, BlockIf):
                cond, body_stmts = branch_condition(
                    b.cond_block, front_addr(b.true_block)
                )
                res = body_stmts
                res.append(f"if ({cond}) {{")
                res.extend(indent(render_block(b.true_block)))
                res.append("}")
                return res
            elif isinstance(b, BlockWhileDo):
                cond, body_stmts = branch_condition(
                    b.cond_block, front_addr(b.body_block)
                )
                res = []
                if b.has_overflow_syntax():
                    # emitBlockWhileDo con sintaxis de desbordamiento
                    # (printc.cc:3169): el bloque de condicion es demasiado
                    # grande para ``while (cond)``; se imprime como cuerpo de
                    # un ``while (true)`` con su rama como ``break``.
                    res.append("while (true) {")
                    res.extend(indent(body_stmts))
                    res.extend(indent([f"if ({negate_text(cond)}) break;"]))
                    res.extend(indent(render_block(b.body_block)))
                    res.append("}")
                else:
                    res.append(f"while ({cond}) {{")
                    res.extend(indent(body_stmts))
                    res.extend(indent(render_block(b.body_block)))
                    res.append("}")
                return res
            elif isinstance(b, BlockDoWhile):
                # La condicion esta al final del cuerpo y repite el bucle cuando
                # es verdadera (la arista de vuelta es la salida verdadera).
                cond, body_stmts = branch_condition(
                    b.body_block, front_addr(b.body_block)
                )
                res = ["do {"]
                res.extend(indent(body_stmts))
                res.append(f"}} while ({cond});")
                return res
            elif isinstance(b, BlockInfLoop):
                res = []
                res.append("while (true) {")
                res.extend(indent(render_block(b.body_block)))
                res.append("}")
                return res
            elif isinstance(b, BlockCondition):
                # Cada clausula se orienta respecto a la salida verdadera del
                # bloque combinado (De Morgan si hace falta negar el conjunto).
                # Si el nodo es interior a otro, copyIn le ha retirado las
                # aristas que salian del grupo y puede quedar con una sola
                # salida: ahi no se puede consultar getTrueOut() (Ghidra tampoco
                # lo hace) y la etiqueta del goto la descarta extract_condition
                # del padre, asi que se deja la polaridad sin inventar.
                true_entry = (
                    front_addr(b.get_true_out()) if b.size_out() > 1 else None
                )
                cond1, stmts1 = extract_condition(render_block(b.cond1))
                cond2, stmts2 = extract_condition(render_block(b.cond2))
                if needs_negation(b.cond1, true_entry):
                    cond1 = negate_text(cond1)
                if needs_negation(b.cond2, true_entry):
                    cond2 = negate_text(cond2)
                res = stmts1 + stmts2
                res.append(
                    f"if (({cond1}) {b.op} ({cond2})) goto {label_for(true_entry)};"
                )
                return res
            elif isinstance(b, BlockIfNoExit):
                cond, body_stmts = branch_condition(
                    b.cond_block, front_addr(b.true_block)
                )
                res = body_stmts
                res.append(f"if ({cond}) {{")
                res.extend(indent(render_block(b.true_block)))
                res.append("}")
                if getattr(b, 'false_block', None):
                    res.append("else {")
                    res.extend(indent(render_block(b.false_block)))
                    res.append("}")
                return res
            elif isinstance(b, BlockSwitch):
                # cases[0] es el bloque que decide; el resto son los casos.
                res = []
                head = render_block(b.cases[0]) if b.cases else []
                res.extend(head[:1] if head else ["switch (?) {"])
                for index, case in enumerate(b.cases[1:]):
                    # addCase (block.cc:3638): el caso cuya arista tiene la
                    # bandera ``f_defaultswitch_edge`` se imprime como
                    # ``default:`` (installSwitchDefaults).
                    is_default = (
                        index < len(getattr(b, "case_isdefault", ()))
                        and b.case_isdefault[index]
                    )
                    addr = front_addr(case)
                    if is_default or addr is None:
                        res.append("default:")
                    else:
                        # emitSwitchCase (printc.cc:3281): una línea por
                        # etiqueta del caso (valores del switch).
                        labels = (
                            getattr(b, "case_labels", ())[index]
                            if index < len(getattr(b, "case_labels", ()))
                            else ()
                        )
                        if labels:
                            for label in labels:
                                res.append(f"case {label}:")
                        else:
                            res.append(f"case {addr:#x}:")
                    body = render_block(case)
                    res.extend(indent(body))
                    if not body or not body[-1].strip().startswith("goto "):
                        res.append("    break;")
                res.append("}")
                return res
            return []

        if len(graph.blocks) == 0:
            return body

        # The top level block is usually the first one or a BlockList
        res = render_block(graph.blocks[0])
        # Include any remaining top-level blocks as sequential (fallback if not fully structured)
        for b in graph.blocks[1:]:
            res.extend(render_block(b))
            
        return res

    def _render_terminator(self, block: BasicBlock, state: _State) -> list[str]:
        if not block.instructions:
            return []
        last = block.instructions[-1]
        lines: list[str] = []
        decoded = self._decode(last)
        if last.is_return or last.is_trap:
            self._record_terminator(block.start, "return", text=())
            return lines
        if last.is_call and self.analyzer._call_is_noreturn(last):
            self._record_terminator(block.start, "noreturn_call", text=())
            return lines
        if last.is_conditional_jump:
            condition = self._condition_expression(
                decoded.mnemonic, state.flags, state, last
            )
            target = last.branch_target
            fallthrough = last.next_address
            if target is None:
                lines.append(f"/* conditional indirect branch: {last.op_str} */")
                self._record_terminator(
                    block.start,
                    "cbranch_indirect",
                    condition=condition,
                    fallthrough=(
                        fallthrough if fallthrough in self._block_by_start else None
                    ),
                    text=tuple(lines),
                )
                return lines
            lines.append(
                f"if ({self._render(condition)}) goto {self._branch_target(target)};"
            )
            has_fallthrough = fallthrough in self._block_by_start
            if has_fallthrough:
                lines.append(f"goto loc_{fallthrough:X};")
            self._record_terminator(
                block.start,
                "cbranch",
                condition=condition,
                true_target=target,
                fallthrough=fallthrough if has_fallthrough else None,
                targets=(target,) + ((fallthrough,) if has_fallthrough else ()),
                text=tuple(lines),
            )
            return lines
        if last.is_jump:
            if last.computed_targets:
                indirect = (
                    self._read_operand(state, decoded.operands[0], last)
                    if decoded.operands
                    else _var("computed_target", self.bits)
                )
                lines.append(f"switch ((uint32_t){self._render(indirect)}) {{")
                for target in last.computed_targets:
                    lines.append(f"  case {target:#x}: goto {self._branch_target(target)};")
                lines.append("}")
                self._record_terminator(
                    block.start,
                    "switch",
                    switch_value=indirect,
                    switch_cases=tuple(
                        (target, target) for target in last.computed_targets
                    ),
                    targets=tuple(last.computed_targets),
                    text=tuple(lines),
                )
            elif last.branch_target is not None:
                target_function = self.analyzer.functions.get(last.branch_target)
                if (
                    target_function is not None
                    and target_function.address != self._function.address
                ):
                    target_name = _c_identifier(target_function.name)
                    if target_function.no_return:
                        lines.append(f"{target_name}(); /* tail jump; no retorna */")
                        self._record_terminator(
                            block.start,
                            "tail_call",
                            tail_call=target_name,
                            tail_call_address=target_function.address,
                            tail_call_no_return=True,
                            text=tuple(lines),
                        )
                    else:
                        lines.append(
                            f"return {target_name}(/* argumentos reenviados, firma desconocida */);"
                        )
                        self._saw_value_return = True
                        self._record_terminator(
                            block.start,
                            "tail_call",
                            tail_call=target_name,
                            tail_call_address=target_function.address,
                            text=tuple(lines),
                        )
                else:
                    lines.append(f"goto {self._branch_target(last.branch_target)};")
                    self._record_terminator(
                        block.start,
                        "branch",
                        true_target=last.branch_target,
                        targets=(last.branch_target,),
                        text=tuple(lines),
                    )
            else:
                indirect = (
                    self._read_operand(state, decoded.operands[0], last)
                    if decoded.operands
                    else _var("computed_target", self.bits)
                )
                lines.append(f"goto *({self._render(indirect)});")
                self._record_terminator(
                    block.start,
                    "branch_indirect",
                    indirect=indirect,
                    text=tuple(lines),
                )
            return lines

        successors = [
            target for target in block.successors if target in self._block_by_start
        ]
        if successors:
            lines.append(f"goto loc_{successors[0]:X};")
            self._record_terminator(
                block.start,
                "fallthrough",
                true_target=successors[0],
                targets=tuple(successors),
                text=tuple(lines),
            )
        elif last.next_address in self._block_by_start:
            lines.append(f"goto loc_{last.next_address:X};")
            self._record_terminator(
                block.start,
                "fallthrough",
                true_target=last.next_address,
                targets=(last.next_address,),
                text=tuple(lines),
            )
        elif not last.is_return:
            lines.append("/* recovered control flow ends here */")
            self._record_terminator(block.start, "none", text=tuple(lines))
        else:
            self._record_terminator(block.start, "return", text=())
        return lines

    def _record_terminator(self, block_start: int, kind: str, **fields) -> None:
        """Store the structured counterpart of a block's branch instructions."""
        if self._terminators is None:
            return
        self._terminators[block_start] = TerminatorRecord(
            kind=kind, block=block_start, **fields
        )

    def _branch_target(self, address: int) -> str:
        if address in self._block_by_start:
            return f"loc_{address:X}"
        name = self.analyzer.name_at(address)
        return _c_identifier(name) if name else f"loc_{address:X}"

    def _condition_expression(
        self,
        mnemonic: str,
        flags: _Flags | None,
        state: _State | None = None,
        instruction: Instruction | None = None,
    ) -> _Expr:
        mnemonic = mnemonic.lower()
        state = state or _State()
        instruction = instruction or Instruction(0, 0, b"", "", "")
        if mnemonic in {"jcxz", "jecxz", "jrcxz"}:
            counter = {
                "jcxz": "cx",
                "jecxz": "ecx",
                "jrcxz": "rcx" if self.bits == 64 else "ecx",
            }[mnemonic]
            value = self._read_register(state, counter, instruction)
            return _binary("eq", value, _const(0, self.bits), 1)
        if mnemonic.startswith("loop"):
            counter = "rcx" if self.bits == 64 else "ecx"
            count = self._read_register(state, counter, instruction)
            not_zero = _binary("ne", count, _const(0, self.bits), 1)
            if mnemonic in {"loope", "loopz"}:
                return _binary(
                    "land",
                    not_zero,
                    self._condition_expression("je", flags, state, instruction),
                    1,
                )
            if mnemonic in {"loopne", "loopnz"}:
                return _binary(
                    "land",
                    not_zero,
                    self._condition_expression("jne", flags, state, instruction),
                    1,
                )
            return not_zero
        if flags is None:
            return _var(f"condition_{mnemonic}", 1)

        if (
            flags.kind == "fp_compare"
            and flags.left is not None
            and flags.right is not None
        ):
            return _Expr(
                "fp_condition", mnemonic, args=(flags.left, flags.right), bits=1
            )

        condition = self._CONDITION_ALIASES.get(mnemonic)
        if flags.kind == "pcode":
            carry = self._sleigh_flag_value(flags, "cf")
            zero = self._sleigh_flag_value(flags, "zf")
            sign = self._sleigh_flag_value(flags, "sf")
            overflow = self._sleigh_flag_value(flags, "of")
            parity = self._sleigh_flag_value(flags, "pf")
            signed_less = _binary("xor", sign, overflow, 1)
            if condition == "eq":
                return zero
            if condition == "ne":
                return _unary("boolnot", zero, 1)
            if condition == "ult":
                return carry
            if condition == "ule":
                return _binary("lor", carry, zero, 1)
            if condition == "ugt":
                return _binary(
                    "land",
                    _unary("boolnot", carry, 1),
                    _unary("boolnot", zero, 1),
                    1,
                )
            if condition == "uge":
                return _unary("boolnot", carry, 1)
            if condition == "slt":
                return signed_less
            if condition == "sle":
                return _binary("lor", zero, signed_less, 1)
            if condition == "sgt":
                return _binary(
                    "land",
                    _unary("boolnot", zero, 1),
                    _unary("boolnot", signed_less, 1),
                    1,
                )
            if condition == "sge":
                return _unary("boolnot", signed_less, 1)
            if condition == "of":
                return overflow
            if condition == "nof":
                return _unary("boolnot", overflow, 1)
            if condition == "parity":
                return parity
            if condition == "nparity":
                return _unary("boolnot", parity, 1)
            if mnemonic == "js":
                return sign
            if mnemonic == "jns":
                return _unary("boolnot", sign, 1)

        if (
            flags.kind == "cmp"
            and flags.left is not None
            and flags.right is not None
            and condition
            in {"eq", "ne", "ult", "ule", "ugt", "uge", "slt", "sle", "sgt", "sge"}
        ):
            return _binary(condition, flags.left, flags.right, 1)

        if flags.result is not None:
            zero = _binary("eq", flags.result, _const(0, flags.bits), 1)
            sign = _binary("slt", flags.result, _const(0, flags.bits), 1)
            carry = self._carry_flag(flags)
            overflow = flags.overflow or _var("flag_of", 1)
            parity = flags.parity or _var("flag_pf", 1)
            if mnemonic in {"je", "jz"}:
                return zero
            if mnemonic in {"jne", "jnz"}:
                return _unary("boolnot", zero, 1)
            if mnemonic in {"jb", "jnae", "jc"}:
                return carry
            if mnemonic in {"jae", "jnb", "jnc"}:
                return _unary("boolnot", carry, 1)
            if mnemonic in {"jbe", "jna"}:
                return _binary("lor", carry, zero, 1)
            if mnemonic in {"ja", "jnbe"}:
                return _binary(
                    "land", _unary("boolnot", carry, 1), _unary("boolnot", zero, 1), 1
                )
            signed_less = _binary("xor", sign, overflow, 1)
            if mnemonic in {"jl", "jnge"}:
                return signed_less
            if mnemonic in {"jge", "jnl"}:
                return _unary("boolnot", signed_less, 1)
            if mnemonic in {"jle", "jng"}:
                return _binary("lor", zero, signed_less, 1)
            if mnemonic in {"jg", "jnle"}:
                return _binary(
                    "land",
                    _unary("boolnot", zero, 1),
                    _unary("boolnot", signed_less, 1),
                    1,
                )
            if mnemonic == "js":
                return sign
            if mnemonic == "jns":
                return _unary("boolnot", sign, 1)
            if mnemonic == "jo":
                return overflow
            if mnemonic == "jno":
                return _unary("boolnot", overflow, 1)
            if mnemonic in {"jp", "jpe"}:
                return parity
            if mnemonic in {"jnp", "jpo"}:
                return _unary("boolnot", parity, 1)
        return _var(f"condition_{mnemonic}", 1)

    def _record_call_argument_uses(
        self, arguments: list[_Expr], instruction: Instruction
    ) -> None:
        for index, argument in enumerate(arguments, start=1):
            self._record_parameter_sources(
                argument,
                f"forwarded-to-call-argument:{index}",
                max(1, argument.bits),
                instruction=instruction,
                use_kind="call",
            )

    def _call_arguments(
        self,
        state: _State,
        instruction: Instruction,
        target_address: int | None,
    ) -> list[_Expr]:
        target_function = (
            self.analyzer.functions.get(target_address)
            if target_address is not None
            else None
        )
        if (
            target_function is not None
            and target_function.is_thunk
            and target_function.thunk_target is not None
        ):
            target_function = self.analyzer.functions.get(target_function.thunk_target)
        convention = (
            calling_convention_for(self.analyzer, target_function)
            if target_function is not None
            else default_calling_convention(self.analyzer)
        )
        if (
            target_function is not None
            and target_function.signature is not None
            and target_function.signature.locked
        ):
            return self._call_arguments_for_locked_signature(
                state, instruction, target_function, convention
            )
        args: list[_Expr] = []

        def is_available(register: str) -> bool:
            return register in state.dirty_arguments

        def read_argument(register: str) -> _Expr:
            if register.startswith("xmm"):
                value = state.xmm_registers.get(
                    register, self._initial_xmm_register(register)
                )
                sources = self._record_parameter_sources(
                    value,
                    f"vector-forwarded-to-call:{register}",
                    128,
                    instruction=instruction,
                    use_kind="none",
                )
                self._record_pcode_register_read(register, value, 128, instruction)
                expected_parameter = self._calling_convention.vector_parameter_name(
                    register
                )
                if expected_parameter in sources and not instruction.is_call:
                    self._note_vector_parameter_type(
                        register, instruction, expected_parameter
                    )
                elif expected_parameter in sources and expected_parameter is not None:
                    self._parameter_evidence[expected_parameter].add(
                        "forwarded-as-call-argument"
                    )
                return _resize(value, 128)
            return self._read_register(state, register, instruction, use_kind="none")

        def typed_argument(register: str, parameter_name: str) -> _Expr:
            value = read_argument(register)
            signature = target_function.signature if target_function else None
            parameter_type = (
                next(
                    (
                        parameter.type_name
                        for parameter in signature.parameters
                        if parameter.name == parameter_name
                    ),
                    None,
                )
                if signature
                else None
            )
            if register.startswith("xmm") and parameter_type in {"float", "double"}:
                width = 32 if parameter_type == "float" else 64
                return _simd_float(_extract(value, 0, width), width)
            return value

        if convention.register_argument_groups:
            active_groups = [
                index
                for index, group in enumerate(convention.register_argument_groups)
                if any(is_available(register) for register in group)
            ]
            for index in range(max(active_groups, default=-1) + 1):
                group = convention.register_argument_groups[index]
                selected = next(
                    (
                        register
                        for register in group
                        if register in state.dirty_arguments
                    ),
                    None,
                )
                if selected is None:
                    selected = next(
                        (
                            register
                            for register in group
                            if register in self._argument_index
                            or register in self._vector_argument_index
                        ),
                        group[0],
                    )
                if selected not in convention.hidden_argument_registers:
                    args.append(typed_argument(selected, f"param_{index + 1}"))
        else:
            active = [
                index
                for index, register in enumerate(convention.argument_registers)
                if is_available(register)
            ]
            if active:
                last_index = max(active)
                args.extend(
                    typed_argument(register, f"param_{index + 1}")
                    for index, register in enumerate(
                        convention.argument_registers[: last_index + 1]
                    )
                    if register not in convention.hidden_argument_registers
                )
            vector_active = [
                index
                for index, register in enumerate(convention.vector_argument_registers)
                if is_available(register)
            ]
            if vector_active:
                last_index = max(vector_active)
                args.extend(
                    typed_argument(
                        register,
                        convention.vector_parameter_name(register)
                        or f"float_param_{index + 1}",
                    )
                    for index, register in enumerate(
                        convention.vector_argument_registers[: last_index + 1]
                    )
                )

        stack_count = len(state.pending_pushes)
        if (
            self.bits == 32
            and target_function is not None
            and target_function.stack_purge_size
        ):
            stack_count = max(
                stack_count,
                target_function.stack_purge_size // self.pointer_size,
            )
        if stack_count == 0 and self.bits == 32:
            cleanup = self._callsite_stack_cleanup_bytes(instruction)
            if cleanup:
                stack_count = cleanup // self.pointer_size

        stack_values: list[_Expr] = []
        stack_argument_offsets: list[int | None] = []
        if state.stack_delta is not None:
            outgoing_offset = (
                state.stack_delta + convention.stack_argument_offset - self.pointer_size
            )
            if stack_count:
                for index in range(stack_count):
                    offset = outgoing_offset + index * self.pointer_size
                    value = (
                        self._read_stack_value(state, offset, self.bits)
                        if self._stack_has_written(state, offset, self.bits)
                        else None
                    )
                    if value is None:
                        if index < len(state.pending_pushes):
                            value = list(reversed(state.pending_pushes))[index][1]
                        else:
                            break
                    stack_values.append(value)
                    stack_argument_offsets.append(offset)
            elif self.bits == 64:
                # Stack-passed x64 arguments are written into the outgoing
                # argument area; Windows reserves 32 home bytes first.
                for index in range(16):
                    offset = outgoing_offset + index * self.pointer_size
                    if not self._stack_has_written(state, offset, self.bits):
                        break
                    value = self._read_stack_value(state, offset, self.bits)
                    # Verdad Ghidra 12.2 (CALL_SAMPLE vivo): el guardado de un
                    # registro callee-saved (`push rbp` de la prologo, retorno
                    # falso `unaff_retaddr`) no es un argumento de pila.
                    if getattr(value, "kind", None) == "var" and getattr(
                        value, "value", None
                    ) in {
                        f"in_{register.upper()}"
                        for register in convention.callee_saved_registers
                    } | {"unaff_retaddr"}:
                        break
                    stack_values.append(value)
                    stack_argument_offsets.append(offset)
        if not stack_values and state.pending_pushes:
            pending = list(reversed(state.pending_pushes))
            stack_values = [value for _offset, value in pending]
            stack_argument_offsets = [offset for offset, _value in pending]
        if self._paramid_recording_enabled:
            stack_register = "rsp" if self.bits == 64 else "esp"
            for value, offset in zip(stack_values, stack_argument_offsets, strict=True):
                if offset is None:
                    continue
                address_expression = _Expr(
                    "address",
                    value=("stack", self._stack_name(offset)),
                    bits=self.bits,
                )
                self._record_pcode_memory_load(
                    value,
                    address_expression,
                    f"stack[{offset:+#x}]",
                    (stack_register,),
                    instruction,
                )
        args.extend(stack_values)
        self._record_call_argument_uses(args, instruction)
        return args

    def _call_arguments_for_locked_signature(
        self,
        state: _State,
        instruction: Instruction,
        target_function: Function,
        convention: CallingConvention,
    ) -> list[_Expr]:
        signature = target_function.signature
        if signature is None:
            return []
        args: list[_Expr] = []
        consumed_registers: set[str] = set()
        first_unused_stack_offset = convention.stack_argument_offset
        if signature.hidden_return_location is not None:
            hidden = signature.hidden_return_location
            if hidden.register:
                consumed_registers.add(hidden.register)
            if hidden.stack_offset is not None:
                first_unused_stack_offset = max(
                    first_unused_stack_offset,
                    hidden.stack_offset
                    + _align_abi_size(hidden.size, self.pointer_size),
                )

        for parameter_index, parameter in enumerate(signature.parameters):
            dtype = parameter.data_type or self._type_database.resolve(
                parameter.type_name
            )
            base = dtype.unwrapped()
            locations = parameter.locations
            pieces: list[_Expr] = []
            for location in locations:
                if location.register is not None:
                    consumed_registers.add(location.register)
                    if location.register.startswith("xmm"):
                        value = state.xmm_registers.get(
                            location.register,
                            self._initial_xmm_register(location.register),
                        )
                        self._record_pcode_register_read(
                            location.register, value, 128, instruction
                        )
                        shared_register_offsets = [
                            piece.value_offset
                            for piece in locations
                            if piece.register == location.register
                        ]
                        inner_offset = (
                            location.value_offset - min(shared_register_offsets)
                            if len(shared_register_offsets) > 1
                            else 0
                        )
                        width = min(location.size * 8, value.bits or 128)
                        piece = _extract(value, inner_offset * 8, width)
                    else:
                        value = self._read_register(
                            state,
                            location.register,
                            instruction,
                            use_kind="none",
                        )
                        piece = (
                            _truncate(value, location.size * 8)
                            if location.size * 8 < value.bits
                            else value
                        )
                else:
                    if location.stack_offset is None:
                        continue
                    first_unused_stack_offset = max(
                        first_unused_stack_offset,
                        location.stack_offset
                        + _align_abi_size(location.size, self.pointer_size),
                    )
                    if base.is_aggregate and not location.indirect:
                        piece = _Expr(
                            "address",
                            ("stack", f"stack_arg_{parameter_index + 1}"),
                            bits=self.bits,
                        )
                    else:
                        caller_offset = (
                            None
                            if state.stack_delta is None
                            else state.stack_delta
                            + location.stack_offset
                            - self.pointer_size
                        )
                        piece = self._call_stack_argument_value(
                            state,
                            caller_offset,
                            location,
                            convention,
                            parameter_index,
                        )
                        if caller_offset is not None:
                            address_expression = _Expr(
                                "address",
                                value=("stack", self._stack_name(caller_offset)),
                                bits=self.bits,
                            )
                            self._record_pcode_memory_load(
                                piece,
                                address_expression,
                                f"stack[{caller_offset:+#x}]",
                                ("rsp" if self.bits == 64 else "esp",),
                                instruction,
                            )
                pieces.append(piece)

            if not pieces:
                pieces.append(_var(f"stack_arg_{parameter_index + 1}", self.bits))
            if any(location.indirect for location in locations):
                args.append(
                    _Expr(
                        "typed_load",
                        dtype,
                        args=(pieces[0],),
                        bits=(dtype.size or self.pointer_size) * 8,
                    )
                )
            elif base.is_aggregate:
                if any(location.kind == "stack" for location in locations):
                    args.append(
                        _Expr(
                            "typed_load",
                            dtype,
                            args=(pieces[0],),
                            bits=(dtype.size or self.pointer_size) * 8,
                        )
                    )
                else:
                    args.append(
                        _Expr(
                            "aggregate_value",
                            (base, locations),
                            args=tuple(pieces),
                            bits=(base.size or 0) * 8,
                        )
                    )
            elif base.kind == TypeKind.FLOAT:
                value = pieces[0]
                width = (base.size or 8) * 8
                raw = _extract(value, 0, width) if value.bits > width else value
                args.append(_simd_float(raw, width))
            elif len(pieces) > 1:
                ordered = sorted(
                    zip(locations, pieces, strict=True),
                    key=lambda item: item[0].value_offset,
                )
                combined = ordered[0][1]
                for _location, piece in ordered[1:]:
                    combined = _concat(piece, combined, combined.bits)
                args.append(combined)
            else:
                value = pieces[0]
                if base.size is not None and base.size * 8 < value.bits:
                    value = _truncate(value, base.size * 8)
                args.append(value)

        if signature.variadic:
            args.extend(
                self._remaining_variadic_call_arguments(
                    state,
                    instruction,
                    convention,
                    consumed_registers,
                    first_unused_stack_offset,
                )
            )
        self._record_call_argument_uses(args, instruction)
        return args

    def _call_stack_argument_value(
        self,
        state: _State,
        caller_offset: int | None,
        location: StorageLocation,
        convention: CallingConvention,
        parameter_index: int,
    ) -> _Expr:
        if caller_offset is not None:
            width = location.size * 8
            if self._stack_has_written(state, caller_offset, width):
                return self._read_stack_value(state, caller_offset, width)
            if location.stack_offset is not None and state.pending_pushes:
                slot = max(
                    0,
                    (location.stack_offset - convention.stack_argument_offset)
                    // self.pointer_size,
                )
                pending = list(reversed(state.pending_pushes))
                if slot < len(pending):
                    return pending[slot][1]
        return _var(
            f"stack_arg_{parameter_index + 1}", max(self.bits, location.size * 8)
        )

    def _remaining_variadic_call_arguments(
        self,
        state: _State,
        instruction: Instruction,
        convention: CallingConvention,
        consumed_registers: set[str],
        first_unused_stack_offset: int,
    ) -> list[_Expr]:
        arguments: list[_Expr] = []

        def is_available(register: str) -> bool:
            return (
                register not in consumed_registers and register in state.dirty_arguments
            )

        def read(register: str) -> _Expr:
            if register.startswith("xmm"):
                value = state.xmm_registers.get(
                    register, self._initial_xmm_register(register)
                )
                self._record_pcode_register_read(register, value, 128, instruction)
                return _resize(value, 128)
            return self._read_register(state, register, instruction, use_kind="none")

        if convention.register_argument_groups:
            for group in convention.register_argument_groups:
                available = [register for register in group if is_available(register)]
                if not available:
                    continue
                # A duplicated Microsoft x64 variadic FP argument is represented
                # by its XMM value once, not again through the shadow GPR copy.
                selected = next(
                    (register for register in available if register.startswith("xmm")),
                    available[0],
                )
                arguments.append(read(selected))
        else:
            register_sets = (
                convention.argument_registers,
                convention.vector_argument_registers,
            )
            for registers in register_sets:
                active = [
                    index
                    for index, register in enumerate(registers)
                    if is_available(register)
                ]
                if active:
                    for register in registers[: max(active) + 1]:
                        if is_available(register):
                            arguments.append(read(register))

        if state.stack_delta is not None:
            outgoing_offset = (
                state.stack_delta + first_unused_stack_offset - self.pointer_size
            )
            pending = list(reversed(state.pending_pushes))
            pending_slot = max(
                0,
                (first_unused_stack_offset - convention.stack_argument_offset)
                // self.pointer_size,
            )
            for index in range(16):
                offset = outgoing_offset + index * self.pointer_size
                value = (
                    self._read_stack_value(state, offset, self.bits)
                    if self._stack_has_written(state, offset, self.bits)
                    else None
                )
                if value is None:
                    pending_index = pending_slot + index
                    if pending_index < len(pending):
                        value = pending[pending_index][1]
                    else:
                        break
                arguments.append(value)
        return arguments

    def _callsite_stack_cleanup_bytes(self, instruction: Instruction) -> int:
        if self._function is None:
            return 0
        call_index = next(
            (
                index
                for index, candidate in enumerate(self._function.instructions)
                if candidate.address == instruction.address
            ),
            None,
        )
        if call_index is None:
            return 0
        cleanup = 0
        for candidate in self._function.instructions[call_index + 1 : call_index + 5]:
            decoded = self._decode(candidate)
            operands = decoded.operands
            if (
                decoded.mnemonic == "add"
                and len(operands) >= 2
                and (
                    operands[0].kind == "reg"
                    and operands[0].reg == ("esp" if self.bits == 32 else "rsp")
                    and operands[1].kind == "imm"
                    and operands[1].imm > 0
                )
            ):
                return cleanup + operands[1].imm
            if decoded.mnemonic == "lea" and len(operands) >= 2:
                destination, source = operands[:2]
                if (
                    destination.kind == "reg"
                    and destination.reg == ("esp" if self.bits == 32 else "rsp")
                    and source.kind == "mem"
                    and source.base == destination.reg
                    and not source.index
                    and source.displacement > 0
                ):
                    return cleanup + source.displacement
            if decoded.mnemonic == "pop":
                cleanup += self.pointer_size
                continue
            if candidate.is_call or candidate.is_jump or candidate.is_return:
                break
        return cleanup

    def _call_target(
        self,
        instruction: Instruction,
        operands: tuple[_Operand, ...],
        state: _State,
    ) -> tuple[str, _Expr | None]:
        target = instruction.branch_target
        if target is not None:
            name = self.analyzer.name_at(target)
            if name:
                return _c_identifier(name), None
            return f"loc_{target:X}", None
        for reference in instruction.memory_references:
            import_name = getattr(self.analyzer.image, "import_slots", {}).get(
                reference
            )
            if not import_name:
                import_name = getattr(self.analyzer, "_import_name_by_address", {}).get(
                    reference
                )
            if not import_name:
                symbols = getattr(self.analyzer, "_imports_by_address", {}).get(
                    reference, ()
                )
                import_name = symbols[0].name if symbols else None
            if import_name:
                return _c_identifier(import_name), None
        if operands:
            target_expr = self._read_operand(state, operands[0], instruction)
            self._record_parameter_sources(
                target_expr,
                "indirect-call-target",
                max(1, target_expr.bits),
                instruction=instruction,
                use_kind="indirect",
            )
            return f"(*({self._render(target_expr)}))", target_expr
        return "indirect_call", None

    def _is_saved_register(self, name: str) -> bool:
        alias = self._register_alias(name)
        if alias is None:
            return False
        return alias[0] in self._calling_convention.callee_saved_registers

    def _find_prologue_saved_register_pushes(self, function: Function) -> set[int]:
        restored = {
            decoded.operands[0].reg
            for candidate in function.instructions
            if (decoded := self._decode(candidate)).mnemonic == "pop"
            and decoded.operands
            and decoded.operands[0].kind == "reg"
        }
        saved_pushes: set[int] = set()
        for instruction in function.instructions:
            decoded = self._decode(instruction)
            if instruction.is_call or instruction.is_jump or instruction.is_return:
                break
            if (
                decoded.mnemonic == "push"
                and decoded.operands
                and decoded.operands[0].kind == "reg"
                and decoded.operands[0].reg in restored
                and self._is_saved_register(decoded.operands[0].reg)
            ):
                saved_pushes.add(instruction.address)
        return saved_pushes

    def _push(self, state: _State, value: _Expr) -> None:
        if state.stack_delta is not None:
            old_delta = state.stack_delta
            state.stack_delta -= self.pointer_size
            self._write_stack_value(state, state.stack_delta, self.bits, value)
            if (
                self._paramid_recording_enabled
                and self._current_instruction is not None
            ):
                instruction = self._current_instruction
                stack_register = "rsp" if self.bits == 64 else "esp"
                old_sp = _Expr("stack_pointer", old_delta, bits=self.bits)
                new_sp = _Expr("stack_pointer", state.stack_delta, bits=self.bits)
                sp_node = self._record_pcode_register_read(
                    stack_register, old_sp, self.bits, instruction
                )
                offset = state.stack_delta
                address = _Expr(
                    "address", value=("stack", self._stack_name(offset)), bits=self.bits
                )
                self._record_pcode_memory_store(
                    value,
                    address,
                    f"stack[{offset:+#x}]",
                    (stack_register,),
                    instruction,
                    self.bits,
                )
                self._record_pcode_register_definition(
                    stack_register,
                    new_sp,
                    self.bits,
                    instruction,
                    input_nodes=(sp_node,) if sp_node is not None else (),
                )

    def _pop(self, state: _State) -> _Expr:
        offset = state.stack_delta
        if offset is None:
            result = _var("unknown_stack_value", self.bits)
        else:
            result = self._read_stack_value(state, offset, self.bits)
            if (
                self._paramid_recording_enabled
                and self._current_instruction is not None
            ):
                instruction = self._current_instruction
                stack_register = "rsp" if self.bits == 64 else "esp"
                old_sp = _Expr("stack_pointer", offset, bits=self.bits)
                sp_node = self._record_pcode_register_read(
                    stack_register, old_sp, self.bits, instruction
                )
                address = _Expr(
                    "address", value=("stack", self._stack_name(offset)), bits=self.bits
                )
                self._record_pcode_memory_load(
                    result,
                    address,
                    f"stack[{offset:+#x}]",
                    (stack_register,),
                    instruction,
                )
            state.stack_delta += self.pointer_size
            if (
                self._paramid_recording_enabled
                and self._current_instruction is not None
            ):
                new_sp = _Expr("stack_pointer", state.stack_delta, bits=self.bits)
                self._record_pcode_register_definition(
                    "rsp" if self.bits == 64 else "esp",
                    new_sp,
                    self.bits,
                    self._current_instruction,
                    input_nodes=(sp_node,) if sp_node is not None else (),
                )
        return result

    def _update_frame_pointer(
        self, state: _State, destination: _Operand, source: _Operand
    ) -> None:
        if destination.kind != "reg":
            return
        family_info = self._register_alias(destination.reg)
        if family_info is None or family_info[0] != (
            "rbp" if self.bits == 64 else "ebp"
        ):
            return
        if source.kind == "reg" and source.reg in {"rsp", "esp"}:
            state.frame_delta = state.stack_delta
        elif source.kind == "reg" and source.reg in {"rbp", "ebp"}:
            pass
        else:
            state.frame_delta = None

    def _update_stack_pointer_move(
        self, state: _State, destination: _Operand, source: _Operand, value: _Expr
    ) -> None:
        if destination.kind != "reg":
            return
        alias = self._register_alias(destination.reg)
        if alias is None or alias[0] != ("rsp" if self.bits == 64 else "esp"):
            return
        if source.kind == "reg" and source.reg in {"rbp", "ebp"}:
            state.stack_delta = state.frame_delta
        elif value.kind == "stack_pointer":
            state.stack_delta = int(value.value)
        else:
            state.stack_delta = None

    def _update_stack_pointer(
        self, state: _State, destination: _Operand, operation: str, right: _Expr
    ) -> None:
        if destination.kind != "reg":
            return
        alias = self._register_alias(destination.reg)
        if alias is None or alias[0] != ("rsp" if self.bits == 64 else "esp"):
            return
        if right.kind != "const" or state.stack_delta is None:
            state.stack_delta = None
            return
        value = int(right.value)
        if operation == "add":
            state.stack_delta += value
            state.pending_pushes.clear()
        elif operation == "sub":
            state.stack_delta -= value
            state.pending_pushes.clear()
        else:
            state.stack_delta = None
            state.pending_pushes.clear()

    def _render(self, expression: _Expr) -> str:
        """Render the common expression IR through structured C AST nodes.

        The rendered text is also indexed in ``_render_catalog`` so the
        Ghidra-style printer (``printdoc``/``printc``) can re-associate a
        statement's expression text with the AST node that produced it.
        Rendering itself follows the typed C AST path, with the previous
        textual renderer kept as ``_render_legacy`` fallback.
        """
        if expression.kind == "load" and expression.args:
            # Untyped memory access: Ghidra's PrintC never builds a cast node
            # for the load itself; the result is printed by the typed-load
            # rules (`*p` for an `undefinedN *` pointer, `*(undefinedN *)(p)`).
            text = self._render_load(expression)
        else:
            node = self._expression_ast(expression)
            if node is not None:
                text = self._c_emitter.emit_expression(node)
            else:
                text = self._render_legacy(expression)
        catalog = self._render_catalog
        if catalog is not None:
            catalog.setdefault(text, expression)
        return text

    def _expression_child_ast(self, expression: _Expr):
        node = self._expression_ast(expression)
        if node is None:
            return CRawExpression(self._render_legacy(expression))
        return node

    def _operand_is_unsigned(self, expression: _Expr, width: int) -> bool:
        """¿El operando se imprime ya como ``uintN_t`` exacto (promoción C
        idéntica a la del pcode)?"""
        if expression.bits != width:
            return False
        if expression.kind in {"var", "load", "const"}:
            return True
        if expression.kind in {"zext", "trunc", "extract", "concat"}:
            return True
        if expression.kind == "op" and width >= 32:
            return expression.value in _UNSIGNED_SAFE_BINARY_OPS
        return (
            expression.kind == "unary"
            and expression.value in {"neg", "not", "bitnot"}
            and width >= 32
        )

    def _comparison_operand_ast(
        self,
        type_name: str,
        width: int,
        expression: _Expr,
        ast: Any,
        *,
        signed: bool = False,
    ) -> Any:
        """``CastStrategyC::castStandard`` (cast.cc:300) para los operandos
        de comparación (``TypeOp*::getInputCast``, typeop.cc:944-1128:
        ``care_uint_int=true``).  El tipo efectivo de un operando en esta
        ruta es ``uintN_t`` (las variables y cargas se imprimen sin signo);
        mismo tipo y tamaño → sin cast (la promoción C es la del pcode)."""
        kind = expression.kind
        if expression.bits != width:
            return CCast(type_name, ast)
        if signed:
            # El cast a firmado cambia la semántica: sólo sobra en literales
            # no negativos (el entero C natural ya es firmado).
            if kind == "const":
                value = int(expression.value or 0) & ((1 << width) - 1)
                if value < (1 << (width - 1)) and value < (1 << 31):
                    return ast
            return CCast(type_name, ast)
        if kind in {"var", "load", "const"}:
            return ast
        if kind in {"zext", "trunc", "extract", "concat"}:
            # Se imprimen con cast/árbol sin signo ya.
            return ast
        if kind == "sext":
            # El valor impreso es firmado pero la conversión C a unsigned es
            # la del pcode bit a bit (misma anchura).
            return ast
        if width >= 32:
            if kind == "op" and expression.value in _UNSIGNED_SAFE_BINARY_OPS:
                # uintN (N>=32) no promociona a int: el tipo C ya es el pedido.
                return ast
            if kind == "unary" and expression.value in {"neg", "not", "bitnot"}:
                return ast
        return CCast(type_name, ast)

    @staticmethod
    def _signed_add_operand(expression: _Expr, ast):
        """Un operando constante de INT_ADD con el bit de signo puesto se
        imprime negativo con signo (pushConstant de Ghidra: la herencia de
        signo de INT_ADD tipa la constante como INT)."""
        if expression.kind != "const":
            return ast
        value = int(expression.value)
        if value < 0:
            return ast
        width = expression.bits or 32
        if width <= 0 or not (value >> (width - 1)) & 1:
            return ast
        magnitude = (1 << width) - value
        if magnitude <= 10:
            base = 10
        else:
            from .printlanguage import PrintLanguage

            base = 16 if PrintLanguage.most_natural_base(magnitude) == 16 else 10
        return CInteger(-magnitude, base)

    @staticmethod
    def _or_ast_chain(terms: list[CExpression]) -> CExpression:
        if not terms:
            return CInteger(0)
        result = terms[0]
        for term in terms[1:]:
            result = CBinary("|", result, term)
        return result

    @staticmethod
    def _float_integer_union_ast(
        value: CExpression, width: int, source_field: str, result_field: str
    ) -> CExpression:
        float_type = _float_type(width)
        integer_type = _unsigned_type(width)
        type_name = f"union {{ {integer_type} i; {float_type} f; }}"
        source_type = float_type if source_field == "f" else integer_type
        literal = CCompoundLiteral(
            type_name,
            CInitializerList(
                (CDesignatedInitializer(source_field, CCast(source_type, value)),)
            ),
        )
        return CMember(literal, result_field)

    def _expression_ast(self, expression: _Expr):
        """Lower the core symbolic expression operators into C expression AST."""
        kind = expression.kind
        if kind == "const":
            # Ghidra's push_integer (printc.cc): the sign is transformed to a
            # magnitude FIRST, then the base rule applies to the magnitude
            # (val <= 10 prints decimal, else mostNaturalBase(val)); the
            # minus sign is emitted as its own token.  So -16 prints as -0x10.
            value = int(expression.value)
            magnitude = -value if value < 0 else value
            if magnitude <= 10:
                base = 10
            else:
                from .printlanguage import PrintLanguage

                base = (
                    16 if PrintLanguage.most_natural_base(magnitude) == 16 else 10
                )
            return CInteger(value, base)
        if kind == "const_unsigned":
            # Constante marcada por markExplicitUnsigned (cast.cc): se
            # imprime con el sufijo U (verdad Ghidra 12.2: `return param_1 +
            # 2U;` en a64_compare_hi).
            value = int(expression.value)
            magnitude = -value if value < 0 else value
            if magnitude <= 10:
                base = 10
            else:
                from .printlanguage import PrintLanguage

                base = (
                    16 if PrintLanguage.most_natural_base(magnitude) == 16 else 10
                )
            return CInteger(value, base, "U")
        if kind == "aggregate_value":
            return self._aggregate_value_ast(expression)
        if kind == "raw":
            return CRawExpression(str(expression.value))
        if kind == "var":
            return CIdentifier(str(expression.value))
        if kind == "fp_const":
            return CFloat(f"{_format_float(float(expression.value))}L")
        if kind in {"fp_to_bits", "simd_float"}:
            width = int(expression.value)
            source = self._expression_child_ast(expression.args[0])
            source_field, result_field = (
                ("f", "i") if kind == "fp_to_bits" else ("i", "f")
            )
            return self._float_integer_union_ast(source, width, source_field, result_field)
        if kind in {"load", "typed_load", "aggregate_load", "fp_load", "fp_int_load"}:
            pointer = self._expression_child_ast(expression.args[0])
            is_typed_load = kind in {"typed_load", "aggregate_load"}
            pointer_source = expression.args[0] if expression.args else None
            if (
                kind == "load"
                and getattr(self, "_x86_process_entry", False)
                and pointer_source is not None
                and pointer_source.kind == "var"
                and getattr(self, "_signed_pointee", {}).get(str(pointer_source.value))
                == expression.bits
            ):
                # Puntero tipado por una carga con extension con signo: el
                # desreferencio se imprime sin cast (verdad Ghidra 12.2:
                # `char *in_RDI; return (int)*in_RDI;`).
                return CUnary("*", pointer)
            if is_typed_load:
                ctype = expression.value
                type_name = f"{getattr(ctype, 'name', ctype)} *"
            elif kind == "fp_load":
                width, _is_integer = expression.value
                type_name = f"{_float_type(width)} *"
            elif kind == "fp_int_load":
                width, _is_integer = expression.value
                type_name = f"{_signed_type(width)} *"
            else:
                type_name = f"{_memory_type(expression.bits)} *"
            cast_pointer = CCast(type_name, pointer)
            if is_typed_load:
                cast_pointer = CParenthesized(cast_pointer)
            loaded = CUnary("*", cast_pointer)
            return CCast("long double", loaded) if kind == "fp_int_load" else loaded
        if kind == "address":
            address_kind, value = expression.value
            if address_kind == "stack":
                return CUnary("&", CIdentifier(str(value)))
            address = int(value)
            symbol = self.analyzer.name_at(address)
            if symbol:
                return CUnary("&", CIdentifier(_c_identifier(symbol)))
            text = self._string_by_address.get(address)
            if text is not None:
                return CString(text)
            return CInteger(address, 16)
        if kind == "stack_pointer":
            delta = int(expression.value)
            base = CIdentifier("in_rsp" if self.bits == 64 else "in_esp")
            if delta == 0:
                return base
            operator = "+" if delta > 0 else "-"
            return CBinary(operator, base, CInteger(abs(delta), 16))
        if kind == "segment_address":
            return CBinary(
                "+",
                CIdentifier(f"{expression.value}_base"),
                self._expression_child_ast(expression.args[0]),
            )
        if kind in {"zext", "sext", "trunc"}:
            source = expression.args[0]
            # CastStrategyC::castStandard (cast.cc): the extension cast is printed
            # in the integer spelling of Ghidra's BuiltInDataTypeManager --
            # int/long and uint/ulong, never int32_t/uint32_t (verdad Ghidra
            # 12.2: `return (int)*in_RDI;`).
            type_name = (
                _ghidra_signed_type(expression.bits, self.bits)
                if kind == "sext"
                else _ghidra_unsigned_type(expression.bits, self.bits)
            )
            if (
                kind == "sext"
                and getattr(self, "_x86_process_entry", False)
                and source.kind == "var"
                and str(source.value).startswith("in_")
            ):
                # Verdad Ghidra 12.2: una entrada leida solo por extension con
                # signo se declara con el tipo firmado de la fuente y el cast
                # es uno solo: `movsx eax, di` -> `int processEntry
                # entry(void){short in_DI; return (int)in_DI;}`; `movsxd rax,
                # edi` -> `long …{int in_EDI; return (long)in_EDI;}`.
                if not hasattr(self, "_signed_value_inputs"):
                    self._signed_value_inputs = {}
                self._signed_value_inputs[str(source.value)] = source.bits
            if (
                kind == "sext"
                and getattr(self, "_x86_process_entry", False)
                and source.kind == "load"
                and source.args
                and source.args[0].kind == "var"
            ):
                # Verdad Ghidra 12.2 (sondas vivas x86-64): una carga con
                # extension con signo tipa su puntero como `char *` (8 bits),
                # `short *` (16), `int *` (32): `0fbe07c3` -> `char *in_RDI;
                # return (int)*in_RDI;`, `0fbf07c3` -> `short *in_RDI;`,
                # `4863 07c3` -> `int *in_RDI; return (long)*in_RDI;`.
                if not hasattr(self, "_signed_pointee"):
                    self._signed_pointee = {}
                self._signed_pointee[str(source.args[0].value)] = source.bits
            value = self._expression_child_ast(source)
            source_bits = source.bits or expression.bits
            if source_bits == expression.bits:
                # Extension al mismo ancho: no hay conversion que imprimir
                # (verdad Ghidra 12.2: `return in_AL;`, sin cast).
                return value
            if kind in {"zext", "sext"}:
                source_type = (
                    _ghidra_signed_type(source_bits, self.bits)
                    if kind == "sext"
                    else _ghidra_unsigned_type(source_bits, self.bits)
                )
                if (
                    source_bits > 1
                    and source.kind != "load"
                    and not (
                        getattr(self, "_x86_process_entry", False)
                        and source.kind == "var"
                        and str(source.value) in getattr(self, "_signed_value_inputs", {})
                    )
                ):
                    # Verdad Ghidra 12.2: `0fbe07c3` -> `int processEntry
                    # entry(void){char *in_RDI; return (int)*in_RDI;}` -- un
                    # solo cast exterior sobre la carga, nunca un cast interno
                    # adicional.
                    value = CCast(source_type, value)
            return CCast(type_name, value)
        if kind == "cast" and expression.args:
            # Cast explicito entre familias (conversiones FP de ARM:
            # `return (float)param_1;`, verdad Ghidra 12.2): el tipo
            # destino viaja en el propio nodo.
            return CCast(
                str(expression.value),
                self._expression_child_ast(expression.args[0]),
            )
        if kind == "concat":
            high, low = expression.args
            low_bits = int(expression.value)
            shifted_high = CBinary(
                "<<",
                CCast(
                    _ghidra_unsigned_type(expression.bits, self.bits),
                    self._expression_child_ast(high),
                ),
                CInteger(low_bits),
            )
            low_child = self._expression_child_ast(low)
            if (low.bits or 0) == low_bits:
                # Verdad Ghidra 12.2: `CONCAT44(in_register_0000003c,in_EDI)`
                # se imprime sin cast cuando la parte baja ya tiene ese ancho.
                low_value = low_child
            else:
                low_value = CCast(
                    _ghidra_unsigned_type(low_bits, self.bits), low_child
                )
            return CBinary("|", shifted_high, low_value)
        if kind == "extract":
            value, offset = expression.args
            value_ast = self._expression_child_ast(value)
            if offset.kind == "const" and int(offset.value) == 0:
                return CCast(
                    _ghidra_unsigned_type(expression.bits, self.bits), value_ast
                )
            mask = (1 << expression.bits) - 1
            shifted = CBinary(
                ">>", value_ast, self._expression_child_ast(offset)
            )
            return CBinary("&", shifted, CInteger(mask, 16))
        if kind == "insert":
            old, new, offset = expression.args
            if offset.kind != "const":
                return None
            inserted_bits = new.bits
            shift = int(offset.value)
            mask = ((1 << inserted_bits) - 1) << shift
            preserved = CBinary(
                "&",
                self._expression_child_ast(old),
                CUnary("~", CInteger(mask, 16)),
            )
            inserted = CBinary(
                "<<",
                CBinary(
                    "&",
                    self._expression_child_ast(new),
                    CInteger((1 << inserted_bits) - 1, 16),
                ),
                CInteger(shift),
            )
            return CBinary("|", preserved, inserted)
        if kind in {"unary", "fp_unary"}:
            operand = self._expression_ast(expression.args[0])
            if operand is None:
                operand = CRawExpression(self._render_legacy(expression.args[0]))
            operation = str(expression.value)
            if kind == "unary":
                operator = {"neg": "-", "bitnot": "~", "boolnot": "!"}.get(
                    operation
                )
                return CUnary(operator, operand) if operator else None
            if operation == "neg":
                return CUnary("-", operand)
            function = {
                "abs": "fabsl",
                "sqrt": "sqrtl",
                "sin": "sinl",
                "cos": "cosl",
                "tan": "tanl",
                "round": "nearbyintl",
                "ceil": "ceill",
                "floor": "floorl",
                "trunc": "truncl",
            }.get(operation, operation)
            if operation == "exp2m1":
                return CBinary(
                    "-", CCall(CIdentifier("exp2l"), (operand,)), CRawExpression("1.0L")
                )
            return CCall(CIdentifier(function), (operand,))
        if kind == "select":
            children = [self._expression_ast(item) for item in expression.args]
            if any(child is None for child in children):
                return None
            return CConditional(children[0], children[1], children[2])
        if kind in {"op", "fp_op", "fp_compare"} and len(expression.args) == 2:
            left, right = expression.args
            left_ast = self._expression_ast(left)
            right_ast = self._expression_ast(right)
            if left_ast is None:
                left_ast = CRawExpression(self._render_legacy(left))
            if right_ast is None:
                right_ast = CRawExpression(self._render_legacy(right))
            operation = str(expression.value)
            if kind == "op" and operation == "add":
                # Ghidra: INT_ADD inherits sign from its operands, so a
                # constant input with the sign bit set is typed INT and
                # pushConstant prints it as a signed negative (`param_1 +
                # -0x10`, verified with Ghidra 12.2).  AND/OR/CMP contexts
                # keep the same constant unsigned.
                left_ast = self._signed_add_operand(left, left_ast)
                right_ast = self._signed_add_operand(right, right_ast)
            if kind == "fp_compare":
                operator = {"eq": "==", "ne": "!=", "lt": "<", "le": "<="}.get(
                    operation, "=="
                )
            else:
                operator = self._BINARY_OPERATORS.get(operation)
            if operator is None:
                return None
            if kind == "op" and operation in {"ult", "ule", "ugt", "uge", "slt", "sle", "sgt", "sge"}:
                # Verdad Ghidra 12.2: la signatura de una comparacion depende
                # de la operacion: setl/setg -> `int`, setb/seta -> `uint`
                # (sonda viva x86-64 `39f70f92c0c3` -> `bool
                # processEntry entry(void){uint in_ESI;uint in_EDI;return
                # in_EDI < in_ESI;}`; `39f70f9cc0c3` -> `int in_ESI`).
                if not hasattr(self, "_unsigned_compare_vars"):
                    self._unsigned_compare_vars = set()
                    self._signed_compare_vars = set()
                bucket = (
                    self._unsigned_compare_vars
                    if operation in {"ult", "ule", "ugt", "uge"}
                    else self._signed_compare_vars
                )
                for operand in (left, right):
                    if operand.kind == "var" and isinstance(operand.value, str):
                        bucket.add(operand.value)
            if kind == "op" and operation in {"eq", "ne"}:
                # TypeOpEqual (typeop.cc): el operando mas estrecho se castea
                # al ancho de la comparacion; los del mismo ancho no llevan
                # cast (verdad Ghidra 12.2: `return in_RDI == 0;`, sin cast).
                widest = max(left.bits or 0, right.bits or 0)
                type_name = _ghidra_unsigned_type(widest, self.bits)
                if (left.bits or 0) < widest:
                    left_ast = CCast(type_name, left_ast)
                if (right.bits or 0) < widest:
                    right_ast = CCast(type_name, right_ast)
                return CBinary(operator, left_ast, right_ast)
            if kind == "op" and operation in {"ult", "ule", "ugt", "uge"}:
                # Verdad Ghidra 12.2: el cast de operando de una comparacion
                # sin signo se deletrea `uint`/`ulong`, nunca `uint32_t`
                # (`bool processEntry entry(void){uint in_ESI; uint in_EDI;
                # return in_EDI < in_ESI;}`), y el operando que ya tiene el
                # ancho de la comparacion no lleva cast.
                type_name = _ghidra_unsigned_type(
                    max(left.bits, right.bits), self.bits
                )
                if (left.bits or 0) < max(left.bits or 0, right.bits or 0):
                    left_ast = CCast(type_name, left_ast)
                if (right.bits or 0) < max(left.bits or 0, right.bits or 0):
                    right_ast = CCast(type_name, right_ast)
            elif kind == "op" and operation in {"slt", "sle", "sgt", "sge"}:
                type_name = _ghidra_signed_type(max(left.bits, right.bits), self.bits)
                if (left.bits or 0) < max(left.bits or 0, right.bits or 0):
                    left_ast = CCast(type_name, left_ast)
                # Un literal positivo ya es un entero con signo en C: Ghidra no
                # lo castea (verdad Ghidra 12.2: `return in_EDI < in_ESI;`).
                if (right.bits or 0) < max(left.bits or 0, right.bits or 0) or (
                    right.kind == "const"
                    and (
                        int(right.value) < 0
                        or int(right.value) >= (1 << ((right.bits or 32) - 1))
                    )
                ):
                    right_ast = CCast(type_name, right_ast)
            return CBinary(operator, left_ast, right_ast)
        if kind == "fp_cast":
            value = self._expression_ast(expression.args[0])
            if value is None:
                value = CRawExpression(self._render_legacy(expression.args[0]))
            return CCast(_float_type(int(expression.value)), value)
        if kind == "fp_from_int":
            source = expression.args[0]
            value = self._expression_ast(source)
            if value is None:
                value = CRawExpression(self._render_legacy(source))
            return CCast("long double", CCast(_signed_type(source.bits), value))
        if kind == "fp_to_int":
            width, truncate = expression.value
            value = self._expression_ast(expression.args[0])
            if value is None:
                value = CRawExpression(self._render_legacy(expression.args[0]))
            function = "truncl" if truncate else "nearbyintl"
            return CCast(_signed_type(width), CCall(CIdentifier(function), (value,)))
        if kind == "fp_nan":
            value = self._expression_ast(expression.args[0])
            if value is None:
                value = CRawExpression(self._render_legacy(expression.args[0]))
            return CCall(CIdentifier("isnan"), (value,))
        if kind == "flag_call" and len(expression.args) == 2:
            arguments = tuple(
                self._expression_child_ast(argument) for argument in expression.args
            )
            return CCall(CIdentifier(str(expression.value)), arguments)
        if kind == "fp_func" and len(expression.args) == 2:
            left, right = (
                self._expression_child_ast(argument)
                for argument in expression.args
            )
            operation = str(expression.value)
            if operation in {"fyl2x", "fyl2xp1"}:
                return CBinary(
                    "*", left, CCall(CIdentifier("log2l"), (right,))
                )
            functions = {
                "fpatan": "atan2l",
                "fprem": "fmodl",
                "fprem1": "remainderl",
            }
            if operation == "fscale":
                scale = CCall(
                    CIdentifier("exp2l"),
                    (CCall(CIdentifier("truncl"), (right,)),),
                )
                return CBinary("*", left, scale)
            function = functions.get(operation)
            return (
                CCall(CIdentifier(function), (left, right))
                if function is not None
                else None
            )
        if kind == "fp_condition" and len(expression.args) == 2:
            left, right = (
                self._expression_child_ast(argument)
                for argument in expression.args
            )
            unordered = CBinary(
                "||",
                CCall(CIdentifier("isnan"), (left,)),
                CCall(CIdentifier("isnan"), (right,)),
            )
            condition = str(expression.value)
            if condition in {"jp", "jpe"}:
                return unordered
            if condition in {"jnp", "jpo"}:
                return CUnary("!", unordered)
            comparison = {
                "je": "==",
                "jz": "==",
                "jne": "!=",
                "jnz": "!=",
                "jb": "<",
                "jc": "<",
                "jnae": "<",
                "jbe": "<=",
                "jna": "<=",
                "ja": ">",
                "jnbe": ">",
                "jae": ">=",
                "jnb": ">=",
                "jnc": ">=",
            }.get(condition)
            if comparison is None:
                return None
            compare = CBinary(comparison, left, right)
            if condition in {"jne", "jnz", "ja", "jnbe", "jae", "jnb", "jnc"}:
                return CBinary("&&", CUnary("!", unordered), compare)
            return CBinary("||", unordered, compare)
        if kind == "pcode_builtin":
            value = self._expression_child_ast(expression.args[0])
            operation = str(expression.value)
            unsigned_value = CCast("unsigned long long", value)
            if operation == "popcount":
                return CCall(CIdentifier("__builtin_popcountll"), (unsigned_value,))
            if operation == "bsf":
                is_zero = CBinary("==", value, CInteger(0))
                return CConditional(
                    is_zero,
                    CInteger(0),
                    CCall(CIdentifier("__builtin_ctzll"), (unsigned_value,)),
                )
            if operation in {"bsr", "lzcount"}:
                source_bits = expression.args[0].bits
                is_zero = CBinary("==", value, CInteger(0))
                count = CCall(CIdentifier("__builtin_clzll"), (unsigned_value,))
                if operation == "bsr":
                    result = CBinary("-", CInteger(63), count)
                    zero_result = CInteger(source_bits - 1)
                else:
                    result = CBinary("-", count, CInteger(64 - source_bits))
                    zero_result = CInteger(source_bits)
                return CConditional(is_zero, zero_result, result)
        if kind == "parity":
            value = self._expression_child_ast(expression.args[0])
            byte_value = CCast("uint8_t", value)
            folded = CBinary(
                "^", byte_value, CBinary(">>", CCast("uint8_t", value), CInteger(4))
            )
            table_index = CBinary("&", folded, CInteger(0xF, 16))
            table_value = CBinary(">>", CInteger(0x6996, 16), table_index)
            return CBinary("==", CBinary("&", table_value, CInteger(1)), CInteger(0))
        if kind in {"mmx_lanes", "simd_lanes"}:
            operation, lane_width = expression.value
            left, right = (
                self._expression_child_ast(argument) for argument in expression.args
            )
            vector_bits = 64 if kind == "mmx_lanes" else expression.bits
            lane_mask = _mask(lane_width)
            lanes = []
            for index in range(vector_bits // lane_width):
                shift = index * lane_width
                lhs = CCast(
                    _unsigned_type(lane_width),
                    CBinary(">>", left, CInteger(shift)),
                )
                rhs = CCast(
                    _unsigned_type(lane_width),
                    CBinary(">>", right, CInteger(shift)),
                )
                if kind == "simd_lanes" and operation == "eq":
                    lane = CConditional(
                        CBinary("==", lhs, rhs), CInteger(lane_mask, 16), CInteger(0)
                    )
                elif kind == "simd_lanes" and operation in {"smin", "smax"}:
                    signed_type = _signed_type(lane_width)
                    comparator = "<" if operation == "smin" else ">"
                    lane = CConditional(
                        CBinary(
                            comparator,
                            CCast(signed_type, lhs),
                            CCast(signed_type, rhs),
                        ),
                        lhs,
                        rhs,
                    )
                else:
                    operator = {"add": "+", "sub": "-", "mul": "*"}[operation]
                    lane = CBinary(
                        "&", CBinary(operator, lhs, rhs), CInteger(lane_mask, 16)
                    )
                extension_type = "uint64_t" if kind == "mmx_lanes" else "__uint128_t"
                lanes.append(
                    CBinary(
                        "<<", CCast(extension_type, lane), CInteger(shift)
                    )
                )
            return self._or_ast_chain(lanes)
        if kind == "mmx_shift":
            operation, lane_width = expression.value
            vector, count = expression.args
            value = self._expression_child_ast(vector)
            amount = self._expression_child_ast(count)
            if lane_width == 64:
                overwide = CBinary(">=", amount, CInteger(64))
                if operation == "shl":
                    shifted = CBinary("<<", CCast("uint64_t", value), amount)
                    return CConditional(overwide, CInteger(0), shifted)
                if operation == "lshr":
                    shifted = CBinary(">>", CCast("uint64_t", value), amount)
                    return CConditional(overwide, CInteger(0), shifted)
                signed_value = CCast("int64_t", value)
                sign_fill = CBinary(">>", signed_value, CInteger(63))
                shifted = CBinary(">>", signed_value, amount)
                return CConditional(overwide, sign_fill, shifted)

            lane_mask = _mask(lane_width)
            signed_type = "int16_t" if lane_width == 16 else "int32_t"
            lanes = []
            for index in range(64 // lane_width):
                shift = index * lane_width
                lane = CCast(
                    _unsigned_type(lane_width),
                    CBinary(">>", value, CInteger(shift)),
                )
                if operation == "shl":
                    shifted = CBinary("<<", lane, amount)
                elif operation == "lshr":
                    shifted = CBinary(">>", lane, amount)
                else:
                    shifted = CBinary(
                        ">>", CCast(signed_type, lane), amount
                    )
                if operation == "ashr":
                    negative = CBinary("<", CCast(signed_type, lane), CInteger(0))
                    overflow = CConditional(
                        negative, CInteger(lane_mask, 16), CInteger(0)
                    )
                else:
                    overflow = CInteger(0)
                bounded = CConditional(
                    CBinary(">=", amount, CInteger(lane_width)),
                    overflow,
                    CBinary("&", shifted, CInteger(lane_mask, 16)),
                )
                lanes.append(
                    CBinary("<<", CCast("uint64_t", bounded), CInteger(shift))
                )
            return self._or_ast_chain(lanes)
        if kind == "simd_fp_binary":
            width = int(expression.value)
            result, old_destination = expression.args
            raw_result = self._float_integer_union_ast(
                self._expression_child_ast(result), width, "f", "i"
            )
            old = self._expression_child_ast(old_destination)
            preserved = CBinary(
                "<<",
                CBinary(">>", CCast("__uint128_t", old), CInteger(width)),
                CInteger(width),
            )
            return CBinary("|", preserved, CCast("__uint128_t", raw_result))
        if kind == "simd_convert_int_fp":
            input_bits, output_bits = expression.value
            source, old_destination = expression.args
            integer = CCast(
                _signed_type(input_bits), self._expression_child_ast(source)
            )
            packed = self._float_integer_union_ast(integer, output_bits, "f", "i")
            old = self._expression_child_ast(old_destination)
            preserved = CBinary(
                "<<",
                CBinary(">>", CCast("__uint128_t", old), CInteger(output_bits)),
                CInteger(output_bits),
            )
            return CBinary("|", preserved, CCast("__uint128_t", packed))
        if kind == "simd_convert_fp":
            _input_bits, output_bits = expression.value
            source, old_destination = expression.args
            packed = self._float_integer_union_ast(
                self._expression_child_ast(source), output_bits, "f", "i"
            )
            old = self._expression_child_ast(old_destination)
            preserved = CBinary(
                "<<",
                CBinary(">>", CCast("__uint128_t", old), CInteger(output_bits)),
                CInteger(output_bits),
            )
            return CBinary("|", preserved, CCast("__uint128_t", packed))
        if kind == "simd_minmax":
            operation = str(expression.value)
            left, right, old_destination = expression.args
            lhs = self._expression_child_ast(left)
            rhs = self._expression_child_ast(right)
            comparator = "<" if operation == "min" else ">"
            unordered = CBinary(
                "||",
                CCall(CIdentifier("isnan"), (lhs,)),
                CCall(CIdentifier("isnan"), (rhs,)),
            )
            not_better = CUnary("!", CBinary(comparator, lhs, rhs))
            choose_rhs = CBinary("||", unordered, not_better)
            float_result = CConditional(choose_rhs, rhs, lhs)
            raw_result = self._float_integer_union_ast(float_result, 64, "f", "i")
            old = self._expression_child_ast(old_destination)
            preserved = CBinary(
                "<<",
                CBinary(">>", CCast("__uint128_t", old), CInteger(64)),
                CInteger(64),
            )
            return CBinary("|", preserved, CCast("__uint128_t", raw_result))
        if kind == "simd_cvtdq2pd":
            source = self._expression_child_ast(expression.args[0])
            lanes = []
            for index in range(2):
                shift = index * 32
                integer = CCast(
                    "int32_t",
                    CCast(
                        "uint32_t",
                        CBinary(">>", source, CInteger(shift)),
                    ),
                )
                converted = self._float_integer_union_ast(integer, 64, "f", "i")
                lanes.append(
                    CBinary(
                        "<<",
                        CCast("__uint128_t", converted),
                        CInteger(index * 64),
                    )
                )
            return self._or_ast_chain(lanes)
        if kind == "simd_cvtt_to_int":
            bits, _input_bits = expression.value
            value = self._expression_child_ast(expression.args[0])
            minimum = -(1 << (bits - 1))
            upper_bound = 1 << (bits - 1)
            invalid = 1 << (bits - 1)
            out_of_range = CBinary(
                "||",
                CBinary(
                    "||",
                    CUnary("!", CCall(CIdentifier("isfinite"), (value,))),
                    CBinary("<", value, CInteger(minimum)),
                ),
                CBinary(">=", value, CInteger(upper_bound)),
            )
            converted = CCast(
                _signed_type(bits), CCall(CIdentifier("trunc"), (value,))
            )
            return CCast(
                _unsigned_type(bits),
                CConditional(out_of_range, CInteger(invalid, 16), converted),
            )
        if kind == "simd_shuffle_dwords":
            vector = self._expression_child_ast(expression.args[0])
            shuffle = int(expression.value)
            lanes = []
            for index in range(4):
                source_index = (shuffle >> (index * 2)) & 3
                lane = CCast(
                    "uint32_t",
                    CBinary(">>", vector, CInteger(source_index * 32)),
                )
                lanes.append(
                    CBinary(
                        "<<", CCast("__uint128_t", lane), CInteger(index * 32)
                    )
                )
            return self._or_ast_chain(lanes)
        if kind == "simd_shift_bytes":
            vector, count = expression.args
            value = self._expression_child_ast(vector)
            amount = self._expression_child_ast(count)
            shift = CBinary("*", amount, CInteger(8))
            operator = "<<" if expression.value == "left" else ">>"
            shifted = CBinary(
                operator, CCast("__uint128_t", value), shift
            )
            return CConditional(
                CBinary(">=", amount, CInteger(16)), CInteger(0), shifted
            )
        return None


    def _render_expression(self, expression: _Expr) -> str:
        """Alias of the legacy textual renderer kept for the printer."""
        return self._render_legacy(expression)

    def _render_store(self, address: _Expr, width: int, value: _Expr) -> str:
        """``*ptr = value`` or ``*(type *)(ptr) = value``, as Ghidra prints it."""
        if (
            self._x86_process_entry
            and address.kind == "var"
            and self._variable_type_name(str(address.value)) is None
        ):
            # Misma regla que en loads: Ghidra tipa el puntero live-in sin tipo
            # por el acceso y escribe el store sin cast (verdad Ghidra 12.2:
            # `*in_RDI = 0x2a;`, `*param_1 = in_ESI;`).
            self._pointer_widths[str(address.value)] = width
            return f"*{self._render(address)} = {self._render(value)};"
        return f"*({_memory_type(width)} *)({self._render(address)}) = {self._render(value)};"

    def _render_load(self, expression: _Expr) -> str:
        """``*(type *)(ptr)`` with the cast rules of Ghidra's typed load.

        Un puntero cuyo tipo de dato es ya ``undefinedN *`` imprime el
        desreferencio sin cast (verdad Ghidra 12.2: `undefined8 processEntry
        entry(undefined8 *param_1){return *param_1;}`); cualquier otra
        direccion imprime el cast al tipo ``undefinedN`` del ancho del load
        (`return *(undefined8 *)(in_RDI + 8);`, `return *(undefined4
        *)(unaff_retaddr + 8);`).
        """
        pointer_expression = expression.args[0]
        pointer = self._render(pointer_expression)
        if pointer_expression.kind == "var":
            name = str(pointer_expression.value)
            if (
                getattr(self, "_x86_process_entry", False)
                and getattr(self, "_signed_pointee", {}).get(name) == expression.bits
            ):
                return f"*{pointer}"
            if self._x86_process_entry and self._variable_type_name(name) is None:
                # Ghidra types an untyped live-in value as `undefinedN *` from
                # the access itself and prints the dereference without a cast
                # (verdad Ghidra 12.2: `return *in_RDI;`, `return *param_1;`).
                self._pointer_widths[name] = expression.bits
                return f"*{pointer}"
            if self._pointer_type_width(name) == (expression.bits + 7) // 8:
                return f"*{pointer}"
        return f"*({_memory_type(expression.bits)} *)({pointer})"

    def _pointer_type_width(self, name: str) -> int:
        """Ancho en bytes del tipo ``undefinedN *`` de una variable (0 si no)."""
        type_name = self._variable_type_name(name)
        if not type_name or not type_name.endswith(" *"):
            return 0
        base = type_name[:-2].strip()
        match = re.fullmatch(r"undefined(\d+)", base)
        return int(match.group(1)) if match else 0

    def _variable_type_name(self, name: str) -> str | None:
        declared = self._declared_signature
        if declared is not None:
            for parameter in declared.parameters:
                if parameter.name == name:
                    return parameter.type_name
        return self._variable_type_names.get(name)

    def _render_legacy(self, expression: _Expr) -> str:
        kind = expression.kind
        if kind == "const":
            return _format_integer(int(expression.value))
        if kind == "const_unsigned":
            return f"{_format_integer(int(expression.value))}U"
        if kind == "raw":
            return str(expression.value)
        if kind == "var":
            return str(expression.value)
        if kind == "fp_const":
            value = _format_float(float(expression.value))
            return f"{value}L"
        if kind in {"fp_load", "fp_int_load"}:
            width, _is_integer = expression.value
            pointer = self._render(expression.args[0])
            type_name = (
                _signed_type(width) if kind == "fp_int_load" else _float_type(width)
            )
            loaded = f"*({type_name} *)({pointer})"
            if kind == "fp_int_load":
                return f"((long double)({loaded}))"
            return loaded
        if kind == "fp_cast":
            return f"(({_float_type(int(expression.value))})({self._render(expression.args[0])}))"
        if kind == "fp_from_int":
            source = expression.args[0]
            return (
                f"((long double)(({_signed_type(source.bits)})"
                f"({self._render(source)})))"
            )
        if kind == "fp_to_bits":
            width = int(expression.value)
            float_type = _float_type(width)
            integer_type = _unsigned_type(width)
            value = self._render(expression.args[0])
            return (
                f"((union {{ {integer_type} i; {float_type} f; }})"
                f"{{ .f = ({float_type})({value}) }}).i"
            )
        if kind == "fp_nan":
            return f"isnan({self._render(expression.args[0])})"
        if kind == "fp_compare":
            left, right = (self._render(arg) for arg in expression.args)
            operator = {"eq": "==", "ne": "!=", "lt": "<", "le": "<="}.get(
                str(expression.value), "=="
            )
            return f"({left} {operator} {right})"
        if kind == "fp_to_int":
            width, truncate = expression.value
            conversion = "truncl" if truncate else "nearbyintl"
            return f"(({_signed_type(width)}){conversion}({self._render(expression.args[0])}))"
        if kind == "fp_unary":
            operand = self._render(expression.args[0])
            operation = str(expression.value)
            if operation == "neg":
                return f"(-({operand}))"
            functions = {
                "abs": "fabsl",
                "sqrt": "sqrtl",
                "sin": "sinl",
                "cos": "cosl",
                "tan": "tanl",
                "round": "nearbyintl",
                "ceil": "ceill",
                "floor": "floorl",
                "trunc": "truncl",
            }
            if operation == "exp2m1":
                return f"(exp2l({operand}) - 1.0L)"
            return f"{functions.get(operation, operation)}({operand})"
        if kind == "fp_op":
            left, right = expression.args
            operator = {"add": "+", "sub": "-", "mul": "*", "div": "/"}.get(
                str(expression.value), str(expression.value)
            )
            return f"({self._render(left)} {operator} {self._render(right)})"
        if kind == "fp_func":
            first, second = expression.args
            left, right = self._render(first), self._render(second)
            operation = str(expression.value)
            if operation in {"fyl2x", "fyl2xp1"}:
                return f"({left} * log2l({right}))"
            if operation == "fpatan":
                return f"atan2l({left}, {right})"
            if operation == "fprem":
                return f"fmodl({left}, {right})"
            if operation == "fprem1":
                return f"remainderl({left}, {right})"
            if operation == "fscale":
                return f"({left} * exp2l(truncl({right})))"
        if kind == "fp_condition":
            left, right = (self._render(arg) for arg in expression.args)
            unordered = f"(isnan({left}) || isnan({right}))"
            condition = str(expression.value)
            if condition in {"jp", "jpe"}:
                return unordered
            if condition in {"jnp", "jpo"}:
                return f"(!{unordered})"
            expressions = {
                "je": f"({unordered} || ({left} == {right}))",
                "jz": f"({unordered} || ({left} == {right}))",
                "jne": f"(!{unordered} && ({left} != {right}))",
                "jnz": f"(!{unordered} && ({left} != {right}))",
                "jb": f"({unordered} || ({left} < {right}))",
                "jc": f"({unordered} || ({left} < {right}))",
                "jnae": f"({unordered} || ({left} < {right}))",
                "jbe": f"({unordered} || ({left} <= {right}))",
                "jna": f"({unordered} || ({left} <= {right}))",
                "ja": f"(!{unordered} && ({left} > {right}))",
                "jnbe": f"(!{unordered} && ({left} > {right}))",
                "jae": f"(!{unordered} && ({left} >= {right}))",
                "jnb": f"(!{unordered} && ({left} >= {right}))",
                "jnc": f"(!{unordered} && ({left} >= {right}))",
            }
            return expressions.get(condition, f"condition_{condition}")
        if kind == "concat":
            high, low = expression.args
            lower_bits = int(expression.value)
            return (
                f"((({_unsigned_type(expression.bits)})({self._render(high)}) "
                f"<< {lower_bits}) | ({_unsigned_type(lower_bits)})("
                f"{self._render(low)}))"
            )
        if kind == "mmx_lanes":
            operation, lane_width = expression.value
            left, right = expression.args
            lane_mask = _mask(lane_width)
            operator = {"add": "+", "sub": "-", "mul": "*"}[operation]
            lanes = []
            for index in range(64 // lane_width):
                shift = index * lane_width
                left_lane = (
                    f"(({_unsigned_type(lane_width)})({self._render(left)} >> {shift}))"
                )
                right_lane = f"(({_unsigned_type(lane_width)})({self._render(right)} >> {shift}))"
                value = f"(({left_lane} {operator} {right_lane}) & {lane_mask:#x})"
                lanes.append(f"((uint64_t)({value}) << {shift})")
            return "(" + " | ".join(lanes) + ")"
        if kind == "mmx_shift":
            operation, lane_width = expression.value
            vector, count = expression.args
            value = self._render(vector)
            amount = self._render(count)
            if lane_width == 64:
                if operation == "shl":
                    return f"(({amount} >= 64) ? 0 : ((uint64_t)({value}) << {amount}))"
                if operation == "lshr":
                    return f"(({amount} >= 64) ? 0 : ((uint64_t)({value}) >> {amount}))"
                return f"(({amount} >= 64) ? ((int64_t)({value}) >> 63) : ((int64_t)({value}) >> {amount}))"
            lane_mask = _mask(lane_width)
            lanes = []
            for index in range(64 // lane_width):
                shift = index * lane_width
                lane = f"(({_unsigned_type(lane_width)})({value} >> {shift}))"
                if operation == "shl":
                    shifted = f"({lane} << {amount})"
                elif operation == "lshr":
                    shifted = f"({lane} >> {amount})"
                else:
                    signed_type = "int16_t" if lane_width == 16 else "int32_t"
                    shifted = f"((({signed_type}){lane}) >> {amount})"
                if operation == "ashr":
                    signed_type = "int16_t" if lane_width == 16 else "int32_t"
                    overflow_value = (
                        f"((({signed_type}){lane} < 0) ? {lane_mask:#x} : 0)"
                    )
                else:
                    overflow_value = "0"
                lanes.append(
                    f"((uint64_t)(({amount} >= {lane_width}) ? {overflow_value} : "
                    f"({shifted} & {lane_mask:#x})) << {shift})"
                )
            return "(" + " | ".join(lanes) + ")"
        if kind == "simd_float":
            width = int(expression.value)
            raw = self._render(expression.args[0])
            if width == 32:
                return f"((union {{ uint32_t i; float f; }}){{ .i = (uint32_t)({raw}) }}).f"
            return (
                f"((union {{ uint64_t i; double f; }}){{ .i = (uint64_t)({raw}) }}).f"
            )
        if kind == "simd_fp_binary":
            width = int(expression.value)
            result, old_destination = expression.args
            result_type = "float" if width == 32 else "double"
            integer_type = "uint32_t" if width == 32 else "uint64_t"
            shift = width
            raw_result = (
                f"((union {{ {result_type} f; {integer_type} i; }})"
                f"{{ .f = ({result_type})({self._render(result)}) }}).i"
            )
            old = self._render(old_destination)
            return (
                f"((((__uint128_t)({old}) >> {shift}) << {shift}) "
                f"| (__uint128_t)({raw_result}))"
            )
        if kind == "simd_convert_int_fp":
            input_bits, output_bits = expression.value
            source, old_destination = expression.args
            signed_type = _signed_type(input_bits)
            float_type = "float" if output_bits == 32 else "double"
            integer_type = "uint32_t" if output_bits == 32 else "uint64_t"
            integer = f"(({signed_type})({self._render(source)}))"
            packed = (
                f"((union {{ {float_type} f; {integer_type} i; }})"
                f"{{ .f = ({float_type})({integer}) }}).i"
            )
            old = self._render(old_destination)
            return (
                f"((((__uint128_t)({old}) >> {output_bits}) << {output_bits}) "
                f"| (__uint128_t)({packed}))"
            )
        if kind == "simd_convert_fp":
            _input_bits, output_bits = expression.value
            source, old_destination = expression.args
            float_type = "float" if output_bits == 32 else "double"
            integer_type = "uint32_t" if output_bits == 32 else "uint64_t"
            packed = (
                f"((union {{ {float_type} f; {integer_type} i; }})"
                f"{{ .f = ({float_type})({self._render(source)}) }}).i"
            )
            old = self._render(old_destination)
            return (
                f"((((__uint128_t)({old}) >> {output_bits}) << {output_bits}) "
                f"| (__uint128_t)({packed}))"
            )
        if kind == "simd_minmax":
            operation = str(expression.value)
            left, right, old_destination = expression.args
            lhs, rhs = self._render(left), self._render(right)
            comparator = "<" if operation == "min" else ">"
            float_result = (
                f"((isnan({lhs}) || isnan({rhs}) || !({lhs} {comparator} {rhs})) "
                f"? {rhs} : {lhs})"
            )
            raw_result = (
                "((union { double f; uint64_t i; })"
                f"{{ .f = (double)({float_result}) }}).i"
            )
            old = self._render(old_destination)
            return (
                f"((((__uint128_t)({old}) >> 64) << 64) | (__uint128_t)({raw_result}))"
            )
        if kind == "simd_cvtdq2pd":
            source = self._render(expression.args[0])
            lanes = []
            for index in range(2):
                shift = index * 32
                integer = f"((int32_t)(uint32_t)({source} >> {shift}))"
                raw = (
                    "((union { double f; uint64_t i; })"
                    f"{{ .f = (double)({integer}) }}).i"
                )
                lanes.append(f"((__uint128_t)({raw}) << {index * 64})")
            return "(" + " | ".join(lanes) + ")"
        if kind == "simd_cvtt_to_int":
            bits, _input_bits = expression.value
            value = self._render(expression.args[0])
            minimum = -(1 << (bits - 1))
            upper_bound = 1 << (bits - 1)
            invalid = 1 << (bits - 1)
            return (
                f"(({_unsigned_type(bits)})((!isfinite({value}) || "
                f"{value} < ({minimum}) || {value} >= ({upper_bound})) "
                f"? {invalid:#x} : ({_signed_type(bits)})trunc({value})))"
            )
        if kind == "simd_lanes":
            operation, lane_width = expression.value
            left, right = expression.args
            lane_mask = _mask(lane_width)
            lanes = []
            for index in range(expression.bits // lane_width):
                shift = index * lane_width
                lhs = (
                    f"(({_unsigned_type(lane_width)})({self._render(left)} >> {shift}))"
                )
                rhs = f"(({_unsigned_type(lane_width)})({self._render(right)} >> {shift}))"
                if operation == "eq":
                    lane = f"(({lhs} == {rhs}) ? {lane_mask:#x} : 0)"
                elif operation in {"smin", "smax"}:
                    signed_type = _signed_type(lane_width)
                    comparator = "<" if operation == "smin" else ">"
                    lane = (
                        f"((({signed_type}){lhs} {comparator} ({signed_type}){rhs}) "
                        f"? {lhs} : {rhs})"
                    )
                else:
                    operator = {"add": "+", "sub": "-", "mul": "*"}[operation]
                    lane = f"(({lhs} {operator} {rhs}) & {lane_mask:#x})"
                lanes.append(f"((__uint128_t)({lane}) << {shift})")
            return "(" + " | ".join(lanes) + ")"
        if kind == "simd_shuffle_dwords":
            vector = expression.args[0]
            shuffle = int(expression.value)
            lanes = []
            for index in range(4):
                source_index = (shuffle >> (index * 2)) & 3
                source_shift = source_index * 32
                result_shift = index * 32
                lane = f"((uint32_t)({self._render(vector)} >> {source_shift}))"
                lanes.append(f"((__uint128_t)({lane}) << {result_shift})")
            return "(" + " | ".join(lanes) + ")"
        if kind == "simd_shift_bytes":
            vector, amount = expression.args
            shift = f"({self._render(amount)} * 8)"
            value = self._render(vector)
            if expression.value == "left":
                shifted = f"((__uint128_t)({value}) << {shift})"
            else:
                shifted = f"((__uint128_t)({value}) >> {shift})"
            return f"(({self._render(amount)} >= 16) ? 0 : {shifted})"
        if kind == "parity":
            value = self._render(expression.args[0])
            return (
                f"((0x6996U >> (((uint8_t)({value}) ^ "
                f"((uint8_t)({value}) >> 4)) & 0xf)) & 1) == 0)"
            )
        if kind == "stack_pointer":
            delta = int(expression.value)
            base = "in_rsp" if self.bits == 64 else "in_esp"
            if delta == 0:
                return base
            operator = "+" if delta > 0 else "-"
            return f"({base} {operator} {abs(delta):#x})"
        if kind == "address":
            address_kind, value = expression.value
            if address_kind == "stack":
                return f"&{value}"
            address = int(value)
            symbol = self.analyzer.name_at(address)
            if symbol:
                return f"&{_c_identifier(symbol)}"
            text = self._string_by_address.get(address)
            if text is not None:
                return f"{json.dumps(text, ensure_ascii=True)}"
            return f"{address:#x}"
        if kind in {"typed_load", "aggregate_load"}:
            ctype = expression.value
            pointer = self._render(expression.args[0])
            return f"*(({ctype.name} *)({pointer}))"
        if kind == "aggregate_value":
            return self._render_aggregate_value(expression)
        if kind == "load":
            return self._render_load(expression)
        if kind == "segment_address":
            return f"{expression.value}_base + ({self._render(expression.args[0])})"
        if kind == "zext":
            source_bits = expression.args[0].bits or expression.bits
            return (
                f"(({_ghidra_unsigned_type(expression.bits, self.bits)})"
                f"({_ghidra_unsigned_type(source_bits, self.bits)})"
                f"({self._render(expression.args[0])}))"
            )
        if kind == "sext":
            source_bits = expression.args[0].bits or expression.bits
            return (
                f"(({_ghidra_signed_type(expression.bits, self.bits)})"
                f"({_ghidra_signed_type(source_bits, self.bits)})"
                f"({self._render(expression.args[0])}))"
            )
        if kind == "trunc":
            return (
                f"(({_ghidra_unsigned_type(expression.bits, self.bits)})"
                f"({self._render(expression.args[0])}))"
            )
        if kind == "extract":
            value, offset = expression.args
            if int(offset.value) == 0:
                return f"(({_unsigned_type(expression.bits)})({self._render(value)}))"
            mask = (1 << expression.bits) - 1
            return f"((({self._render(value)}) >> {self._render(offset)}) & {mask:#x})"
        if kind == "insert":
            old, new, offset = expression.args
            inserted = new.bits
            shift = int(offset.value)
            mask = ((1 << inserted) - 1) << shift
            return (
                f"((({self._render(old)}) & ~{mask:#x}) | "
                f"((({self._render(new)}) & {(1 << inserted) - 1:#x}) << {shift}))"
            )
        if kind == "unary":
            operator = {"neg": "-", "bitnot": "~", "boolnot": "!"}.get(
                str(expression.value), ""
            )
            return f"({operator}{self._render(expression.args[0])})"
        if kind == "select":
            condition, yes, no = expression.args
            return f"({self._render(condition)} ? {self._render(yes)} : {self._render(no)})"
        if kind == "pcode_builtin":
            value = self._render(expression.args[0])
            if expression.value == "popcount":
                return f"__builtin_popcountll((unsigned long long)({value}))"
            if expression.value == "bsf":
                return (
                    f"(({value}) == 0 ? 0 : "
                    f"__builtin_ctzll((unsigned long long)({value})))"
                )
            if expression.value == "bsr":
                source_bits = expression.args[0].bits
                return (
                    f"(({value}) == 0 ? {source_bits - 1} : "
                    f"(63 - __builtin_clzll((unsigned long long)({value}))))"
                )
            if expression.value == "lzcount":
                source_bits = expression.args[0].bits
                adjustment = 64 - source_bits
                return (
                    f"(({value}) == 0 ? {source_bits} : "
                    f"(__builtin_clzll((unsigned long long)({value})) - {adjustment}))"
                )
        if kind == "op":
            op = str(expression.value)
            left, right = expression.args
            left_text = self._render(left)
            right_text = self._render(right)
            if op in {"ult", "ule", "ugt", "uge"}:
                operator = self._BINARY_OPERATORS[op]
                return (
                    f"(({_unsigned_type(max(left.bits, right.bits))})({left_text}) "
                    f"{operator} ({_unsigned_type(max(left.bits, right.bits))})({right_text}))"
                )
            if op in {"slt", "sle", "sgt", "sge"}:
                operator = self._BINARY_OPERATORS[op]
                return (
                    f"(({_signed_type(max(left.bits, right.bits))})({left_text}) "
                    f"{operator} ({_signed_type(max(left.bits, right.bits))})({right_text}))"
                )
            operator = self._BINARY_OPERATORS.get(op, op)
            return f"({left_text} {operator} {right_text})"
        return f"unknown_expr_{kind}"

    def _aggregate_value_ast(self, expression: _Expr):
        ctype, locations = expression.value
        fields = ctype.fields[:1] if ctype.kind == TypeKind.UNION else ctype.fields
        initializers: list[CDesignatedInitializer] = []
        for struct_field in fields:
            field_type = struct_field.type.unwrapped()
            field_size = field_type.size
            if field_size is None or field_size <= 0:
                continue
            pieces: list[tuple[int, _Expr]] = []
            field_start = struct_field.offset
            field_end = field_start + field_size
            for location, value in zip(locations, expression.args, strict=True):
                location_start = location.value_offset
                location_end = location_start + location.size
                overlap_start = max(field_start, location_start)
                overlap_end = min(field_end, location_end)
                if overlap_start >= overlap_end:
                    continue
                width = (overlap_end - overlap_start) * 8
                bit_offset = (overlap_start - location_start) * 8
                part = (
                    _extract(value, bit_offset, width)
                    if bit_offset or width < value.bits
                    else value
                )
                pieces.append((overlap_start, part))
            pieces.sort(key=lambda item: item[0])
            if not pieces or pieces[0][0] != field_start:
                continue
            raw = pieces[0][1]
            covered_until = field_start + raw.bits // 8
            complete = True
            for offset, piece in pieces[1:]:
                if offset != covered_until:
                    complete = False
                    break
                raw = _concat(piece, raw, raw.bits)
                covered_until += piece.bits // 8
            if not complete or covered_until < field_end:
                continue
            if field_type.kind == TypeKind.FLOAT and field_type.size in {4, 8}:
                field_value = self._expression_child_ast(
                    _simd_float(raw, field_type.size * 8)
                )
            elif field_type.is_aggregate:
                nested_pieces = [
                    (location, value)
                    for location, value in zip(locations, expression.args, strict=True)
                    if location.value_offset < field_end
                    and location.value_offset + location.size > field_start
                ]
                nested_locations = tuple(
                    replace(
                        location,
                        value_offset=location.value_offset - struct_field.offset,
                    )
                    for location, _value in nested_pieces
                )
                nested = _Expr(
                    "aggregate_value",
                    (field_type, nested_locations),
                    args=tuple(value for _location, value in nested_pieces),
                    bits=(field_type.size or 0) * 8,
                )
                field_value = self._expression_child_ast(nested)
            else:
                if field_size * 8 < raw.bits:
                    raw = _truncate(raw, field_size * 8)
                field_value = CParenthesized(
                    CCast(struct_field.type.name, self._expression_child_ast(raw))
                )
            field_name = _c_identifier(
                struct_field.name or f"field_{len(initializers)}"
            )
            initializers.append(CDesignatedInitializer(field_name, field_value))
        entries = tuple(initializers) if initializers else (CInteger(0),)
        return CCompoundLiteral(ctype.name, CInitializerList(entries))

    def _render_aggregate_value(self, expression: _Expr) -> str:
        ctype, locations = expression.value
        fields = ctype.fields[:1] if ctype.kind == TypeKind.UNION else ctype.fields
        initializers: list[str] = []
        for struct_field in fields:
            field_type = struct_field.type.unwrapped()
            field_size = field_type.size
            if field_size is None or field_size <= 0:
                continue
            pieces: list[tuple[int, _Expr]] = []
            field_start = struct_field.offset
            field_end = field_start + field_size
            for location, value in zip(locations, expression.args, strict=True):
                location_start = location.value_offset
                location_end = location_start + location.size
                overlap_start = max(field_start, location_start)
                overlap_end = min(field_end, location_end)
                if overlap_start >= overlap_end:
                    continue
                width = (overlap_end - overlap_start) * 8
                bit_offset = (overlap_start - location_start) * 8
                part = (
                    _extract(value, bit_offset, width)
                    if bit_offset or width < value.bits
                    else value
                )
                pieces.append((overlap_start, part))
            pieces.sort(key=lambda item: item[0])
            if not pieces or pieces[0][0] != field_start:
                continue
            raw = pieces[0][1]
            covered_until = field_start + raw.bits // 8
            complete = True
            for offset, piece in pieces[1:]:
                if offset != covered_until:
                    complete = False
                    break
                raw = _concat(piece, raw, raw.bits)
                covered_until += piece.bits // 8
            if not complete or covered_until < field_end:
                continue
            if field_type.kind == TypeKind.FLOAT and field_type.size in {4, 8}:
                rendered = self._render(_simd_float(raw, field_type.size * 8))
            elif field_type.is_aggregate:
                nested_pieces = [
                    (location, value)
                    for location, value in zip(locations, expression.args, strict=True)
                    if location.value_offset < field_end
                    and location.value_offset + location.size > field_start
                ]
                nested_locations = tuple(
                    replace(
                        location,
                        value_offset=location.value_offset - struct_field.offset,
                    )
                    for location, _value in nested_pieces
                )
                nested = _Expr(
                    "aggregate_value",
                    (field_type, nested_locations),
                    args=tuple(value for _location, value in nested_pieces),
                    bits=(field_type.size or 0) * 8,
                )
                rendered = self._render(nested)
            else:
                if field_size * 8 < raw.bits:
                    raw = _truncate(raw, field_size * 8)
                rendered = f"(({struct_field.type.name})({self._render(raw)}))"
            field_name = _c_identifier(
                struct_field.name or f"field_{len(initializers)}"
            )
            initializers.append(f".{field_name} = {rendered}")
        if not initializers:
            return f"(({ctype.name}){{ 0 }})"
        return f"(({ctype.name}){{ {', '.join(initializers)} }})"

    @staticmethod
    def _drop_empty_ifs(body: list[str]) -> list[str]:
        """Quita `if (cond) {` + `}` sin efecto (verdad Ghidra 12.2, c016/c108:
        una rama vacia hace muerta la condicion; ActionDeadCode elimina la
        lectura). Solo si la condicion no contiene llamadas ni `syscall`."""
        kept: list[str] = []
        index = 0
        while index < len(body):
            line = body[index]
            head = re.fullmatch(r"\s*if \((?P<cond>.+)\) \{\s*", line)
            if (
                head
                and index + 1 < len(body)
                and body[index + 1].strip() == "}"
                and not (
                    index + 2 < len(body)
                    and body[index + 2].strip().startswith("else")
                )
                and not re.search(r"FUN_|syscall|\bcall\b", head.group("cond"))
            ):
                index += 2
                continue
            kept.append(line)
            index += 1
        return kept

    def _prune_dead_phis(self, body: list[str]) -> list[str]:
        phi_values = {
            self._phi_name(block_start, location): values
            for (block_start, location), values in self._phi_inputs.items()
        }
        if not phi_values:
            return body

        phi_names = set(phi_values)
        live: set[str] = set()
        # Una sola expresión regular por línea en vez de una por cada nombre de
        # phi: con funciones grandes (1.592 instrucciones en FUN_4139E0 de
        # GXSCC) el bucle anterior hacía cientos de miles de re.match con
        # patrones construidos a mano y el decompilador no terminaba.
        definition = _PHI_DEFINITION.match
        references = _PHI_REFERENCE.findall
        for line in body:
            match = definition(line)
            if match is not None and match.group(1) in phi_names:
                continue
            live.update(references(line))
        live.intersection_update(phi_names)

        pending = list(live)
        while pending:
            name = pending.pop()
            for value in phi_values.get(name, ()):
                for referenced in _expression_variables(value):
                    if referenced in phi_names and referenced not in live:
                        live.add(referenced)
                        pending.append(referenced)

        result = []
        for line in body:
            match = definition(line)
            defined = match.group(1) if match is not None else None
            if defined is not None and defined not in phi_names:
                defined = None
            if defined is None or defined in live:
                result.append(line)
        return result

    def _drop_unused_call_results(self, body: list[str]) -> list[str]:
        result = list(body)
        for name in self._call_results:
            occurrences = sum(
                len(re.findall(rf"\b{re.escape(name)}\b", line)) for line in result
            )
            if occurrences != 1:
                continue
            assignment = re.compile(rf"\b{re.escape(name)}\s*=\s*")
            for index, line in enumerate(result):
                if assignment.search(line):
                    result[index] = assignment.sub("", line, count=1)
                    break
        return result

    def _ssa_paramid_input_locations(
        self,
    ) -> tuple[dict[SSALocation, str], dict[str, int]]:
        """Name the machine-state bytes that hold incoming ABI parameters."""
        locations: dict[SSALocation, str] = {}
        widths: dict[str, int] = {}

        def bind(register: str, name: str) -> None:
            varnode = self._sleigh_translator.registers.get(register.lower())
            if varnode is None or not varnode.is_register:
                return
            widths[name] = max(widths.get(name, 0), varnode.size_bits)
            for byte_offset in range(varnode.size):
                locations.setdefault(
                    SSALocation("register", varnode.offset + byte_offset), name
                )

        if self._declared_signature is not None:
            for parameter in self._declared_signature.parameters:
                for location in parameter.locations:
                    if location.register is not None:
                        bind(location.register, parameter.name)
                data_type = parameter.data_type
                if data_type is not None:
                    widths[parameter.name] = max(
                        widths.get(parameter.name, 0), data_type.size * 8
                    )
            hidden_location = self._declared_signature.hidden_return_location
            if hidden_location is not None:
                if hidden_location.register is not None:
                    bind(hidden_location.register, "__hidden_return")
                widths["__hidden_return"] = self.bits
        else:
            for name, register in self._incoming_argument_registers():
                bind(register, name)
        return locations, widths

    def _incoming_argument_registers(self) -> tuple[tuple[str, str], ...]:
        """``(param_name, register)`` pairs of the *active* input model.

        Ghidra's ``processEntry`` prototype replaces the input register list of
        the default model (`<input><pentry><register name="RDX"/>` in
        x86-64-gcc.cspec, `EDX` in x86gcc.cspec), so the ParamID pass must see
        `RDX` as `param_1` and every other live-in register as unparameterised
        (verdad Ghidra 12.2: `undefined4 processEntry entry(undefined4 param_1){
        return param_1;}` para `mov eax, edx`, `undefined4 processEntry entry(void)
        { undefined4 in_EDI; return in_EDI; }` para `mov eax, edi`).
        """
        convention = self._calling_convention
        if (
            self._x86_process_entry
            and convention.process_entry_argument_registers is not None
        ):
            return tuple(
                (f"param_{index}", register)
                for index, register in enumerate(
                    convention.process_entry_argument_registers, start=1
                )
            )
        return abi_argument_registers(convention)

    def _ssa_paramid_return_registers(self) -> tuple[str, ...]:
        """Limit return sinks to the class/width selected by the inferred C type."""
        if not self._saw_value_return:
            return ()
        type_name = (
            self._declared_signature.return_type
            if self._declared_signature is not None
            else self._return_type
            or ""
        ).strip()
        try:
            return_type = self._type_database.resolve(type_name)
        except KeyError:
            return_type = None
        if return_type is not None and return_type.kind in {
            TypeKind.FLOAT,
            TypeKind.VECTOR,
        }:
            registers = self._calling_convention.floating_return_registers[:1]
        else:
            registers = self._calling_convention.integer_return_registers
            if return_type is None or return_type.size <= self.pointer_size:
                registers = registers[:1]
            else:
                registers = registers[:2]
        families: list[str] = []
        for register in registers:
            alias = self._register_alias(register)
            name = alias[0] if alias is not None else register.lower()
            if name.startswith(("xmm", "ymm", "zmm")):
                match = re.match(r"(?:xmm|ymm|zmm)(\d+)", name)
                if match is not None:
                    name = f"xmm{match.group(1)}"
            families.append(name)
        return tuple(dict.fromkeys(families))

    def _run_paramid_analysis(
        self,
        *,
        justproto: bool = False,
        input_names: Iterable[str] | None = None,
    ) -> None:
        """Build the SSA-first ParamID view for inferred or declared formals."""
        paramid_graph = self._paramid_graph
        if self._ssa_function is not None and self._ssa_function.valid:
            parameter_locations, parameter_widths = (
                self._ssa_paramid_input_locations()
            )
            paramid_graph = PcodeLikeGraph.from_ssa(
                self._ssa_function,
                parameter_locations,
                parameter_widths=parameter_widths,
                return_registers=self._ssa_paramid_return_registers(),
                supplemental_graph=self._paramid_graph,
                stack_parameter_names=(
                    self._input_parameter_names_by_stack
                    if self._declared_signature is not None
                    else None
                ),
            )
        paramid_graph.type_database = self._type_database
        paramid_graph.parameter_types = dict(self._parameter_types)
        paramid_graph.big_endian = bool(
            getattr(self.analyzer.image, "big_endian", False)
        )
        self._paramid_analysis = ParamIDAnalysis(paramid_graph)
        self._paramid_active = self._paramid_analysis.analyze(
            justproto=justproto,
            input_names=input_names,
        )

        # These focused datatype and alias passes can run even while the
        # broader universal action catalog is unavailable (several unrelated
        # type-op rules are still incomplete in this Python port).
        from .action_controlflow import ActionCopyMarker, ActionShadowVar
        from .action_name import ActionNameVars
        from .datatype_split import SplitDatatype
        from .merge import Merge

        SplitDatatype.apply_to_graph(paramid_graph)
        ActionShadowVar("analysis").apply(paramid_graph)
        merge = getattr(paramid_graph, "merge", None)
        if merge is None:
            merge = Merge(paramid_graph)
            paramid_graph.merge = merge  # type: ignore[attr-defined]
        merge.assign_highs()
        merge.merge_op("MULTIEQUAL")
        merge.merge_op("COPY")
        ActionCopyMarker("merge").apply(paramid_graph)
        ActionNameVars("merge").apply(paramid_graph)

        try:
            from .action import ActionDatabase
            db = ActionDatabase()
            db.universal_action()
            if db.current_action:
                db.current_action.apply(paramid_graph)
        except ImportError:
            pass

    def _parameter_specs(self, body: list[str]) -> list[FunctionParameter]:
        # Candidate inputs come from the lifted value graph, not C text; the
        # rendered body is still what Ghidra's use-based typing looks at.
        self._run_paramid_analysis()
        active_names = {
            trial.name for trial in self._paramid_active.active_trials
        }
        for trial in self._paramid_active.active_trials:
            self._parameter_evidence[trial.name].update(trial.evidence)
        if self._paramid_analysis.uses_ssa_pcode:
            # Do not let the legacy C-like propagation resurrect an input that
            # the SSA ParamMeasure pass proved unreferenced.
            self._used_parameter_names = active_names
        else:
            self._used_parameter_names.update(active_names)

        usage_types = self._ghidra_usage_types(body)
        body_text = " ".join(body)
        used = {
            int(match.group(1))
            for name in self._used_parameter_names
            if (match := re.fullmatch(r"param_(\d+)", name))
            # Verdad Ghidra 12.2 (corpus libc, s33, c010): una lectura de
            # registro que solo alimenta un registro muerto (`mov r10d, ecx`
            # antes de `syscall`) no es parametro; ActionDeadCode la elimina.
            and (
                re.search(rf"\bparam_{match.group(1)}\b", body_text)
                # Un valor que llega al retorno o es un registro vectorial
                # (xmm vivo en la entrada) no es codigo muerto aunque el cuerpo
                # ya no lo muestre (`movss xmm0,xmm0; ret`).
                or any(
                    "return" in evidence or evidence.startswith("vector-")
                    for evidence in self._parameter_evidence.get(name, ())
                )
            )
        }
        float_used = {
            int(match.group(1))
            for name in self._used_parameter_names
            if (match := re.fullmatch(r"float_param_(\d+)", name))
        }
        parameters: list[FunctionParameter] = []
        for indices, prefix, default_type in (
            (used, "param", _unsigned_type(self.bits)),
            (float_used, "float_param", "double"),
        ):
            if not indices:
                continue
            for index in range(1, max(indices) + 1):
                name = f"{prefix}_{index}"
                evidence = set(self._parameter_evidence.get(name, ()))
                trial = self._paramid_active.get_trial(name)
                rank = trial.rank if trial is not None else None
                if evidence:
                    if rank is None or rank == ParamRank.DIRECT_READ:
                        evidence.add("live-in-value-reaches-an-instruction-read")
                        confidence = 0.76
                    elif rank == ParamRank.SUBFUNCTION_PARAMETER:
                        evidence.add("live-in-value-forwarded-to-subfunction")
                        confidence = 0.68
                    elif rank == ParamRank.FUNCTION_RETURN:
                        evidence.add("live-in-value-reaches-function-return")
                        confidence = 0.68
                    elif rank == ParamRank.INDIRECT:
                        evidence.add("live-in-value-used-indirectly")
                        confidence = 0.6
                    else:
                        evidence.add("live-in-value-use-not-ranked")
                        confidence = 0.55
                    widths = sorted(self._parameter_read_widths.get(name, ()))
                    if widths:
                        evidence.add(
                            "observed-read-widths-bits:"
                            + ",".join(str(width) for width in widths)
                        )
                else:
                    evidence.add("positional-gap-retained-for-ABI-order")
                    confidence = 0.2
                type_name = self._parameter_types.get(name)
                if type_name is None:
                    if self._x86_process_entry:
                        usage_type = usage_types.get(name)
                        if usage_type is not None:
                            type_name = usage_type
                        else:
                            recorded_widths = sorted(
                                self._parameter_read_widths.get(name, ())
                            )
                            width = self._input_register_widths.get(name) or (
                                recorded_widths[0] if recorded_widths else self.bits
                            )
                            type_name = _ghidra_undefined_type(width)
                    else:
                        # Verdad Ghidra 12.2 (corpus libc, s33): los parametros
                        # de funcion normal se tipan por su uso (`long`, `int`,
                        # `uint *`); el ancho entero por defecto solo si no hay uso.
                        usage_type = usage_types.get(name)
                        if usage_type is not None and self._usage_typing_for_normal_functions():
                            type_name = usage_type
                            evidence.add("usage-typed")
                        else:
                            type_name = default_type
                            evidence.add(f"type-fallback:{default_type}")
                parameters.append(
                    FunctionParameter(
                        name,
                        type_name,
                        confidence=confidence,
                        evidence=tuple(sorted(evidence)),
                    )
                )
        if self._x86_process_entry:
            parameters = self._drop_trailing_unused_parameters(parameters, body)
        return parameters

    def _drop_trailing_unused_parameters(
        self, parameters: list[FunctionParameter], body: list[str]
    ) -> list[FunctionParameter]:
        """Ghidra drops trailing unused inputs but keeps interior positional gaps.

        Verdad Ghidra 12.2, ELF `processEntry entry`: `mov ecx, edx; ret` en
        x64 -> `void processEntry entry(void){return;}` (param_1 sin usar y sin
        parametros posteriores: desaparece) mientras `mov eax, [esp]; ret` en
        x86 -> `undefined4 processEntry entry(undefined4 param_1,undefined4
        param_2){return param_2;}` (param_1 sin usar pero hay un param_2
        posterior: se conserva como hueco posicional).
        """
        text = " ".join(body)
        while parameters:
            last = parameters[-1].name
            if re.search(r"\b" + re.escape(last) + r"\b", text):
                break
            parameters.pop()
        return parameters

    def _annotate_paramid_signature(
        self, signature: FunctionSignature
    ) -> FunctionSignature:
        active = self._paramid_active
        parameters: list[FunctionParameter] = []
        for parameter in signature.parameters:
            trial = active.get_trial(parameter.name)
            evidence = set(parameter.evidence)
            if trial is not None:
                evidence.update(trial.evidence)
                evidence.add("paramid-active" if trial.active else "paramid-inactive")
                if trial.selected:
                    evidence.add("paramid-selected-candidate")
                if trial.used:
                    evidence.add("paramid-used-final")
            parameters.append(replace(parameter, evidence=tuple(sorted(evidence))))
        return replace(signature, parameters=tuple(parameters))

    def _annotate_inferred_signature(
        self, function: Function, signature: FunctionSignature
    ) -> FunctionSignature:
        call_sites = [
            xref
            for xref in self.analyzer.xrefs_to(function.address)
            if xref.kind == "call"
        ]
        candidate_registers = {
            location.register
            for parameter in signature.parameters
            for location in parameter.locations
            if location.register is not None
        }
        candidate_stack_offsets = {
            location.stack_offset - self.pointer_size
            for parameter in signature.parameters
            for location in parameter.locations
            if location.stack_offset is not None
        }
        writes_by_stack_offset = (
            callsite_stack_writes(self.analyzer, call_sites, candidate_stack_offsets)
            if call_sites and candidate_stack_offsets
            else {}
        )
        writes_by_register = (
            callsite_register_writes(self.analyzer, call_sites, candidate_registers)
            if call_sites and candidate_registers
            else {}
        )
        parameters: list[FunctionParameter] = []
        for parameter in signature.parameters:
            evidence = set(parameter.evidence)
            confidence = parameter.confidence or 0.2
            is_live_in = parameter.name in self._parameter_evidence
            registers = {
                location.register
                for location in parameter.locations
                if location.register is not None
            }
            stack_offsets = {
                location.stack_offset - self.pointer_size
                for location in parameter.locations
                if location.stack_offset is not None
            }
            register_sites = (
                set().union(
                    *(writes_by_register.get(register, set()) for register in registers)
                )
                if registers
                else set()
            )
            stack_sites = (
                set().union(
                    *(
                        writes_by_stack_offset.get(offset, set())
                        for offset in stack_offsets
                    )
                )
                if stack_offsets
                else set()
            )
            supplied_sites = register_sites | stack_sites
            if call_sites and supplied_sites:
                ratio = len(supplied_sites) / len(call_sites)
                if register_sites:
                    evidence.add(
                        f"callsite-register-write:{len(register_sites)}/{len(call_sites)}"
                    )
                if stack_sites:
                    evidence.add(
                        f"callsite-stack-write:{len(stack_sites)}/{len(call_sites)}"
                    )
                if is_live_in:
                    confidence = min(
                        0.97,
                        confidence + (0.15 if ratio >= 0.5 else 0.04),
                    )
                else:
                    evidence.add("callsite-supplies-unread-positional-slot")
                    confidence = max(
                        confidence,
                        0.45 if ratio >= 0.5 else 0.3,
                    )
            elif is_live_in and call_sites and registers:
                evidence.add("callsite-register-write-not-observed")
                confidence = max(0.55, confidence - 0.11)
            elif is_live_in and call_sites and stack_offsets:
                evidence.add("callsite-stack-write-not-observed")
            elif is_live_in and not call_sites:
                evidence.add("no-callsite-corroboration")
            parameters.append(
                replace(
                    parameter,
                    confidence=round(confidence, 2),
                    evidence=tuple(sorted(evidence)),
                )
            )

        inference_evidence = {"parameters-from-live-in-dataflow"}
        if self._paramid_analysis is not None:
            inference_evidence.add("pcode-like-paramid-analysis")
            if self._paramid_analysis.uses_ssa_pcode:
                inference_evidence.add("ssa-pcode-paramid-analysis")
                inference_evidence.add(
                    "ssa-pcode-paramid-operations:"
                    f"{self._paramid_analysis.graph.ssa_operation_count}"
                )
                if self._paramid_analysis.valid is False:
                    inference_evidence.add("ssa-pcode-paramid-invalid-ssa")
                if self._paramid_analysis.complete is False:
                    inference_evidence.add("ssa-pcode-paramid-incomplete-cfg")
            inference_evidence.add(
                "pcode-like-paramid-active-trials:"
                f"{len(self._paramid_active.active_trials)}"
            )
            inference_evidence.add(
                "pcode-like-paramid-selected-trials:"
                f"{self._paramid_active.get_num_selected()}"
            )
            inference_evidence.add(
                "pcode-like-paramid-used-trials:"
                f"{sum(trial.used for trial in self._paramid_active.trials)}"
            )
            inference_evidence.add(
                f"pcode-like-ir-ops:{self._paramid_graph.operation_count}"
            )
            if self._paramid_graph.depth_limited_uses:
                inference_evidence.add(
                    "pcode-like-expression-depth-limits:"
                    f"{self._paramid_graph.depth_limited_uses}"
                )
        if any(
            "positional-gap-retained-for-ABI-order" in parameter.evidence
            for parameter in parameters
        ):
            inference_evidence.add("unobserved-positional-gaps-filled-conservatively")
        if call_sites:
            inference_evidence.add(f"callsite-registers-checked:{len(call_sites)}")
            if candidate_stack_offsets:
                inference_evidence.add(
                    f"callsite-stack-slots-checked:{len(call_sites)}"
                )
        else:
            inference_evidence.add("no-resolved-callsite-corroboration")

        confidences = [parameter.confidence or 0.0 for parameter in parameters]
        inference_confidence = min(confidences) if confidences else 0.35
        if not parameters:
            inference_evidence.add(
                "no-live-in-parameter-read-observed; unused-formals-cannot-be-ruled-out"
            )

        has_sysv_gp = any(
            parameter.name.startswith("param_") for parameter in parameters
        )
        has_sysv_sse = any(
            parameter.name.startswith("float_param_") for parameter in parameters
        )
        if (
            self.bits == 64
            and self._calling_convention.name == "sysv_amd64"
            and has_sysv_gp
            and has_sysv_sse
        ):
            inference_evidence.add(
                "sysv-gp-sse-banks-do-not-reveal-source-parameter-order"
            )
            inference_confidence = min(inference_confidence, 0.45)
            parameters = [
                replace(
                    parameter,
                    confidence=min(parameter.confidence or 0.0, 0.55),
                    evidence=tuple(
                        sorted(
                            set(parameter.evidence) | {"sysv-gp-sse-order-ambiguous"}
                        )
                    ),
                )
                for parameter in parameters
            ]

        return replace(
            signature,
            parameters=tuple(parameters),
            inference_confidence=round(inference_confidence, 2),
            inference_evidence=tuple(sorted(inference_evidence)),
        )

    def _local_declaration_specs(self, body: list[str]) -> list[tuple[str, str]]:
        """Recover ``(name, type_name)`` pairs for the function's local symbols."""
        names: set[str] = set()
        patterns = (
            r"\b(call_result_[0-9A-F]+)\b",
            r"\b(phi_[A-Za-z0-9_]+)\b",
            r"\b(local_[0-9A-F]+)\b",
            r"\b(stack_[0-9A-F]+)\b",
            r"\b(stack_arg_\d+)\b",
            r"\b(home_slot_\d+)\b",
            r"\b(stack_return_address)\b",
            r"\b(__hidden_return)\b",
            r"\b(in_[A-Za-z0-9_]+)\b",
            r"\b(unaff_retaddr)\b",
            r"\b(after_call_[0-9A-F]+_[A-Za-z0-9_]+)\b",
            r"\b(condition_[A-Za-z0-9_]+)\b",
            r"\b(unknown_[A-Za-z0-9_]+)\b",
            r"\b(flag_[A-Za-z0-9_]+)\b",
            r"\b(x87_status_[A-Za-z0-9_]+)\b",
            r"\b((?:cpuid|rdtsc|rdtscp)_[A-Za-z0-9_]+)\b",
            r"\b((?:rep_(?!i_)[A-Za-z0-9_]+|after_string_[A-F0-9]+_[A-Za-z0-9_]+))\b",
            r"\b(pcode_load_\d+_[A-F0-9]+_\d+)\b",
        )
        for line in body:
            for pattern in patterns:
                names.update(re.findall(pattern, line))
        names = {name for name in names if not re.fullmatch(r"param_\d+", name)}
        usage_types = self._ghidra_usage_types(body)
        declarations: list[tuple[str, str]] = []
        # Ghidra ordena las declaraciones de live-in por el desplazamiento del
        # registro en el espacio de registros, no alfabeticamente (verdad Ghidra
        # 12.2 x64: `long in_RSI; long in_RDI;` y `undefined4 in_ESI; undefined4
        # *in_RDI;`, porque RSI/ESI esta en 0x30/0x18 y RDI/EDI en 0x38/0x1c;
        # `undefined4 in_EDI; undefined4 in_register_0000003c;` porque 0x3c >
        # 0x38).
        for name in sorted(names, key=self._live_in_declaration_order):
            if name == "__hidden_return" and self._declared_signature is not None:
                type_name = f"{self._declared_signature.return_type} *"
            elif name.startswith(("unknown_x87", "phi_x87")):
                type_name = "long double"
            elif name.startswith(("cpuid_", "rdtsc_", "rdtscp_")):
                type_name = "uint32_t"
            elif name.startswith(("in_mm", "phi_mm")):
                type_name = "uint64_t"
            elif name.startswith(("in_xmm", "phi_xmm")):
                type_name = "__uint128_t"
            elif name.startswith("x87_status_"):
                type_name = "uint16_t"
            elif name.startswith("pcode_load_"):
                type_name = _unsigned_type(int(name.split("_")[2]))
            elif self._x86_process_entry and (
                usage_types.get(name) is not None
            ):
                type_name = usage_types[name]
            elif self._x86_process_entry and (
                name.startswith("in_") or name.startswith("unaff_")
            ):
                width = self._input_register_widths.get(name) or self._input_variable_bits(
                    name
                )
                type_name = _ghidra_undefined_type(width)
            elif self._x86_process_entry and name.startswith("in_stack_"):
                type_name = _ghidra_undefined_type(self._input_variable_bits(name))
            elif name.startswith("flag_"):
                type_name = "uint8_t"
            else:
                type_name = _unsigned_type(self.bits)
            declarations.append((name, type_name))
        return declarations

    _REGISTER_RANK = {
        "rax": 0, "eax": 0, "ax": 0, "al": 0, "ah": 0,
        "rcx": 1, "ecx": 1, "cx": 1, "cl": 1, "ch": 1,
        "rdx": 2, "edx": 2, "dx": 2, "dl": 2, "dh": 2,
        "rbx": 3, "ebx": 3, "bx": 3, "bl": 3, "bh": 3,
        "rsp": 4, "esp": 4, "sp": 4, "spl": 4,
        "rbp": 5, "ebp": 5, "bp": 5, "bpl": 5,
        "rsi": 6, "esi": 6, "si": 6, "sil": 6,
        "rdi": 7, "edi": 7, "di": 7, "dil": 7,
    }

    def _live_in_declaration_order(self, name: str):
        """Orden de declaracion de Ghidra: desplazamiento del registro.

        Verdad Ghidra 12.2: `unaff_retaddr` se ordena como el registro de
        direccion de retorno (EBP/RBP, rango 5): `x86 897dfcc3` ->
        `int unaff_retaddr;undefined4 in_EDI;` (EBP 0x14 < EDI 0x1c) y
        `x86 894508c3` -> `undefined4 in_EAX;int unaff_retaddr;` (EAX 0 <
        EBP 0x14).
        """
        if name == "unaff_retaddr":
            return (0, self._REGISTER_RANK["rbp"] * (self.bits // 8), name)
        body = name
        for prefix in ("in_stack_", "unaff_", "in_"):
            if body.startswith(prefix):
                body = body[len(prefix):]
                break
        else:
            return (2, 0, name)
        register = body.lower()
        if register in self._REGISTER_RANK:
            return (0, self._REGISTER_RANK[register] * (self.bits // 8), name)
        match = re.fullmatch(r"register_([0-9a-f]{8})", register)
        if match is not None:
            return (0, int(match.group(1), 16), name)
        match = re.fullmatch(r"r(\d+)(?:d|b|w)?", register)
        if match is not None:
            number = int(match.group(1))
            return (0, 0x80 + number * (self.bits // 8), name)
        if body.startswith("stack_"):
            return (1, 0, name)
        return (3, 0, name)

    def _input_variable_bits(self, name: str) -> int:
        """Width in bits Ghidra gives a live-in variable (`in_EDI` -> 32)."""
        stored = self._input_register_widths.get(name)
        if stored:
            return stored
        if self._x86_process_entry:
            # Verdad Ghidra 12.2 (CALL_SAMPLE vivo, processEntry): el parametro de
            # pila se tipa con el ancho de su lectura (`mov eax,[rbp+0x10]` ->
            # `int param_3`, no `long`).
            read_width = getattr(self, "_stack_input_widths", {}).get(name)
            if read_width:
                return read_width
        match = re.fullmatch(r"in_stack_([0-9a-f]{8})", name)
        if match is not None:
            read_width = getattr(self, "_stack_input_widths", {}).get(name)
            if read_width:
                return read_width
            return self._pointer_access_width(name) or 32
        bare = name[3:] if name.startswith("in_") else name
        aliases = self._ALIASES_64 if self.bits == 64 else self._ALIASES_32
        for alias_name, (_target, alias_width, _offset) in aliases.items():
            if alias_name == bare.lower():
                return alias_width
        if re.fullmatch(r"r(8|9|1[0-5])[dwb]?", bare.lower()):
            return {"d": 32, "w": 16, "b": 8}.get(bare.lower()[-1:], 64) if bare.lower()[-1] in "dwb" else 64
        return self.bits

    def _pointer_access_width(self, name: str) -> int:
        """Width of the memory access through ``name`` (0 if it is not a pointer)."""
        return self._pointer_widths.get(name, 0)

    _REGISTER_ARGUMENT_CONVENTIONS = frozenset(
        {"__thiscall", "__fastcall", "__vectorcall", "__stdcall"}
    )

    def _usage_typing_for_normal_functions(self) -> bool:
        """Use-based types for `param_N` of ordinary x86/x86-64 functions.

        Validated only for the default (stack/SysV) conventions against the
        live oracle (corpus libc, s33). Register-argument conventions keep the
        previous default types: no live Ghidra capture covers them yet
        (`test_semantic_pseudocode_infers_x86_thiscall_register_argument`).
        """
        if str(getattr(self.analyzer.image, "architecture", "")) not in {"x86", "x86_64"}:
            return False
        convention = getattr(self, "_calling_convention", None)
        name = getattr(convention, "name", "") or ""
        return name not in self._REGISTER_ARGUMENT_CONVENTIONS

    def _ghidra_usage_types(self, body: list[str]) -> dict[str, str]:
        """Ghidra's C type for a live-in variable, inferred from its uses.

        Ghidra types a live-in value from how the function uses it (verdad Ghidra
        12.2): a register used only as the address of a 4-byte access is
        `undefined4 *in_RDI` (`*in_RDI = 0x2a`), the same register used with a
        displacement in 64-bit code is `long in_RDI` (`*(undefined8 *)(in_RDI +
        8)`), an operand of `+`/`-`/`*`/`<` is `int`/`long`, an operand of `&`/
        `|` is `uint`/`ulong`, and anything else is `undefinedN` for the width of
        the access (`undefined4 in_EDI`, `undefined1 in_AL`).
        """
        if not self._x86_process_entry and not self._usage_typing_for_normal_functions():
            return {}
        # `return`/`if` no son operandos: sin limpiarlos, el `*` de un
        # deref suelto (`return *in_RDI;`) pareceria una multiplicacion.
        text = re.sub(r"\b(return|if|while|switch|else)\b", " ", " ".join(body))
        types: dict[str, str] = {}
        machine_bits = self.bits
        for name in self._usage_candidates(body):
            if not self._x86_process_entry and not name.startswith("param_"):
                continue
            escaped = re.escape(name)
            access = re.search(
                r"\*\(" + r"([A-Za-z_][A-Za-z0-9_ ]*?)" + r"\s*\*\s*\)\s*\(?\s*" + escaped + r"\b",
                text,
            )
            if name == "unaff_retaddr":
                types[name] = "int"
                continue
            has_direct_deref = re.search(
                r"(?<![A-Za-z0-9_)])\*\s*\(?\s*" + escaped + r"\b", text
            ) is not None or re.search(
                r"\*\(\s*\w+\s*\*\s*\)\s*\(?\s*" + escaped + r"\s*\)?\s*[^+\w\s)]",
                text,
            ) is not None or (
                # Verdad Ghidra 12.2 (s33 v78, v06): `*(undefined8 *)name + x` es
                # una desreferencia directa del puntero (sin desplazamiento entre
                # parentesis), aunque el valor se sume despues.
                not self._x86_process_entry
                and re.search(r"\*\(\s*\w+\s*\*\s*\)\s*" + escaped + r"\b", text)
                is not None
            )
            if access is not None and (
                has_direct_deref
                or (
                    not re.match(
                        r"\s*\+\s*(?:0x[0-9a-fA-F]+|\d+)\s*\)",
                        text[access.end():],
                    )
                    and not re.search(
                        r"\*\(\s*\w+\s*\*\s*\)\s*\(\s*" + escaped + r"\s*\+\s*(0x[0-9a-fA-F]+|\d+)\s*\)",
                        text,
                    )
                )
            ):
                base = access.group(1).strip()
                width = type_size_bits(base) or 0
                if width:
                    # Verdad Ghidra 12.2 (corpus libc, s33): un acceso de 32 bits
                    # cuyo valor se desplaza logicamente (`*param_1 >> 0x1f`) es
                    # `uint *`, no `undefined4 *`.
                    loaded = rf"\*\(\s*{re.escape(base)}\s*\*\s*\)\s*\(?\s*{escaped}\b\s*\)?\s*(?:>>|(?<!&)&(?!&)|(?<!\|)\|(?!\|))"
                    # Verdad Ghidra 12.2 (corpus libc, s33, c003): el destino de
                    # un store cuyo valor es un desplazamiento logico tambien es
                    # `uint *` (`*param_2 = *param_1 >> 0x1f;`).
                    stored = (
                        rf"\*\(\s*{re.escape(base)}\s*\*\s*\)\s*\(?\s*{escaped}\b\s*\)?\s*=\s*[^;]*(?:>>|(?<!&)&(?!&)|(?<!\|)\|(?!\|))"
                    )
                    if width == 32 and (re.search(loaded, text) or re.search(stored, text)):
                        base = "uint"
                    self._pointer_widths[name] = width
                    types[name] = f"{base} *"
                    continue
            # Verdad Ghidra 12.2 (corpus libc, s33, c072/c092 memmove): un puntero
            # usado como base de acceso de bytes (`rep movsb` renderizado como
            # `((uint8_t *)(name + ...))[i]`) es `undefined1 *`, aunque tambien se
            # compare sin signo.
            if not self._x86_process_entry and re.search(
                r"\(uint8_t \*\)\(\s*" + escaped + r"\b", text
            ):
                self._pointer_widths[name] = 8
                types[name] = "undefined1 *"
                continue
            if re.search(
                r"(?:[A-Za-z0-9_)]\s*[+\-*]\s*" + escaped + r"\b|\b"
                + escaped
                + r"\s*[+\-*]\s*[A-Za-z0-9_(*]|(?<![A-Za-z0-9_)])-\s*"
                + escaped
                + r"\b)",
                text,
            ):
                width = self._input_variable_bits(name)
                # Verdad Ghidra 12.2 (corpus libc, s33, c056/c110): la suma es
                # neutra al signo; si la misma variable se compara sin signo
                # (`cmp rdx,0x3fff; ja`) es `ulong`, aunque aparezca en `a + b`.
                unsigned_vars = getattr(self, "_unsigned_compare_vars", set())
                signed_vars = getattr(self, "_signed_compare_vars", set())
                if (
                    not self._x86_process_entry
                    and name in unsigned_vars
                    and name not in signed_vars
                ):
                    types[name] = _ghidra_unsigned_type(width, machine_bits)
                    continue
                types[name] = _ghidra_signed_type(width, machine_bits)
                continue
            # Verdad Ghidra 12.2: los operandos de una comparacion son con
            # signo (`int in_ESI; int in_EDI;` para `in_EDI < in_ESI;`) y un
            # puntero comparado con 0 tambien (`long in_RDI;` para `in_RDI ==
            # 0;`).
            if re.search(
                # `>>`/`<<` son desplazamientos, no comparaciones.
                r"(?:[=!<>]=|(?<![<>])[<>](?![<>]))\s*" + escaped + r"\b|\b" + escaped
                + r"\s*(?:[=!<>]=|(?<![<>])[<>](?![<>]))",
                text,
            ):
                width = self._input_variable_bits(name)
                unsigned_vars = getattr(self, "_unsigned_compare_vars", set())
                signed_vars = getattr(self, "_signed_compare_vars", set())
                # Verdad Ghidra 12.2 (corpus libc, s33, c065): la igualdad
                # (`param != 0`) es neutra al signo; si la misma variable se
                # desplaza logicamente (`param >> n`) y no se ordena con `<`/`>`,
                # es `uint`/`ulong`.
                ordered = re.search(
                    r"(?:(?<![<>])[<>](?![<>])\s*" + escaped + r"\b|\b" + escaped
                    + r"\s*(?<![<>])[<>](?![<>]))",
                    text,
                ) is not None
                logical_shift = (
                    not self._x86_process_entry
                    and not ordered
                    and re.search(r"\b" + escaped + r"\s*>>(?!>)", text) is not None
                )
                if (name in unsigned_vars and name not in signed_vars) or (
                    logical_shift and name not in signed_vars
                ):
                    types[name] = _ghidra_unsigned_type(width, machine_bits)
                else:
                    types[name] = _ghidra_signed_type(width, machine_bits)
                continue
            direct = re.search(r"(?<![A-Za-z0-9_)])\*\s*" + escaped + r"\b", text)
            if direct is not None:
                width = self._pointer_widths.get(name) or 32
                types[name] = f"undefined{max(1, width // 8)} *"
                continue
            if re.search(
                r"(?:[&|]\s*" + escaped + r"\b|\b" + escaped + r"\s*[&|])",
                text,
            ):
                width = self._input_variable_bits(name)
                types[name] = _ghidra_unsigned_type(width, machine_bits)
                continue
            # Verdad Ghidra 12.2 (corpus libc, s33, c045): un desplazamiento
            # logico (`param_1 >> lVar1`) hace el operando `ulong`.
            if not self._x86_process_entry and re.search(
                r"\b" + escaped + r"\s*>>(?!>)", text
            ):
                width = self._input_variable_bits(name)
                types[name] = _ghidra_unsigned_type(width, machine_bits)
                continue
        for name, bits in getattr(self, "_signed_pointee", {}).items():
            pointee = {8: "char", 16: "short", 32: "int", 64: "long"}.get(bits)
            if pointee is not None:
                types[name] = f"{pointee} *"
        for name, bits in getattr(self, "_signed_value_inputs", {}).items():
            types[name] = _ghidra_signed_type(bits, machine_bits)
        return types

    def _usage_candidates(self, body: list[str]) -> list[str]:
        """Live-in and formal variable names mentioned by the rendered body."""
        names: list[str] = []
        patterns = (
            r"\bin_[A-Za-z0-9_]+",
            r"\bunaff_retaddr\b",
            r"\bin_stack_[0-9a-f]{8}",
            r"\b(?:float_)?param_\d+",
        )
        text = " ".join(body)
        for pattern in patterns:
            for name in re.findall(pattern, text):
                if name not in names:
                    names.append(name)
        return names

    def _local_declarations(self, body: list[str]) -> list[str]:
        return [
            f"{type_name} {name};"
            for name, type_name in self._local_declaration_specs(body)
        ]

    def _emit_entry_return(
        self,
        state: _State,
        return_family: str,
        result: _Expr,
        initial_result: _Expr,
        instruction: Instruction,
        emitted: list[str],
        collect: bool,
    ) -> list[str]:
        """``ret`` inside Ghidra's ``processEntry`` prototype.

        Verdad Ghidra 12.2 (ELF, simbolo en 0x1000):
        `void processEntry entry(void){return;}` when nothing meaningful was
        written into the return register, `undefined8 processEntry entry(void){
        return 0x2a;}` for a constant, `undefined4 processEntry entry(void){
        undefined4 in_EDI; return in_EDI;}` for `mov eax, edi`, and again `void
        processEntry entry(void){return;}` for `mov rax, rdi`: a return value
        that is only a copy of a live-in register is not a return value.
        """
        effective = self._effective_return_value(result, initial_result)
        if effective is None:
            emit = f"/* {instruction.address:#x} */ return;" if collect else None
            if emit is not None:
                emitted.append(emit)
            return emitted
        type_name = self._entry_return_type(effective, state)
        if collect:
            self._saw_value_return = True
            self._return_types.append(type_name)
            self._return_type = self._merged_return_type()
        rendered = self._render_entry_return_value(effective)
        self._pending_entry_return = rendered
        text = f"return {rendered};"
        emitted.append(
            f"/* {instruction.address:#x} */ {text}" if collect else text
        )
        return emitted

    def _bool_phi_return(self, value: _Expr) -> bool:
        """True si el retorno es un phi de constantes 0/1 con una comparacion."""
        values = self._phi_values(value) or ()
        if not values:
            return False
        has_compare = False
        for item in values:
            inner = _strip_casts(item)
            if inner.kind == "const" and int(inner.value) in (0, 1):
                continue
            if inner.kind == "op" and str(inner.value) in _BOOL_OUTPUT_OPS:
                has_compare = True
                continue
            return False
        return has_compare

    def _render_entry_return_value(self, value: _Expr) -> str:
        """Ghidra prints the returned value without implicit-conversion casts.

        Verdad Ghidra 12.2: `undefined4 processEntry entry(void){undefined4
        in_EDI; return in_EDI;}` (el `mov eax, edi` de 64 bits no imprime
        `(ulong)(uint)in_EDI`) y `undefined8 processEntry entry(undefined8
        *param_1){return *param_1;}` (el load tampoco lleva cast).
        """
        # Verdad Ghidra 12.2 (`0fbe07c3`): `movsx` conserva el cast
        # `return (int)*in_RDI;`; solo el `zext` implicito se borra.
        inner = value
        while (
            inner.kind in {"zext", "trunc"}
            and inner.args
            and inner.args[0].bits
            and inner.args[0].bits <= inner.bits
        ):
            inner = inner.args[0]
        return self._render(inner)

    def _atomic_cmpxchg_signedness(self) -> bool | None:
        """Signo del valor viejo en un bucle ``lock cmpxchg``: ``True``
        (unsigned) si la operacion del bucle es and/or/xor/not/shr,
        ``False`` (signed) si es add/sub/lea/neg/sar, ``None`` si no hay
        cmpxchg o la operacion es mixta/ausente.

        Verdad Ghidra 12.2 (vivo, s34): bucle CAS con `or` ->
        `ulong fn(ulong *,ulong)`, el mismo bucle con el nuevo valor por
        `lea rcx,[rdx+rsi]` (fetch-add) -> `long fn(long *,long)`.
        """
        function = getattr(self, "_function", None)
        instructions = list(getattr(function, "instructions", ()) or ())
        if not instructions:
            return None
        unsigned_ops = {"and", "or", "xor", "not", "shr"}
        signed_ops = {"add", "sub", "lea", "neg", "adc", "sbb", "sar"}
        has_cmpxchg = False
        has_unsigned = False
        has_signed = False
        for item in instructions:
            mnemonic = str(
                getattr(item, "_mnemonic", "") or item.mnemonic
            ).lower()
            base = mnemonic.split()[-1] if mnemonic.split() else mnemonic
            if base == "cmpxchg":
                # Exacto: `lock cmpxchg16b` es el CAS de 128 bits (par
                # rdx:rax), no el CAS escalar de 32/64 bits de aqui.
                has_cmpxchg = True
                continue
            first_operand = (
                str(getattr(item, "op_str", "") or "").lower().split(",")[0].strip()
            )
            # Solo writes a registro: `and byte ptr [rdi+0x38],0xf9` es un
            # store, no la operacion sobre el valor atomico.
            if "[" in first_operand or not first_operand:
                continue
            if base in unsigned_ops:
                has_unsigned = True
            elif base in signed_ops:
                has_signed = True
        if not has_cmpxchg or has_unsigned == has_signed:
            return None
        return has_unsigned

    def _movzx_return_source_bits(self) -> int:
        """Ancho de la fuente si el ultimo write al registro de retorno
        antes de un ``ret`` es un ``movzx``; 0 en caso contrario.

        Verdad Ghidra 12.2 (vivo, s34): `movzx eax,dil; ret` y
        `movzx rax,dil; ret` -> `undefined1`, `movzx eax,di; ret` ->
        `undefined2` (la extension cero tipa por la fuente, no por el
        destino; `movsx` es el gemelo firmado y no entra aqui).
        """
        function = getattr(self, "_function", None)
        instructions = list(getattr(function, "instructions", ()) or ())
        if not instructions:
            return 0
        return_family = self._calling_convention.integer_return_registers[0]
        family = (
            {"rax", "eax", "ax", "al", "ah"}
            if self.bits == 64
            else {"eax", "ax", "al", "ah"}
        )
        if return_family not in family:
            return 0
        width8 = {
            "ah", "bh", "ch", "dh", "al", "bl", "cl", "dl",
            "sil", "dil", "bpl", "spl",
        } | {f"r{i}b" for i in range(8, 16)}
        width16 = {
            "ax", "bx", "cx", "dx", "si", "di", "bp", "sp",
        } | {f"r{i}w" for i in range(8, 16)}
        ordered = sorted(instructions, key=lambda item: item.address)
        for ret in ordered:
            mnemonic = str(getattr(ret, "_mnemonic", "") or ret.mnemonic).lower()
            if not (ret.is_return or mnemonic.startswith("ret")):
                continue
            preceding = [item for item in ordered if item.address < ret.address]
            for item in reversed(preceding):
                ops = [
                    part.strip().lower()
                    for part in str(getattr(item, "op_str", "") or "").split(",")
                    if part.strip()
                ]
                if not ops or ops[0] not in family:
                    continue
                item_mnemonic = str(
                    getattr(item, "_mnemonic", "") or item.mnemonic
                ).lower()
                if item_mnemonic != "movzx" or len(ops) != 2:
                    return 0
                if ops[1] in width8 or "byte ptr" in ops[1]:
                    return 8
                if ops[1] in width16 or "word ptr" in ops[1]:
                    return 16
                return 0
        return 0

    def _bare_mov_copy_return(self) -> bool:
        """True si el ultimo write a la familia de retorno antes de un
        ``ret`` es un ``mov/movabs`` pelado desde un registro ajeno y no
        hay ``mul/div/xadd/cmpxchg`` en la funcion (esas familias tipan
        por sus propias ramas: par 128, cociente, CAS).

        Verdad Ghidra 12.2 (vivo, s34): `mov rax,rsi; ret`,
        `mov rax,rsi; add rsi,1; ret` y `mov rax,rsi; cmp rax,0; ret`
        -> `undefined8` (32 bits: `mov eax,esi; ret` -> `undefined4`).
        Con aritmetica sobre la familia tras la copia (`mov rax,rdx;
        add rax,1; ret` -> `long`) la copia ya no es el ultimo write y
        esta funcion no entra.
        """
        function = getattr(self, "_function", None)
        instructions = list(getattr(function, "instructions", ()) or ())
        if not instructions:
            return False
        return_family = self._calling_convention.integer_return_registers[0]
        family = (
            {"rax", "eax", "ax", "al", "ah"}
            if self.bits == 64
            else {"eax", "ax", "al", "ah"}
        )
        if return_family not in family:
            return False
        register_names = set(family)
        for base in ("bx", "cx", "dx", "si", "di", "bp", "sp"):
            register_names.update({base, "e" + base, "r" + base, base + "l"})
        register_names.update(
            {"ah", "bh", "ch", "dh", "sil", "dil", "bpl", "spl"}
        )
        for index in range(8, 16):
            register_names.update(
                {f"r{index}", f"r{index}d", f"r{index}w", f"r{index}b"}
            )
        ordered = sorted(instructions, key=lambda item: item.address)
        for ret in ordered:
            mnemonic = str(getattr(ret, "_mnemonic", "") or ret.mnemonic).lower()
            if not (ret.is_return or mnemonic.startswith("ret")):
                continue
            preceding = [item for item in ordered if item.address < ret.address]
            for item in preceding:
                token = (
                    str(getattr(item, "_mnemonic", "") or item.mnemonic)
                    .lower()
                    .split()
                )
                word = token[-1] if token else ""
                if word in {"mul", "imul", "div", "idiv", "xadd"} or "cmpxchg" in word:
                    return False
            for item in reversed(preceding):
                ops = [
                    part.strip().lower()
                    for part in str(getattr(item, "op_str", "") or "").split(",")
                    if part.strip()
                ]
                if not ops or ops[0] not in family:
                    continue
                last_mnemonic = str(
                    getattr(item, "_mnemonic", "") or item.mnemonic
                ).lower()
                word = last_mnemonic.split()[-1] if last_mnemonic.split() else ""
                if word in _NO_DEST_MNEMONICS or word.startswith("j"):
                    # `cmp rax,0` / `test rax,rax` leen pero no escriben:
                    # la copia pelada sigue siendo el ultimo write
                    # (vivo, s34: `mov rax,rsi; cmp rax,0; ret` -> undefined8).
                    continue
                if word not in {"mov", "movabs"} or len(ops) != 2:
                    return False
                if ops[1] not in register_names - family:
                    return False
                # La fuente debe ser el valor de entrada del registro:
                # si el cuerpo lo reescribio antes de la copia, Ghidra
                # tipa el parametro por ese uso (`long`) y la copia
                # devuelve `long`, no `undefined8` (medido s34: sin esta
                # condicion la rama restaba 2 netos en el censo).
                families = [
                    {"rax", "eax", "ax", "al", "ah"},
                    {"rbx", "ebx", "bx", "bl", "bh"},
                    {"rcx", "ecx", "cx", "cl", "ch"},
                    {"rdx", "edx", "dx", "dl", "dh"},
                    {"rsi", "esi", "si", "sil"},
                    {"rdi", "edi", "di", "dil"},
                    {"rbp", "ebp", "bp", "bpl"},
                    {"rsp", "esp", "sp", "spl"},
                ] + [
                    {f"r{i}", f"r{i}d", f"r{i}w", f"r{i}b"}
                    for i in range(8, 16)
                ]
                source_family = next(
                    (fam for fam in families if ops[1] in fam), set()
                )
                copy_index = preceding.index(item)
                for earlier in preceding[:copy_index]:
                    earlier_ops = [
                        part.strip().lower()
                        for part in str(
                            getattr(earlier, "op_str", "") or ""
                        ).split(",")
                        if part.strip()
                    ]
                    if not earlier_ops or earlier_ops[0] not in source_family:
                        continue
                    earlier_word = (
                        str(getattr(earlier, "_mnemonic", "") or earlier.mnemonic)
                        .lower()
                        .split()
                    )
                    earlier_token = (
                        earlier_word[-1] if earlier_word else ""
                    )
                    if earlier_token in _NO_DEST_MNEMONICS or (
                        earlier_token.startswith("j")
                    ):
                        continue
                    return False
                return True
        return False

    def _final_copy_consumed(self) -> bool:
        """True si tras la copia final al registro de retorno hay un
        ``push`` de la familia antes del ``ret``.

        Verdad Ghidra 12.2 (vivo, s34): `mov rax,rsi; push rax; add rsp,8;
        ret` -> `void`, aunque el texto del valor no reaparezca en el
        cuerpo (el ``push`` no deja rastro textual y la caida por texto
        no lo ve). El resto de consumos (store como fuente, salto por
        registro, llamada) ya los caza la caida por texto; forzarlos aqui
        en escaneo lineal rompia bucles CAS (copia dentro del bucle con
        store posterior lineal: v83, medido s34). `test`/`cmp` NO
        consumen: `mov rax,rsi; test rax,rax; ret` -> `undefined8`.
        """
        function = getattr(self, "_function", None)
        instructions = list(getattr(function, "instructions", ()) or ())
        if not instructions:
            return False
        return_family = self._calling_convention.integer_return_registers[0]
        family = (
            {"rax", "eax", "ax", "al", "ah"}
            if self.bits == 64
            else {"eax", "ax", "al", "ah"}
        )
        if return_family not in family:
            return False
        register_names = set(family)
        for base in ("bx", "cx", "dx", "si", "di", "bp", "sp"):
            register_names.update({base, "e" + base, "r" + base, base + "l"})
        register_names.update(
            {"ah", "bh", "ch", "dh", "sil", "dil", "bpl", "spl"}
        )
        for index in range(8, 16):
            register_names.update(
                {f"r{index}", f"r{index}d", f"r{index}w", f"r{index}b"}
            )

        def operands(instruction) -> list[str]:
            text = str(getattr(instruction, "op_str", "") or "").lower()
            return [part.strip() for part in text.split(",") if part.strip()]

        def tokens(text: str) -> set[str]:
            return set(re.findall(r"[a-z0-9]+", text))

        ordered = sorted(instructions, key=lambda item: item.address)
        for ret in ordered:
            mnemonic = str(getattr(ret, "_mnemonic", "") or ret.mnemonic).lower()
            if not (ret.is_return or mnemonic.startswith("ret")):
                continue
            preceding = [item for item in ordered if item.address < ret.address]
            copy_index = None
            for index in range(len(preceding) - 1, -1, -1):
                item = preceding[index]
                ops = operands(item)
                if not ops or ops[0] not in family:
                    continue
                word = (
                    str(getattr(item, "_mnemonic", "") or item.mnemonic)
                    .lower()
                    .split()
                )
                token = word[-1] if word else ""
                if token in _NO_DEST_MNEMONICS or token.startswith("j"):
                    continue
                if token not in {"mov", "movabs", "movzx", "movsx"}:
                    return False
                if len(ops) != 2 or ops[1] not in register_names:
                    return False
                if token in {"mov", "movabs"} and ops[1] in family:
                    return False
                copy_index = index
                break
            if copy_index is None:
                return False
            for item in preceding[copy_index + 1 :]:
                word = (
                    str(getattr(item, "_mnemonic", "") or item.mnemonic)
                    .lower()
                    .split()
                )
                token = word[-1] if word else ""
                if token not in {"push", "pushf", "pushfq"}:
                    continue
                ops = operands(item)
                if ops and (tokens(", ".join(ops)) & family):
                    return True
            return False
        return False

    def _return_register_dedicated_final_copy(self) -> bool:
        """True si el ultimo write al registro de retorno antes de un
        ``ret`` es una copia ``mov`` desde otro registro y ninguna
        instruccion posterior (hasta ese ``ret``) lee la familia del
        registro de retorno como fuente.

        Verdad Ghidra 12.2 (vivo, s34): `mov rax,rdx; ret` devuelve
        `param_3`; `mov rax,rdx; mov [rdi],rax; ret` es void (el store lee
        rax tras la copia); `mov rax,rdx; add rax,1; ret` devuelve
        `param_3+1` (el add transforma el valor, no lo consume). En el
        corpus s33 esto separa los bucles CAS de libgcc (`lock cmpxchg;
        jne; mov rax,rdx; ret` -> `ulong`, 17 casos) de los void por store
        tardio (`mov eax,[rax+0xc8]; mov [rsi+8],eax; ret` -> void).
        """
        function = getattr(self, "_function", None)
        instructions = list(getattr(function, "instructions", ()) or ())
        if not instructions:
            return False
        return_family = self._calling_convention.integer_return_registers[0]
        family = (
            {"rax", "eax", "ax", "al", "ah"}
            if self.bits == 64
            else {"eax", "ax", "al", "ah"}
        )
        register_names = set(family)
        for base in ("bx", "cx", "dx", "si", "di", "bp", "sp"):
            register_names.update(
                {base, "e" + base, "r" + base, base + "l"}
            )
        register_names.update({"ah", "bh", "ch", "dh", "sil", "dil", "bpl", "spl"})
        for index in range(8, 16):
            register_names.update(
                {f"r{index}", f"r{index}d", f"r{index}w", f"r{index}b"}
            )
        if return_family not in register_names:
            return False

        def operands(instruction) -> list[str]:
            text = str(getattr(instruction, "op_str", "") or "").lower()
            return [part.strip() for part in text.split(",") if part.strip()]

        def tokens(text: str) -> set[str]:
            return set(re.findall(r"[a-z0-9]+", text))

        def writes_return(instruction) -> bool:
            ops = operands(instruction)
            return bool(ops) and ops[0] in family

        ordered = sorted(instructions, key=lambda item: item.address)
        for ret in ordered:
            mnemonic = str(getattr(ret, "_mnemonic", "") or ret.mnemonic).lower()
            if not (ret.is_return or mnemonic.startswith("ret")):
                continue
            preceding = [item for item in ordered if item.address < ret.address]
            # Variante xadd (vivo, s34): `mov eax,esi; lock xadd [rdi],eax;
            # ret` -> `int` (el valor viejo) y con `add eax,esi` tras el
            # xadd -> `int` (`return iVar1 + param_2`). El xadd escribe la
            # familia de retorno implicitamente; solo writes aritmeticos
            # posteriores a la misma familia pueden seguir hasta el `ret`.
            arithmetic = {
                "add", "sub", "adc", "sbb", "and", "or", "xor", "shl", "shr",
                "sar", "rol", "ror", "rcl", "rcr", "neg", "not", "imul",
            }
            for xadd_index, item in enumerate(preceding):
                item_mnemonic = str(
                    getattr(item, "_mnemonic", "") or item.mnemonic
                ).lower()
                if "xadd" not in item_mnemonic:
                    continue
                item_ops = operands(item)
                if len(item_ops) < 2 or tokens(item_ops[1]) & family == set():
                    continue
                dedicated = True
                for after in preceding[xadd_index + 1 :]:
                    after_mnemonic = str(
                        getattr(after, "_mnemonic", "") or after.mnemonic
                    ).lower()
                    if after.is_call or after_mnemonic.startswith("call"):
                        dedicated = False
                        break
                    after_ops = operands(after)
                    if not after_ops:
                        continue
                    if after_ops[0] in family and after_mnemonic in arithmetic:
                        continue
                    if tokens(", ".join(after_ops)) & family:
                        dedicated = False
                        break
                if dedicated:
                    return True
            last_write_index = None
            for index, item in enumerate(preceding):
                if writes_return(item):
                    last_write_index = index
            if last_write_index is None:
                continue
            candidate = preceding[last_write_index]
            cand_mnemonic = str(
                getattr(candidate, "_mnemonic", "") or candidate.mnemonic
            ).lower()
            if cand_mnemonic not in {"mov", "movabs", "movzx", "movsx"}:
                continue
            ops = operands(candidate)
            if len(ops) != 2 or ops[1] not in register_names:
                continue
            if cand_mnemonic in {"mov", "movabs"} and ops[1] in family:
                continue
            if ops[1] == ops[0]:
                continue
            # `movzx eax,al` tras un `sete al` (libgomp `omp_test_lock`,
            # vivo s34: `bool`) materializa el valor estrecho de la misma
            # familia; por eso movzx/movsx admiten fuente subregistro.
            # Sin lecturas por fuente entre la copia y el `ret`: un store
            # `mov [mem], rax`, un `push rax`, un `test rax,rax`, un salto
            # por registro o una llamada (clobber) anulan la copia
            # dedicada. Escribir de nuevo la familia como destino
            # (`add rax,1`) no: transforma el valor devuelto.
            dedicated = True
            for item in preceding[last_write_index + 1 :]:
                item_mnemonic = str(
                    getattr(item, "_mnemonic", "") or item.mnemonic
                ).lower()
                if item.is_call or item_mnemonic.startswith("call"):
                    dedicated = False
                    break
                item_ops = operands(item)
                if not item_ops:
                    continue
                if item_mnemonic in {"test", "cmp"}:
                    if tokens(", ".join(item_ops)) & family:
                        dedicated = False
                        break
                    continue
                if tokens(item_ops[0]) & family and "[" in item_ops[0]:
                    dedicated = False
                    break
                if len(item_ops) > 1 and tokens(", ".join(item_ops[1:])) & family:
                    dedicated = False
                    break
                if item_mnemonic.startswith(("j", "loop")) and (
                    tokens(", ".join(item_ops)) & family
                ):
                    dedicated = False
                    break
                if item_mnemonic in {"push", "pushf", "pushfq"} and (
                    tokens(", ".join(item_ops)) & family
                ):
                    dedicated = False
                    break
            if dedicated:
                return True
        return False

    def _drop_entry_return_used_elsewhere(self, body: list[str]) -> list[str]:
        """Drop a ``processEntry`` return value that another statement also uses.

        Verdad Ghidra 12.2: `mov eax, edx; mov [edi], eax; ret` -> `void
        processEntry entry(undefined4 param_1){undefined4 *in_EDI; *in_EDI =
        param_1; return;}` y `mov eax, [rdi]; mov [rdx], eax; ret` -> `void
        processEntry entry(undefined4 *param_1){undefined4 *in_RDI; *param_1 =
        *in_RDI; return;}`, mientras que el mismo valor sin el store si se
        retorna.
        """
        rendered = getattr(self, "_pending_entry_return", None)
        if not rendered:
            return body
        if not self._x86_process_entry and (
            re.fullmatch(r"[0-9a-fA-FxX()\-\s]+", rendered)
            or re.search(r"\b(?:phi_|call_result_)", rendered)
        ):
            # Constantes y variables de phi/llamada: Ghidra conserva el tipo.
            return body
        if not self._x86_process_entry:
            # Solo funciones x86 con un unico `return` de valor: con varios
            # retornos (constantes en otras ramas) Ghidra conserva el tipo.
            if str(getattr(self.analyzer.image, "architecture", "")) not in {
                "x86",
                "x86_64",
            }:
                return body
            value_returns = sum(
                1
                for line in body
                if re.search(r"\breturn [^;]", line)
            )
            if value_returns != 1:
                return body
            if self._return_register_dedicated_final_copy():
                # Verdad Ghidra 12.2 (vivo, s34): `mov rax,rdx; ret` y el
                # bucle CAS de libgcc (`lock cmpxchg ...; jne loop; mov
                # rax,rdx; ret`) devuelven el valor copiado al registro de
                # retorno al final, aunque la misma expresion aparezca en el
                # cuerpo (el store del bucle). Lo que anula el retorno no es
                # que el valor se use, sino que se LEA el registro de
                # retorno despues de esa copia (`mov rax,rdx; mov [rdi],rax;
                # ret` -> void, vivo).
                return body
            if self._final_copy_consumed():
                # Verdad Ghidra 12.2 (vivo, s34): una lectura consumidora
                # tras la copia final (`push rax`, store, salto por
                # registro, llamada) anula el retorno aunque el texto del
                # valor no reaparezca en el cuerpo.
                return self._replace_entry_return_with_void(body)
        for line in body:
            stripped = line.strip()
            is_return = stripped.startswith("return ") or (
                stripped.startswith("/*") and "return " in stripped
            )
            if is_return:
                continue
            if not self._x86_process_entry and re.search(
                r"&\s*" + re.escape(rendered), stripped
            ):
                # Verdad Ghidra 12.2 (live, test call-kills-escaped-stack-local):
                # `(*in_RAX)(&local_8); return local_8;` conserva el retorno;
                # tomar la direccion no cuenta como uso del valor.
                continue
            # Solo cuenta el uso del VALOR: el lado derecho de una asignacion
            # (o una condicion), no el destino de un store al mismo sitio.
            value_text = stripped
            if not self._x86_process_entry:
                assignment = re.match(r"^[^=]*?\S\s=\s(?!=)(?P<rhs>.*)$", stripped)
                if assignment:
                    value_text = assignment.group("rhs")
            if (
                self._x86_process_entry
                and re.fullmatch(r"[A-Za-z_]\w*", rendered)
                and re.match(r"^" + re.escape(rendered) + r"\s*=(?!=)", stripped)
            ):
                # Verdad Ghidra 12.2 (CALL_SAMPLE vivo, processEntry): la propia
                # definicion del valor (`phi_rax = phi(...)`, `uVar1 = ...`) no es
                # un uso; Ghidra conserva el `return uVar1;`.
                continue
            if rendered in value_text:
                return self._replace_entry_return_with_void(body)
        return body

    def _replace_entry_return_with_void(self, body: list[str]) -> list[str]:
        result: list[str] = []
        for line in body:
            stripped = line.strip()
            if stripped.startswith("/*") and "return " in stripped:
                prefix = line[: line.index("return ")]
                result.append(prefix + "return;")
            elif stripped.startswith("return "):
                result.append("return;")
            else:
                result.append(line)
        self._saw_value_return = False
        self._return_types = []
        self._return_type = None
        return result

    def _effective_return_value(
        self, result: _Expr, initial_result: _Expr
    ) -> _Expr | None:
        """Value Ghidra returns, or ``None`` when the entry returns void.

        Ghidra's decompiler drops the return value of a ``processEntry`` function
        when the value in the return register is only a copy of a live-in
        register that is not a formal parameter: `mov rax, rdi` and `mov eax,
        edi; ret` in 32 bits return nothing at all, while `mov eax, edi` in 64
        bits returns `in_EDI` (the 32-bit write zero-extends into RAX, so the
        returned value is not a bare register copy) and `mov rax, rdx` returns
        `param_1`.
        """
        if result.kind == "stack_pointer":
            return None
        value = result
        if value.kind == "insert" and len(value.args) == 3:
            old, new, _offset = value.args
            if old == initial_result:
                value = new
        if value.kind != "var":
            # Devolver `value` y no `result`: si el pliegue de arriba sustituyo
            # el insert por la parte nueva, hay que devolver la parte nueva
            # (verdad Ghidra 12.2 x64: `mov al,0x2a; ret` -> `undefined1
            # processEntry entry(void){return 0x2a;}`, `mov al,[rdi]; ret` ->
            # `undefined1 …{undefined1 *in_RDI; return *in_RDI;}`, `test rdi,
            # rdi; sete al; ret` -> `bool …{long in_RDI; return in_RDI == 0;}`).
            return value
        name = str(value.value)
        if name == str(initial_result.value):
            # Return register never written: only a live-in register value.
            return None
        if name.startswith("in_stack_"):
            return result
        if name.startswith("unaff_"):
            # En una funcion `processEntry` el retorno de un live-in `unaff_*`
            # tambien se elimina (verdad Ghidra 12.2: x86 `mov eax, ebp; ret`
            # -> `void processEntry entry(void){return;}`, y `mov rax, rsp; ret`
            # en x64 igual).  Fuera del modelo de entrada el `unaff_*` si se
            # imprime (verdad Ghidra 12.2 RAW: `89f8c3` -> `undefined4 entry(void)
            # {undefined4 unaff_EDI; return unaff_EDI;}`).
            return None if self._x86_process_entry else result
        if name.startswith("in_") and not self._is_parameter_name(name):
            return None
        return result

    def _is_parameter_name(self, name: str) -> bool:
        return bool(re.fullmatch(r"(?:float_)?param_\d+", name)) or name in (
            self._input_parameter_names_by_register.values()
        )

    _COMPARISON_OPERATIONS = frozenset(
        {"eq", "ne", "lt", "le", "gt", "ge", "slt", "sle", "sgt", "sge", "ult", "ule", "ugt", "uge"}
    )

    def _unwrap_extension(self, value: _Expr) -> _Expr:
        """Quita `zext`/`sext`/`trunc` que no cambian el valor impreso."""
        inner = value
        while (
            inner.kind in {"zext", "sext", "trunc"}
            and inner.args
            and inner.args[0].bits
            and inner.args[0].bits <= inner.bits
        ):
            inner = inner.args[0]
        return inner

    def _entry_return_type(self, value: _Expr, state: _State) -> str:
        """Ghidra's spelling of the return type of a ``processEntry`` function."""
        # Verdad Ghidra 12.2 x64: `test rdi,rdi; sete al; ret` -> `bool
        # processEntry entry(void){long in_RDI; return in_RDI == 0;}` -- el
        # zext del `setcc` desaparece y el tipo de retorno es `bool`.
        unwrapped = self._unwrap_extension(value)
        # Verdad Ghidra 12.2 (`0fbe07c3`): el retorno de un `movsx` a 32 bits
        # es `int` (con signo), no `undefined1`. Solo se quitan zext/trunc
        # para encontrar el sext.
        extension = value
        while extension.kind in {"zext", "trunc"} and extension.args and extension.args[0].bits:
            extension = extension.args[0]
        if extension.kind == "sext" and extension.bits:
            return _ghidra_signed_type(extension.bits, self.bits)
        if (
            unwrapped.kind in {"op", "unary", "binary"}
            and str(unwrapped.value) in self._COMPARISON_OPERATIONS
        ):
            return "bool"
        value = unwrapped
        bits = value.bits or self.bits
        if value.kind == "const":
            return _ghidra_undefined_type(bits)
        if value.kind in {"op", "unary", "binary"}:
            operation = str(value.value)
            if operation in {"eq", "ne", "lt", "le", "gt", "ge", "slt", "sle", "sgt", "sge"}:
                return "bool"
            if operation in {"and", "or", "xor", "bitand", "bitor"}:
                return _ghidra_unsigned_type(bits, self.bits)
            return _ghidra_signed_type(bits, self.bits)
        if value.kind == "unary":
            operation = str(value.value)
            if operation == "neg":
                return _ghidra_signed_type(bits, self.bits)
            if operation == "boolnot":
                return "bool"
        if value.kind in {"load", "zext", "sext", "trunc"}:
            if value.kind in {"zext", "sext", "trunc"} and value.args:
                inner = self._entry_return_type(value.args[0], state)
                if inner not in {"bool"}:
                    return inner if value.kind != "sext" else _ghidra_signed_type(bits, self.bits)
            return _ghidra_undefined_type(bits)
        if value.kind == "select" and len(value.args) == 3:
            return "bool" if value.bits == 1 else _ghidra_undefined_type(bits)
        if value.kind == "var":
            if str(value.value).startswith("in_stack_"):
                return _ghidra_undefined_type(bits)
            return self._variable_return_type(str(value.value), bits)
        return _ghidra_undefined_type(bits)

    def _variable_return_type(self, name: str, bits: int) -> str:
        declared = self._variable_type_names.get(name)
        if declared:
            return declared
        return _ghidra_undefined_type(bits)

    def _phi_values(self, return_tree):
        """Entradas del phi al que apunta una variable de retorno, o None."""
        if return_tree.kind != "var":
            return None
        for (phi_block, location), values in self._phi_inputs.items():
            if str(self._phi_name(phi_block, location)) == str(return_tree.value):
                return values
        return None

    def _phi_all_const(self, return_tree) -> bool:
        """True si el valor de retorno es un phi cuyas entradas son todas
        constantes (`phi_rax_loc_X` con valores `0x16` / `0`)."""
        values = self._phi_values(return_tree)
        return bool(values) and all(v.kind == "const" for v in values)

    def _merged_return_type(self) -> str:
        if not self._return_types:
            return "void"
        return self._return_types[0]

    def _call_is_noreturn(self, instruction: Instruction) -> bool:
        try:
            return bool(self.analyzer._call_is_noreturn(instruction))
        except (AttributeError, TypeError):
            return False


def _align_abi_size(value: int, alignment: int) -> int:
    if alignment <= 1:
        return value
    return (value + alignment - 1) & -alignment


def _var(name: str, bits: int) -> _Expr:
    return _Expr("var", name, bits=bits)


def _expression_variables(expression: _Expr):
    if expression.kind == "var":
        yield str(expression.value)
    for argument in expression.args:
        yield from _expression_variables(argument)


def _expression_contains_stack_pointer(expression: _Expr) -> bool:
    if expression.kind == "stack_pointer":
        return True
    if (
        expression.kind == "address"
        and isinstance(expression.value, tuple)
        and expression.value[0] == "stack"
    ):
        return True
    return any(
        _expression_contains_stack_pointer(argument) for argument in expression.args
    )


def _const(value: int, bits: int) -> _Expr:
    return _Expr("const", int(value), bits=bits)


def _concat(high: _Expr, low: _Expr, low_bits: int) -> _Expr:
    total_bits = high.bits + low_bits
    if high.kind == "const" and low.kind == "const":
        value = ((int(high.value) & _mask(high.bits)) << low_bits) | (
            int(low.value) & _mask(low_bits)
        )
        return _const(value, total_bits)
    return _Expr("concat", low_bits, args=(high, low), bits=total_bits)


def _mmx_lane_binary(
    operation: str, left: _Expr, right: _Expr, lane_width: int
) -> _Expr:
    if left.kind == "const" and right.kind == "const":
        lane_mask = _mask(lane_width)
        result = 0
        for index in range(64 // lane_width):
            shift = index * lane_width
            lhs = (int(left.value) >> shift) & lane_mask
            rhs = (int(right.value) >> shift) & lane_mask
            lane = lhs + rhs if operation == "add" else lhs - rhs
            if operation == "mul":
                lane = lhs * rhs
            result |= (lane & lane_mask) << shift
        return _const(result, 64)
    return _Expr("mmx_lanes", (operation, lane_width), args=(left, right), bits=64)


def _mmx_lane_shift(
    operation: str, value: _Expr, count: _Expr, lane_width: int
) -> _Expr:
    if value.kind == "const" and count.kind == "const":
        lane_mask = _mask(lane_width)
        amount = int(count.value)
        result = 0
        for index in range(64 // lane_width):
            shift = index * lane_width
            lane = (int(value.value) >> shift) & lane_mask
            if amount >= lane_width:
                shifted = (
                    lane_mask
                    if operation == "ashr" and lane & (1 << (lane_width - 1))
                    else 0
                )
            elif operation == "shl":
                shifted = lane << amount
            elif operation == "lshr":
                shifted = lane >> amount
            else:
                shifted = _signed_value(lane, lane_width) >> amount
            result |= (shifted & lane_mask) << shift
        return _const(result, 64)
    return _Expr("mmx_shift", (operation, lane_width), args=(value, count), bits=64)


def _float_bits(value: float, bits: int) -> int:
    format_code = "<f" if bits == 32 else "<d"
    try:
        packed = struct.pack(format_code, value)
    except OverflowError:
        packed = struct.pack(format_code, math.copysign(math.inf, value))
    return int.from_bytes(packed, "little")


def _simd_float(value: _Expr, bits: int) -> _Expr:
    raw = _truncate(value, bits)
    if raw.kind == "const":
        format_code = "<f" if bits == 32 else "<d"
        packed = (int(raw.value) & _mask(bits)).to_bytes(bits // 8, "little")
        return _fp_const(struct.unpack(format_code, packed)[0])
    return _Expr("simd_float", bits, args=(raw,), bits=80)


def _fp_to_bits(value: _Expr, bits: int) -> _Expr:
    constant = value
    if value.kind == "fp_cast" and value.args:
        constant = value.args[0]
    if constant.kind == "fp_const":
        return _const(_float_bits(float(constant.value), bits), bits)
    return _Expr("fp_to_bits", bits, args=(value,), bits=bits)


def _fp_from_integer(value: _Expr) -> _Expr:
    if value.kind == "const":
        return _fp_const(float(_signed_value(int(value.value), value.bits)))
    return _Expr("fp_from_int", args=(value,), bits=80)


def _fp_is_nan(value: _Expr) -> _Expr:
    if value.kind == "fp_const":
        return _const(math.isnan(float(value.value)), 1)
    return _Expr("fp_nan", args=(value,), bits=1)


def _fp_compare(operation: str, left: _Expr, right: _Expr) -> _Expr:
    if left.kind == "fp_const" and right.kind == "fp_const":
        lhs, rhs = float(left.value), float(right.value)
        comparison = {
            "eq": lambda: lhs == rhs,
            "ne": lambda: lhs != rhs,
            "lt": lambda: lhs < rhs,
            "le": lambda: lhs <= rhs,
        }.get(operation)
        if comparison is not None:
            return _const(comparison(), 1)
    return _Expr("fp_compare", operation, args=(left, right), bits=1)


def _simd_scalar_binary(
    operation: str, left: _Expr, right: _Expr, destination: _Expr, bits: int
) -> _Expr:
    result = _fp_binary(operation, _simd_float(left, bits), _simd_float(right, bits))
    if result.kind == "fp_const" and destination.kind == "const":
        raw_result = _float_bits(float(result.value), bits)
        upper_mask = _mask(128) ^ _mask(bits)
        return _const((int(destination.value) & upper_mask) | raw_result, 128)
    return _Expr("simd_fp_binary", bits, args=(result, destination), bits=128)


def _simd_convert_int_to_fp(
    value: _Expr, input_bits: int, output_bits: int, destination: _Expr
) -> _Expr:
    if value.kind == "const" and destination.kind == "const":
        integer = _signed_value(int(value.value), input_bits)
        raw_result = _float_bits(float(integer), output_bits)
        upper_mask = _mask(128) ^ _mask(output_bits)
        return _const((int(destination.value) & upper_mask) | raw_result, 128)
    return _Expr(
        "simd_convert_int_fp",
        (input_bits, output_bits),
        args=(value, destination),
        bits=128,
    )


def _simd_convert_fp(
    value: _Expr, input_bits: int, output_bits: int, destination: _Expr
) -> _Expr:
    floating = _simd_float(value, input_bits)
    if floating.kind == "fp_const" and destination.kind == "const":
        raw_result = _float_bits(float(floating.value), output_bits)
        upper_mask = _mask(128) ^ _mask(output_bits)
        return _const((int(destination.value) & upper_mask) | raw_result, 128)
    return _Expr(
        "simd_convert_fp",
        (input_bits, output_bits),
        args=(floating, destination),
        bits=128,
    )


def _simd_scalar_minmax(
    operation: str, left: _Expr, right: _Expr, destination: _Expr
) -> _Expr:
    lhs, rhs = _simd_float(left, 64), _simd_float(right, 64)
    if (
        lhs.kind == "fp_const"
        and rhs.kind == "fp_const"
        and destination.kind == "const"
    ):
        left_value, right_value = float(lhs.value), float(rhs.value)
        if (
            math.isnan(left_value)
            or math.isnan(right_value)
            or left_value == right_value
        ):
            result = right_value
        elif operation == "min":
            result = min(left_value, right_value)
        else:
            result = max(left_value, right_value)
        raw_result = _float_bits(result, 64)
        upper = int(destination.value) & (_mask(128) ^ _mask(64))
        return _const(upper | raw_result, 128)
    return _Expr("simd_minmax", operation, args=(lhs, rhs, destination), bits=128)


def _simd_cvtdq2pd(value: _Expr) -> _Expr:
    if value.kind == "const":
        result = 0
        for index in range(2):
            integer = _signed_value(int(value.value) >> (index * 32), 32)
            result |= _float_bits(float(integer), 64) << (index * 64)
        return _const(result, 128)
    return _Expr("simd_cvtdq2pd", args=(value,), bits=128)


def _simd_cvtt_to_int(value: _Expr, result_bits: int, *, input_bits: int = 64) -> _Expr:
    number = _simd_float(value, input_bits)
    if number.kind == "fp_const":
        floating = float(number.value)
        minimum = -(1 << (result_bits - 1))
        upper_bound = 1 << (result_bits - 1)
        if not math.isfinite(floating) or floating < minimum or floating >= upper_bound:
            return _const(1 << (result_bits - 1), result_bits)
        return _const(math.trunc(floating), result_bits)
    return _Expr(
        "simd_cvtt_to_int", (result_bits, input_bits), args=(number,), bits=result_bits
    )


def _simd_lane_binary(
    operation: str, left: _Expr, right: _Expr, lane_width: int
) -> _Expr:
    if left.kind == "const" and right.kind == "const":
        lane_mask = _mask(lane_width)
        result = 0
        for index in range(128 // lane_width):
            shift = index * lane_width
            lhs = (int(left.value) >> shift) & lane_mask
            rhs = (int(right.value) >> shift) & lane_mask
            if operation == "add":
                lane = lhs + rhs
            elif operation == "sub":
                lane = lhs - rhs
            elif operation == "mul":
                lane = lhs * rhs
            elif operation == "eq":
                lane = lane_mask if lhs == rhs else 0
            elif operation == "smin":
                lane = (
                    lhs
                    if _signed_value(lhs, lane_width) < _signed_value(rhs, lane_width)
                    else rhs
                )
            else:
                lane = (
                    lhs
                    if _signed_value(lhs, lane_width) > _signed_value(rhs, lane_width)
                    else rhs
                )
            result |= (lane & lane_mask) << shift
        return _const(result, 128)
    return _Expr("simd_lanes", (operation, lane_width), args=(left, right), bits=128)


def _simd_shuffle_dwords(value: _Expr, immediate: _Expr) -> _Expr:
    if value.kind == "const" and immediate.kind == "const":
        source = int(value.value)
        selector = int(immediate.value)
        result = 0
        for index in range(4):
            source_index = (selector >> (index * 2)) & 3
            lane = (source >> (source_index * 32)) & 0xFFFFFFFF
            result |= lane << (index * 32)
        return _const(result, 128)
    selector = int(immediate.value) if immediate.kind == "const" else 0
    return _Expr("simd_shuffle_dwords", selector, args=(value,), bits=128)


def _simd_shift_bytes(value: _Expr, amount: _Expr, *, left: bool) -> _Expr:
    direction = "left" if left else "right"
    if value.kind == "const" and amount.kind == "const":
        shift = int(amount.value) * 8
        if int(amount.value) >= 16:
            return _const(0, 128)
        if left:
            return _const(int(value.value) << shift, 128)
        return _const(int(value.value) >> shift, 128)
    return _Expr("simd_shift_bytes", direction, args=(value, amount), bits=128)


def _sleigh_varnode_key(varnode: SleighVarnode) -> tuple[str, int, int]:
    return varnode.space, varnode.offset, varnode.size


def _unwrap_sleigh_boolean(expression: _Expr) -> _Expr:
    while (
        expression.kind == "zext"
        and len(expression.args) == 1
        and expression.args[0].bits == 1
    ):
        expression = expression.args[0]
    return expression


def _combine_sleigh_path_condition(existing: _Expr, incoming: _Expr) -> _Expr:
    if existing.kind == "const":
        if int(existing.value) == 0:
            return _const(0, 1)
        return incoming
    if incoming.kind == "const":
        if int(incoming.value) == 0:
            return _const(0, 1)
        return existing
    return _binary("land", existing, incoming, 1)


def _combine_sleigh_path_condition_or(existing: _Expr, incoming: _Expr) -> _Expr:
    if existing.kind == "const":
        if int(existing.value) != 0:
            return _const(1, 1)
        return incoming
    if incoming.kind == "const":
        if int(incoming.value) != 0:
            return _const(1, 1)
        return existing
    return _binary("lor", existing, incoming, 1)


def _copy_sleigh_execution_path(
    path: _SleighExecutionPath, pc: int, condition: _Expr
) -> _SleighExecutionPath:
    return _SleighExecutionPath(
        pc,
        path.state.copy(),
        dict(path.scratch),
        dict(path.flag_updates),
        condition,
        path.steps,
        set(path.nonzero_sources),
        set(path.zero_sources),
        dict(path.bit_facts),
        dict(path.zero_high_from),
        dict(path.nonzero_high_from),
        path.inconsistent,
        list(path.memory_stores),
        path.memory_epoch,
    )


def _sleigh_shift_source(expression: _Expr) -> tuple[_Expr, int] | None:
    if (
        expression.kind == "op"
        and expression.value == "lshr"
        and len(expression.args) == 2
        and expression.args[1].kind == "const"
    ):
        return expression.args[0], int(expression.args[1].value)
    return None


def _sleigh_branch_fact(condition: _Expr):
    if condition.kind != "op" or condition.value not in {"eq", "ne"}:
        return None
    left, right = condition.args
    if right.kind != "const" or int(right.value) != 0:
        return None
    comparison = str(condition.value)
    if left.bits > 1:
        shift = _sleigh_shift_source(left)
        if shift is not None:
            source, amount = shift
            return "high", source, amount, comparison == "ne"
        if left.kind == "op" and left.value == "and" and len(left.args) == 2:
            shifted, mask = left.args
            if mask.kind == "const" and int(mask.value) == 1:
                shift = _sleigh_shift_source(shifted)
                if shift is not None:
                    source, amount = shift
                    return "bit", source, amount, comparison == "ne"
                return "bit", shifted, 0, comparison == "ne"
            if shifted.kind == "const" and int(shifted.value) == 1:
                shift = _sleigh_shift_source(mask)
                if shift is not None:
                    source, amount = shift
                    return "bit", source, amount, comparison == "ne"
                return "bit", mask, 0, comparison == "ne"
        return "nonzero", left, None, comparison == "ne"
    return None


def _add_sleigh_branch_fact(
    path: _SleighExecutionPath, condition: _Expr, truth: bool
) -> None:
    fact = _sleigh_branch_fact(condition)
    if fact is None:
        return
    kind, source, amount, condition_is_true = fact
    asserted = truth == condition_is_true
    if kind == "nonzero":
        (path.nonzero_sources if asserted else path.zero_sources).add(source)
    elif kind == "bit":
        key = (source, amount)
        previous = path.bit_facts.get(key)
        if previous is not None and previous != asserted:
            path.inconsistent = True
        path.bit_facts[key] = asserted
    elif kind == "high":
        target = path.nonzero_high_from if asserted else path.zero_high_from
        previous = target.get(source)
        if previous is None:
            target[source] = amount
        elif asserted:
            target[source] = max(previous, amount)
        else:
            target[source] = min(previous, amount)


def _sleigh_path_constraints_consistent(path: _SleighExecutionPath) -> bool:
    if path.inconsistent or path.nonzero_sources.intersection(path.zero_sources):
        return False
    for (source, bit), value in path.bit_facts.items():
        if (bit < 0 or bit >= source.bits) and value:
            return False
        if value and source in path.zero_sources:
            return False
        zero_from = path.zero_high_from.get(source)
        if value and zero_from is not None and bit >= zero_from:
            return False
    for source in path.zero_sources:
        if any(
            bit_source == source and value
            for (bit_source, _), value in path.bit_facts.items()
        ):
            return False
    for source in path.nonzero_sources:
        if all(
            path.bit_facts.get((source, bit)) is False for bit in range(source.bits)
        ):
            return False
        if path.zero_high_from.get(source, source.bits) <= 0:
            return False
    for source, amount in path.nonzero_high_from.items():
        if amount >= source.bits or source in path.zero_sources:
            return False
        zero_from = path.zero_high_from.get(source)
        if zero_from is not None and amount >= zero_from:
            return False
        if all(
            path.bit_facts.get((source, bit)) is False
            for bit in range(amount, source.bits)
        ):
            return False
    return True


def _mask(bits: int) -> int:
    return (1 << bits) - 1 if bits > 0 else 0


def _parity(value: _Expr) -> _Expr:
    if value.kind == "const":
        return _const((int(value.value) & 0xFF).bit_count() % 2 == 0, 1)
    return _Expr("parity", args=(value,), bits=1)


def _signed_value(value: int, bits: int) -> int:
    if bits <= 0:
        return value
    value &= _mask(bits)
    sign = 1 << (bits - 1)
    return value - (1 << bits) if value & sign else value


def _zero_extend(value: _Expr, bits: int) -> _Expr:
    if value.bits == bits:
        return value
    if value.kind == "const":
        return _const(int(value.value) & _mask(value.bits), bits)
    if value.kind == "zext" and value.bits == bits:
        return value
    return _Expr("zext", args=(value,), bits=bits)


def _sign_extend(value: _Expr, bits: int) -> _Expr:
    if value.bits == bits:
        return value
    if value.kind == "const":
        return _const(_signed_value(int(value.value), value.bits), bits)
    if value.kind == "sext" and value.bits == bits:
        return value
    return _Expr("sext", args=(value,), bits=bits)


def _truncate(value: _Expr, bits: int) -> _Expr:
    if value.bits == bits:
        return value
    if value.kind == "insert":
        return _extract(value, 0, bits)
    if value.kind == "const":
        return _const(int(value.value) & _mask(bits), bits)
    if value.kind == "zext" and value.args[0].bits <= bits:
        return _resize(value.args[0], bits)
    if value.kind == "trunc" and value.bits == bits:
        return value
    return _Expr("trunc", args=(value,), bits=bits)


def _resize(value: _Expr, bits: int) -> _Expr:
    if bits == value.bits:
        return value
    if bits > value.bits:
        return _zero_extend(value, bits)
    return _truncate(value, bits)


def _extract(value: _Expr, offset: int, bits: int) -> _Expr:
    if bits == value.bits and offset == 0:
        return value
    if value.kind == "select" and len(value.args) == 3:
        condition, yes, no = value.args
        return _select(
            condition,
            _extract(yes, offset, bits),
            _extract(no, offset, bits),
            bits,
        )
    if value.kind == "insert" and len(value.args) == 3:
        old, new, insertion_offset = value.args
        if insertion_offset.kind == "const":
            insertion_start = int(insertion_offset.value)
            insertion_end = insertion_start + new.bits
            requested_end = offset + bits
            if requested_end <= insertion_start or offset >= insertion_end:
                return _extract(old, offset, bits)
            if offset >= insertion_start and requested_end <= insertion_end:
                return _extract(new, offset - insertion_start, bits)
            boundaries = sorted(
                {
                    offset,
                    requested_end,
                    max(offset, insertion_start),
                    min(requested_end, insertion_end),
                }
            )
            pieces = []
            for start, end in itertools.pairwise(boundaries):
                if end <= start:
                    continue
                if start >= insertion_start and end <= insertion_end:
                    pieces.append(_extract(new, start - insertion_start, end - start))
                else:
                    pieces.append(_extract(old, start, end - start))
            result = pieces[-1]
            for piece in reversed(pieces[:-1]):
                result = _concat(result, piece, piece.bits)
            return result
    if offset == 0:
        return _truncate(value, bits)
    if value.kind == "const":
        return _const((int(value.value) >> offset) & _mask(bits), bits)
    return _Expr("extract", args=(value, _const(offset, 8)), bits=bits)


def _insert_bits(
    old: _Expr, new: _Expr, offset: int, width: int, total_bits: int
) -> _Expr:
    new = _resize(new, width)
    if offset == 0 and width == total_bits:
        return new
    if old.kind == "const" and new.kind == "const":
        mask = _mask(width) << offset
        value = (int(old.value) & ~mask) | ((int(new.value) & _mask(width)) << offset)
        return _const(value & _mask(total_bits), total_bits)
    if old.kind == "const" and int(old.value) == 0:
        return _binary("shl", _zero_extend(new, total_bits), _const(offset, 8), total_bits)
    if old.kind == "insert" and len(old.args) == 3:
        older, older_new, older_offset = old.args
        if older_offset.kind == "const" and int(older_offset.value) == offset and older_new.bits == width:
            # Overwriting the exact same slice
            return _Expr("insert", args=(older, new, _const(offset, 8)), bits=total_bits)
    return _Expr("insert", args=(old, new, _const(offset, 8)), bits=total_bits)


def _unary(op: str, value: _Expr, bits: int) -> _Expr:
    if value.kind == "const":
        raw = int(value.value) & _mask(bits)
        if op == "neg":
            return _const((-raw) & _mask(bits), bits)
        if op == "bitnot":
            return _const((~raw) & _mask(bits), bits)
        if op == "boolnot":
            return _const(0 if raw else 1, 1)
    if (
        op == "boolnot"
        and value.kind == "op"
        and value.value in {"eq", "ne"}
        and len(value.args) == 2
    ):
        # RuleBoolNegate: negar una igualdad la vuelve desigualdad (y al
        # reves) con los mismos operandos.
        inverse = "ne" if value.value == "eq" else "eq"
        return _binary(inverse, value.args[0], value.args[1], 1)
    if (
        op == "boolnot"
        and value.kind == "op"
        and value.value in {"ult", "ule", "ugt", "uge", "slt", "sle", "sgt", "sge"}
        and len(value.args) == 2
    ):
        # Ghidra's RuleBoolNegate (ruleaction.cc) sobre una comparacion:
        # negar una comparacion la invierte con los MISMOS operandos
        # (!(a <= b) => a > b); la forma canonica menor con los operandos
        # intercambiados la aplica despues la regla de normalizacion.
        flipped = {
            "ult": "uge",
            "ule": "ugt",
            "ugt": "ule",
            "uge": "ult",
            "slt": "sge",
            "sle": "sgt",
            "sgt": "sle",
            "sge": "slt",
        }[value.value]
        return _binary(flipped, value.args[0], value.args[1], value.bits or 1)
    return _Expr("unary", op, args=(value,), bits=bits)


def _fold_neqv_to_signed_compare(op: str, left: _Expr, right: _Expr):
    """Ghidra's ``RuleSborrow`` (ruleaction.cc), segunda mitad: el patron
    ``N != V`` / ``N == V`` de los flags con signo de ARM se pliega a la
    comparacion firmada equivalente: ``NOTEQUAL(SLESS(a-b, 0), SBORROW(a, b))``
    -> ``a < b`` y ``EQUAL(...)`` -> ``a <= b``."""
    def peel(node: _Expr) -> _Expr:
        while node.kind in {"zext", "sext", "trunc", "extract", "cast"} and node.args:
            node = node.args[0]
        return node

    def same(x: _Expr, y: _Expr) -> bool:
        x, y = peel(x), peel(y)
        if x.kind != y.kind or x.value != y.value:
            return False
        xa, ya = x.args or (), y.args or ()
        if len(xa) != len(ya):
            return False
        return all(same(a, b) for a, b in zip(xa, ya))

    for flag_side, sign_side in ((right, left), (left, right)):
        flag = peel(flag_side)
        if flag.kind != "flag_call" or len(flag.args or ()) != 2:
            continue
        fname = str(flag.value)
        if fname.startswith("SBORROW"):
            a, b = flag.args
            b_eff = b
            want_op = "sub"
        elif fname.startswith("SCARRY"):
            # `SCARRY(a, c)` con diff `ADD(a, c)` == `SBORROW(a, -c)` con
            # `SUB(a, -c)`: el `cmp x, #-1` de ARM32 (no Thumb) levanta
            # como `adds x, x, #1`, con flags de ADD.
            a, b = flag.args
            # El segundo operando del SCARRY llega a 8 bits (byte de
            # flags); la constante efectiva va al ancho de `a` (el
            # operando de 32 bits de la comparacion).
            if b.kind in {"const", "const_unsigned"}:
                b_eff = _const(-int(b.value or 0), a.bits or b.bits or 0)
            else:
                b_eff = _unary("neg", b, a.bits or b.bits or 0)
            want_op = "add"
        else:
            continue
        sign = peel(sign_side)
        if sign.kind != "op" or sign.value not in {"slt", "sge"} or len(sign.args or ()) != 2:
            continue
        zero_side = sign.args[1]
        if zero_side.kind == "const" and int(zero_side.value or 0) == 0:
            # INT_SLESS(xvn, 0): zside = 1
            zside = 1
            diff = peel(sign.args[0])
        elif sign.args[0].kind == "const" and int(sign.args[0].value or 0) == 0:
            # INT_SLESS(0, xvn): zside = 0
            zside = 0
            diff = peel(sign.args[1])
        else:
            continue
        if diff.kind != "op" or diff.value != want_op or len(diff.args or ()) != 2:
            continue
        # gatherTwoTermsSubtract/Root: la resta de los dos lados debe coincidir
        # con los operandos del sborrow (tras desenvolver casts).
        if same(diff.args[0], a) and same(diff.args[1], b):
            # Ghidra coloca los operandos segun zside:
            #   NOTEQUAL -> INT_SLESS(avn en 1-zside, bvn en zside)
            #   EQUAL    -> INT_SLESSEQUAL(avn en zside, bvn en 1-zside)
            if op == "ne":
                first, second = (a, b_eff) if zside == 1 else (b_eff, a)
                return _binary("slt", first, second, sign.bits or 1)
            first, second = (b_eff, a) if zside == 1 else (a, b_eff)
            return _binary("sle", first, second, sign.bits or 1)
    return None


def _fold_ne_and_le_to_less(left: _Expr, right: _Expr):
    """``a != b && b <= a`` (o ``a == b && a < b``) se pliega a la
    comparacion estricta equivalente; Ghidra imprime ``cset gt`` tras
    ``cmp x0,x1`` como ``param_2 < param_1``."""
    def peel(node: _Expr) -> _Expr:
        while node.kind in {"zext", "sext", "trunc", "extract", "cast"} and node.args:
            node = node.args[0]
        return node

    def same(x: _Expr, y: _Expr) -> bool:
        x, y = peel(x), peel(y)
        if x.kind != y.kind or x.value != y.value:
            return False
        xa, ya = x.args or (), y.args or ()
        return len(xa) == len(ya) and all(same(a, b) for a, b in zip(xa, ya))

    for ne_side, le_side in ((left, right), (right, left)):
        ne_node = peel(ne_side)
        le_node = peel(le_side)
        if ne_node.kind != "op" or ne_node.value != "ne" or len(ne_node.args or ()) != 2:
            continue
        if le_node.kind != "op" or le_node.value not in {"ule", "sle"} or len(le_node.args or ()) != 2:
            continue
        a, b = ne_node.args
        la, lb = le_node.args
        # Ghidra's RuleLessNotEqual conserva los operandos del (s)lessequal al
        # cambiar el opcode a (s)less: se reutilizan sus nodos tal cual (con
        # sus bits).  La desigualdad es simetrica (a != b), asi que el orden
        # de la comparacion estricta es SIEMPRE el del (s)lessequal:
        #   a != b && X <= Y  <=>  X < Y   (con {X, Y} = {a, b}).
        if (same(a, la) and same(b, lb)) or (same(a, lb) and same(b, la)):
            if (
                le_node.value == "sle"
                and la.kind in {"const", "const_unsigned"}
                and (la.bits or 0) >= 1
                and (int(la.value or 0) & _mask(la.bits or 0)) == _mask(la.bits or 0)
            ):
                # `sle(-1, x) && x != -1` desde un `SUB(x, -1)`: Ghidra
                # imprime el latch `bgt` como `x <u 2^(w-1)`
                # (`param_1 < 0x80000000` en Thumb __clzsi2).  El
                # `-1 < x` firmado de los guards (`SUB(x, 0)`) nace en
                # `_canonicalize_condition` y no pasa por aqui.
                return _binary(
                    "ult", lb, _const(1 << ((la.bits or 0) - 1), la.bits or 0), 1
                )
            strict = "ult" if le_node.value == "ule" else "slt"
            return _binary(strict, la, lb, le_node.bits or 1)
    return None


def _shift_to_mult_operand(expression: _Expr) -> _Expr:
    """RuleShift2Mult (ruleaction.cc): `x << c` con c constante, 0 < c < 32,
    como operando de ADD/SUB/MULT se convierte en `x * (1 << c)`."""
    if (
        expression.kind == "op"
        and expression.value == "shl"
        and len(expression.args) == 2
        and expression.args[1].kind == "const"
    ):
        try:
            amount = int(expression.args[1].value)
        except (TypeError, ValueError):
            return expression
        if 0 < amount < 32:
            return _binary(
                "mul",
                expression.args[0],
                _const(1 << amount, expression.bits or 0),
                expression.bits or 0,
            )
    return expression


def _nzmask(expression: _Expr, _depth: int = 0) -> int:
    """Mascara de bits posiblemente no-cero de una expresion.

    Puerto de ``PcodeOp::getNZMaskLocal`` (op.cc) y ``Funcdata::calcNZMask``
    (funcdata_varnode.cc): una constante vale su propio valor, un AND
    interseca las mascaras de sus entradas, un OR/XOR las une, los shifts
    desplazan la mascara, ZEXT conserva (los altos son cero) y todo lo
    demas es la mascara completa (nada conocido).  Es la base de las
    reglas RuleAndMask/RuleShiftBitops/RuleShiftAnd de ruleaction.cc.
    """
    bits = expression.bits or 0
    full = _mask(bits) if bits else 0
    if _depth > 48:
        return full
    kind = expression.kind
    if kind == "const":
        try:
            return int(expression.value) & full
        except (TypeError, ValueError):
            return full
    if kind == "zext" and expression.args:
        return _nzmask(expression.args[0], _depth + 1) & full
    if kind == "sext" and expression.args:
        inner = expression.args[0]
        nz = _nzmask(inner, _depth + 1)
        in_bits = inner.bits or 0
        if in_bits and in_bits < bits and (nz >> (in_bits - 1)) & 1:
            # Extension de signo: los bits altos copian el signo.
            nz |= full ^ _mask(in_bits)
        return nz & full
    if kind == "trunc" and expression.args:
        return _nzmask(expression.args[0], _depth + 1) & full
    if kind == "extract" and len(expression.args or ()) == 2:
        offset = 0
        if expression.args[1].kind == "const":
            try:
                offset = int(expression.args[1].value or 0)
            except (TypeError, ValueError):
                offset = 0
        if offset < 0:
            return full
        return (_nzmask(expression.args[0], _depth + 1) >> offset) & full
    if kind == "unary" and expression.args:
        if str(expression.value) == "boolnot":
            return 1 & full
        return full
    if kind == "op" and len(expression.args or ()) == 2:
        op = str(expression.value)
        left, right = expression.args
        if op in {
            "eq", "ne", "ult", "ule", "ugt", "uge",
            "slt", "sle", "sgt", "sge", "land", "lor",
        }:
            return 1 & full
        if op == "and":
            return (
                _nzmask(left, _depth + 1) & _nzmask(right, _depth + 1) & full
            )
        if op in {"or", "xor"}:
            return (
                _nzmask(left, _depth + 1) | _nzmask(right, _depth + 1)
            ) & full
        if op in {"shl", "lshr", "ashr"} and right.kind == "const":
            try:
                sa = int(right.value or 0)
            except (TypeError, ValueError):
                return full
            if sa < 0:
                return full
            nz = _nzmask(left, _depth + 1)
            if op == "shl":
                return (nz << sa) & full
            if op == "lshr":
                return (nz >> sa) & full
            # ashr (op.cc): si el bit de signo puede ser 1, los bits altos
            # del resultado son desconocidos.
            result = nz >> sa
            in_bits = left.bits or bits
            if in_bits and (nz & (1 << (in_bits - 1))):
                result |= full ^ (full >> sa)
            return result & full
    return full


def _binary(op: str, left: _Expr, right: _Expr, bits: int) -> _Expr:
    if op in {"ugt", "uge", "sgt", "sge"}:
        # Ghidra impre SIEMPRE las relaciones mayores como formas menores con
        # los operandos intercambiados (verdad Ghidra 12.2: `cset gt` tras
        # `cmp x0,x1` imprime `param_2 < param_1`; la misma regla vale para
        # ramas y para valores).  Solo aplica a comparaciones enteras: las
        # flotantes (fgt/fge) no pasan por aqui.
        flipped = {"ugt": "ult", "uge": "ule", "sgt": "slt", "sge": "sle"}[op]
        return _binary(flipped, right, left, bits)
    if op in {"eq", "ne"}:
        if right.kind == "const" and int(right.value) in {0, 1}:
            unwrapped = _unwrap_sleigh_boolean(left)
            if unwrapped.bits == 1 and unwrapped != left:
                return _binary(op, unwrapped, _const(int(right.value), 1), 1)
        if left.kind == "const" and int(left.value) in {0, 1}:
            unwrapped = _unwrap_sleigh_boolean(right)
            if unwrapped.bits == 1 and unwrapped != right:
                return _binary(op, _const(int(left.value), 1), unwrapped, 1)
        if left.bits == 1 and right.kind == "const" and int(right.value) in {0, 1}:
            if (op == "eq") == (int(right.value) == 1):
                return left
            return _unary("boolnot", left, 1)
        if right.bits == 1 and left.kind == "const" and int(left.value) in {0, 1}:
            if (op == "eq") == (int(left.value) == 1):
                return right
            return _unary("boolnot", right, 1)
    if op == "and" and (
        (left.kind == "const" and int(left.value) == 0)
        or (right.kind == "const" and int(right.value) == 0)
    ):
        return _const(0, bits)
    if op == "land":
        # a != b && b <= a  <=>  b < a (identidad entera; Ghidra imprime
        # 'cset gt' como `param_2 < param_1`, verdad Ghidra 12.2).
        folded = _fold_ne_and_le_to_less(left, right)
        if folded is not None:
            return folded
    if op in {"eq", "ne"} and left == right:
        return _const(int(op == "eq"), 1)
    if op in {"eq", "ne"}:
        folded = _fold_neqv_to_signed_compare(op, left, right)
        if folded is not None:
            return folded
    if op in {"eq", "ne"} and right.kind == "const" and int(right.value or 0) == 0:
        # Ghidra's RuleEqual2Zero (ruleaction.cc), tambien en el path de
        # valores: (A - B) ==/!= 0 -> A ==/!= B.
        if left.kind == "op" and left.value == "sub" and len(left.args) == 2:
            return _binary(op, left.args[0], left.args[1], left.bits or bits)
    if op in {"eq", "ne"} and left.kind == "const" and int(left.value or 0) == 0:
        if right.kind == "op" and right.value == "sub" and len(right.args) == 2:
            return _binary(op, right.args[0], right.args[1], right.bits or bits)
    if op in {"eq", "ne"} and right.kind == "const" and int(right.value or 0) == 0:
        # Espejo ADD de RuleEqual2Zero (acotado a constante): (A + c)
        # ==/!= 0 -> A ==/!= -c.  El `cmp x, #-1` de ARM32 levanta como
        # `ADD(x, 1)` (flags de ADD), y sin esto el latch `bgt` no
        # combina con el sle del fold SCARRY (__clzsi2 ARM32).
        if (
            left.kind == "op"
            and left.value == "add"
            and len(left.args) == 2
            and left.args[1].kind in {"const", "const_unsigned"}
        ):
            _c = left.args[1]
            return _binary(
                op,
                left.args[0],
                _const(-int(_c.value or 0), _c.bits or 0),
                left.bits or bits,
            )
    if op in {"eq", "ne"} and left.kind == "const" and int(left.value or 0) == 0:
        if (
            right.kind == "op"
            and right.value == "add"
            and len(right.args) == 2
            and right.args[0].kind in {"const", "const_unsigned"}
        ):
            _c = right.args[0]
            return _binary(
                op,
                _const(-int(_c.value or 0), _c.bits or 0),
                right.args[1],
                right.bits or bits,
            )
    if op in {"eq", "ne"}:
        # `(x << c) ==/!= 0` -> `(x & (2^(w-c)-1)) ==/!= 0` (verdad
        # Ghidra 12.2: el test del bit bajo de __ctzsi2 Thumb imprime
        # `(param_1 & 1) != 0`, no `param_1 != 0` ni el shift pelado).
        for _side, _other in ((left, right), (right, left)):
            if (
                _other.kind == "const"
                and int(_other.value or 0) == 0
                and _side.kind == "op"
                and _side.value == "shl"
                and len(_side.args or ()) == 2
                and _side.args[1].kind == "const"
            ):
                _x = _side.args[0]
                _w = _x.bits or _side.bits or bits
                try:
                    _c = int(_side.args[1].value or 0)
                except (TypeError, ValueError):
                    continue
                if _w and 0 < _c < _w:
                    return _binary(
                        op,
                        _binary(
                            "and", _x, _const((1 << (_w - _c)) - 1, _w), _w
                        )
                        if _side is left
                        else _const(0, _other.bits or 8),
                        _const(0, _other.bits or 8)
                        if _side is left
                        else _binary(
                            "and", _x, _const((1 << (_w - _c)) - 1, _w), _w
                        ),
                        1,
                    )
    if op in {"add", "sub", "mul"}:
        # RuleShift2Mult de Ghidra (ruleaction.cc, "shift2mult"): un
        # INT_LEFT(x, c) con desplazamiento constante < 32 cuyo resultado lo
        # consume un INT_ADD/INT_SUB/INT_MULT se reescribe como INT_MULT(x,
        # 1<<c) (verdad Ghidra 12.2: `lsl x0,x0,#3; add x0,x0,#-24` imprime
        # `param_1 * 8 + -0x18`, mientras un desplazamiento suelto sigue
        # siendo `param_1 << 4`).  Caso del usuario del shift.
        left = _shift_to_mult_operand(left)
        right = _shift_to_mult_operand(right)
    if op == "shl" and left.kind == "op" and left.value in {"add", "sub", "mul"}:
        # Misma regla, caso del productor del valor desplazado: si x lo
        # produce un ADD/SUB/MULT, `x << c` tambien se reescribe a `x * 2^c`.
        mult = _shift_to_mult_operand(_Expr("op", "shl", (left, right), bits))
        if mult.kind == "op" and mult.value == "mul":
            return mult
    if op in {"add", "or", "xor"} and right.kind == "const" and int(right.value) == 0:
        return _resize(left, bits)
    if op in {"add", "or", "xor"} and left.kind == "const" and int(left.value) == 0:
        return _resize(right, bits)
    if (
        op in {"shl", "lshr", "ashr"}
        and right.kind == "const"
        and int(right.value) == 0
    ):
        return _resize(left, bits)
    if op == "xor" and left == right:
        return _const(0, bits)
    if op == "sub" and left == right:
        return _const(0, bits)
    if op in {"and", "or"} and left == right:
        return left
    if op == "add" and right.kind == "const" and int(right.value) == 0:
        return _resize(left, bits)
    if op == "add" and left.kind == "const" and int(left.value) == 0:
        return _resize(right, bits)
    if op == "sub" and right.kind == "const" and int(right.value) == 0:
        return _resize(left, bits)
    if op == "mul" and (
        (left.kind == "const" and int(left.value) == 0)
        or (right.kind == "const" and int(right.value) == 0)
    ):
        return _const(0, bits)
    if op == "mul" and left.kind == "const" and int(left.value) == 1:
        return _resize(right, bits)
    if op == "mul" and right.kind == "const" and int(right.value) == 1:
        return _resize(left, bits)
    if op == "and" and right.kind == "const" and int(right.value) == _mask(bits):
        return _resize(left, bits)

    # --- Reglas Rule*Mask/Rule*Shift* de ruleaction.cc sobre NZMask ---
    # (op.cc getNZMaskLocal, puerto en _nzmask).  El patron BFI/BFM de
    # AArch64 (`(dst & ~wmask) | (((src>>r)|(src<<(32-r))) & wmask)`) solo
    # se reduce a la forma viva con estas reglas: sin ellas el cuerpo de
    # `bitmask` imprimia la secuencia de mascaras cruda de SLEIGH.
    if op == "and":
        # RuleAndMask: interseccion vacia -> 0; constante que cubre todos
        # los bits posibles del otro operando -> el otro operando.
        nz_left = _nzmask(left)
        nz_right = _nzmask(right)
        andmask = nz_left & nz_right
        if andmask == 0:
            return _const(0, bits)
        # Guarda: `x & 1` no se pliega a `x` aunque la mascara sobre.
        # El ejecutor simbolico de SLEIGH reconoce el patron
        # `(shift & 1) == 0` (_sleigh_branch_fact) para podar los paths
        # de los bucles de bit-scan (BSF/BSR); sin el AND los paths
        # explotan y la instruccion cae al fallback "unsupported".
        # Upstream no lo necesita: sus reglas operan sobre el grafo
        # pcode ya construido, sin ejecucion simbolica de por medio.
        if (
            andmask == nz_left
            and right.kind == "const"
            and int(right.value or 0) != 1
        ):
            return _resize(left, bits)
        if (
            andmask == nz_right
            and left.kind == "const"
            and int(left.value or 0) != 1
        ):
            return _resize(right, bits)
        # RuleAndCommute (ruleaction.cc): `(V << c) & d => (V & (d >> c)) << c`
        # (y la forma espejo para lshr).  Para LEFT con mascara constante
        # siempre conmuta (el shift solo alimenta este AND en un arbol de
        # expresiones); en el resto de casos upstream exige que V lo
        # produzca un OR/PIECE con un lado disjunto a la mascara conmutada.
        for side, other in ((left, right), (right, left)):
            if (
                side.kind != "op"
                or str(side.value) not in {"shl", "lshr"}
                or len(side.args or ()) != 2
                or side.args[1].kind != "const"
            ):
                continue
            try:
                commute_sa = int(side.args[1].value or 0)
            except (TypeError, ValueError):
                continue
            if commute_sa < 0:
                continue
            fullmask = _mask(bits)
            othermask = _nzmask(other)
            if str(side.value) == "lshr":
                if (fullmask >> commute_sa) == othermask:
                    continue
                commuted_mask = othermask << commute_sa
            else:
                if ((fullmask << commute_sa) & fullmask) == othermask:
                    continue
                commuted_mask = othermask >> commute_sa
            if commuted_mask == 0 or commuted_mask == fullmask:
                continue
            value_arg = side.args[0]
            if str(side.value) == "shl" and other.kind == "const":
                break
            if value_arg.kind != "op" or str(value_arg.value) != "or":
                if value_arg.kind != "concat" or len(value_arg.args or ()) != 2:
                    continue
                low_nz = _nzmask(value_arg.args[1])
                high_nz = _nzmask(value_arg.args[0]) << (
                    value_arg.args[1].bits or 0
                )
                if (low_nz & commuted_mask) == 0 or (
                    high_nz & commuted_mask
                ) == 0:
                    break
                continue
            if len(value_arg.args or ()) != 2:
                continue
            mask_1 = _nzmask(value_arg.args[0])
            mask_2 = _nzmask(value_arg.args[1])
            if (
                (mask_1 & commuted_mask) == 0
                or (mask_2 & commuted_mask) == 0
                or (
                    other.kind == "const"
                    and (mask_1 & commuted_mask) == mask_1
                )
                or (
                    other.kind == "const"
                    and (mask_2 & commuted_mask) == mask_2
                )
            ):
                break
        else:
            side = None
        if side is not None:
            commute_op = "lshr" if str(side.value) == "shl" else "shl"
            new_mask = _binary(
                commute_op,
                other,
                _const(commute_sa, side.args[1].bits or 32),
                bits,
            )
            anded = _binary("and", side.args[0], new_mask, bits)
            return _binary(str(side.value), anded, side.args[1], bits)
        # RuleAndDistribute: distribuir AND sobre OR cuando el AND cancela
        # un lado, o (con constante) lo deja trivial.
        fullmask = _mask(bits)
        for side, other in ((left, right), (right, left)):
            if (
                side.kind != "op"
                or str(side.value) != "or"
                or len(side.args or ()) != 2
            ):
                continue
            othermask = _nzmask(other)
            if othermask == 0 or othermask == fullmask:
                continue
            mask_a = _nzmask(side.args[0])
            mask_b = _nzmask(side.args[1])
            if (
                (mask_a & othermask) == 0
                or (mask_b & othermask) == 0
                or (other.kind == "const" and (mask_a & othermask) == mask_a)
                or (other.kind == "const" and (mask_b & othermask) == mask_b)
            ):
                return _binary(
                    "or",
                    _binary("and", side.args[0], other, bits),
                    _binary("and", side.args[1], other, bits),
                    bits,
                )
    if op == "or":
        # RuleOrMask: OR con constante de mascara completa -> la constante.
        for side in (left, right):
            if side.kind == "const" and (int(side.value) & _mask(bits)) == _mask(bits):
                return _const(_mask(bits), bits)
    if op in {"shl", "lshr", "ashr"} and right.kind == "const":
        try:
            shift_amount = int(right.value or 0)
        except (TypeError, ValueError):
            shift_amount = -1
        if shift_amount >= 0:
            fullmask = _mask(bits)
            inner = left
            inner_op = str(inner.value) if inner.kind == "op" else ""
            inner_args = inner.args or ()
            # RuleShiftBitops: un lado del bitop desplazado se anula por
            # completo tras el shift -> desaparece (o anula el AND).
            if (
                inner_op in {"and", "or", "xor", "add"}
                and len(inner_args) == 2
                and not (inner_op == "add" and op != "shl")
            ):
                for index in (0, 1):
                    nz_arg = _nzmask(inner_args[index])
                    shifted = (
                        (nz_arg << shift_amount)
                        if op == "shl"
                        else (nz_arg >> shift_amount)
                    ) & fullmask
                    if shifted == 0:
                        if inner_op == "and":
                            return _const(0, bits)
                        return _binary(op, inner_args[1 - index], right, bits)
            # RuleShiftAnd / RuleRightShiftAnd: el AND bajo el shift es
            # redundante si la mascara cubre todos los bits que el shift
            # conserva del operando (nunca para un var libre: upstream
            # exige !isFree()).
            if inner_op == "and" and len(inner_args) == 2:
                for index in (0, 1):
                    if inner_args[index].kind != "const":
                        continue
                    value_arg = inner_args[1 - index]
                    if value_arg.kind in {"var", "load", "address"}:
                        continue
                    try:
                        mask_value = int(inner_args[index].value or 0)
                    except (TypeError, ValueError):
                        continue
                    nz_value = _nzmask(value_arg)
                    width_mask = _mask(value_arg.bits or bits)
                    if op == "shl":
                        test_mask = (mask_value << shift_amount) & width_mask
                        test_nz = (nz_value << shift_amount) & width_mask
                    else:
                        test_mask = mask_value >> shift_amount
                        test_nz = nz_value >> shift_amount
                    if (test_mask & test_nz) == test_nz:
                        return _binary(op, value_arg, right, bits)
            # RuleDoubleShift: shifts encadenados con constantes se
            # combinan; los opuestos se cancelan insertando la mascara
            # de los bits supervivientes.
            if (
                inner_op in {"shl", "lshr"}
                and op in {"shl", "lshr"}
                and len(inner_args) == 2
                and inner_args[1].kind == "const"
            ):
                try:
                    inner_amount = int(inner_args[1].value or 0)
                except (TypeError, ValueError):
                    inner_amount = -1
                if inner_amount >= 0:
                    size_bits = inner.bits or bits
                    full_inner = _mask(size_bits)
                    if inner_op == op:
                        total = shift_amount + inner_amount
                        if total < size_bits:
                            return _binary(
                                op,
                                inner_args[0],
                                _const(total, right.bits or 32),
                                bits,
                            )
                        return _const(0, bits)
                    if op == "lshr":
                        # (V << inner) >> outer
                        cancel_mask = (full_inner >> inner_amount) & full_inner
                        diff = inner_amount - shift_amount
                    else:
                        # (V >> inner) << outer: upstream solo pliega la
                        # cancelacion exacta (guarda loneDescend + diff!=0).
                        cancel_mask = (full_inner << inner_amount) & full_inner
                        diff = shift_amount - inner_amount
                        if diff != 0:
                            cancel_mask = None
                    if cancel_mask is not None:
                        if diff == 0:
                            return _binary(
                                "and",
                                inner_args[0],
                                _const(cancel_mask, size_bits),
                                bits,
                            )
                        anded = _binary(
                            "and",
                            inner_args[0],
                            _const(cancel_mask, size_bits),
                            bits,
                        )
                        if diff > 0:
                            return _binary(
                                "shl",
                                anded,
                                _const(diff, right.bits or 32),
                                bits,
                            )
                        return _binary(
                            "lshr",
                            anded,
                            _const(-diff, right.bits or 32),
                            bits,
                        )

    if left.kind == "const" and right.kind == "const":
        lhs = int(left.value)
        rhs = int(right.value)
        unsigned_lhs = lhs & _mask(max(left.bits, bits))
        unsigned_rhs = rhs & _mask(max(right.bits, bits))
        signed_lhs = _signed_value(lhs, max(left.bits, bits))
        signed_rhs = _signed_value(rhs, max(right.bits, bits))
        comparisons = {
            "eq": unsigned_lhs == unsigned_rhs,
            "ne": unsigned_lhs != unsigned_rhs,
            "ult": unsigned_lhs < unsigned_rhs,
            "ule": unsigned_lhs <= unsigned_rhs,
            "ugt": unsigned_lhs > unsigned_rhs,
            "uge": unsigned_lhs >= unsigned_rhs,
            "slt": signed_lhs < signed_rhs,
            "sle": signed_lhs <= signed_rhs,
            "sgt": signed_lhs > signed_rhs,
            "sge": signed_lhs >= signed_rhs,
            "land": bool(lhs) and bool(rhs),
            "lor": bool(lhs) or bool(rhs),
        }
        if op in comparisons:
            return _const(int(comparisons[op]), 1)
        try:
            shift_count_mask = 0x3F if bits >= 64 else 0x1F
            if op == "add":
                result = lhs + rhs
            elif op == "sub":
                result = lhs - rhs
            elif op == "mul":
                result = lhs * rhs
            elif op == "udiv" and unsigned_rhs != 0:
                result = unsigned_lhs // unsigned_rhs
            elif op == "urem" and unsigned_rhs != 0:
                result = unsigned_lhs % unsigned_rhs
            elif op in {"sdiv", "srem"} and signed_rhs != 0:
                signed_quotient = abs(signed_lhs) // abs(signed_rhs)
                if (signed_lhs < 0) != (signed_rhs < 0):
                    signed_quotient = -signed_quotient
                result = (
                    signed_quotient
                    if op == "sdiv"
                    else signed_lhs - signed_quotient * signed_rhs
                )
            elif op == "and":
                result = unsigned_lhs & unsigned_rhs
            elif op == "or":
                result = unsigned_lhs | unsigned_rhs
            elif op == "xor":
                result = unsigned_lhs ^ unsigned_rhs
            elif op == "shl":
                result = unsigned_lhs << (unsigned_rhs & shift_count_mask)
            elif op == "lshr":
                result = unsigned_lhs >> (unsigned_rhs & shift_count_mask)
            elif op == "ashr":
                result = signed_lhs >> (unsigned_rhs & shift_count_mask)
            else:
                result = None
            if result is not None:
                return _const(result & _mask(bits), bits)
        except (ZeroDivisionError, ValueError, OverflowError):
            pass
    if op in {
        "eq",
        "ne",
        "ult",
        "ule",
        "ugt",
        "uge",
        "slt",
        "sle",
        "sgt",
        "sge",
        "land",
        "lor",
    }:
        result_bits = 1
    else:
        result_bits = bits
    return _Expr(
        "op",
        op,
        args=(
            _resize(left, max(left.bits, bits)),
            _resize(right, max(right.bits, bits)),
        ),
        bits=result_bits,
    )


def _negate_condition(expression: _Expr) -> _Expr:
    """Negacion de condicion a nivel de p-code (opcodes.cc:94, get_booleanflip).

    El conjunto de ops de comparacion de p-code no tiene ``>`` ni ``>=``:
    una relacion mayor ES una relacion menor con los operandos intercambiados.
    Negar una comparacion voltea el opcode Y reordena las entradas
    (``!(A < B) => B <= A``); la igualdad voltea sin reordenar.  Es la
    transformacion detras del estado final del CBRANCH de Ghidra para un
    ``if`` cuyo cuerpo es la caida: la condicion impresa ya es la de la
    rama estructurada.
    """
    if expression.kind == "fp_compare" and len(expression.args) == 2:
        # get_booleanflip (opcodes.cc:94) para comparaciones float:
        # LESS<->LESSEQUAL con reordenacion; EQUAL<->NOTEQUAL sin ella.
        flip = {
            "lt": ("le", True),
            "le": ("lt", True),
            "eq": ("ne", False),
            "ne": ("eq", False),
        }
        fp_op = str(expression.value)
        if fp_op in flip:
            new_op, reorder = flip[fp_op]
            left, right = expression.args
            if reorder:
                left, right = right, left
            return _fp_compare(new_op, left, right)
        return _unary("not", expression, 1)
    if expression.kind != "op" or len(expression.args) != 2:
        return _unary("not", expression, 1)
    op = str(expression.value)
    left, right = expression.args
    # Normaliza las formas mayor al conjunto de ops del p-code de Ghidra.
    greater = {"ugt": "ult", "uge": "ule", "sgt": "slt", "sge": "sle"}
    if op in greater:
        op = greater[op]
        left, right = right, left
    flip = {
        "ult": ("ule", True),
        "ule": ("ult", True),
        "slt": ("sle", True),
        "sle": ("slt", True),
        "eq": ("ne", False),
        "ne": ("eq", False),
    }
    if op not in flip:
        return _unary("not", expression, 1)
    new_op, reorder = flip[op]
    if reorder:
        left, right = right, left
    return _binary(new_op, left, right, 1)


def _canonicalize_condition(expression: _Expr) -> _Expr:
    """RuleIntLessEqual + ``Funcdata::replaceLessequal`` (funcdata_op.cc).

    ``V <= c  =>  V < (c+1)`` y ``c <= V  =>  (c-1) < V`` (y las variantes
    signed), con los guards de overflow de Ghidra.  La regla se aplica a
    toda comparacion con constante, antes de imprimir.  Primero normaliza
    las formas mayor (el p-code de Ghidra no puede representarlas).
    """
    if expression.kind != "op" or len(expression.args) != 2:
        return expression
    op = str(expression.value)
    if op in {"land", "lor"}:
        return _binary(
            op,
            _canonicalize_condition(expression.args[0]),
            _canonicalize_condition(expression.args[1]),
            1,
        )
    greater = {"ugt": "ult", "uge": "ule", "sgt": "slt", "sge": "sle"}
    left, right = expression.args
    if op in greater:
        op = greater[op]
        left, right = right, left
    if op not in {"ule", "sle"}:
        return _binary(op, left, right, 1) if op in {"ult", "slt", "eq", "ne"} else expression
    signed = op == "sle"
    less_op = "slt" if signed else "ult"
    bits = max(left.bits, right.bits, 1)
    if left.kind == "const":
        # c <= V  =>  (c-1) < V, con guard de desbordamiento.
        value = int(left.value) & _mask(bits)
        if signed:
            minimum = -(1 << (bits - 1))
            value = _signed_value(int(left.value), bits)
            if value == minimum:
                return _binary(op, left, right, 1)
        elif value == 0:
            return _binary(op, left, right, 1)
        return _binary(less_op, _const(value - 1, bits), right, 1)
    if right.kind == "const":
        # V <= c  =>  V < (c+1), con guard de desbordamiento.
        if signed:
            maximum = (1 << (bits - 1)) - 1
            value = _signed_value(int(right.value), bits)
            if value == maximum:
                return _binary(op, left, right, 1)
        else:
            maximum = _mask(bits)
            value = int(right.value) & maximum
            if value == maximum:
                return _binary(op, left, right, 1)
        return _binary(less_op, left, _const(value + 1, bits), 1)
    return _binary(op, left, right, 1)


def _select(condition: _Expr, yes: _Expr, no: _Expr, bits: int) -> _Expr:
    if condition.kind == "const":
        return _resize(yes if int(condition.value) else no, bits)
    if yes == no:
        return _resize(yes, bits)
    return _Expr(
        "select", args=(condition, _resize(yes, bits), _resize(no, bits)), bits=bits
    )


def _format_integer(value: int) -> str:
    if value < 0:
        return str(value)
    if value <= 9:
        return str(value)
    return f"{value:#x}"


def _fp_const(value: float) -> _Expr:
    return _Expr("fp_const", float(value), bits=80)


def _format_float(value: float) -> str:
    if math.isnan(value):
        return "NAN"
    if math.isinf(value):
        return "INFINITY" if value > 0 else "-INFINITY"
    text = repr(value)
    if "." not in text and "e" not in text.lower():
        text += ".0"
    return text


def _fp_binary(operation: str, left: _Expr, right: _Expr) -> _Expr:
    if left.kind == "fp_const" and right.kind == "fp_const":
        lhs, rhs = float(left.value), float(right.value)
        try:
            values = {
                "add": lambda: lhs + rhs,
                "sub": lambda: lhs - rhs,
                "mul": lambda: lhs * rhs,
                "div": lambda: lhs / rhs,
            }
            if operation in values:
                return _fp_const(values[operation]())
        except (ArithmeticError, ValueError, OverflowError):
            pass
    return _Expr("fp_op", operation, args=(left, right), bits=80)


def _fp_unary(operation: str, value: _Expr) -> _Expr:
    if value.kind == "fp_const":
        number = float(value.value)
        try:
            values = {
                "abs": lambda: abs(number),
                "neg": lambda: -number,
                "sqrt": lambda: math.sqrt(number),
                "sin": lambda: math.sin(number),
                "cos": lambda: math.cos(number),
                "tan": lambda: math.tan(number),
                "round": lambda: float(round(number)),
                "ceil": lambda: float(math.ceil(number)),
                "floor": lambda: float(math.floor(number)),
                "trunc": lambda: float(math.trunc(number)),
                "exp2m1": lambda: math.exp2(number) - 1.0,
            }
            if operation in values:
                result = values[operation]()
                if (
                    operation in {"round", "ceil", "floor", "trunc"}
                    and result == 0.0
                    and math.copysign(1.0, number) < 0
                ):
                    result = -0.0
                return _fp_const(result)
        except (ArithmeticError, ValueError, OverflowError):
            pass
    return _Expr("fp_unary", operation, args=(value,), bits=80)


def _float_type(bits: int) -> str:
    if bits <= 32:
        return "float"
    if bits <= 64:
        return "double"
    return "long double"


def _memory_type(bits: int) -> str:
    """Ghidra prints an untyped access as ``*(undefinedN *)``."""
    return _ghidra_undefined_type(bits)


def _ghidra_undefined_type(bits: int) -> str:
    """``TYPE_UNKNOWN_DEFAULT_SIZE`` of Ghidra's type.cc: undefined1..undefined8."""
    if bits <= 0:
        return "undefined1"
    width = (bits + 7) // 8
    return f"undefined{min(8, width)}"


def _ghidra_signed_type(bits: int, machine_bits: int) -> str:
    """Spelling of Ghidra's freshly inferred signed integers.

    BuiltInDataTypeManager: `char`/`short`/`int`/`long` -- never
    `int8_t`/`int16_t` (verdad Ghidra 12.2: `int processEntry entry(void){
    int in_EAX; int in_EDI; return in_EAX + in_EDI; }`, `long processEntry
    entry(long param_1){ long in_RAX; return in_RAX + param_1; }`).
    """
    if bits <= 8:
        return "char"
    if bits <= 16:
        return "short"
    if bits <= 32:
        return "int"
    return "long" if machine_bits >= 64 else "long long"


def _ghidra_unsigned_type(bits: int, machine_bits: int) -> str:
    """Spelling of Ghidra's freshly inferred unsigned integers."""
    if bits <= 8:
        return "uchar"
    if bits <= 16:
        return "ushort"
    if bits <= 32:
        return "uint"
    return "ulong" if machine_bits >= 64 else "ulonglong"


_UNSIGNED_SAFE_BINARY_OPS = frozenset(
    {
        # Ops cuyo resultado C sobre operandos ``uintN`` (N>=32) ya es el
        # valor del pcode: la promoción C no cambia los bits.
        "add", "sub", "mul", "imul",
        "udiv", "sdiv", "urem", "srem",
        "and", "or", "xor",
        "shl", "lshr", "ashr",
    }
)


def _unsigned_type(bits: int) -> str:
    if bits > 64:
        return "__uint128_t"
    width = next(width for width in (8, 16, 32, 64) if bits <= width)
    return f"uint{width}_t"


def _signed_type(bits: int) -> str:
    if bits > 64:
        return "__int128"
    width = next(width for width in (8, 16, 32, 64) if bits <= width)
    return f"int{width}_t"


_STATEMENT_ADDRESS = re.compile(r"^/\* (0x[0-9a-fA-F]+) \*/ ")


def _strip_terminator_lines(lines: list[str], terminator) -> list[str]:
    """Drop the rendered branch lines; the printer uses the structured record."""
    if terminator is None or not terminator.text:
        return list(lines)
    result = list(lines)
    pending = list(terminator.text)
    while pending and result and result[-1].strip() == pending[-1].strip():
        result.pop()
        pending.pop()
    return result


def _parse_statement_line(line: str) -> StatementRecord:
    """Split a rendered statement line into its text and source address."""
    text = line.strip()
    address = None
    match = _STATEMENT_ADDRESS.match(text)
    if match is not None:
        address = int(match.group(1), 16)
        text = text[match.end() :]
    return StatementRecord(text=text, address=address)


def _parameter_declaration(parameter: FunctionParameter) -> str:
    identifier = _c_identifier(parameter.name)
    if parameter.data_type is not None:
        return parameter.data_type.declaration(identifier)
    return f"{parameter.type_name} {identifier}"


def _c_identifier(value: str | None) -> str:
    if not value:
        return "unknown"
    identifier = re.sub(r"[^A-Za-z0-9_]", "_", value)
    if not identifier or identifier[0].isdigit():
        identifier = "sym_" + identifier
    if identifier in {
        "void",
        "int",
        "char",
        "long",
        "short",
        "return",
        "if",
        "else",
        "while",
        "for",
        "switch",
    }:
        identifier = "func_" + identifier
    return identifier
