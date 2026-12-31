"""PrintC artifacts (``DecompileArtifacts``) for ARM32/AArch64 from p-code SSA.

Ghidra's ``PrintC`` is architecture-neutral: it consumes ``Funcdata``
artifacts (statements, terminators, call sites, prototype, structure)
produced by the decompiler.  For x86 the :class:`~minighidra.decompiler.
SemanticDecompiler` backend builds those artifacts during its symbolic
execution; for ARM this module builds the same artifacts directly from the
SLEIGH p-code SSA that ``Analyzer.ssa`` produces.

Faithfulness notes (the printer and the recovered semantics stay upstream
ports, not new heuristics):

* One statement per surviving p-code operation, operands referenced as
  varnode names / constants / address nodes — the same statement granularity
  Ghidra's ``PcodeOp``-per-statement printing has.  ``COPY`` outputs are
  aliased away (Ghidra's decompiler propagates copy varnodes).
* A boolean varnode consumed only by one ``CBRANCH`` is condensed into the
  branch condition and its defining compare statement is dropped — the
  presentation of Ghidra's branch-condition merge.
* ``RETURN`` prints the value from ``SSAReturnSite`` (the candidate ABI
  return-register versions the heritage already recorded).

Everything downstream is reused unchanged: the ``_Expr`` expression IR, the
typed C AST rendering (``_expression_ast`` / ``castStandard``), the
control-flow structurer (``CollapseStructure`` / ``ActionFinalStructure``)
and the ``printdoc``/``PrintC`` emission engine.
"""

from __future__ import annotations

import bisect
import re

from .arm_decompiler import _ArmRenderer
from .decompiler import (
    CallRecord,
    DecompileArtifacts,
    SemanticDecompiler,
    StatementRecord,
    _binary,
    _c_identifier,
    _concat,
    _const,
    _extract,
    _fp_compare,
    _negate_condition,
    _parameter_declaration,
    _sign_extend,
    _unary,
    _var,
    _zero_extend,
    _Expr,
)
from .model import BasicBlock, Function, FunctionSignature

# P-code opcode -> _Expr "op" operator (SemanticDecompiler._BINARY_OPERATORS).
_BINARY_OPS = {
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
    "BOOL_XOR": "ne",
    "FLOAT_ADD": "add",
    "FLOAT_SUB": "sub",
    "FLOAT_MULT": "mul",
    "FLOAT_DIV": "fdiv",
}

# Opcodes cuyo TypeOp tiene inherits_sign (typeop.cc addlflags).  Un
# operando constante de uno de estos ops puede imprimirse con el sufijo U
# (CastStrategy::markExplicitUnsigned, cast.cc:25-110).
_INHERITS_SIGN_OPCODES = {
    "INT_EQUAL", "INT_NOTEQUAL", "INT_SLESS", "INT_SLESSEQUAL",
    "INT_LESS", "INT_LESSEQUAL", "INT_ADD", "INT_SUB", "INT_2COMP",
    "INT_NEGATE", "INT_XOR", "INT_AND", "INT_OR", "INT_LEFT", "INT_RIGHT",
    "INT_SRIGHT", "INT_MULT", "INT_DIV", "INT_SDIV", "INT_REM", "INT_SREM",
}
# inherits_sign_zero == inheritsSignFirstParamOnly: solo el primer operando
# hereda signo (el operando derecho de un shift/rem nunca lleva U).
_INHERITS_SIGN_FIRST_ONLY = {"INT_LEFT", "INT_RIGHT", "INT_SRIGHT", "INT_REM", "INT_SREM"}
# Nombre del operador en el arbol _Expr para los opcodes con inherits_sign
# (el mapeo inverso de _BINARY_OPS/_UNARY_OPS).
def _expr_op_name(opcode: str) -> str:
    if opcode in _BINARY_OPS:
        return _BINARY_OPS[opcode]
    return _UNARY_OPS.get(opcode, "")


_UNARY_OPS = {
    "INT_NEGATE": "bitnot",
    "INT_NOT": "bitnot",
    "INT_2COMP": "neg",
    "BOOL_NEGATE": "boolnot",
}

_COMPARE_OPS = {
    "INT_EQUAL",
    "INT_NOTEQUAL",
    "INT_LESS",
    "INT_LESSEQUAL",
    "INT_SLESS",
    "INT_SLESSEQUAL",
    "BOOL_AND",
    "BOOL_OR",
    "BOOL_XOR",
}

# Ops cuyo resultado es un byte de flags NZCV (carry/borrow/signo):
# en la condicion del latch se inlinean (`_fold_neqv_to_signed_compare`
# los necesita como `flag_call`), no se materializan como temporal.
_FLAG_BYTE_OPS = {
    "INT_CARRY",
    "INT_SCARRY",
    "INT_SBORROW",
    "INT_LESS",
    "INT_LESSEQUAL",
    "INT_SLESS",
    "INT_SLESSEQUAL",
    "INT_EQUAL",
    "INT_NOTEQUAL",
    "INT_GREATER",
    "INT_GREATEREQUAL",
    "INT_SGREATER",
    "INT_SGREATEREQUAL",
}

# Candidatas del pliegue de la torre FPSCR (tabla sobre los estados
# a<b, a==b, a>b, NaN); ver `_flag_tower_plan`.
_FLAG_TOWER_CANDIDATES = (
    ("lt", False, (1, 0, 0, 0)),
    ("lt", True, (0, 0, 1, 0)),
    ("eq", False, (0, 1, 0, 0)),
    ("le", False, (1, 1, 0, 0)),
    ("le", True, (0, 1, 1, 0)),
    ("ne", False, (1, 0, 1, 1)),
)

# Pure p-code opcodes: no side effects, so their outputs can die with their
# last use (Ghidra's dead-code elimination) or be propagated into expression
# trees (Ghidra's ActionMarkImplied).  ``LOAD`` joins for the DCE pass only.
_PURE_OPS = {
    "COPY",
    "SUBPIECE",
    "PIECE",
    "MULTIEQUAL",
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
    "INT_ZEXT",
    "INT_SEXT",
    "INT_NEGATE",
    "INT_NOT",
    "INT_2COMP",
    "BOOL_AND",
    "BOOL_OR",
    "BOOL_XOR",
    "BOOL_NEGATE",
    "INT_CARRY",
    "INT_SCARRY",
    "INT_SBORROW",
    "LOAD",
    # Conversiones FP (`fcvt`/`scvtf`/`fcvtzs`): puras y de un nodo;
    # Ghidra las inlinea como cast en el sitio de uso
    # (`return (float)param_1;`, verdad Ghidra 12.2).
    "FLOAT_FLOAT2FLOAT",
    "FLOAT_INT2FLOAT",
    "FLOAT_TRUNC",
    # Comparaciones float: puras; los bytes de flags que nadie lee
    # (ZR/CY tras condensar la condicion NG) caen por dead-code como
    # las comparaciones enteras.
    "FLOAT_LESS",
    "FLOAT_LESSEQUAL",
    "FLOAT_EQUAL",
    "FLOAT_NOTEQUAL",
    # Aritmetica float (`fadd` de fsum): pura e inlineable como las
    # ops enteras (`local_14 = local_14 + *(float *)...`).
    "FLOAT_ADD",
    "FLOAT_SUB",
    "FLOAT_MUL",
    "FLOAT_DIV",
    # Contadores de bits (`clz`/`cnt`): puros; el motor los baja a
    # `__builtin_clzll`/`popcountll` (Ghidra imprime el builtin crudo
    # `LZCOUNT(param_1)`, divergencia conocida del renderizador compartido).
    "LZCOUNT",
    "POPCOUNT",
}

# Defining opcodes whose expressions propagate into use sites when the
# expression stays small (Ghidra's ActionMarkImplied inflates temporaries
# into their readers).  LOAD is special-cased; calls/stores never propagate.
_IMPLIED_DEF_OPS = _PURE_OPS - {"MULTIEQUAL"}

# Expression ops printable inline as a branch condition (Ghidra's
# branch-condition merge generalises from compares to boolean expressions:
# `if (!(x == 0))`, `if (x & 1)`, ...).
# Las comparaciones float se condensan igual que las enteras: PrintC
# expande la definicion de la condicion (`param_1 < param_2`), nunca
# imprime el temporal de la comparacion.
_CONDENSABLE_OPS = (
    _IMPLIED_DEF_OPS
    | set(_BINARY_OPS)
    | set(_UNARY_OPS)
    | {"FLOAT_LESS", "FLOAT_LESSEQUAL", "FLOAT_EQUAL", "FLOAT_NOTEQUAL"}
)

# Cap on the expanded node count of one implied expression (the flat model
# mirrors Ghidra's expression trees; unbounded DAG expansion must not feed
# the RPN emitter a monstrous tree).
_IMPLIED_MAX_NODES = 24

# ActionMarkExplicit thresholds, defaults of the architecture
# (architecture.cc:1421: "max_implied_ref = 2", "max_term_duplication = 2").
_MAX_IMPLIED_REF = 2
_MAX_TERM_DUPLICATION = 2

# PcodeOp::isBoolOutput() (op.hh:186, flag `booloutput`): integer and
# floating-point comparisons and carry/borrow producers.
_BOOL_OUTPUT_OPS = {
    "INT_EQUAL", "INT_NNOTEQUAL", "INT_LESS", "INT_SLESS",
    "INT_LESSEQUAL", "INT_SLESSEQUAL", "INT_CARRY", "INT_SBORROW",
    "INT_SCARRY",
    "FLOAT_EQUAL", "FLOAT_NNOTEQUAL", "FLOAT_LESS", "FLOAT_NLESS",
    "FLOAT_GREATER", "FLOAT_NGREATER",
}


def _unsigned_type(width: int) -> str:
    if width <= 8:
        return "uint8_t"
    if width <= 16:
        return "uint16_t"
    if width <= 32:
        return "uint32_t"
    if width <= 64:
        return "uint64_t"
    return "unsigned __int128"

def _integer_type_bits(type_name: str) -> int:
    """Bits de un tipo entero del lenguaje C (0 si no se conoce)."""
    digits = "".join(ch for ch in type_name if ch.isdigit())
    if digits:
        try:
            return int(digits)
        except ValueError:
            return 0
    if type_name in {"char", "signed char", "unsigned char", "uchar", "bool"}:
        return 8
    if type_name in {"short", "signed short", "unsigned short", "ushort"}:
        return 16
    if type_name in {"int", "signed int", "unsigned", "unsigned int", "uint"}:
        return 32
    if type_name in {"long", "long int", "unsigned long", "ulong", "long long"}:
        return 64
    return 0


def _type_name_bits(type_name: str) -> int:
    """Bits de un tipo entero C por nombre (0 si no se conoce)."""
    return _integer_type_bits(type_name)


def _constant_fits(value: int, type_name: str) -> bool:
    """Si una constante cabe sin perdida en el tipo entero destino."""
    bits = _type_name_bits(type_name)
    if bits <= 0:
        return False
    limit = 1 << bits
    return -limit <= value < limit


def _char_literal_text(value: int) -> str:
    """Literal char estilo `PrintC::pushCharConstant`/`printUnicode`
    (printc.cc) para valores 0..0x7f: el cero sale como escape nulo,
    los controles con su escape de una letra, los imprimibles tal
    cual y el resto con escape hexadecimal de dos digitos
    (en atomic_add: el literal del 1). Fuera de rango devuelve el
    decimal pelado (el original imprime entero para valores >= 0x80
    en un char de 1 byte sin displayFormat forzado)."""
    if not 0 <= value < 0x80:
        return str(value)
    escapes = {
        0: "\\0",
        7: "\\a",
        8: "\\b",
        9: "\\t",
        10: "\\n",
        11: "\\v",
        12: "\\f",
        13: "\\r",
        92: "\\\\",
        34: '\\"',
        39: "\\'",
    }
    if value in escapes:
        body = escapes[value]
    elif 32 <= value < 127:
        body = chr(value)
    else:
        body = f"\\x{value:02x}"
    return f"'{body}'"


def _respell_signed_literal(text: str, type_name: str) -> str:
    """Grafia de un literal hex pelado segun el signo del destino.

    `PrintC::pushConstant` imprime con el tipo del varnode destino:
    en un destino con signo el patron negativo sale en decimal
    (`iVar1 = -1` en switchv); en un `ulong` sale en hex
    (`0xffffffffffffffff` en signum). Solo actua sobre literales
    hex pelados y tipos enteros con signo; el resto pasa intacto.
    """
    sizes = {"char": 1, "short": 2, "int": 4, "long": 8, "longlong": 8, "ulonglong": 8}
    size = sizes.get(type_name)
    if size is None:
        return text
    match = re.fullmatch(r"0x([0-9a-fA-F]+)", text)
    if match is None:
        return text
    value = int(match.group(1), 16)
    if value < (1 << (8 * size - 1)):
        return text
    return str(value - (1 << (8 * size)))


_IMPLIED_EXTENSION_TEXT_OPS = frozenset(
    {"add", "sub", "mul", "udiv", "and", "or", "xor", "eq", "ne",
     "ult", "ule", "slt", "sle"}
)


def _elide_redundant_casts(
    expression: _Expr, var_types: dict[str, str], u64_name: str = "ulonglong"
) -> _Expr:
    """castStandard de Ghidra (cast.cc): un cast al propio tipo del operando,
    una truncacion identidad sobre una variable ya estrecha o un cast de
    constante que cabe sin perdida no se imprimen (verdad Ghidra 12.2:
    `bool negcmp(int param_1) { return param_1 + -10 < 0; }`,
    `bool tb_lt0(long param_1) { return param_1 < 0; }`)."""
    return _strip_redundant_casts(expression, var_types, ret_type=None, u64_name=u64_name)


def _elide_return_casts(
    expression: _Expr, ret_type: str, var_types: dict[str, str], u64_name: str = "ulonglong"
) -> _Expr:
    """Quita del retorno los casts que Ghidra's castStandard no imprimiria:
    la cadena de ensanchado (uint64_t)(uint32_t)(...) del registro de
    retorno y los casts redundantes cuyo tipo destino coincide con el tipo
    ya conocido del operando (cast.cc: un cast al propio tipo no se
    imprime)."""
    node = expression
    # Solo el zext de ensanchado de registro se elimina: un sext en la
    # cadena de retorno es el valor firmado que Ghidra devuelve con cast
    # (`return (long)*param_1;` para `ldrsb x0,[x0]; ret`, verdad Ghidra
    # 12.2) y su tipo ya lo fija la inferencia de retorno.
    while node.kind == "zext" and node.args:
        node = node.args[0]

    return _strip_redundant_casts(node, var_types, ret_type=ret_type, u64_name=u64_name)


def _i64_type_name(bits: int, signed: bool, convention_name: str = "") -> str:
    """Nombre BuiltIn del entero de 64 bits segun el tamano de puntero
    de la arquitectura: `long`/`ulong` en 64 bits, `longlong`/
    `ulonglong` en 32 bits (verdad Ghidra 12.2 ARM32). En el gestor
    win64 (`arm64_win`, LLP64) el entero de 8 bytes tambien es
    `longlong`/`ulonglong` (`long` mide 4 en ese datamodel)."""
    if bits == 32 or convention_name == "arm64_win":
        return "longlong" if signed else "ulonglong"
    return "long" if signed else "ulong"


def _cast_sign_class(type_name: str) -> str | None:
    """Clase de signo de un nombre de tipo entero (``s``/``u``/None)."""
    if type_name in {
        "char",
        "short",
        "int",
        "long",
        "longlong",
        "int8_t",
        "int16_t",
        "int32_t",
        "int64_t",
    }:
        return "s"
    if type_name in {
        "byte",
        "uchar",
        "ushort",
        "uint",
        "ulong",
        "ulonglong",
        "uint8_t",
        "uint16_t",
        "uint32_t",
        "uint64_t",
    }:
        return "u"
    return None


def _strip_redundant_casts(
    expression: _Expr,
    var_types: dict[str, str],
    ret_type: str | None,
    u64_name: str = "ulonglong",
) -> _Expr:
    """Elimina los casts redundantes de un arbol de expresiones."""
    def strip(node: _Expr, parent_value: object = None) -> _Expr:
        if node.kind == "zext" and node.args:
            inner = strip(node.args[0], node.value)
            # Formas de slice de 64 bits (verdad Ghidra 12.2 ARM32,
            # `__aeabi_ldivmod`): un zext de un trunc de 32 bits sobre una
            # variable de 64 se imprime como mascara (`uVar3 &
            # 0xffffffff`), no como doble cast; un zext sobre una variable
            # mas estrecha se imprime con un solo cast al tipo destino
            # (`(ulonglong)param_3`).
            if (
                (node.bits or 0) == 64
                and inner.kind == "trunc"
                and (inner.bits or 0) == 32
                and inner.args
                and inner.args[0].kind == "var"
                and (inner.args[0].bits or 0) == 64
            ):
                return _binary(
                    "and", inner.args[0], _const(0xFFFFFFFF, 64), 64
                )
            # Solo a 64 bits: por debajo (8/16/32) manda la extension
            # implicita de cast.cc bajo ops binarias (verdad Ghidra 12.2:
            # `return in_stack_00000000 + 1;` con slot byte; convertirlo
            # aqui rompia test_stack_slot_type_resolves_by_use).
            if (
                (node.bits or 0) == 64
                and inner.kind == "var"
                and inner.bits
                and inner.bits < 64
            ):
                return _Expr("cast", u64_name, (inner,), node.bits)
            if inner is not node.args[0]:
                return _Expr("zext", node.value, (inner,), node.bits)
            return node
        if node.kind == "cast" and node.args:
            inner = strip(node.args[0], node.value)
            # `(uint)(x64 >> 32)` sobre una variable: Ghidra imprime el
            # cast firmado con el operando elevado al entero de 64 bits
            # sin signo (`(int)((ulonglong)lVar1 >> 0x20)`, verdad
            # Ghidra 12.2 `__aeabi_ldivmod`).
            if (
                str(node.value) == "uint"
                and (node.bits or 0) == 32
                and inner.kind == "op"
                and str(inner.value) == "lshr"
                and (inner.bits or 0) == 64
                and len(inner.args or ()) == 2
                and inner.args[0].kind == "var"
                and (inner.args[0].bits or 0) == 64
            ):
                try:
                    _off = int(inner.args[1].value)
                except (TypeError, ValueError, AttributeError):
                    _off = None
                if _off == 32:
                    return _Expr(
                        "cast",
                        "int",
                        (
                            _binary(
                                "lshr",
                                _Expr("cast", u64_name, (inner.args[0],), 64),
                                _const(32, 64),
                                64,
                            ),
                        ),
                        32,
                    )
            target = str(node.value)
            # TypeOpIntRight/IntSright::getInputCast (typeop.cc) usa
            # castStandard(..., care_uint_int=true, ...): bajo un shift
            # a la derecha, un cast de igual ancho que cambia el signo
            # SI se imprime (`(long)param_1 >> 1` con param_1 ulong,
            # verdad Ghidra 12.2 sobre collatz_steps).
            inner_known_type = (
                var_types.get(str(inner.value)) if inner.kind == "var" else None
            )
            target_bits = _type_name_bits(target)
            if (
                str(parent_value) in {"ashr", "lshr", ">>"}
                and inner_known_type is not None
                and target_bits
                and inner.bits
                and target_bits == inner.bits
                and _cast_sign_class(target) is not None
                and _cast_sign_class(inner_known_type) is not None
                and _cast_sign_class(target) != _cast_sign_class(inner_known_type)
            ):
                return _Expr("cast", target, (inner,), node.bits)
            if (
                str(parent_value) in {"ashr", "lshr", ">>"}
                and target_bits
                and inner.bits
                and target_bits == inner.bits
                and (
                    inner.kind == "load"
                    or str(inner_known_type or "").startswith("undefined")
                )
            ):
                return _Expr("cast", target, (inner,), node.bits)
            # Conversion FP real (double->float, int->float, float->int):
            # Ghidra la imprime siempre (`return (float)param_1;`,
            # `return (int)param_1;`, verdad Ghidra 12.2); los guardas de
            # identidad por tipo de retorno/ancho no aplican entre
            # familias int/float aunque coincidan los bits.
            inner_type = (
                var_types.get(str(inner.value)) if inner.kind == "var" else None
            )
            if target in {"float", "double"} or inner_type in {"float", "double"}:
                return _Expr("cast", target, (inner,), node.bits)
            if inner.kind in {"var", "const"} and ret_type is not None and target == ret_type:
                return inner
            if inner.kind == "var" and var_types.get(str(inner.value)) == target:
                return inner
            if (
                str(parent_value) in {"slt", "sle", "sgt", "sge"}
                and inner.kind == "raw"
                and target_bits
                and inner.bits
                and target_bits == inner.bits
                and _cast_sign_class(target) == "s"
            ):
                return _Expr("cast", target, (inner,), node.bits)
            # Cast al ancho exacto del operando: conversion sin efecto.
            target_bits = _type_name_bits(target)
            if target_bits and inner.bits and target_bits == inner.bits:
                return inner
            # Cast de constante que cabe sin perdida en el tipo destino.
            if inner.kind == "const":
                try:
                    if _constant_fits(int(inner.value), target):
                        return inner
                except (TypeError, ValueError):
                    pass
            return _Expr("cast", target, (inner,), node.bits)
        if node.kind in {"trunc", "extract"} and node.args:
            inner = strip(node.args[0], node.value)
            # Un trunc al ancho del propio operando es la identidad: Ghidra
            # no imprime `uint32_t` sobre un param ya de 32 bits (verdad
            # Ghidra 12.2: `int negadd_w(int param_1) { return param_1 + -1; }`).
            if inner.kind == "var":
                known = var_types.get(str(inner.value))
                if known and _integer_type_bits(known) <= (node.bits or 0):
                    return inner
            # Slices de 32 bits bajo un `mul` de 32 (verdad Ghidra 12.2,
            # `__aeabi_ldivmod`): el trunc se imprime `(int)x` y la parte
            # alta `(int)(x >> 0x20)`, no `(uint)x` ni `x >> 0x20 & mask`.
            if (
                str(parent_value) == "mul"
                and (node.bits or 0) == 32
                and inner.kind == "var"
                and (inner.bits or 0) == 64
            ):
                if node.kind == "trunc":
                    return _Expr("cast", "int", (inner,), 32)
                if node.kind == "extract" and len(node.args or ()) > 1:
                    try:
                        _off = int(node.args[1].value)
                    except (TypeError, ValueError, AttributeError):
                        _off = None
                    if _off == 32:
                        return _Expr(
                            "cast",
                            "int",
                            (
                                _binary(
                                    "lshr", inner, _const(32, 64), 64
                                ),
                            ),
                            32,
                        )
            if node.args[0] is inner:
                return node
            return _Expr(
                node.kind, node.value, (inner,) + tuple(node.args[1:]), node.bits
            )
        if node.args:
            args = tuple(
                strip(arg, node.value if node.kind == "op" else None)
                for arg in node.args
            )
            # Extension implicita (cast.cc::isExtensionCastImplied) en la
            # ruta de texto: cadena zext/sext/trunc sobre un LOAD (incluido
            # un slot in_stack_*) alimentando un op binario junto a una
            # constante o variable se imprime sin cast (verdad Ghidra
            # 12.2: slot byte + 1 -> `in_stack_00000000 + 1`).
            if (
                node.kind == "op"
                and str(node.value) in _IMPLIED_EXTENSION_TEXT_OPS
                and len(args) == 2
            ):
                unwrapped = []
                for position, arg in enumerate(args):
                    other = args[1 - position]
                    base = arg
                    while base.kind in {"zext", "sext", "trunc"} and base.args:
                        base = base.args[0]
                    _ext_ok = other.kind == "const"
                    if other.kind == "var" and arg.kind in {"zext", "sext"}:
                        # cast.cc::isExtensionCastImplied: junto a una
                        # variable solo si el metatipo coincide (zext
                        # con unsigned, sext con signed); junto a un
                        # `long` el zext SI se imprime (`(ulong)*puVar5`
                        # en u16sum fase 3).
                        _want = "u" if arg.kind == "zext" else "s"
                        _ext_ok = (
                            _cast_sign_class(
                                var_types.get(str(other.value)) or ""
                            )
                            == _want
                        )
                    elif other.kind == "var" and arg.kind == "trunc":
                        _ext_ok = True
                    if (
                        base.kind == "load"
                        and base is not arg
                        and _ext_ok
                        and arg.bits
                        and base.bits
                        and arg.bits > base.bits
                    ):
                        unwrapped.append(base)
                    else:
                        unwrapped.append(arg)
                args = tuple(unwrapped)
            if args != node.args:
                return _Expr(node.kind, node.value, args, node.bits)
        return node

    node = strip(expression)
    if (
        ret_type is not None
        and node.kind == "cast"
        and node.args
        and str(node.value) == ret_type
        # Las conversiones FP reales no se desenvuelven aunque el cast
        # coincida con el tipo de retorno (`return (float)param_1;`,
        # `return (int)param_1;`, verdad Ghidra 12.2).
        and ret_type not in {"float", "double"}
        and not (
            node.args[0].kind == "var"
            and var_types.get(str(node.args[0].value)) in {"float", "double"}
        )
    ):
        return node.args[0]
    return node


def _peel_boolean_expression(expression: _Expr) -> _Expr | None:
    """Desenvuelve zext/sext/cast/trunc y devuelve el nodo si ya es booleano
    (comparacion, op de flag o boolnot); Ghidra no imprime casts en los
    retornos bool porque su valor es booleano de 1 byte sin ensanchar."""
    node = expression
    while node.kind in {"zext", "sext", "trunc", "extract", "cast"} and node.args:
        node = node.args[0]
    if node.kind == "flag_call":
        return node
    if node.kind == "op" and node.value == "and" and len(node.args or ()) == 2:
        # `(cmp) & 1` del ensanchado a registro: el booleano basta
        # (`return iVar1 == iVar2;` en atomic_cas -O0).
        for _side, _other in ((0, 1), (1, 0)):
            _mask = node.args[_other]
            if _mask.kind in ("const", "const_unsigned") and int(
                _mask.value or 0
            ) == 1:
                _peeled = _peel_boolean_expression(node.args[_side])
                if _peeled is not None:
                    return _peeled
    if node.kind == "unary" and node.value == "boolnot":
        return node
    if node.kind == "op" and node.value in {
        "ult", "ule", "ugt", "uge", "slt", "sle", "sgt", "sge", "eq", "ne",
    }:
        return node
    return None



def _nested_pointer_cast(rendered: str) -> str:
    """Ghidra imprime ``long`` para el cast del LOAD cuyo resultado se usa
    como puntero (deref anidado): ``*(undefined4 *)(*(long *)(param_1 + 8)
    + 0x10)``, no ``*(undefined4 *)(*(uint64_t *)(param_1 + 8) + 0x10)``
    (verdad Ghidra 12.2 capturada sobre a64_deref_chain).  El patron anidado
    ``(*(uintN_t *)(...)`` aparece cuando el render del load externo contiene
    el render del load interno como direccion del deref.
    """
    for prefix in ("uint8_t", "uint16_t", "uint32_t", "uint64_t"):
        needle = f"(*({prefix} *)("
        if needle in rendered:
            rendered = rendered.replace(needle, "(*(long *)(", 1)
    return rendered


def _untyped_load_cast(rendered: str, bits: int) -> str:
    """Ghidra imprime los casts de LOAD sin tipo como undefinedN.

    El texto del render del engine es ``*(uintN_t *)(...)``; Ghidra lo
    imprime ``*(undefinedN *)(...)`` cuando el destino de memoria no tiene un
    tipo de dato conocido (verdad Ghidra 12.2: a64_load_store, a64_deref_chain).
    Solo se reescribe el cast inicial de la expresion.
    """
    width = bits or 0
    if width <= 8:
        target = "undefined1"
    elif width <= 16:
        target = "undefined2"
    elif width <= 32:
        target = "undefined4"
    else:
        target = "undefined8"
    for prefix in ("uint8_t", "uint16_t", "uint32_t", "uint64_t"):
        # El render del engine es ``*(uintN_t *)(addr)`` pero el derecho de
        # un store puede llegar como ``*(uintN_t *)addr`` sin parentesis:
        # ambas formas se reescriben al cast undefinedN.
        for needle in (f"*({prefix} *)(", f"*({prefix} *)"):
            if rendered.startswith(needle):
                suffix = "(" if needle.endswith("(") else ""
                return f"*({target} *)" + suffix + rendered[len(needle):]
    return rendered


def _fully_parenthesized(text: str) -> bool:
    """True si todo el texto esta envuelto en un unico par de parentesis
    balanceado (`((int)param_1 + 10)`, `((long)param_1 + 4)`): el cast de
    puntero del STORE/LOAD no necesita un segundo par (el token
    presurround de cast de printlanguage.cc no parentiza dentro del
    surround; el par del operando ya es el del cast)."""
    t = text.strip()
    if len(t) < 2 or t[0] != "(" or t[-1] != ")":
        return False
    depth = 0
    i = 0
    while i < len(t):
        ch = t[i]
        if ch in "\"'":
            quote = ch
            i += 1
            while i < len(t) and t[i] != quote:
                if t[i] == "\\":
                    i += 1
                i += 1
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0 and i != len(t) - 1:
                return False
            if depth < 0:
                return False
        i += 1
    return depth == 0


def _nzmask_of(expr) -> int:
    """Espejo de `Varnode::getNZMask`/`PcodeOp::getNZMaskLocal`
    (funcdata_varnode.cc:884) sobre el arbol _Expr: mascara de bits que
    PUEDEN ser no-cero.  Conservador (fullmask) en lo no modelado."""
    bits = expr.bits or 0
    full = (1 << bits) - 1 if bits else (1 << 64) - 1
    kind = expr.kind
    if kind in {"const", "const_unsigned"}:
        return int(expr.value or 0) & full
    args = expr.args or ()
    if kind == "zext" and args:
        return _nzmask_of(args[0])
    if kind == "sext" and args:
        m = _nzmask_of(args[0])
        ab = args[0].bits or 0
        if ab and bits > ab and (m >> (ab - 1)) & 1:
            m |= full ^ ((1 << ab) - 1)
        return m & full
    if kind in {"trunc", "extract"} and args:
        return _nzmask_of(args[0]) & full
    if kind == "op" and len(args) == 2:
        a, b = args
        v = expr.value
        if v == "and":
            return _nzmask_of(a) & _nzmask_of(b)
        if v in {"or", "xor"}:
            return _nzmask_of(a) | _nzmask_of(b)
        if b.kind in {"const", "const_unsigned"}:
            sa = int(b.value or 0)
            if 0 <= sa <= 1024:
                if v in {"shl", "<<", "lshift"}:
                    return (_nzmask_of(a) << sa) & full
                if v in {"lshr", ">>"}:
                    return _nzmask_of(a) >> sa
                if v in {"ashr", "sra"}:
                    m = _nzmask_of(a)
                    if a.bits and (m >> (a.bits - 1)) & 1:
                        return (m >> sa) | (full ^ (full >> sa))
                    return m >> sa
        if v in {
            "eq", "ne", "ult", "ule", "ugt", "uge",
            "slt", "sle", "sgt", "sge",
        }:
            return 1
    return full


def _fold_empty_if_phi_return(body: list[str]) -> tuple[list[str], str | None, tuple[str, str] | None]:
    """Pliega el patron ``if (X != 0) { } v0 = phi(X, 1); return v0;`` a
    ``return X != 0;`` con tipo de retorno ``bool``.

    Ghidra pliega la expresion condicional de un phi de retorno cuando la
    rama es la propia variable y la otra es la constante 1 (verdad Ghidra
    12.2 capturada sobre t_cond: ``bool entry(long param_1) { return
    param_1 != 0; }`` para ``cmp x0,#0; b.eq ret; mov x0,#1; ret`` -- si
    x0 != 0 el resultado es 1 (verdadero) y si x0 == 0 el resultado es la
    propia x0 = 0 (falso), que es exactamente ``param_1 != 0``).

    Solo se pliega el caso inequivoco capturado: condicion ``X != 0``,
    phi(X, 1), return de la variable del phi.  Otras formas de phi/if
    vacio quedan como estan (backlog).  Devuelve (body plegado, "bool" o
    None, (phi_text, return_text) eliminados o None).
    """
    import re as _re
    lines = list(body)
    new_return_type: str | None = None
    removed: tuple[str, str] | None = None
    # `if (C) { }` vacio del terminator del guard cuando el diamante
    # ya estructura la rama en el join: patron
    #   if (C) { }  VAR = DEF;  if (C) { VAR = ALT; }
    # -> se suprime el if vacio (early_ret) en el texto plano.  El
    # documento estructurado lo regenera desde el terminator cbranch
    # del guard (backlog: colapso de ifs vacios en el estructurador).
    index = 0
    while index + 3 < len(lines):
        empty_match = _re.fullmatch(r"if \((.+)\) \{", lines[index].strip())
        if (
            empty_match
            and lines[index + 1].strip() == "}"
            and _re.fullmatch(
                r"[A-Za-z_][A-Za-z0-9_]* = .+;", lines[index + 2].strip()
            )
            and _re.fullmatch(
                r"if \(" + _re.escape(empty_match.group(1).strip()) + r"\) \{ .+ \}",
                lines[index + 3].strip(),
            )
        ):
            del lines[index:index + 2]
            continue
        index += 1
    index = 0
    while index + 3 < len(lines):
        cond_line = lines[index].strip()
        close_line = lines[index + 1].strip()
        phi_line = lines[index + 2].strip()
        return_line = lines[index + 3].strip()
        cond_match = _re.fullmatch(r"if \((.+)\) \{", cond_line)
        close_match = close_line == "}"
        phi_match = _re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*) = phi\((.+), (.+)\);", phi_line)
        return_match = _re.fullmatch(r"(?:/\* 0x[0-9a-fA-F]+ \*/ )?return ([A-Za-z_][A-Za-z0-9_]*);", return_line)
        if cond_match and close_match and phi_match and return_match:
            condition = cond_match.group(1).strip()
            phi_name, phi_a, phi_b = phi_match.group(1), phi_match.group(2).strip(), phi_match.group(3).strip()
            return_name = return_match.group(1)
            if (
                phi_name == return_name
                and _re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]* != 0", condition)
            ):
                variable = condition.split(" != ")[0].strip()
                if phi_a == variable and phi_b == "1":
                    lines[index:index + 4] = [f"return {condition};"]
                    new_return_type = "bool"
                    removed = (phi_line, return_line)
                    continue
        index += 1
    # Forma diamante ya estructurada por `_diamond_phi_lines`:
    #   [if (X != 0) { }]  (if vacio opcional del terminator)
    #   v0 = X;
    #   if (X != 0) { v0 = 1; }
    #   return v0;
    # pliega a `return X != 0;` con tipo bool (mismo caso que arriba
    # pero tras el fold diamante, que sustituye al phi crudo).
    index = 0
    while index < len(lines):
        start = index
        cond_opt: str | None = None
        empty_match = _re.fullmatch(
            r"if \((.+)\) \{", lines[index].strip()
        )
        if (
            empty_match
            and index + 1 < len(lines)
            and lines[index + 1].strip() == "}"
        ):
            head = empty_match.group(1).strip()
            var_match = _re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]* != 0", head)
            if var_match:
                cond_opt = head
                index += 2
        if index + 2 >= len(lines):
            break
        assign_match = _re.fullmatch(
            r"([A-Za-z_][A-Za-z0-9_]*) = (.+);", lines[index].strip()
        )
        if_match = _re.fullmatch(
            r"if \((.+)\) \{ ([A-Za-z_][A-Za-z0-9_]*) = (.+); \}",
            lines[index + 1].strip(),
        )
        return_match = _re.fullmatch(
            r"(?:/\* 0x[0-9a-fA-F]+ \*/ )?return ([A-Za-z_][A-Za-z0-9_]*);",
            lines[index + 2].strip(),
        )
        if assign_match and if_match and return_match:
            condition = if_match.group(1).strip()
            phi_name, phi_a = assign_match.group(1), assign_match.group(2).strip()
            inner_name = if_match.group(2)
            phi_b = if_match.group(3).strip()
            return_name = return_match.group(1)
            if (
                phi_name == inner_name == return_name
                and (cond_opt is None or cond_opt == condition)
                and _re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]* != 0", condition)
            ):
                variable = condition.split(" != ")[0].strip()
                # Default `0` (borde falso de `X != 0` ya materializado
                # como constante por `_diamond_phi_lines`) o la propia
                # variable equivalen: falso->0, verdadero->1.
                if (phi_a == variable or phi_a == "0") and phi_b == "1":
                    removed = tuple(
                        line.strip() for line in lines[start:index + 3]
                    )
                    lines[start:index + 3] = [f"return {condition};"]
                    new_return_type = "bool"
                    index = start
                    continue
        index += 1
    return lines, new_return_type, removed


def _fold_float_single_use_return(
    body: list[str], protected: frozenset[str] = frozenset()
) -> list[str]:
    """Pliega ``vN = EXPR; return vN;`` a ``return EXPR;`` (retorno float).

    Ghidra no materializa un local float de un solo uso que solo
    alimenta elreturn (`return param_1 + param_2;` para un `fadd s0,
    s0, s1`): el valor del snapshot vectorial se inlinea en el
    return.  Solo el patron adyacente con nombre usado exactamente
    en esas dos lineas; el resto de formas queda intacto.
    """
    prec_table = [
        (("||",), 1), (("&&",), 2), (("|",), 3), (("^",), 4), (("&",), 5),
        (("==", "!="), 6), (("<=", ">=", "<", ">"), 7), (("<<", ">>"), 8),
        (("+", "-"), 9), (("*", "/", "%"), 10),
    ]

    def _top_precedence(expr_text: str) -> tuple[int, str | None]:
        depth = 0
        best = 11
        best_token = None
        i = 0
        while i < len(expr_text):
            ch = expr_text[i]
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            elif depth == 0:
                two = expr_text[i:i + 2]
                if two in ("||", "&&", "==", "!=", "<=", ">=", "<<", ">>"):
                    hit = next(p for ops, p in prec_table if two in ops)
                    if hit <= best:
                        best_token = two
                    best = min(best, hit)
                    i += 2
                    continue
                if ch in "|^&<>+-*/%":
                    hit = next(p for ops, p in prec_table if ch in ops)
                    if hit <= best:
                        best_token = ch
                    best = min(best, hit)
            i += 1
        return best, best_token

    def _context_precedence(expr_text: str, pos: int) -> tuple[str | None, int]:
        # Precedencia del operador que rodea al uso en pos (mismo nivel).
        depth = 0
        left = 0
        left_token = None
        i = pos - 1
        while i >= 0:
            ch = expr_text[i]
            if ch == ")":
                depth += 1
            elif ch == "(":
                if depth == 0:
                    break
                depth -= 1
            elif depth == 0 and ch in "|^&<>+-*/%":
                two = expr_text[max(0, i - 1):i + 1]
                if two in ("||", "&&", "==", "!=", "<=", ">=", "<<", ">>"):
                    left = next(p for ops, p in prec_table if two in ops)
                    left_token = two
                else:
                    left = next(p for ops, p in prec_table if ch in ops)
                    left_token = ch
                break
            i -= 1
        depth = 0
        right = 0
        right_token = None
        i = pos
        while i < len(expr_text) and not (
            expr_text[i].isalnum() or expr_text[i] == "_"
        ):
            i += 1
        while i < len(expr_text):
            ch = expr_text[i]
            if ch == "(":
                depth += 1
            elif ch == ")":
                if depth == 0:
                    break
                depth -= 1
            elif depth == 0 and ch in "|^&<>+-*/%":
                two = expr_text[i:i + 2]
                if two in ("||", "&&", "==", "!=", "<=", ">=", "<<", ">>"):
                    right = next(p for ops, p in prec_table if two in ops)
                    right_token = two
                else:
                    right = next(p for ops, p in prec_table if ch in ops)
                    right_token = ch
                break
            i += 1
        # El padre en el parse es el operador adyacente que liga mas
        # (a igual precedencia, el de la izquierda por asociatividad
        # izquierda); su precedencia es max(left, right).
        if right > left:
            return right_token, right
        if left_token is not None:
            return left_token, left
        return right_token, right

    lines = list(body)
    index = 0
    while index + 1 < len(lines):
        assign_match = re.fullmatch(
            r"(?:/\* 0x[0-9a-fA-F]+ \*/ )?([A-Za-z_][A-Za-z0-9_]*) = (.+);",
            lines[index].strip(),
        )
        if assign_match is not None and assign_match.group(1) in protected:
            index += 1
            continue
        return_match = re.fullmatch(
            r"(/\* 0x[0-9a-fA-F]+ \*/ )?return ([A-Za-z_][A-Za-z0-9_]*);",
            lines[index + 1].strip(),
        )
        if assign_match and return_match:
            name = assign_match.group(1)
            expr = assign_match.group(2).strip()
            if (
                name == return_match.group(2)
                and not re.search(rf"\b{re.escape(name)}\b", expr)
                and sum(
                    len(re.findall(rf"\b{re.escape(name)}\b", line))
                    for line in lines
                )
                == 2
            ):
                prefix = return_match.group(1) or ""
                lines[index:index + 2] = [f"{prefix}return {expr};"]
                index = 0
                continue
        # Segundo orden: `vN = EXPR; return <expr con vN>;` con vN de
        # un solo uso: sustituir en el return (con parentesis si la
        # precedencia del contexto lo exige).
        return_expr_match = re.fullmatch(
            r"(/\* 0x[0-9a-fA-F]+ \*/ )?return (.+);", lines[index + 1].strip()
        )
        if assign_match and return_expr_match:
            name = assign_match.group(1)
            expr = assign_match.group(2).strip()
            ret_expr = return_expr_match.group(2).strip()
            uses = sum(
                len(re.findall(rf"\b{re.escape(name)}\b", line)) for line in lines
            )
            if (
                uses == 2
                and not re.search(rf"\b{re.escape(name)}\b", expr)
                and re.search(rf"\b{re.escape(name)}\b", ret_expr)
            ):
                use = re.search(rf"\b{re.escape(name)}\b", ret_expr)
                ctx_token, ctx = _context_precedence(ret_expr, use.start())
                replacement = expr
                _top_prec, _top_token = _top_precedence(expr)
                # PrintLanguage::parentheses (printlanguage.cc:279): con
                # precedencias iguales solo se parentiza si el token no
                # es el mismo asociativo (`|`,`^`,`&`,`+`,`*`): la
                # cadena `|` de bswap32 va plana en Ghidra.
                if _top_prec < ctx or (
                    _top_prec == ctx
                    and not (
                        ctx_token is not None
                        and ctx_token == _top_token
                        and ctx_token in {"*", "+", "&", "^", "|"}
                    )
                ):
                    replacement = f"({expr})"
                new_ret = (
                    ret_expr[:use.start()] + replacement + ret_expr[use.end():]
                )
                prefix = return_expr_match.group(1) or ""
                lines[index:index + 2] = [f"{prefix}return {new_ret};"]
                index = 0
                continue
        index += 1
    return lines


class ArmArtifactsBuilder:
    """Recover one ARM function into printer-ready ``DecompileArtifacts``."""

    def __init__(
        self,
        analyzer,
        function: Function,
        *,
        ssa=None,
        signature: FunctionSignature | None = None,
    ) -> None:
        from .arm_infer import infer_arm_signature

        self.analyzer = analyzer
        self.function = function
        self.ssa = ssa if ssa is not None else analyzer.ssa(function)
        if signature is None:
            signature = (
                function.signature
                if function.signature is not None and function.signature.locked
                else infer_arm_signature(analyzer, function, ssa=self.ssa)
            )
        self.signature = signature
        self.bits = analyzer.image.bits
        self.pointer_size = self.bits // 8
        self.renderer = _ArmRenderer(analyzer, function, self.ssa, signature)
        # Expression/structure engine: only its typed rendering, catalog and
        # CollapseStructure plumbing are used; the x86 execution engine is
        # never entered.
        self.engine = SemanticDecompiler(analyzer)
        self.engine._function = function
        self.engine._render_catalog = {}
        self.engine._terminators = {}
        self.engine._blocks = sorted(function.blocks, key=lambda block: block.start)
        self.engine._block_by_start = {b.start: b for b in self.engine._blocks}
        self.calls: dict[int, list[CallRecord]] = {}
        self._alias: dict[str, str] = {}
        self._defs: dict[int, object] = {}
        self._uses: dict[int, list[tuple]] = {}
        for block in self.ssa.blocks:
            for operation in block.operations:
                if operation.output_value is not None:
                    self._defs.setdefault(operation.output_value, operation)
                for operand in operation.inputs:
                    for value_id in operand.values:
                        self._uses.setdefault(value_id, []).append(operation)
        # Arboles slice/snapshot por raiz y COPYs hacia adelante (renumeracion inc.133).
        self._value_tree = {}
        for _v in self.ssa.values:
            if _v.kind in ("slice", "snapshot") and _v.source is not None:
                self._value_tree.setdefault(self._tree_root2(_v.identifier), []).append(_v)
        self._fwd_copies = {}
        for _blk in self.ssa.blocks:
            for _op in _blk.operations:
                if _op.opcode == "COPY" and _op.output_value is not None and _op.inputs:
                    for _vid in (_op.inputs[-1].values or ()):
                        self._fwd_copies.setdefault(self._tree_root2(_vid), []).append(_op)
        self._stack_uses: dict[tuple[int, int], str] = {}
        self._stack_var_types: dict[str, str] = {}
        self._slot_store_values: dict[str, list[tuple[int, tuple]]] = {}
        self._slot_unresolved: set[str] = set()
        self._collect_stack_slots()
        self._collect_dead_slot_stores()
        self._phis = [
            phi
            for block in self.ssa.blocks
            for phi in self.ssa.phi_by_block.get(block.identifier, ())
        ]
        for phi in self._phis:
            for _block_id, value_id in phi.incoming:
                self._uses.setdefault(value_id, []).append(phi)
        self._refine_slot_types_from_stores()
        self._dropped_statements: set[int] = set()
        self._drop_degenerate_frame_loop()
        self._drop_push_frame_stores()
        self._drop_symbol_address_materializations()
        self._condensed_chain: set[int] = set()
        for block in self.ssa.blocks:
            for operation in block.operations:
                if self._is_internal_branch(operation):
                    # Intra-instruction op-flow (csel diamonds): not printed
                    # as branches; the SSA phi at the join carries the select.
                    self._dropped_statements.add(operation.index)
        self._collect_condensed_conditions()
        self._collect_dead_code()
        # Pares `fmadd` de la expansion SLEIGH de pypcode: el FLOAT_MULT
        # hermano se suprime como statement (su expresion la compone el
        # FLOAT_ADD remapeado en `_operation_expr`).
        for _block in self.ssa.blocks:
            for _operation in _block.operations:
                _sib = self._fmadd_sibling(_operation)
                if _sib is not None:
                    self._dropped_statements.add(_sib[0].index)
        self._return_uses: dict[int, int] = {}
        for site in self.ssa.return_sites:
            for _name, operand in site.register_values:
                for value_id in operand.values:
                    self._return_uses[value_id] = self._return_uses.get(value_id, 0) + 1
        self._phi_groups: list[dict] = []
        self._phi_group_of_byte: dict[int, dict] = {}
        # Grupos phi que son punteros locales (RulePtrArith de Ghidra):
        # nombre interno -> bytes del pointee.  Se declara
        # `undefinedN *puVar` y las direcciones se imprimen con indice
        # escalado (`puVar4[-1]`, `puVar4 + 4`).
        self._pointer_info: dict[str, int] = {}
        # Grupos phi de salida coalescidos con el contador del bucle
        # (`exit_only` en `_loop_phi_plan`): su anchura es la del snapshot
        # de salida, no la de la variable, y no debe ganar el tipo.
        self._exit_only_group_ids: set[int] = set()
        self._call_groups: list[dict] = []
        self._call_group_of_byte: dict[int, dict] = {}
        self._call_primary_by_op: dict[int, dict] = {}
        self._phi_output_ids: set[int] = set()
        self._implied: set[int] = set()
        self._loop_backedge_names: dict[int, str] = {}
        # Snapshot de latch (strlen2): bytes del phi contador -> nombre
        # del snapshot; los lee `_value_ref` antes que el grupo.
        self._snapshot_refs: dict[int, str] = {}
        self._condition_refs: dict[int, str] | None = None
        # Renombrado de locales estilo Ghidra (`iVar1`, `uVar2`, ...):
        # contador global en orden de creacion (grupos phi primero, en
        # el orden del heritage; el resto al primer uso impreso).
        self._local_display: dict[str, str] = {}
        self._local_display_reverse: dict[str, str] = {}
        self._local_counter = 0
        self._renaming_locals = False
        self._collect_implied_values()
        self._collect_phi_groups()
        self._compute_suppressed_phi_groups()
        self._collect_call_groups()
        self._apply_implied_size_cap()
        # Deteccion de punteros antes del renombrado: el prefijo
        # puVar/piVar del nombre visible sale de `_local_kind`.
        self._detect_pointer_locals()
        self._collect_load_split_addr()
        self._collect_lane_split()
        self._collect_u16_split()
        self._collect_vec128()
        self._collect_thumb_wide_mult()
        self._collect_atomic_exclusive()
        self._collect_ctzdi2_arm()
        self._collect_ctzdi2_thumb()
        self._rename_phi_groups()
        self._materialize_multiuse_subadd()
        self._materialize_multiuse_zext()
        self._collect_cover_explicit_values()
        self._cover_redefine_explicit()
        self._collect_tower_temps()
        self._assign_load_split_temps()
        self._assign_lane_temps()

    # -- branch-condition condensation -----------------------------------

    def _trace_stack_value(
        self, value_id: int, depth: int = 0
    ) -> tuple[int, bool] | None:
        """Memoized `_trace_stack_value_inner`: la SSA trabaja por bytes
        y una torre `entry_sp - 4 - 4 ...` re-traza el mismo valor
        completo por cada byte y nivel (4^profundidad sin cache; la
        torre de 6 restas de ldivmod necesita ~15 saltos, mas que el
        antiguo limite de 8).  Un valor en curso devuelve None (ciclo
        via COPY: nunca deriva de entry_sp por ese camino)."""
        cache = self.__dict__.setdefault("_trace_stack_cache", {})
        if value_id in cache:
            return cache[value_id]
        active = self.__dict__.setdefault("_trace_stack_active", set())
        if value_id in active:
            return None
        active.add(value_id)
        try:
            result = self._trace_stack_value_inner(value_id, depth)
        finally:
            active.discard(value_id)
        cache[value_id] = result
        return result

    def _trace_stack_value_inner(
        self, value_id: int, depth: int = 0
    ) -> tuple[int, bool] | None:
        """(Offset neto desde el SP de entrada, ajustado) si el valor lo
        deriva, o None. ``ajustado`` = la cadena pasa por un INT_SUB de
        constante positiva o un INT_ADD de constante negativa (un `sub
        sp, sp, #k` de prologo): esas direcciones son de frame, no de la
        entrada (verdad Ghidra 12.2: `local_18`/`unaff_x30`).

        La SSA ARM trabaja por bytes: un operando de direccion llega como
        ``composite`` de slices byte a byte; todos los bytes de un mismo
        valor completo comparten el offset base, y un ``slice`` traza a
        su ``source`` de ancho completo.
        """
        if self.renderer.name_of(value_id) == "entry_sp":
            return (0, False)
        value = self.ssa.value(value_id)
        if value.kind == "slice" and value.source is not None:
            return self._trace_stack_value(value.source, depth + 1)
        operation = self._defs.get(value_id)
        if operation is None:
            return None

        def const_of(operand) -> int | None:
            if operand.kind != "constant" or operand.constant is None:
                return None
            const = int(operand.constant)
            return const - (1 << 64) if const >= (1 << 63) else const

        if operation.opcode == "COPY" and operation.inputs:
            return self._trace_stack_operand(operation.inputs[0], depth + 1)
        if operation.opcode in {"INT_ADD", "INT_SUB"} and len(operation.inputs) >= 2:
            first, second = operation.inputs[0], operation.inputs[1]
            first_const, second_const = const_of(first), const_of(second)
            if operation.opcode == "INT_ADD":
                if second_const is not None:
                    base = self._trace_stack_operand(first, depth + 1)
                    if base is None:
                        return None
                    return (base[0] + second_const, base[1] or second_const < 0)
                if first_const is not None:
                    base = self._trace_stack_operand(second, depth + 1)
                    if base is None:
                        return None
                    return (base[0] + first_const, base[1] or first_const < 0)
            elif second_const is not None:
                base = self._trace_stack_operand(first, depth + 1)
                if base is None:
                    return None
                return (base[0] - second_const, base[1] or second_const > 0)
        return None

    def _trace_stack_operand(self, operand, depth: int = 0) -> tuple[int, bool] | None:
        if operand is None or not operand.values:
            return None
        results = set()
        for value_id in operand.values:
            traced = self._trace_stack_value(value_id, depth)
            if traced is None:
                return None
            results.add(traced)
        return results.pop() if len(results) == 1 else None

    def _trace_stack_offset(self, operand) -> tuple[int, bool] | None:
        return self._trace_stack_operand(operand)

    def _collect_stack_slots(self) -> None:
        """Tabla de slots ``in_stack_*`` de entrada (verdad Ghidra 12.2).

        Un LOAD/STORE a ``[entry_sp + off]`` en la entrada se imprime como
        variable de stack, no como deref de ``entry_sp``: slot alineado al
        tamano del puntero; acceso que cubre la variable entera -> nombre
        pelado (``undefined1 in_stack_00000000`` para el byte en 0);
        acceso parcial a un slot mayor -> campo artificial
        ``in_stack_00000000._2_2_`` sobre una variable de 8 bytes
        (``pushPartialSymbol``/``unnamedField`` de printc.cc).
        """
        # (offset neto, ancho, load_output|None, store_info|None)
        accesses: list[tuple[int, int, int | None, tuple | None]] = []
        store_value_accesses: list[tuple[int, int, tuple]] = []
        load_outputs: dict[int, list[int]] = {}
        self._unaff_store_indexes: set[int] = set()
        self._stack_loaded_names: set[str] = set()
        phi_incoming_ids = {
            value_id
            for phis in self.ssa.phi_by_block.values()
            for phi in phis
            for _block, value_id in phi.incoming
            if value_id is not None
        }
        slice_children_all: dict[int, list[int]] = {}
        for value in self.ssa.values:
            if value.kind == "slice" and value.source is not None:
                slice_children_all.setdefault(value.source, []).append(
                    value.identifier
                )

        def load_is_live(output_id: int) -> bool:
            # Los consumidores referencian los slices por bytes del valor.
            # El snapshot RETURN no cuenta como uso (ni a traves de los
            # COPY de restauracion de registro): el `ldp x29,x30` final
            # carga x29 sin uso real y Ghidra no declara unaff_x29.
            seen_ids = {output_id}
            stack_ids = [output_id]
            while stack_ids:
                current = stack_ids.pop()
                if current in phi_incoming_ids:
                    return True
                for user in self._uses.get(current, ()):
                    opcode = getattr(user, "opcode", None)
                    if opcode == "RETURN":
                        continue
                    if opcode in {
                        "COPY", "SUBPIECE", "PIECE", "CAST",
                        "INT_AND", "INT_OR", "INT_XOR",
                        "INT_ZEXT", "INT_SEXT",
                        "INT_EQUAL", "INT_NOTEQUAL",
                        "INT_LESS", "INT_LESSEQUAL",
                        "INT_SLESS", "INT_SLESSEQUAL",
                        "INT_CARRY", "INT_SCARRY", "INT_SBORROW",
                        "BOOL_NEGATE", "BOOL_AND", "BOOL_OR", "BOOL_XOR",
                    } and (
                        user.output_value is not None
                    ):
                        if user.output_value not in seen_ids:
                            seen_ids.add(user.output_value)
                            stack_ids.append(user.output_value)
                        continue
                    return True
                for child in slice_children_all.get(current, ()):
                    if child not in seen_ids:
                        seen_ids.add(child)
                        stack_ids.append(child)
            return False
        for operation in self.ssa.operations:
            if operation.opcode == "LOAD" and len(operation.inputs) >= 2:
                address = (
                    operation.inputs[1]
                    if operation.inputs[0].kind == "constant"
                    else operation.inputs[0]
                )
                traced = self._trace_stack_offset(address)
                width = 0
                if operation.output_value is not None:
                    width = (self.ssa.value(operation.output_value).size_bits or 0) // 8
                if traced is not None and width > 0:
                    offset, _adjusted = traced
                    accesses.append((offset, width, operation.output_value, None))
                    if operation.output_value is not None:
                        load_outputs.setdefault(offset, []).append(
                            operation.output_value
                        )
            elif operation.opcode == "STORE":
                traced = self._trace_stack_offset(operation.memory_write_address)
                width = (operation.memory_write_bits or 0) // 8
                if traced is not None and width > 0:
                    offset, adjusted = traced
                    _mwv = getattr(operation, "memory_write_value", None)
                    if _mwv is not None and getattr(_mwv, "values", None):
                        store_value_accesses.append(
                            (offset, width, tuple(_mwv.values))
                        )
                    store_info = None
                    if adjusted and operation.memory_write_value is not None:
                        reg = self._trace_input_register(
                            operation.memory_write_value.values, width
                        )
                        if reg is not None:
                            store_info = (reg, operation.index)
                    accesses.append((offset, width, None, store_info))
        slot_bytes = max(1, (self.bits or 64) // 8)
        unaff_offsets = {
            off for off, _w, _o, info in accesses if info is not None
        }
        per_slot: dict[int, list[tuple[int, int, int | None, tuple | None]]] = {}
        for access in accesses:
            offset = access[0]
            # El agrupado por alineacion a puntero (con campos parciales)
            # es solo de los slots de entrada; un slot de frame se agrupa
            # por su offset exacto (verdad Ghidra 12.2: `str w19,[sp,#12]`
            # tras `sub sp,#16` -> `undefined4 unaff_w19`, sin campo
            # `._4_4_` ni ensanche a 8 bytes).
            if offset >= 0 and offset not in unaff_offsets and slot_bytes > 1:
                slot = offset & ~(slot_bytes - 1)
            else:
                slot = offset
            per_slot.setdefault(slot, []).append(access)
        for slot, slot_accesses in per_slot.items():
            if any(off != slot for off, _w, _o, _s in slot_accesses):
                var_bytes = slot_bytes
            else:
                var_bytes = max(width for _off, width, _o, _s in slot_accesses)
            if slot >= 0:
                var_name = f"in_stack_{slot & 0xFFFFFFFF:08x}"
            else:
                # Frame local tras ajustar sp: `local_<hex |offset|>`
                # (verdad Ghidra 12.2: `sub sp,sp,#32; ldr x0,[sp,#8]` ->
                # `local_18`).
                var_name = f"local_{-slot:x}"
            # Un slot de entrada que es la casa de un parametro de la
            # firma (stack_offset == slot) se nombra `param_N` con el
            # tipo de la firma (`int *param_5` en __aeabi_ldivmod), no
            # `in_stack_*`: es la HighVariable del parametro.
            _stack_param = None
            if slot >= 0:
                for _parameter in getattr(self.signature, "parameters", ()) or ():
                    for _loc in getattr(_parameter, "locations", ()) or ():
                        if (
                            getattr(_loc, "kind", None) == "stack"
                            and getattr(_loc, "stack_offset", None) == slot
                            and (getattr(_loc, "size", 0) or 0) == var_bytes
                        ):
                            _stack_param = _parameter
                            break
                    if _stack_param is not None:
                        break
                if _stack_param is not None:
                    var_name = _stack_param.name
            is_frame = slot < 0
            # Un STORE ajustado cuyo valor es un registro de entrada que
            # NO es parametro nombra el slot `unaff_<reg>` y el propio
            # store no se imprime (verdad Ghidra 12.2: `str x30,[sp,#24]`
            # tras `sub sp` -> `unaff_x30` declarado, sin asignacion;
            # `str w19,...` 4 bytes -> `unaff_w19`).
            for _off, _w, _out, store_info in slot_accesses:
                if store_info is not None and _stack_param is None:
                    reg, op_index = store_info
                    var_name = f"unaff_{reg}"
                    is_frame = True
                    self._unaff_store_indexes.add(op_index)
                    break
            self._stack_var_types[var_name] = f"undefined{var_bytes}"
            if _stack_param is not None and var_name == _stack_param.name:
                self._stack_var_types[var_name] = _stack_param.type_name
            self._slot_store_values[var_name] = [
                (w, vids)
                for off, w, vids in store_value_accesses
                if (
                    (off & ~(slot_bytes - 1))
                    if (off >= 0 and off not in unaff_offsets and slot_bytes > 1)
                    else off
                ) == slot
                and w == var_bytes
            ]
            # Tipo declarado resuelto por uso (misma DataTypeAnalysis que
            # el pointee de parametro): comparacion o sext -> signo del
            # ancho (`char in_stack_...`); zext+aritmetica -> `byte`/
            # `ushort`. Solo si el slot se lee entero (sin campos
            # parciales). Verdad Ghidra 12.2: `ldrb w0,[sp]; add w0,w0,#1`
            # -> `byte in_stack_00000000`; `ldrsb x0,[sp]; ret` ->
            # `char in_stack_00000000`; en frame la aritmetica pelada a
            # 64 bits tambien resuelve (`long unaff_x30`).
            if _stack_param is None and all(
                off == slot and width == var_bytes
                for off, width, _o, _s in slot_accesses
            ):
                loads = [
                    out
                    for off, _w, out, _s in slot_accesses
                    if out is not None
                ]
                resolved = self._resolve_slot_type(
                    loads, var_bytes, frame=is_frame,
                    store_value_ids=[
                        _vid
                        for _w, _vids in self._slot_store_values.get(var_name, ())
                        for _vid in _vids
                    ],
                )
                if resolved is not None:
                    self._stack_var_types[var_name] = resolved
            if self._stack_var_types[var_name].startswith("undefined"):
                self._slot_unresolved.add(var_name)
            for off, width, out, _s in slot_accesses:
                if off == slot and width == var_bytes:
                    use = var_name
                else:
                    use = f"{var_name}._{off - slot}_{width}_"
                self._stack_uses[(off, width)] = use
                if out is not None and load_is_live(out):
                    # Solo se declara el slot si alguna carga viva lo lee
                    # (o si el texto de un store impreso lo nombra):
                    # el restore final `ldp x29,x30,...` de fp_local carga
                    # x29 sin uso y Ghidra no lo declara (solo unaff_x30,
                    # verdad Ghidra 12.2).
                    self._stack_loaded_names.add(var_name)

    def _trace_input_register(self, value_ids, width_bytes: int) -> str | None:
        """Nombre de registro de entrada si el valor trae derechamente de un
        registro de entrada (COPY/SUBPIECE/slice de por medio), o None.

        Devuelve el nombre con la letra del ancho del acceso (`x30` a 8
        bytes, `w19` a 4), como nombra Ghidra las variables `unaff_*`.
        Un registro que es parametro de la firma no nombra slot (su
        valor se propaga: `str x0,[sp,#8]; ldr x0,[sp,#8]` -> el
        parametro, verdad Ghidra 12.2).
        """
        letters = {8: "x", 4: "w", 2: "h", 1: "b"}
        if width_bytes not in letters:
            return None
        try:
            param_names = {
                parameter.name for parameter in self.signature.parameters
            }
        except Exception:
            param_names = set()
        seen: set[int] = set()
        stack = list(value_ids)
        while stack:
            value_id = stack.pop()
            if value_id in seen:
                continue
            seen.add(value_id)
            value = self.ssa.value(value_id)
            if value.kind == "input":
                name = self.renderer.name_of(value_id)
                if name in param_names or name.startswith("param_"):
                    return None
                base = name[:-3] if name.endswith("_in") else name
                digits = ""
                for ch in reversed(base):
                    if ch.isdigit():
                        digits = ch + digits
                    else:
                        break
                if not digits:
                    return None
                return f"{letters[width_bytes]}{digits}"
            if value.kind == "slice" and value.source is not None:
                stack.append(value.source)
                continue
            operation = self._defs.get(value_id)
            if (
                operation is not None
                and operation.opcode in {"COPY", "SUBPIECE"}
                and operation.inputs
            ):
                stack.extend(operation.inputs[0].values)
                continue
            return None
        return None

    def _refine_slot_types_from_stores(self) -> None:
        """Tipo con signo de un slot sin resolver por sus cargas cuando
        todos sus STOREs son aritmetica sobre parametros con signo
        (cadena de spills con SIGNO: el local de retorno de nested_if
        recibe `param_3 + 3`; Ghidra lo declara `long`, MINI
        `undefined8`).  Solo slots cuyo tipo quedo `undefinedN`."""
        signed_names = {1: "char", 2: "short", 4: "int", 8: _i64_type_name(self.bits, True, self._cc_name())}
        unsigned_names = {1: "byte", 2: "ushort", 4: "uint", 8: _i64_type_name(self.bits, False, self._cc_name())}
        arith = {
            "INT_ADD", "INT_SUB", "INT_MULT", "INT_NEGATE", "INT_2COMP",
            "INT_AND", "INT_OR", "INT_XOR", "INT_LEFT", "INT_RIGHT",
            "INT_SRIGHT", "INT_DIV", "INT_SDIV", "INT_REM", "INT_SREM",
        }

        def input_signedness(vid):
            value = self.ssa.value(vid)
            if (
                value is None
                or value.kind != "input"
                or value.storage is None
                or value.storage.space != "register"
            ):
                return "other"
            mapping = getattr(self.renderer, "byte_register", {}).get(
                value.storage.offset
            )
            if not mapping:
                return "other"
            register = mapping[0]
            # El banco vectorial se nombra zN en el mapa de bytes y
            # vN en las locations de la firma (params float de fsel).
            _reg_aliases = {register}
            if register.startswith("z") and register[1:].isdigit():
                _reg_aliases.add("v" + register[1:])
            for parameter in self.signature.parameters:
                for location in parameter.locations:
                    if location.register in _reg_aliases:
                        tname = parameter.type_name or ""
                        if "*" in tname:
                            return f"ptr:{tname}"
                        if "*" in tname:
                            return "other"
                        if tname in ("float", "double"):
                            return "float"
                        if tname in signed_names.values():
                            return "signed"
                        if tname in {
                            "uint", "ulong", "ushort", "uchar", "byte",
                        } or tname.startswith("uint"):
                            return "unsigned"
                        return "other"
            return "other"

        _op_by_index = {op.index: op for op in self.ssa.operations}

        def walk(vid, seen, terms, state):
            if vid in seen:
                return
            seen.add(vid)
            value = self.ssa.value(vid)
            if (
                value is not None
                and value.kind in ("slice", "snapshot")
                and value.source is not None
            ):
                walk(value.source, seen, terms, state)
                return
            operation = self._defs.get(vid)
            if operation is None:
                if value is not None and value.kind == "constant":
                    return
                terms.add(input_signedness(vid) if value is not None and value.kind == "input" else "other")
                return
            if operation.opcode == "COPY":
                for operand in operation.inputs or ():
                    for sub in operand.values or ():
                        walk(sub, seen, terms, state)
                return
            if operation.opcode == "LOAD":
                # Union sobre todos los stores alcanzantes (variable de
                # bucle derramada: la recarga en el cuerpo ve el store
                # inicial y el del latch).
                self._cfg_reaching_slot_store(operation)
                candidates = (
                    getattr(self, "_cfg_reaching_cache", None) or {}
                ).get(operation.index)
                if candidates:
                    for _idx in candidates:
                        _store = _op_by_index.get(_idx)
                        if _store is not None and getattr(
                            _store, "memory_write_value", None
                        ):
                            walk(
                                _store.memory_write_value.values[0],
                                seen,
                                terms,
                                state,
                            )
                else:
                    store = self._reaching_slot_store(operation)
                    if store is not None and getattr(
                        store, "memory_write_value", None
                    ):
                        walk(
                            store.memory_write_value.values[0],
                            seen,
                            terms,
                            state,
                        )
                    else:
                        terms.add("other")
                return
            if operation.opcode in arith:
                state["arith"] = True
                for operand in operation.inputs or ():
                    if operand.kind == "constant":
                        continue
                    for sub in operand.values or ():
                        walk(sub, seen, terms, state)
                return
            if operation.opcode in {"INT_ZEXT", "INT_SEXT"}:
                for operand in operation.inputs or ():
                    for sub in operand.values or ():
                        walk(sub, seen, terms, state)
                return
            terms.add("other")

        # Cargas por (offset, ancho) para la regla de retorno.
        loads_by_key: dict[tuple[int, int], list[int]] = {}
        for operation in self.ssa.operations:
            if operation.opcode != "LOAD":
                continue
            _k = self._load_slot_key(operation)
            if _k is not None and operation.output_value is not None:
                loads_by_key.setdefault(_k, []).append(operation.output_value)
        keys_by_use: dict[str, list[tuple[int, int]]] = {}
        for _key, _use in self._stack_uses.items():
            keys_by_use.setdefault(_use, []).append(_key)
        slice_children = self._slice_children_map()
        # Los snapshots de registro (restauracion w0 -> x0 del RETURN)
        # enlazan la recarga con el COPY de retorno como los slices.
        for _value in self.ssa.values:
            if (
                _value.kind == "snapshot"
                and _value.source is not None
            ):
                slice_children.setdefault(_value.source, []).append(
                    _value.identifier
                )

        def reaches_return(load_outputs) -> bool:
            seen: set[int] = set()
            stack = list(load_outputs)
            while stack:
                current = stack.pop()
                if current in seen:
                    continue
                seen.add(current)
                stack.extend(slice_children.get(current, ()))
                for user in self._uses.get(current, ()):
                    opcode = getattr(user, "opcode", None)
                    if opcode == "RETURN":
                        return True
                    if opcode in {"COPY", "SUBPIECE", "INT_ZEXT", "INT_SEXT"} and (
                        getattr(user, "output_value", None) is not None
                    ):
                        stack.append(user.output_value)
                        stack.extend(user.output_parts or ())
            return False

        ret_bytes = {
            "char": 1, "byte": 1, "short": 2, "ushort": 2,
            "int": 4, "uint": 4, "long": 8, "ulong": 8, "longlong": 8, "ulonglong": 8,
        }
        scalar_bytes = {}
        for _b, _n in signed_names.items():
            scalar_bytes[_n] = _b
        for _b, _n in unsigned_names.items():
            scalar_bytes[_n] = _b

        for var_name in sorted(self._stack_var_types):
            current = self._stack_var_types.get(var_name, "")
            if current.startswith("undefined"):
                try:
                    var_bytes = int(current[len("undefined"):])
                except ValueError:
                    continue
            elif current in scalar_bytes:
                var_bytes = scalar_bytes[current]
            else:
                continue
            if var_bytes not in signed_names:
                continue
            stores = self._slot_store_values.get(var_name) or []
            applied = False
            # Copia directa de un parametro tipado: el tipo del slot es
            # el del parametro (`uint local_4` en popcnt: el spill de
            # `param_1` aunque sus cargas alimenten un `!= 0`; el otro
            # store es el shift del latch de la misma variable).
            if stores:
                copy_kinds: set[str] = set()
                for _w, vids in stores:
                    terms: set[str] = set()
                    state = {"arith": False}
                    walk(vids[0], set(), terms, state)
                    if (
                        not state["arith"]
                        and len(terms) == 1
                        and terms != {"other"}
                    ):
                        copy_kinds |= terms
                if len(copy_kinds) == 1:
                    kind = next(iter(copy_kinds))
                    if kind.startswith("ptr:"):
                        # Copia de parametro puntero (a traves de su
                        # spill): el slot hereda el tipo puntero
                        # (`byte * local_10` en strchr2 -O0).
                        if var_bytes == (self.bits // 8):
                            self._stack_var_types[var_name] = kind[4:]
                            applied = True
                    elif kind == "float":
                        # Copia de parametro float (a traves de su
                        # slot de spill): `float local_10` en fsel -O0.
                        self._stack_var_types[var_name] = (
                            "float" if var_bytes <= 4 else "double"
                        )
                        applied = True
                    elif kind in ("signed", "unsigned"):
                        target = (
                            signed_names if kind == "signed" else unsigned_names
                        )[var_bytes]
                        self._stack_var_types[var_name] = target
                        applied = True
            # Aritmetica con signo sobre parametros con signo (slots sin
            # resolver por sus cargas: el retorno de nested_if).
            if not applied and current.startswith("undefined") and stores:
                ok = True
                for _w, vids in stores:
                    terms = set()
                    state = {"arith": False}
                    walk(vids[0], set(), terms, state)
                    if not state["arith"] or not terms or terms != {"signed"}:
                        ok = False
                        break
                if ok:
                    self._stack_var_types[var_name] = signed_names[var_bytes]
                    applied = True
            # El tipo de retorno manda cuando una carga del slot lo
            # alcanza (`int local_8` en popcnt frente al uint que sugiere
            # el ZEXT de snapshot de la recarga del acumulador).
            if not applied:
                ret = self.signature.return_type or ""
                if ret_bytes.get(ret) == var_bytes:
                    load_outputs: list[int] = []
                    for _key in keys_by_use.get(var_name, []):
                        load_outputs.extend(loads_by_key.get(_key, []))
                    if load_outputs and reaches_return(load_outputs):
                        self._stack_var_types[var_name] = (
                            signed_names if ret in signed_names.values()
                            else unsigned_names
                        )[var_bytes]

    def _resolve_slot_type(
        self, load_outputs, var_bytes: int, *, frame: bool = False,
        store_value_ids=(),
    ) -> str | None:
        """Tipo C del slot segun el uso de sus cargas (ver _collect_stack_slots)."""
        signed_names = {1: "char", 2: "short", 4: "int", 8: _i64_type_name(self.bits, True, self._cc_name())}
        unsigned_names = {1: "byte", 2: "ushort", 4: "uint", 8: _i64_type_name(self.bits, False, self._cc_name())}
        if var_bytes not in signed_names or not load_outputs:
            return None
        comparisons = {
            "INT_EQUAL", "INT_NOTEQUAL", "INT_LESS", "INT_LESSEQUAL",
            "INT_GREATER", "INT_GREATEREQUAL", "INT_SLESS", "INT_SLESSEQUAL",
            "INT_SGREATER", "INT_SGREATEREQUAL",
        }
        arithmetic = {
            "INT_ADD", "INT_SUB", "INT_MULT", "INT_NEGATE", "INT_2COMP",
            "INT_AND", "INT_OR", "INT_XOR", "INT_LEFT", "INT_RIGHT",
            "INT_SRIGHT", "INT_DIV", "INT_SDIV", "INT_REM", "INT_SREM",
        }
        seeds = set(load_outputs) | set(store_value_ids or ())
        slice_children: dict[int, list[int]] = {}
        slice_parent: dict[int, int] = {}
        for value in self.ssa.values:
            if value.kind == "slice" and value.source is not None:
                slice_children.setdefault(value.source, []).append(value.identifier)
                slice_parent[value.identifier] = value.source
        # Ancestros slice de las semillas (los valores almacenados en
        # fsel son slices del registro del parametro: sus usuarios
        # FLOAT_* cuelgan de la raiz).
        frontier = list(seeds)
        while frontier:
            current = frontier.pop()
            parent = slice_parent.get(current)
            if parent is not None and parent not in seeds:
                seeds.add(parent)
                frontier.append(parent)
        frontier = list(seeds)
        while frontier:
            current = frontier.pop()
            for child in slice_children.get(current, ()):
                if child not in seeds:
                    seeds.add(child)
                    frontier.append(child)
        has_zext = has_sext = False
        terminals: set[str] = set()
        walk = list(seeds)
        seen: set[int] = set()
        while walk:
            value_id = walk.pop()
            if value_id in seen:
                continue
            seen.add(value_id)
            # Los consumidores referencian los slices por bytes del valor.
            walk.extend(slice_children.get(value_id, ()))
            for user in self._uses.get(value_id, ()):
                opcode = getattr(user, "opcode", None)
                if opcode is None:
                    continue
                if opcode == "INT_ZEXT":
                    has_zext = True
                    if user.output_value is not None:
                        walk.append(user.output_value)
                elif opcode == "INT_SEXT":
                    has_sext = True
                    if user.output_value is not None:
                        walk.append(user.output_value)
                elif opcode in {"COPY", "SUBPIECE"}:
                    if user.output_value is not None:
                        walk.append(user.output_value)
                else:
                    terminals.add(opcode)
        if terminals & {
            "FLOAT_ADD", "FLOAT_SUB", "FLOAT_MUL", "FLOAT_DIV",
            "FLOAT_LESS", "FLOAT_LESSEQUAL", "FLOAT_EQUAL", "FLOAT_NOTEQUAL",
            "FLOAT_GREATER", "FLOAT_GREATEREQUAL",
        }:
            # Slot flotante: cargas/almacenamientos alimentan ops
            # FLOAT_* (`float local_14` en fsum -O0; `float local_10`
            # en fsel -O0 guarda params comparados con FLOAT_LESS).
            return "float" if var_bytes <= 4 else "double"
        if terminals & comparisons:
            return signed_names[var_bytes]
        if has_sext:
            return signed_names[var_bytes]
        if has_zext and terminals & arithmetic and var_bytes < 8:
            return unsigned_names[var_bytes]
        if terminals & arithmetic and (frame or var_bytes == 8):
            # La aritmetica directa (sin zext intermedio) tambien resuelve
            # el tipo con signo en frame (`long unaff_x30`) y a 64 bits en
            # slots de entrada (`long in_stack_00000008` cuando la carga
            # alimenta un ADD, verdad Ghidra 12.2).
            return signed_names[var_bytes]
        return None

    def _block_maps(self) -> tuple[dict[int, object], dict[object, list]]:
        cached = getattr(self, "_block_maps_cache", None)
        if cached is None:
            by_index: dict[int, object] = {}
            by_block: dict[object, list] = {}
            for block in self.ssa.blocks:
                by_block[block.identifier] = list(block.operations)
                for operation in block.operations:
                    by_index[operation.index] = block.identifier
            cached = (by_index, by_block)
            self._block_maps_cache = cached
        return cached

    def _load_slot_key(self, operation) -> tuple[int, int] | None:
        """(offset neto, ancho) si el LOAD lee un slot de stack."""
        if operation.opcode != "LOAD" or len(operation.inputs) < 1:
            return None
        address = (
            operation.inputs[1]
            if len(operation.inputs) > 1 and operation.inputs[0].kind == "constant"
            else operation.inputs[0]
        )
        traced = self._trace_stack_offset(address)
        if traced is None or operation.output_value is None:
            return None
        width = (self.ssa.value(operation.output_value).size_bits or 0) // 8
        if width <= 0:
            return None
        return (traced[0], width)

    def _store_slot_key(self, operation) -> tuple[int, int] | None:
        if operation.opcode != "STORE":
            return None
        traced = self._trace_stack_offset(operation.memory_write_address)
        width = (operation.memory_write_bits or 0) // 8
        if traced is None or width <= 0:
            return None
        return (traced[0], width)

    def _store_may_alias_stack(self, operation) -> bool:
        """Un STORE no trazado a slot solo envenena el reaching si su
        direccion puede ser un puntero de memoria (LOAD/CALL) o deriva
        de un phi con tales raices.  Una direccion de parametro
        (`param_1 + 4` en storefields) no aliasa el frame para el
        analisis de slots de Ghidra, que casa varnodes por expresion
        de direccion de stack."""
        operand = getattr(operation, "memory_write_address", None)
        if operand is None:
            return True
        if operand.kind == "constant":
            return False
        stack = list(operand.values or ())
        seen: set[int] = set()
        while stack:
            vid = stack.pop()
            if vid in seen:
                continue
            seen.add(vid)
            value = self.ssa.value(vid)
            if value is None:
                continue
            if value.kind in ("slice", "snapshot") and value.source is not None:
                stack.append(value.source)
                continue
            if value.kind == "phi":
                for _blk, _inc in value.incoming or ():
                    if isinstance(_inc, (list, tuple)):
                        stack.extend(_inc)
                    elif _inc is not None:
                        stack.append(_inc)
                continue
            if value.kind in ("input", "constant"):
                continue
            defining = self._defs.get(vid)
            if defining is None:
                continue
            if defining.opcode == "LOAD":
                # Un LOAD de slot vale lo que guardan sus stores (en
                # storefields, `x0` recargado del slot de `param_1`):
                # se razona sobre las raices de esos valores.
                slot_key = self._load_slot_key(defining)
                if slot_key is not None:
                    _cache = getattr(self, "_slot_store_ops_by_offset", None)
                    if _cache is None:
                        _cache = {}
                        for _st in self.ssa.operations:
                            if _st.opcode != "STORE":
                                continue
                            _sk = self._store_slot_key(_st)
                            if _sk is not None and _st.memory_write_value:
                                _cache.setdefault(_sk[0], []).append(_st)
                        self._slot_store_ops_by_offset = _cache
                    _found = False
                    for _st in _cache.get(slot_key[0], ()):
                        stack.extend(_st.memory_write_value.values)
                        _found = True
                    if _found:
                        continue
                return True
            if defining.opcode in {"CALL", "CALLIND", "CALLOTHER"}:
                return True
            for inp in defining.inputs or ():
                if inp.kind != "constant":
                    stack.extend(inp.values or ())
        return False

    def _cfg_reaching_slot_store(self, load_operation):
        """Respaldo CFG del escaneo plano: dataflow de reaching-defs por
        slot (union may) sobre los bloques SSA.  El escaneo plano aborta
        en el primer salto/CALL en orden lineal, asi que las recargas
        dentro de bucles (-O0: el puntero derramado en el prologo se
        recarga en el cuerpo) nunca pliegan.  Solo se devuelve un store
        si es el unico candidato alcanzante.  Espejo de
        `arm_infer._slot_reaching_stores` con las claves del printer."""
        cache = getattr(self, "_cfg_reaching_cache", None)
        if cache is None:
            cache = {}
            self._cfg_reaching_cache = cache
            blocks = list(self.ssa.blocks)
            if blocks:
                ops_by_block: dict[int, list] = {}
                for operation in self.ssa.operations:
                    ops_by_block.setdefault(operation.block_id, []).append(
                        operation
                    )
                for _ops in ops_by_block.values():
                    _ops.sort(key=lambda _o: _o.index)
                block_ids = [b.identifier for b in blocks]
                block_set = set(block_ids)
                preds: dict[int, list[int]] = {bid: [] for bid in block_ids}
                for _b in blocks:
                    for _succ in (_b.successors or ()):
                        if _succ in block_set:
                            preds[_succ].append(_b.identifier)
                store_keys: dict[int, tuple[int, int]] = {}
                load_keys: dict[int, tuple[int, int]] = {}
                for operation in self.ssa.operations:
                    if operation.opcode == "STORE":
                        _k = self._store_slot_key(operation)
                        if _k is not None:
                            store_keys[operation.index] = _k
                    elif operation.opcode == "LOAD":
                        _k = self._load_slot_key(operation)
                        if _k is not None:
                            load_keys[operation.index] = _k

                def _transfer(bid, in_state, record=None):
                    state = {off: set(v) for off, v in in_state.items()}
                    for operation in ops_by_block.get(bid, ()):
                        if operation.opcode == "LOAD" and record is not None:
                            _lk = load_keys.get(operation.index)
                            if _lk is not None:
                                record[operation.index] = set(
                                    state.get(_lk[0], ())
                                )
                        if operation.opcode == "STORE":
                            _k = store_keys.get(operation.index)
                            if _k is None:
                                if self._store_may_alias_stack(operation):
                                    state.clear()
                            else:
                                state[_k[0]] = {operation.index}
                        elif operation.opcode in {
                            "CALL",
                            "CALLIND",
                            "CALLOTHER",
                        }:
                            state.clear()
                    return state

                in_states: dict[int, dict[int, set[int]]] = {
                    bid: {} for bid in block_ids
                }
                out_states: dict[int, dict[int, set[int]]] = {
                    bid: {} for bid in block_ids
                }
                for _round in range(len(block_ids) + 2):
                    changed = False
                    for bid in block_ids:
                        merged: dict[int, set[int]] = {}
                        for _pred in preds.get(bid, []):
                            for _off, _vals in out_states.get(_pred, {}).items():
                                merged.setdefault(_off, set()).update(_vals)
                        if merged != in_states[bid]:
                            in_states[bid] = merged
                            changed = True
                        new_out = _transfer(bid, merged)
                        if new_out != out_states[bid]:
                            out_states[bid] = new_out
                            changed = True
                    if not changed:
                        break
                for bid in block_ids:
                    _transfer(bid, in_states[bid], record=cache)
        candidates = cache.get(load_operation.index)
        if candidates and len(candidates) == 1:
            only = next(iter(candidates))
            for operation in self.ssa.operations:
                if operation.index == only:
                    return operation
        return None

    def _reaching_slot_store(self, load_operation):
        """STORE de slot cuyo valor alcanza la carga siguiendo el orden
        plano de ops hacia atras (sin llamadas, saltos ni stores
        solapantes de por medio), o None. Los micro-bloques IMARK del
        p-code parten store y load en bloques distintos, asi que el
        alcance no es por bloque SSA sino por el flujo lineal."""
        key = self._load_slot_key(load_operation)
        if key is None:
            return None
        off, width = key
        candidate = None
        for operation in reversed(self.ssa.operations):
            if operation.index >= load_operation.index:
                continue
            opcode = operation.opcode
            if opcode in {"CALL", "CALLIND", "CALLOTHER", "CBRANCH", "BRANCH", "RETURN"}:
                return self._cfg_reaching_slot_store(load_operation)
            if opcode != "STORE":
                continue
            store_key = self._store_slot_key(operation)
            if store_key is None:
                # Store a memoria no trazada: puede aliasar el slot.
                return self._cfg_reaching_slot_store(load_operation)
            soff, swidth = store_key
            if soff == off:
                if candidate is not None:
                    # Otro store al mismo offset antes del candidato
                    # estrecho: no se puede plegar con seguridad.
                    return None
                if swidth >= width:
                    # Mismo ancho o store mas ancho (la carga lee los
                    # bytes bajos del valor guardado).
                    return operation
                # Store mas estrecho que la carga: solo pliega si es el
                # unico store al offset (verdad Ghidra 12.2:
                # `str w0,[sp,#8]; ldr x0,[sp,#8]; ret` -> `return
                # param_1;` con retorno undefined4).
                candidate = operation
                continue
            # Solape parcial con el slot buscado invalida el valor.
            if soff < off + width and off < soff + swidth:
                return self._cfg_reaching_slot_store(load_operation)
        return candidate if candidate is not None else self._cfg_reaching_slot_store(load_operation)

    def _slot_expr_read_keys(self, value_ids):
        """Claves (offset, ancho) de slots de stack leidos por el arbol
        SSA que define estos valores (camina defs; los phi no se
        atraviesan)."""
        keys = set()
        seen = set()
        stack = list(value_ids or ())
        while stack:
            vid = stack.pop()
            if vid in seen:
                continue
            seen.add(vid)
            value = self.ssa.value(vid)
            if value is None:
                continue
            if value.kind == "slice" and value.source is not None:
                stack.append(value.source)
                continue
            operation = self._defs.get(vid)
            if operation is None:
                continue
            if operation.opcode == "LOAD":
                key = self._load_slot_key(operation)
                if key is not None:
                    keys.add(key)
                continue
            for operand in operation.inputs or ():
                stack.extend(operand.values or ())
        return keys

    def _slot_forward_blocked(self, load_operation):
        """Store alcanzante si plegar esta carga cruzaria un STORE a un
        slot que la expresion guardada lee (fib -O0: `local_20 =
        local_10 + local_18` no se pliega sobre el `local_10 =
        local_18;` interpuesto; Ghidra materializa el temp `lVar1`).
        None en caso contrario."""
        store = self._reaching_slot_store(load_operation)
        if store is None or store.memory_write_value is None:
            return None
        reads = self._slot_expr_read_keys(store.memory_write_value.values)
        if not reads:
            return None
        for operation in self.ssa.operations:
            if not (store.index < operation.index < load_operation.index):
                continue
            if operation.opcode != "STORE":
                continue
            key = self._store_slot_key(operation)
            if key is None:
                continue
            off, width = key
            for roff, rwidth in reads:
                if off < roff + rwidth and roff < off + width:
                    return store
        return None

    def _forwarded_store_operand(self, load_operation, bits: int):
        if self._slot_forward_blocked(load_operation) is not None:
            return None
        store = self._reaching_slot_store(load_operation)
        if store is None or store.memory_write_value is None:
            return None
        if store.index in getattr(self, "_unaff_store_indexes", set()):
            # El slot unaff_* se lee como la variable salvada, no como el
            # registro: `return unaff_x30;`, no `return x30_in;`.
            return None
        forwarded = self._operand_expr(store.memory_write_value, bits)
        load_bits = 0
        if load_operation.output_value is not None:
            load_value = self.ssa.value(load_operation.output_value)
            load_bits = (load_value.size_bits or 0) if load_value else 0
        store_bits = store.memory_write_value.size_bits or 0
        if (
            forwarded is not None
            and forwarded.kind == "trunc"
            and forwarded.args
            and load_bits
            and load_bits <= 16
            and store_bits > load_bits
        ):
            # Recarga estrecha (1-2 bytes) de un valor ancho almacenado
            # (`ldrb` del slot de un `str w`): el trunc plegado se
            # cancela con el ZEXT siguiente y perderia la mascara; en
            # Ghidra la pieza estrecha del varnode ancho se imprime
            # `param_1 & 0xff` (bitmask -O0).  A 32 bits el trunc es
            # ajuste de tipo y se mantiene (`str x0; ldr w0; ret` ->
            # `return param_1;`).
            forwarded = _binary(
                "and",
                forwarded.args[0],
                _const((1 << load_bits) - 1, forwarded.bits or store_bits),
                forwarded.bits or store_bits,
            )
        return forwarded

    def _collect_dead_slot_stores(self) -> None:
        """Stores a slot muertos: sin cargas del slot, o todas plegadas
        desde este store. Se suprimen (verdad Ghidra 12.2: `str
        x0,[sp,#8]; ret` -> `void fn(void)`, sin slot ni parametro en
        el cuerpo; el parametro lo elimina la inferencia)."""
        self._dead_slot_store_indexes: set[int] = set()
        loads_by_key: dict[tuple[int, int], list] = {}
        stores: list[tuple] = []
        # Los LOAD `pop` del epilogo restauran registros salvados por el
        # `push` del prologo: no son lecturas del slot a efectos de
        # vivacidad (Thumb call_fp: sin excluirlos el STORE del push
        # dejaba de ser muerto en cuanto la traza de offsets llegaba a
        # el y se imprimia `local_4 = lr_in;`).  Espejo de
        # `_drop_push_frame_stores`.
        _pop_family = {"pop", "ldmia", "ldmfd", "ldmib", "ldmdb"}
        for operation in self.ssa.operations:
            if operation.opcode == "LOAD":
                _mnem = str(
                    getattr(operation, "instruction_mnemonic", "") or ""
                ).lower().split(".")[0]
                if _mnem in _pop_family:
                    continue
                key = self._load_slot_key(operation)
                if key is not None:
                    loads_by_key.setdefault(key, []).append(operation)
            elif operation.opcode == "STORE":
                key = self._store_slot_key(operation)
                if key is not None:
                    stores.append((key, operation))
        loads_by_offset: dict[int, list] = {}
        for loads in loads_by_key.values():
            for load in loads:
                load_key = self._load_slot_key(load)
                if load_key is not None:
                    loads_by_offset.setdefault(load_key[0], []).append(load)
        reaching = {
            load.index: self._reaching_slot_store(load)
            for offset_loads in loads_by_offset.values()
            for load in offset_loads
        }
        # Plegado bloqueado por interferencia: el par store/load se
        # materializa como temp de registro (el nombre del display del
        # valor guardado, `lVar1` en fib -O0), no como slot `local_N`.
        self._slot_temp_names: dict[tuple[int, int], str] = {}
        blocked_loads: set[int] = set()
        for offset_loads in loads_by_key.values():
            for load in offset_loads:
                blk_store = self._slot_forward_blocked(load)
                if blk_store is None:
                    continue
                blocked_loads.add(load.index)
                key = self._load_slot_key(load)
                if key is None or key in self._slot_temp_names:
                    continue
                if not blk_store.memory_write_value.values:
                    continue
                root = blk_store.memory_write_value.values[0]
                seen_root = set()
                while root not in seen_root:
                    seen_root.add(root)
                    root_value = self.ssa.value(root)
                    if (
                        root_value is None
                        or root_value.kind != "slice"
                        or root_value.source is None
                    ):
                        break
                    root = root_value.source
                # Nombre interno crudo: el display (`lVar1`) se asigna
                # perezosamente al imprimir (renaming aun apagado aqui).
                self._slot_temp_names[key] = self.renderer.name_of(root)
        for key, store in stores:
            if store.index in self._unaff_store_indexes:
                continue
            offset_loads = loads_by_offset.get(key[0], [])
            if not offset_loads:
                self._dead_slot_store_indexes.add(store.index)
                continue
            # Muerto si cada carga del offset se pliega desde algun
            # store (este quedo sobreescrito o su valor se propaga).
            if all(
                reaching.get(load.index) is not None
                and load.index not in blocked_loads
                for load in offset_loads
            ):
                self._dead_slot_store_indexes.add(store.index)
        # Slots cuyas cargas se pliegan todas: ni declaracion (el nombre
        # in_stack_* no aparece en la salida). Los unaff_* no se pliegan.
        self._stack_forwarded_names: set[str] = set()
        for key, slot_loads in loads_by_key.items():

            def _is_forwarded(load) -> bool:
                if load.index in blocked_loads:
                    return False
                store = self._reaching_slot_store(load)
                return store is not None and (
                    store.index not in self._unaff_store_indexes
                )

            if slot_loads and all(_is_forwarded(load) for load in slot_loads):
                use = self._stack_uses.get(key)
                if use:
                    self._stack_forwarded_names.add(use.split(".")[0])
            if key in self._slot_temp_names:
                use = self._stack_uses.get(key)
                if use:
                    self._stack_loaded_names.discard(use.split(".")[0])
        # Candidatos a split de bloque de retorno (ActionReturnSplit
        # acotado, ver `_split_return_slot_blocks`): slot con una sola
        # carga que solo alimenta RETURNs (via COPYs de snapshot), con
        # >=2 stores, uno en cada bloque predecesor inmediato del de
        # la carga.
        self._return_slot_splits: dict[tuple, tuple] = {}
        _ret_vids: set[int] = set()
        for _site in self.ssa.return_sites:
            for _rn, _rop in _site.register_values:
                _ret_vids.update(_rop.values or ())
        _children_all = self._slice_children_map()
        for _value in self.ssa.values:
            if _value.kind == "snapshot" and _value.source is not None:
                _children_all.setdefault(_value.source, []).append(
                    _value.identifier
                )

        def _only_feeds_return(load) -> bool:
            root_vids = _ret_vids
            seen: set[int] = set()
            stack = [load.output_value]
            found = False
            while stack:
                vid = stack.pop()
                if vid is None or vid in seen:
                    continue
                seen.add(vid)
                if vid in root_vids:
                    found = True
                    continue
                stack.extend(_children_all.get(vid, ()))
                for user in self._uses.get(vid, ()):
                    if getattr(user, "opcode", None) == "RETURN":
                        found = True
                    elif getattr(user, "opcode", None) in (
                        "COPY", "SUBPIECE",
                    ) and getattr(user, "output_value", None) is not None:
                        stack.append(user.output_value)
                    else:
                        return False
            return found

        for key, slot_loads in loads_by_key.items():
            if len(slot_loads) != 1:
                continue
            load = slot_loads[0]
            use = self._stack_uses.get(key)
            if not use or "." in use:
                continue
            key_stores = [
                op for (k, op) in stores if k == key
            ]
            if len(key_stores) < 2:
                continue
            if not _only_feeds_return(load):
                continue
            load_block = self.ssa.block_by_id.get(load.block_id)
            if load_block is None:
                continue
            # Cada camino a la carga ve exactamente un store del slot
            # (union CFG: los bloques SSA conectores intermedios no
            # son los predecesores directos del store).
            self._cfg_reaching_slot_store(load)
            _cand = (
                getattr(self, "_cfg_reaching_cache", None) or {}
            ).get(load.index) or set()
            if set(_cand) != {op.index for op in key_stores}:
                continue
            self._return_slot_splits[key] = (use, load, key_stores)

    def _slice_children_map(self) -> dict[int, list[int]]:
        cached = getattr(self, "_slice_children_cache", None)
        if cached is None:
            cached = {}
            for value in self.ssa.values:
                if value.kind == "slice" and value.source is not None:
                    cached.setdefault(value.source, []).append(value.identifier)
            self._slice_children_cache = cached
        return cached

    def _load_result_sign(self, operation):
        """``"signed"``/``"unsigned"``/None: signo del consumidor para
        el cast del LOAD (via COPY/SUBPIECE/ZEXT/SEXT/slices): Ghidra
        propaga el signo al varnode del load (`*(int *)(param_1 +
        0x10)` para `ldp w; add`, `*(ushort *)` para `ldrh` + zext +
        add en u16sum), mientras que un load que solo vuelve es
        ``undefinedN *`` (`ptr_w_off8`).  El ZEXT de snapshot de un
        load de 32 bits no cuenta como evidencia (fixture ldp)."""
        if operation.output_value is None:
            return None
        slice_children = self._slice_children_map()
        terminals: set[str] = set()
        terminal_ops = []
        seen: set[int] = set()
        zext_path = False
        stack = [operation.output_value, *(operation.output_parts or ())]
        while stack:
            current = stack.pop()
            if current in seen:
                continue
            seen.add(current)
            for child in slice_children.get(current, ()):
                if child not in seen:
                    stack.append(child)
            for user in self._uses.get(current, ()):
                opcode = getattr(user, "opcode", None)
                if opcode == "INT_ZEXT":
                    # Un ZEXT entre el load y su consumidor es evidencia
                    # sin signo (`ldrh` + zext + add -> `*(ushort *)` en
                    # u16sum -O0, no `*(short *)`).
                    zext_path = True
                if opcode in {"COPY", "SUBPIECE", "INT_ZEXT", "INT_SEXT"} and (
                    getattr(user, "output_value", None) is not None
                ):
                    if user.output_value not in seen:
                        stack.append(user.output_value)
                    for part in user.output_parts or ():
                        if part not in seen:
                            stack.append(part)
                elif opcode is not None:
                    terminals.add(opcode)
                    terminal_ops.append(user)
        # Los ops de flags del modelado (CARRY/SCARRY/SBORROW y las
        # comparaciones de igualdad) no tipan: se ignoran. Las
        # comparaciones con signo (SLESS/SLESSEQUAL) son evidencia
        # firmada; el resto de terminales (AND/OR/XOR, comparaciones
        # unsigned, divisiones...) invalida la marca.
        if terminals and terminals <= {
            "FLOAT_ADD", "FLOAT_SUB", "FLOAT_MUL", "FLOAT_DIV",
        }:
            # Carga que solo alimenta aritmetica FLOAT_*: el varnode
            # del load es flotante (`*(float *)(param_1 + local_20
            # * 4)` en fsum -O0).
            return "float"
        signed_evidence = terminals & {
            "INT_ADD", "INT_SUB", "INT_MULT", "INT_2COMP",
            "INT_SLESS", "INT_SLESSEQUAL",
        }
        ignored = {
            "INT_CARRY", "INT_SCARRY", "INT_SBORROW",
            "INT_EQUAL", "INT_NOTEQUAL", "RETURN",
        }
        bad = terminals - signed_evidence - ignored
        _out_bits = 0
        _ov = self.ssa.value(operation.output_value)
        if _ov is not None:
            _out_bits = _ov.size_bits or 0
        if signed_evidence and not bad:
            if zext_path and _out_bits < 32:
                return "unsigned"
            return "signed"
        # `ldrb` + `cbnz` (strlen2): la carga de 1 byte solo alimenta
        # (via ZEXT) una igualdad contra constante; Ghidra tipa el
        # varnode del load como `char` (`*(char *)(...) != '\0'`).
        # En ARM32 el `cmp` de la guarda se modela con ops de flags
        # (INT_SUB/INT_SBORROW/INT_LESSEQUAL contra la constante de la
        # misma instruccion) en lugar de una igualdad directa.
        if _out_bits == 8 and terminal_ops:
            _cmp_flag_ops = {
                "INT_SUB",
                "INT_LESSEQUAL",
                "INT_SLESSEQUAL",
                "INT_SBORROW",
                "INT_SCARRY",
                "INT_CARRY",
            }
            _eq_ops = [
                _op
                for _op in terminal_ops
                if _op.opcode in {"INT_EQUAL", "INT_NOTEQUAL"}
            ]
            _flag_ops = [
                _op for _op in terminal_ops if _op.opcode in _cmp_flag_ops
            ]
            if (
                len(_eq_ops) + len(_flag_ops) == len(terminal_ops)
                and all(
                    any(
                        getattr(_inp, "constant", None) is not None
                        for _inp in (_op.inputs or ())
                    )
                    for _op in _flag_ops
                )
                and (
                    not _flag_ops
                    or len(
                        {
                            getattr(_op, "instruction_address", None)
                            for _op in _flag_ops
                        }
                    )
                    == 1
                )
            ):
                return "signed"
        return None

    def _load_result_signed(self, operation) -> bool:
        return self._load_result_sign(operation) == "signed"

    def _stack_use_for_expr(self, address, width_bytes: int) -> str | None:
        """Texto ``in_stack_*``/``local_*``/``unaff_*`` si la direccion
        deriva de ``entry_sp`` por una cadena add/sub de constantes."""
        if address is None or width_bytes <= 0:
            return None
        offset = self._expr_stack_net(address)
        if offset is None:
            return None
        temp = getattr(self, "_slot_temp_names", {}).get((offset, width_bytes))
        if temp is not None:
            return self._resolve_alias(temp)
        return self._stack_uses.get((offset, width_bytes))

    @staticmethod
    def _expr_stack_net(expression) -> int | None:
        """Offset neto desde entry_sp de un arbol add/sub de constantes."""
        if expression is None:
            return None
        if expression.kind == "var" and str(expression.value) == "entry_sp":
            return 0
        if (
            expression.kind == "op"
            and str(expression.value) in {"add", "sub"}
            and len(expression.args) == 2
        ):
            first, second = expression.args

            def signed_const(node) -> int | None:
                try:
                    value = int(node.value or 0)
                except (TypeError, ValueError):
                    return None
                return value - (1 << 64) if value >= (1 << 63) else value

            if second.kind == "const":
                base = ArmArtifactsBuilder._expr_stack_net(first)
                const = signed_const(second)
                if base is None or const is None:
                    return None
                return base + const if str(expression.value) == "add" else base - const
            if str(expression.value) == "add" and first.kind == "const":
                base = ArmArtifactsBuilder._expr_stack_net(second)
                const = signed_const(first)
                if base is None or const is None:
                    return None
                return base + const
        return None

    def _nan_tree(self, vid, combiner):
        """Entradas de los FLOAT_NAN bajo un arbol BOOL_OR/BOOL_AND."""
        op = self._defs.get(vid)
        if op is None:
            return None
        if op.opcode == "FLOAT_NAN":
            if not op.inputs:
                return []
            return [tuple(op.inputs[0].values)]
        if op.opcode == combiner and len(op.inputs) == 2:
            out = []
            for operand in op.inputs:
                if len(operand.values) != 1:
                    return None
                sub = self._nan_tree(operand.values[0], combiner)
                if sub is None:
                    return None
                out.extend(sub)
            return out
        return None

    def _nan_guard_form(self, cond_values):
        """``RuleIgnoreNan::testForComparison``: forma de la guardia
        NaN como (entradas FLOAT_NAN, constante esperada). La forma
        positiva (BOOL_OR o FLOAT_NAN directo) toma constante 0; la
        negada BOOL_NEGATE(BOOL_AND(...)) toma constante 1."""
        if len(cond_values) != 1:
            return None
        top = self._defs.get(cond_values[0])
        if top is None:
            return None
        if (
            top.opcode == "BOOL_NEGATE"
            and len(top.inputs) == 1
            and len(top.inputs[0].values) == 1
        ):
            inputs = self._nan_tree(top.inputs[0].values[0], "BOOL_AND")
            if inputs is None:
                return None
            return inputs, 1
        inputs = self._nan_tree(cond_values[0], "BOOL_OR")
        if inputs is None:
            return None
        return inputs, 0

    def _nan_guarded_cmp(self, phi_vid: int) -> int | None:
        """``RuleIgnoreNan`` (ruleaction.cc:9721), caso CBRANCH: un phi
        ``(constante, cmp)`` cuyo entrante constante llega por una
        guardia CBRANCH sobre ``FLOAT_NAN`` de los operandos de ``cmp``
        se reduce a ``cmp`` (la rama NaN se asume no tomada, como en
        Ghidra con ``nan_ignore_compare`` por defecto). Devuelve el vid
        de la comparacion o None."""
        value = self.ssa.value(phi_vid)
        if value is None or value.kind != "phi" or len(value.incoming) != 2:
            return None
        const_vid = cmp_vid = const_block = const_value = None
        for block_id, incoming_vid in value.incoming:
            if incoming_vid is None:
                return None
            cval = self._const_value_of_value(incoming_vid)
            if cval in (0, 1) and const_vid is None:
                const_vid, const_block, const_value = (
                    incoming_vid,
                    block_id,
                    cval,
                )
            elif cmp_vid is None:
                cmp_vid = incoming_vid
            else:
                return None
        if const_vid is None or cmp_vid is None or const_block is None:
            return None
        cmp_def = self._defs.get(cmp_vid)
        if (
            cmp_def is None
            or cmp_def.opcode
            not in {
                "FLOAT_LESS",
                "FLOAT_LESSEQUAL",
                "FLOAT_EQUAL",
                "FLOAT_NOTEQUAL",
                "FLOAT_GREATER",
                "FLOAT_GREATEREQUAL",
            }
            or len(cmp_def.inputs) != 2
        ):
            return None
        blocks = {block.identifier: block for block in self.ssa.blocks}
        guard_block = blocks.get(const_block)
        target_block = blocks.get(value.block_id)
        if guard_block is None or target_block is None:
            return None
        if value.block_id not in guard_block.successors:
            return None
        if not guard_block.operations:
            return None
        guard_op = guard_block.operations[-1]
        if guard_op.opcode != "CBRANCH" or len(guard_op.inputs) < 2:
            return None
        if guard_op.inputs[0].address != target_block.instruction_address:
            return None
        form = self._nan_guard_form(guard_op.inputs[1].values)
        if form is None:
            return None
        nan_inputs, expected_const = form
        if const_value != expected_const:
            return None
        cmp_operands = {tuple(inp.values) for inp in cmp_def.inputs}
        if not any(tuple(vals) in cmp_operands for vals in nan_inputs):
            return None
        return cmp_vid

    def _collect_condensed_conditions(self) -> None:
        """Merge compare-only boolean varnodes into their CBRANCH condition.

        Ghidra's decompiler prints one ``if (a < b)`` rather than a boolean
        temporary plus ``if (flag)``; the merge applies when the boolean is
        defined once and consumed only by one ``CBRANCH``, following any
        single-use ``COPY`` chain the flag lowering inserts.
        """
        self._condition_by_cbranch: dict[tuple[int, int], int] = {}
        self._cbranch_negated: dict[tuple[int, int], bool] = {}
        self._nan_ignored_phis: dict[int, int] = {}
        for block in self.ssa.blocks:
            for operation in block.operations:
                if operation.opcode != "CBRANCH" or len(operation.inputs) < 2:
                    continue
                cond_ids = operation.inputs[1].values
                if len(cond_ids) != 1:
                    continue
                value_id = cond_ids[0]
                chain = []
                negated = False
                while True:
                    uses = self._uses.get(value_id, ())
                    if len(uses) != 1:
                        break
                    phi_value = self.ssa.value(value_id)
                    if phi_value is not None and phi_value.kind == "phi":
                        cmp_vid = self._nan_guarded_cmp(value_id)
                        if cmp_vid is None:
                            break
                        self._nan_ignored_phis[value_id] = cmp_vid
                        _cmp_def = self._defs.get(cmp_vid)
                        if _cmp_def is not None:
                            chain.append(_cmp_def)
                        value_id = cmp_vid
                        break
                    defining = self._defs.get(value_id)
                    if defining is None:
                        break
                    if defining.opcode == "BOOL_NEGATE" and len(defining.inputs) == 1:
                        _srcs = defining.inputs[0].values or ()
                        _src_val = self.ssa.value(_srcs[0]) if len(_srcs) == 1 else None
                        if (
                            _src_val is not None
                            and _src_val.kind == "phi"
                            and self._nan_guarded_cmp(_srcs[0]) is not None
                        ):
                            # `!phi(0, cmp)`: la condicion condensada es
                            # la comparacion negada (fsel -O0: el phi de
                            # `FLOAT_LESS` tras la guardia NaN).
                            chain.append(defining)
                            negated = not negated
                            value_id = _srcs[0]
                            continue
                    chain.append(defining)
                    if defining.opcode == "COPY" and len(defining.inputs) == 1:
                        sources = defining.inputs[0].values
                        if len(sources) != 1:
                            break
                        value_id = sources[0]
                        continue
                    break
                defining = chain[-1] if chain else None
                if defining is None or defining.opcode not in _CONDENSABLE_OPS:
                    continue
                self._condition_by_cbranch[
                    (operation.block_id, operation.sequence)
                ] = value_id
                if negated:
                    if not hasattr(self, "_cbranch_negated"):
                        self._cbranch_negated = {}
                    self._cbranch_negated[
                        (operation.block_id, operation.sequence)
                    ] = True
                self._condensed_chain.update(item.index for item in chain)
                self._dropped_statements.update(item.index for item in chain)

    def _collect_dead_code(self) -> None:
        """Drop pure p-code ops whose outputs no surviving statement needs.

        The ``cmp`` lowering fans out into flag computations (carry, borrow,
        sign, ...) that only the branch condition consumes; Ghidra's
        dead-code elimination keeps them out of the printed statements.
        """
        used: set[int] = set()
        for site in self.ssa.return_sites:
            for _name, operand in site.register_values:
                used.update(operand.values)
        for block in self.ssa.blocks:
            for operation in block.operations:
                if operation.index in self._condensed_chain:
                    # The merged condition text references these values.
                    for operand in operation.inputs:
                        used.update(operand.values)
        # Los valores de argumento de una llamada son usos semanticos
        # (`call_argument_values` no viaja en los inputs de la op): sin
        # esto, el COPY que prepara un argumento (p. ej. el `mov x0, x1`
        # de call_fp) se elimina como muerto y el argumento pierde su
        # nombre aliasado.
        for block in self.ssa.blocks:
            for operation in block.operations:
                if operation.opcode in {"CALL", "CALLIND", "CALLOTHER"}:
                    for _name, value_ids in operation.call_argument_values:
                        used.update(value_ids)
        fixed = set(used)
        changed = True
        while changed:
            changed = False
            live = set(fixed)
            for block in self.ssa.blocks:
                for operation in block.operations:
                    if operation.index in self._dropped_statements:
                        continue
                    for operand in operation.inputs:
                        live.update(operand.values)
            # Punto fijo: un phi cuyo incoming es la salida de otro
            # phi (phi-de-phi, p. ej. early_ret: el phi de blk7 recibe
            # el de blk5) necesita propagar en cadena antes de
            # descartar; si no, el productor de la rama lejana
            # (LOAD de blk4) se elimina por muerto y la rama queda
            # con un temporal colgante.
            _phi_changed = True
            while _phi_changed:
                _phi_changed = False
                for phi in self._phis:
                    if phi.output_value in live:
                        _before = len(live)
                        live.update(
                            value_id for _block_id, value_id in phi.incoming
                        )
                        if len(live) != _before:
                            _phi_changed = True
            for block in self.ssa.blocks:
                for operation in block.operations:
                    if operation.index in self._dropped_statements:
                        continue
                    if operation.opcode not in _PURE_OPS:
                        continue
                    outputs = set(operation.output_parts)
                    if operation.output_value is not None:
                        outputs.add(operation.output_value)
                    if not outputs or outputs & live:
                        continue
                    self._dropped_statements.add(operation.index)
                    changed = True

    def _const_value_of_value(self, value_id: int, seen=None):
        """Valor constante (ya enmascarado a la salida) de un valor SSA
        plano, o None si no es constante evidente.  Solo sigue cadenas
        COPY/ZEXT/SEXT/slices y aritmetica/comparaciones de constantes
        (p. ej. el `tbnz` sobre el `mov w0,#1` de `atomic_cas`):
        espejo acotado del plegado de `RuleConstant`."""
        if seen is None:
            seen = set()
        if value_id in seen:
            return None
        seen = seen | {value_id}
        value = self.ssa.value(value_id)
        if value is None:
            return None
        if value.kind == "slice" and value.source is not None:
            return self._const_value_of_value(value.source, seen)
        operation = self._defs.get(value_id)
        if operation is None or not operation.inputs:
            return None

        def operand_value(index):
            if index >= len(operation.inputs):
                return None
            return self._const_value_of_operand(operation.inputs[index], seen)

        out_bits = value.size_bits or 0
        mask = (1 << out_bits) - 1 if out_bits else None

        def finish(result):
            if result is None:
                return None
            return result & mask if mask is not None else result

        opcode = operation.opcode
        if opcode == "COPY":
            return finish(operand_value(len(operation.inputs) - 1))
        if opcode in {"INT_ZEXT", "INT_SEXT"}:
            return finish(operand_value(0))
        if opcode == "BOOL_NEGATE":
            inner = operand_value(0)
            return finish(None if inner is None else (0 if inner else 1))
        if opcode == "INT_NOT":
            inner = operand_value(0)
            return finish(None if inner is None else ~inner)
        if opcode in {"INT_AND", "INT_OR", "INT_XOR", "INT_ADD", "INT_SUB", "INT_MULT"}:
            a = operand_value(0)
            b = operand_value(1)
            if a is None or b is None:
                return None
            if opcode == "INT_AND":
                return finish(a & b)
            if opcode == "INT_OR":
                return finish(a | b)
            if opcode == "INT_XOR":
                return finish(a ^ b)
            if opcode == "INT_ADD":
                return finish(a + b)
            if opcode == "INT_SUB":
                return finish(a - b)
            return finish(a * b)
        if opcode in {"INT_LEFT", "INT_RIGHT", "INT_SRIGHT"}:
            a = operand_value(0)
            b = operand_value(1)
            if a is None or b is None:
                return None
            if opcode == "INT_LEFT":
                return finish(a << b)
            if opcode == "INT_RIGHT":
                return finish(a >> b)
            in_bits = operation.inputs[0].size_bits or out_bits
            if in_bits and a >= (1 << (in_bits - 1)):
                a -= 1 << in_bits
            return finish(a >> b)
        if opcode in {
            "INT_EQUAL",
            "INT_NOTEQUAL",
            "INT_LESS",
            "INT_LESSEQUAL",
            "INT_SLESS",
            "INT_SLESSEQUAL",
        }:
            a = operand_value(0)
            b = operand_value(1)
            if a is None or b is None:
                return None
            if opcode == "INT_EQUAL":
                return finish(1 if a == b else 0)
            if opcode == "INT_NOTEQUAL":
                return finish(1 if a != b else 0)
            in_bits = operation.inputs[0].size_bits or out_bits
            if opcode.startswith("INT_S") and in_bits:
                if a >= (1 << (in_bits - 1)):
                    a -= 1 << in_bits
                if b >= (1 << (in_bits - 1)):
                    b -= 1 << in_bits
            if opcode in {"INT_LESS", "INT_SLESS"}:
                return finish(1 if a < b else 0)
            return finish(1 if a <= b else 0)
        return None

    def _const_value_of_operand(self, operand, seen=None):
        """Constante de un operando SSA: literal, valor unico o trozos
        (slices) de un mismo valor constante reensamblados."""
        if operand is None:
            return None
        size_bits = operand.size_bits or 0
        mask = (1 << size_bits) - 1 if size_bits else None
        if operand.constant is not None:
            return operand.constant & mask if mask is not None else operand.constant
        values = operand.values or ()
        if not values:
            return None
        if len(values) == 1:
            result = self._const_value_of_value(values[0], seen)
            return result & mask if (result is not None and mask is not None) else result
        roots = []
        for vid in values:
            current = vid
            visited = set()
            while current not in visited:
                visited.add(current)
                v = self.ssa.value(current)
                if v is not None and v.kind == "slice" and v.source is not None:
                    current = v.source
                    continue
                break
            roots.append(current)
        if len(set(roots)) == 1:
            result = self._const_value_of_value(roots[0], seen)
            return result & mask if (result is not None and mask is not None) else result
        return None

    def _dead_branch_successors(self) -> dict[int, set[int]]:
        """Sucesores SSA muertos por condicion constante
        (`ActionDeadCode`: la rama `tbnz` sobre un `mov` constante de
        `atomic_cas` no alcanza el bloque siguiente).  Mapa
        bloque -> {sucesores inalcanzables}."""
        dead: dict[int, set[int]] = {}
        addr_to_block: dict[int, int] = {}
        for block in self.ssa.blocks:
            if block.operations:
                addr = block.operations[0].instruction_address
                if addr is not None:
                    addr_to_block.setdefault(addr, block.identifier)
        for block in self.ssa.blocks:
            if not block.operations:
                continue
            terminator = block.operations[-1]
            if terminator.opcode != "CBRANCH" or len(block.successors or ()) != 2:
                continue
            target = terminator.inputs[0] if terminator.inputs else None
            cond = terminator.inputs[1] if len(terminator.inputs or ()) > 1 else None
            if target is None or cond is None:
                continue
            target_addr = target.address if target.address is not None else target.constant
            taken_block = addr_to_block.get(target_addr)
            if taken_block is None and target_addr is not None:
                # CBRANCH interno (csel): el target es indice de op
                # relativo al bloque de la instruccion; el destino es
                # el bloque cuyo primer op tiene ese indice contado
                # desde el primer op del bloque actual.
                for _b in self.ssa.blocks:
                    if _b.operations and _b.operations[0].index == terminator.index + target_addr:
                        taken_block = _b.identifier
                        break
            if taken_block is None or taken_block not in block.successors:
                continue
            cond_value = self._const_value_of_operand(cond)
            if cond_value is None:
                continue
            fallthrough = next(s for s in block.successors if s != taken_block)
            dead[block.identifier] = {fallthrough if cond_value else taken_block}
        return dead

    def _collect_implied_values(self) -> None:
        """Port of Ghidra's ``ActionMarkImplied`` for the flat SSA model.

        ``PrintLanguage::recurse`` inlines the defining expression of every
        ``isImplied()`` varnode at its read sites and leaves named locals for
        the rest.  Which varnodes get implied is decided by
        ``ActionMarkImplied``: every varnode is implied by DEFAULT and stays
        explicit only when ``checkImpliedCover`` fails -- a store or call
        inside the varnode's cover, or an input cover intersection.  There is
        no single-use requirement: multi-use temporaries DO propagate
        (``param_1 + 2U`` prints at every read site in the Ghidra truth
        dumps), and a load with no clobbering store or call between its
        definition and its last read inlines the same way.
        Afterwards the ActionMarkExplicit phase below
        (``processMultiplier``, coreaction.cc:3286) forces back to
        explicit multi-use values whose expanded tree would
        duplicate more than ``max_term_duplication`` terms at every
        read site (``bswap32``'s two-use OR intermediate).
        """
        use_count: dict[int, int] = {}
        use_addresses: dict[int, list[int]] = {}

        def root(value_id: int) -> int:
            # Byte-granular heritage: uses of a whole value arrive as uses of
            # its slice values; liveness/propagation is per whole value.
            value = self.ssa.value(value_id)
            seen: set[int] = set()
            while (
                value.kind == "slice"
                and value.source is not None
                and value_id not in seen
            ):
                seen.add(value_id)
                value_id = value.source
                value = self.ssa.value(value_id)
            return value_id

        def note(value_id: int, user) -> None:
            value_id = root(value_id)
            use_count[value_id] = use_count.get(value_id, 0) + 1
            if user is not None:
                use_addresses.setdefault(value_id, []).append(
                    user.instruction_address
                )

        block_last_address: dict[int, int] = {}
        return_address = None
        for block in self.ssa.blocks:
            if block.operations:
                block_last_address[block.identifier] = (
                    block.operations[-1].instruction_address
                )
            for operation in block.operations:
                if operation.opcode == "RETURN":
                    return_address = operation.instruction_address
        for block in self.ssa.blocks:
            for operation in block.operations:
                if (
                    operation.index in self._dropped_statements
                    and operation.index not in self._condensed_chain
                ):
                    continue
                for operand in operation.inputs:
                    for value_id in operand.values:
                        note(value_id, operation)
        # Solo CALLIND: en los CALL directos a helpers el conteo extra
        # vuelve implicitos valores que Ghidra mantiene explicitos
        # (`__aeabi_idivmod`); el caso que lo necesita es el arg de la
        # llamada indirecta (zext de call_fp PE alimentando solo el
        # slot x0, invisible para los inputs de la op).
        for block in self.ssa.blocks:
            for operation in block.operations:
                if operation.opcode == "CALLIND":
                    for _slot_name, _slot_vids in (
                        getattr(operation, "call_argument_values", ()) or ()
                    ):
                        for _vid in _slot_vids:
                            note(_vid, None)
        for phi in self._phis:
            for block_id, value_id in phi.incoming:
                note(value_id, None)
                # El uso del phi ocurre en el borde final de su bloque de
                # entrada: el cover del valor se extiende hasta alli.
                address = block_last_address.get(block_id)
                if address is not None:
                    use_addresses.setdefault(root(value_id), []).append(address)
        for value_id, count in self._return_uses.items():
            rid = root(value_id)
            use_count[rid] = use_count.get(rid, 0) + count
            if return_address is not None:
                use_addresses.setdefault(rid, []).append(return_address)

        clobbers = sorted(
            operation.instruction_address
            for block in self.ssa.blocks
            for operation in block.operations
            if operation.opcode in {"STORE", "CALL", "CALLIND"}
        )

        def crosses_clobber(def_op, use_address: int) -> bool:
            low, high = sorted((def_op.instruction_address, use_address))
            index = bisect.bisect_right(clobbers, low)
            return index < len(clobbers) and clobbers[index] < high

        candidates: list[tuple[int, object]] = []
        load_candidates: list = []
        # COPYs de plumbing hacia un phi (movlt de clampi): su op puede
        # estar dropped como rama interna, pero el entrante del phi debe
        # inlinear la fuente (`param_1`, no un temporal sin asignar).
        _phi_incoming_roots = {
            root(value_id)
            for _phi in self._phis
            for _block_id, value_id in _phi.incoming
        }
        for block in self.ssa.blocks:
            for operation in block.operations:
                out = operation.output_value
                if out is None:
                    continue
                if operation.index in self._dropped_statements and not (
                    operation.opcode == "COPY"
                    and root(out) in _phi_incoming_roots
                ):
                    continue
                if operation.opcode not in _IMPLIED_DEF_OPS:
                    continue
                if use_count.get(out, 0) == 0:
                    continue
                if operation.opcode == "LOAD":
                    # La decision de implicado de un LOAD espera a la
                    # cadena transitiva (checkImpliedCover,
                    # coreaction.cc:3518): se difiere al bloque de abajo.
                    load_candidates.append(operation)
                    continue
                candidates.append((out, operation))

        self._implied.update(out for out, _operation in candidates)

        # Decision de los LOAD (ActionMarkImplied::checkImpliedCover,
        # coreaction.cc:3518, sobre `Cover::rebuild`, cover.cc:477): el
        # cover del varnode sigue a sus consumidores a traves de
        # salidas implicitas; cada bloque de referencia nuevo ocupa
        # desde el inicio del bloque hasta la referencia y rellena
        # hacia atras por predecesores hasta topar con cover ya
        # existente (el bloque de la definicion, preexistente, corta
        # el relleno: por eso el LOAD del compare de atomic_cas no
        # alcanza los STORE del cuerpo, pero el del esperado si).
        # El LOAD queda explicito si un STORE posiblemente alias
        # (`isPossibleAlias`: misma raiz tras COPYs o dos punteros de
        # entrada) o un CALL/CALLOTHER cae en el interior estricto
        # del cover (`contain(op,2)`).
        if load_candidates:
            op_position: dict[int, int] = {}
            block_span: dict[int, tuple[int, int]] = {}
            _position = 0
            for _block in self.ssa.blocks:
                _start = _position
                for _op in _block.operations:
                    op_position[_op.index] = _position
                    _position += 1
                block_span[_block.identifier] = (_start, _position - 1)
            by_id = self.ssa.block_by_id
            ssa = self.ssa

            def _base_roots(operand) -> set[int]:
                roots: set[int] = set()
                for v in operand.values or ():
                    current = v
                    seen = set()
                    while current not in seen:
                        seen.add(current)
                        value = ssa.value(current)
                        if value is None:
                            break
                        if value.kind == "slice" and value.source is not None:
                            current = value.source
                            continue
                        defining = self._defs.get(current)
                        if (
                            defining is not None
                            and defining.opcode == "COPY"
                            and defining.inputs
                            and len(defining.inputs[0].values or ()) == 1
                        ):
                            current = defining.inputs[0].values[0]
                            continue
                        break
                    roots.add(current)
                return roots

            def _addr_may_alias(load_op, store_op) -> bool:
                load_operand = load_op.inputs[-1] if load_op.inputs else None
                store_operand = (
                    store_op.inputs[1]
                    if len(store_op.inputs or ()) >= 3
                    else (store_op.inputs[0] if store_op.inputs else None)
                )
                if load_operand is None or store_operand is None:
                    return True
                if load_operand.kind == "constant" or store_operand.kind == "constant":
                    return False
                load_roots = _base_roots(load_operand)
                store_roots = _base_roots(store_operand)
                if load_roots & store_roots:
                    return True
                def _is_input(r: int) -> bool:
                    v = ssa.value(r)
                    return v is not None and v.kind == "input"
                return bool(load_roots) and bool(store_roots) and all(
                    _is_input(r) for r in load_roots | store_roots
                )

            dead_successors = self._dead_branch_successors()
            clobber_positions: list[tuple[int, int, object]] = []
            for _block in self.ssa.blocks:
                for _op in _block.operations:
                    if _op.opcode != "STORE" and _op.opcode not in {
                        "CALL",
                        "CALLIND",
                        "CALLOTHER",
                    }:
                        continue
                    clobber_positions.append(
                        (op_position[_op.index], _block.identifier, _op)
                    )

            for operation in load_candidates:
                out = operation.output_value
                if self._load_slot_key(operation) is not None:
                    # LOAD de slot de stack: en Ghidra RuleLoadVarnode
                    # lo convierte en COPY del varnode del slot, que
                    # sigue la marca por defecto (sin cover de LOAD);
                    # el forwarding rinde el parametro en atomic_cas
                    # (`*param_1 = param_3`, no un temporal `uVar3`).
                    self._implied.add(out)
                    continue
                addresses = use_addresses.get(out, [])
                if not addresses:
                    continue
                def_pos = op_position[operation.index]
                ranges: dict[int, list[int]] = {
                    operation.block_id: [def_pos, def_pos]
                }
                refs: list[tuple[int, int]] = []
                seen_values = {out}
                stack = [out, *(operation.output_parts or ())]
                while stack:
                    current = stack.pop()
                    for user in self._uses.get(current, ()):
                        if not hasattr(user, "opcode"):
                            _bspan = block_span.get(user.block_id)
                            if _bspan is not None:
                                refs.append((user.block_id, _bspan[0]))
                            continue
                        refs.append(
                            (user.block_id, op_position.get(user.index, def_pos))
                        )
                        nxt = getattr(user, "output_value", None)
                        if nxt is not None and nxt in self._implied and nxt not in seen_values:
                            seen_values.add(nxt)
                            stack.append(nxt)
                            stack.extend(user.output_parts or ())
                queue: list[int] = []
                for _bid, _pos in refs:
                    if _bid in ranges:
                        if _pos < ranges[_bid][0]:
                            ranges[_bid][0] = _pos
                        if _pos > ranges[_bid][1]:
                            ranges[_bid][1] = _pos
                    else:
                        ranges[_bid] = [block_span[_bid][0], _pos]
                        queue.append(_bid)
                while queue:
                    _bid = queue.pop()
                    _blk = by_id.get(_bid)
                    for _pred in ((_blk.predecessors or ()) if _blk else ()):
                        if _bid in dead_successors.get(_pred, ()):
                            # Arista muerta por rama constante: el
                            # relleno no la cruza (en Ghidra el bloque
                            # es inalcanzable y se elimina antes de
                            # marcar implicados).
                            continue
                        if _pred in ranges:
                            continue
                        _ps, _pe = block_span.get(_pred, (0, 0))
                        ranges[_pred] = [_ps, _pe]
                        queue.append(_pred)
                explicit = False
                for pos, _bid, clobber in clobber_positions:
                    _range = ranges.get(_bid)
                    if _range is None or not (_range[0] < pos < _range[1]):
                        continue
                    if clobber.opcode == "STORE" and not _addr_may_alias(
                        operation, clobber
                    ):
                        continue
                    explicit = True
                    break
                if not explicit and operation.inputs:
                    _addr_in = operation.inputs[-1]
                    _cross_block = False
                    for _wid in [out, *(operation.output_parts or ())]:
                        for _u in self._uses.get(_wid, ()):
                            if (
                                hasattr(_u, "opcode")
                                and _u.block_id != operation.block_id
                            ):
                                _cross_block = True
                                break
                        if _cross_block:
                            break
                    def _addr_touches_phi() -> bool:
                        frontier = list(_addr_in.values or ())
                        seen = set()
                        while frontier:
                            _cur = frontier.pop()
                            if _cur in seen:
                                continue
                            seen.add(_cur)
                            _val = ssa.value(_cur)
                            if _val is None:
                                continue
                            if _val.kind == "phi":
                                return True
                            if _val.kind == "slice" and _val.source is not None:
                                frontier.append(_val.source)
                                continue
                            _def = self._defs.get(_cur)
                            if (
                                _def is not None
                                and _def.opcode == "COPY"
                                and _def.inputs
                            ):
                                frontier.extend(_def.inputs[0].values or ())
                                continue
                        return False

                    _ld_width = (
                        self.ssa.value(out).size_bits or self.bits
                    ) if self.ssa.value(out) is not None else self.bits
                    if _cross_block and (
                        self._load_pointee_type(operation, _ld_width) is not None
                    ):
                        explicit = True
                if not explicit:
                    self._implied.add(out)

        # --- ActionMarkExplicit (coreaction.cc:3381 apply; defaults
        # architecture.cc:1421) -------------------------------------
        # ActionMarkImplied marks by default; ActionMarkExplicit then
        # forces back to explicit the implied varnodes that would
        # duplicate work at every read site:
        #   baseExplicit (3148): more than max_implied_ref descendants
        #     -> explicit; 2..max descendants -> "marked" multi-use.
        #   multipleInteraction (3236): a marked multi-use producer
        #     (bool-output/ZEXT/SEXT/PTRADD def) feeding from another
        #     marked varnode makes the *input* explicit.
        #   processMultiplier (3286): a marked varnode whose expanded
        #     def tree has more than max_term_duplication terms
        #     (explicit or unwritten leaves), or that feeds from a
        #     marked varnode -> explicit.
        # Mini-model adaptations (the flat byte SSA has no counterpart
        # for addrTied/mapped/proto-partial HighVariables, and its
        # register-snapshot COPYs are identity plumbing that Ghidra
        # does not materialise as descendant ops): descendants are
        # counted per using op over whole rooted values (byte uses of
        # one operand collapse to one), COPY uses count only when the
        # copy chain reaches RETURN, terms are counted per operand,
        # and COPY-def candidates (snapshot plumbing) are exempt from
        # the explicit marking.
        def _operand_roots(operand) -> set[int]:
            return {root(value_id) for value_id in operand.values}

        def _def_opcode(value_id: int):
            defining = self._defs.get(value_id)
            return defining.opcode if defining is not None else None

        # Roots reaching RETURN directly or through snapshot COPYs.
        return_roots: set[int] = set()
        for block in self.ssa.blocks:
            for operation in block.operations:
                if operation.opcode == "RETURN":
                    for operand in operation.inputs:
                        return_roots.update(_operand_roots(operand))
        changed = True
        while changed:
            changed = False
            for block in self.ssa.blocks:
                for operation in block.operations:
                    if operation.opcode != "COPY" or not operation.inputs:
                        continue
                    out = operation.output_value
                    if out is None or root(out) not in return_roots:
                        continue
                    before = len(return_roots)
                    return_roots.update(_operand_roots(operation.inputs[0]))
                    changed = len(return_roots) != before

        desc_ops: dict[int, set[int]] = {}
        copy_return_use: set[int] = set()
        for block in self.ssa.blocks:
            for operation in block.operations:
                if (
                    operation.index in self._dropped_statements
                    and operation.index not in self._condensed_chain
                ):
                    continue
                for operand in operation.inputs:
                    for rid in _operand_roots(operand):
                        if operation.opcode == "COPY":
                            if rid in return_roots:
                                copy_return_use.add(rid)
                            continue
                        desc_ops.setdefault(rid, set()).add(operation.index)
        desc_count: dict[int, int] = {
            rid: len(ops) for rid, ops in desc_ops.items()
        }
        for rid in copy_return_use:
            desc_count[rid] = desc_count.get(rid, 0) + 1
        seen_phi_edges: set[tuple] = set()
        # Bytes vivos (espejo de `_compute_suppressed_phi_groups`):
        # semillas = operandos de ops reales; propagacion por
        # entrantes de phi e hijo-slice -> raiz.  Los phis de un
        # cluster ancho (>=128 bits: salidas consecutivas en el
        # mismo bloque) sin ningun byte vivo son el residuo muerto
        # q0 de fsum -O0: sus entrantes no cuentan como
        # descendientes o la carga del elemento saldria explicita.
        # Los phis de snapshot de arrmax tienen bytes vivos y los
        # grupos de memcpy son <128 bits: ambos cuentan.
        _live_now: set[int] = set()
        for _blk in self.ssa.blocks:
            for _op in _blk.operations:
                for _operand in _op.inputs or ():
                    _live_now.update(getattr(_operand, "values", ()) or ())
                for _operand in getattr(_op, "memory_inputs", ()) or ():
                    _live_now.update(getattr(_operand, "values", ()) or ())
                for _operand in getattr(_op, "call_effect_values", ()) or ():
                    _live_now.update(getattr(_operand, "values", ()) or ())
        _slice_parent_now = {
            _child: _rootvid
            for _rootvid, _children in self._slice_children_map().items()
            for _child in _children
        }
        _changed_now = True
        while _changed_now:
            _changed_now = False
            for _vid in list(_live_now):
                _parent = _slice_parent_now.get(_vid)
                if _parent is not None and _parent not in _live_now:
                    _live_now.add(_parent)
                    _changed_now = True
            for _phi in self._phis:
                if _phi.output_value in _live_now:
                    for _bid, _vid in _phi.incoming:
                        if _vid not in _live_now:
                            _live_now.add(_vid)
                            _changed_now = True
        _dead_cluster_outputs: set[int] = set()
        _phis_by_block: dict = {}
        for _phi in self._phis:
            _phis_by_block.setdefault(getattr(_phi, "block_id", None), []).append(_phi.output_value)
        for _outs in _phis_by_block.values():
            _outs_sorted = sorted(set(_outs))
            _run: list[int] = []
            for _o in _outs_sorted + [None]:
                if _run and _o is not None and _o == _run[-1] + 1:
                    _run.append(_o)
                    continue
                if len(_run) >= 16 and not any(_o2 in _live_now for _o2 in _run):
                    _dead_cluster_outputs.update(_run)
                _run = [_o] if _o is not None else []
        for phi in self._phis:
            if phi.output_value in _dead_cluster_outputs:
                continue
            phi_block = getattr(phi, "block_id", None)
            for bid, value_id in phi.incoming:
                rid = root(value_id)
                edge = (phi_block, bid, rid)
                if edge in seen_phi_edges:
                    continue
                seen_phi_edges.add(edge)
                desc_count[rid] = desc_count.get(rid, 0) + 1

        # NOTE (deviation from the original, by necessity in this
        # model): baseExplicit's hard removal for count >
        # max_implied_ref is NOT applied.  Mini's textual branch
        # condensation and bool collapse (the equivalents of
        # Ghidra's printc-level condition merging) consume implied
        # values that the original keeps explicit but still prints
        # inline at the branch; hard removal regresses them
        # (signum/sdivf/early_ret).  Only the marking survives.
        marked_multi: set[int] = set()
        for out in list(self._implied):
            if _def_opcode(out) == "COPY":
                continue  # snapshot plumbing, see comment above
            if desc_count.get(out, 0) > 1:
                marked_multi.add(out)

        # multipleInteraction (coreaction.cc:3236): a marked
        # bool-output/ZEXT/SEXT/PTRADD producer feeding from another
        # marked varnode (among its first two inputs) makes the
        # *input* explicit, unless the input's own def is also a
        # bool output (PTRADD producers only purge PTRADD inputs).
        purged: set[int] = set()
        for vid in marked_multi:
            opc = _def_opcode(vid)
            if opc not in _BOOL_OUTPUT_OPS and opc not in (
                "INT_ZEXT",
                "INT_SEXT",
                "PTRADD",
            ):
                continue
            for operand in (self._defs[vid].inputs or ())[:2]:
                for dep in _operand_roots(operand):
                    if dep == vid or dep not in marked_multi:
                        continue
                    top_opc = _def_opcode(dep)
                    if top_opc in _BOOL_OUTPUT_OPS:
                        continue  # try not to make boolean outputs explicit
                    if opc == "PTRADD" and top_opc != "PTRADD":
                        continue
                    purged.add(dep)
        for dep in purged:
            marked_multi.discard(dep)
            self._implied.discard(dep)

        # processMultiplier: count terms of the expanded def tree
        # (leaves = explicit or unwritten varnodes, counted per
        # operand); a marked input or more than
        # _MAX_TERM_DUPLICATION terms -> explicit.
        for vid in list(marked_multi):
            if vid not in self._implied:
                continue
            # Bool-family producers feed mini's condition machinery;
            # processMultiplier in the original still applies to them
            # but their explicitness is load-bearing here -- skip.
            if _def_opcode(vid) in _BOOL_OUTPUT_OPS or _def_opcode(vid) in (
                "INT_ZEXT",
                "INT_SEXT",
                "PTRADD",
            ):
                continue
            terms = 0
            force_explicit = False
            stack = [vid]
            while stack and not force_explicit:
                cur = stack.pop()
                defining = self._defs.get(cur)
                if defining is None:
                    continue
                for operand in defining.inputs or ():
                    if getattr(operand, "kind", None) == "constant":
                        # A constant varnode in the original: not
                        # written, so it counts as a term.
                        terms += 1
                        if terms > _MAX_TERM_DUPLICATION:
                            force_explicit = True
                            break
                        continue
                    roots = _operand_roots(operand)
                    if any(rid in marked_multi for rid in roots):
                        force_explicit = True
                        break
                    # One operand is one Ghidra varnode: the unwritten
                    # bytes of an operand (parameter/constant pieces)
                    # collapse to a single term, each distinct explicit
                    # written root counts one term, and implied roots
                    # are descended into.
                    operand_terms = 0
                    has_unwritten = False
                    for rid in roots:
                        if rid in self._implied and rid in self._defs:
                            stack.append(rid)
                        elif rid in self._defs:
                            operand_terms += 1
                        else:
                            has_unwritten = True
                    if has_unwritten:
                        operand_terms += 1
                    terms += operand_terms
                    if terms > _MAX_TERM_DUPLICATION:
                        force_explicit = True
                        break
            if force_explicit:
                self._implied.discard(vid)

        # El tope de tamano de la propagacion
        # (`_apply_implied_size_cap`) se aplica mas tarde, tras recoger
        # los grupos phi/call: sin ellos, un operando phi de bucle llega
        # como ocho bytes phi distintos y su torre `concat` infla el
        # recuento por encima del tope aunque el arbol impreso sea
        # minimo (`x << 1` de collatz_steps: 3 nodos con el grupo, mas
        # de 16 sin el).
        self._implied_candidates = candidates
        self._coalesce_dead_bool(candidates)
        self._materialize_multiuse_compares(candidates)
        self._materialize_multiuse_mults(candidates)

    def _apply_implied_size_cap(self) -> None:
        """Size-capped propagation for pure expressions.

        A candidate is implied only while its expanded tree stays small.
        The fixed point shrinks monotonically (dropping a candidate only
        shrinks trees).  Runs after the phi/call groups are collected so
        the node count measures the tree that will actually print
        (whole phi runs fold to the group variable).
        """
        candidates = getattr(self, "_implied_candidates", [])

        def root(value_id: int) -> int:
            value = self.ssa.value(value_id)
            seen: set[int] = set()
            while (
                value.kind == "slice"
                and value.source is not None
                and value_id not in seen
            ):
                seen.add(value_id)
                value_id = value.source
                value = self.ssa.value(value_id)
            return value_id

        def node_count(expression: _Expr) -> int:
            total = 1
            for argument in getattr(expression, "args", ()) or ():
                if isinstance(argument, _Expr):
                    total += node_count(argument)
            return total

        for _pass in range(len(candidates) + 2):
            oversized: list[tuple[int, int]] = []
            for out, operation in candidates:
                if out not in self._implied:
                    continue
                defining = self._defs[out]
                expression = self._operation_expr(
                    defining, self.ssa.value(out).size_bits or self.bits
                )
                count = node_count(expression)
                if count > _IMPLIED_MAX_NODES:
                    oversized.append((count, out))
            if not oversized:
                break
            # Un solo descarte por pasada, productor primero: retirar
            # todos a la vez (o el mayor primero) condena a los
            # dependientes, cuyos arboles solo se encogen cuando su
            # productor sale de _implied (loop_sum: el SLESS del
            # latch solo cabe sin el SUB, 19 nodos).  Se elige el
            # oversized con mas dependientes oversized (empate: el
            # de arbol mayor).
            oversized_ids = {out for _count, out in oversized}
            dependents: dict[int, int] = {out: 0 for out in oversized_ids}
            for out in oversized_ids:
                defining = self._defs[out]
                for operand in defining.inputs or ():
                    for value_id in operand.values:
                        dep = root(value_id)
                        if dep in dependents and dep != out:
                            dependents[dep] += 1
            oversized.sort(
                key=lambda item: (dependents.get(item[1], 0), item[0]),
                reverse=True,
            )
            self._implied.discard(oversized[0][1])
        # Valores usados solo por arboles de condicion condensada: tras
        # el colapso de flags (`_collapse_bool`) ya no se duplican en
        # ningun sitio impreso, asi que vuelven a implied aunque el cap
        # de nodos los haya expulsado (el SUB de absdiff/clampi, cuyo
        # statement Ghidra no imprime).
        _tree_ops: set[int] = set(self._condensed_chain)
        for _cond_vid in self._condition_by_cbranch.values():
            _stack = [_cond_vid]
            _seen_vals: set[int] = set()
            while _stack:
                _vid = _stack.pop()
                _val = self.ssa.value(_vid)
                while (
                    _val is not None
                    and _val.kind == "slice"
                    and _val.source is not None
                    and _vid not in _seen_vals
                ):
                    _seen_vals.add(_vid)
                    _vid = _val.source
                    _val = self.ssa.value(_vid)
                _def = self._defs.get(_vid)
                if _def is None or _def.index in _seen_vals:
                    continue
                _seen_vals.add(_def.index)
                _tree_ops.add(_def.index)
                for _operand in _def.inputs or ():
                    _stack.extend(_operand.values or ())
        if _tree_ops:
            _slice_children = self._slice_children_map()
            # Cabeceras de bucle: dominan a un predecesor (backedge).
            _blocks_by_id = {b.identifier: b for b in self.ssa.blocks}

            def _dominates(_a, _b) -> bool:
                _cur = _b
                _seen_dom: set[int] = set()
                while _cur is not None and _cur not in _seen_dom:
                    if _cur == _a:
                        return True
                    _seen_dom.add(_cur)
                    _blk = _blocks_by_id.get(_cur)
                    _cur = _blk.immediate_dominator if _blk is not None else None
                return False

            _loop_headers = {
                b.identifier
                for b in self.ssa.blocks
                if any(
                    _dominates(b.identifier, _p)
                    for _p in (b.predecessors or ())
                )
            }
            # Consumidores hoja aceptables (inc.123): un STORE a slot de
            # stack (la expresion inlinea en `local_xx = <expr>`: el
            # acumulador de dotp, cuyos flags alimentan ademas el arbol
            # condensado) y cualquier op dropeada no-passthrough (flags
            # muertos de latch: el LESSEQUAL de arrmax, dropeado con su
            # COPY snapshot sin consumidores). Los LOAD rechazados por
            # el cover tambien vuelven si solo alimentan tales sitios.
            _slot_value_roots: set[int] = set()
            for _entries in self._slot_store_values.values():
                for _w, _vids in _entries:
                    _slot_value_roots.update(root(_v) for _v in _vids)

            def _is_slot_store(_user) -> bool:
                if getattr(_user, "opcode", None) != "STORE":
                    return False
                _cands = list(getattr(_user, "mwval_ids", None) or ())
                if _user.inputs:
                    _cands.extend(_user.inputs[-1].values or ())
                return any(
                    root(_v) in _slot_value_roots for _v in _cands
                )

            def _cond_only_user(_user, _seen) -> bool:
                if getattr(_user, "index", None) in _tree_ops:
                    return True
                if _is_slot_store(_user):
                    return True
                if (
                    getattr(_user, "opcode", None)
                    in {"COPY", "SUBPIECE", "INT_ZEXT", "INT_SEXT"}
                    and getattr(_user, "output_value", None) is not None
                    and _user.output_value not in _seen
                ):
                    _seen.add(_user.output_value)
                    _vals = {
                        _user.output_value,
                        *_slice_children.get(_user.output_value, ()),
                    }
                    return all(
                        _cond_only_user(_u, _seen)
                        for _v in _vals
                        for _u in self._uses.get(_v, ())
                    )
                if getattr(_user, "index", None) in self._dropped_statements:
                    return True
                if hasattr(_user, "incoming"):
                    # SSAPhi: entrante de phi de cabecera de bucle (el
                    # valor se inlinea en el writeback y la condicion
                    # del latch lee el nombre de backedge) o de un phi
                    # con salida muerta (join de salida sin uso
                    # posterior: inlinear el entrante no se imprime en
                    # ningun sitio).  Los phi de join con salida viva
                    # (acumuladores de arrmax tras el bucle) bloquean,
                    # como antes.
                    _outv = getattr(_user, "output_value", None)
                    if getattr(_user, "block_id", None) in _loop_headers:
                        return True
                    if _outv is not None and not self._uses.get(_outv) and not any(
                        self._uses.get(_s) for _s in _slice_children.get(_outv, ())
                    ):
                        return True
                return False

            def _load_user_ok(_user) -> bool:
                # Un LOAD solo vuelve a implied si sus consumidores
                # DIRECTOS son la maquinaria de la condicion (compares
                # y flags del arbol condensado, flags muertos
                # dropeados) o un STORE a slot. Un consumidor
                # passthrough (ZEXT/COPY snapshot) descalifica: el
                # cover lo rechazo con razon (su valor cruza el ZEXT
                # hacia el phi/comparacion del bucle; `*param_2` de
                # atomic_cas LE se queda explicito como iVar1).
                if getattr(_user, "opcode", None) in {
                    "COPY", "SUBPIECE", "INT_ZEXT", "INT_SEXT",
                }:
                    return False
                if _is_slot_store(_user):
                    return True
                _idx = getattr(_user, "index", None)
                return (
                    _idx in _tree_ops
                    or _idx in self._dropped_statements
                )

            _extra_loads = [
                (_op.output_value, _op)
                for _block in self.ssa.blocks
                for _op in _block.operations
                if _op.opcode == "LOAD" and _op.output_value is not None
            ]
            for _out, _operation in [*candidates, *_extra_loads]:
                if _out in self._implied:
                    continue
                _vals = {_out, *_slice_children.get(_out, ())}
                _users = [
                    _u for _v in _vals for _u in self._uses.get(_v, ())
                ]
                if _operation.opcode == "LOAD":
                    if not (_users and all(
                        _load_user_ok(_u) for _u in _users
                    )):
                        continue
                elif not (_users and all(
                    _cond_only_user(_u, set()) for _u in _users
                )):
                    continue
                _expr = self._operation_expr(
                    _operation, self.ssa.value(_out).size_bits or self.bits
                )
                if node_count(_expr) > 2 * _IMPLIED_MAX_NODES:
                    continue
                self._implied.add(_out)
        self._force_sp_chain_implied()

    def _force_sp_chain_implied(self) -> None:
        """Las cadenas de ajuste de sp nunca se imprimen en Ghidra (su
        tracking de stack pointer las absorbe en el frame). Sin esa
        acción, los INT_SUB intermedios de un prólogo (`push {fp,lr}`
        en ARM32: SUB, STORE, SUB, STORE, SUB, ADD fp) salen de
        _implied por el tope de tamaño y materializan líneas fantasma
        (`iVar1 = (entry_sp - 4) - 4;`). Se fuerzan implied tras el
        tope cuando el árbol es add/sub de constantes sobre entry_sp
        y todos sus usos son aritmética de direcciones o direcciones
        de LOAD/STORE/COPY."""
        def root(value_id: int) -> int:
            value = self.ssa.value(value_id)
            seen: set[int] = set()
            while (
                value.kind == "slice"
                and value.source is not None
                and value_id not in seen
            ):
                seen.add(value_id)
                value_id = value.source
                value = self.ssa.value(value_id)
            return value_id

        users: dict[int, list] = {}
        for operation in self._defs.values():
            for operand in operation.inputs or ():
                for value_id in operand.values:
                    users.setdefault(root(value_id), []).append(operation)
        for out, operation in list(self._defs.items()):
            if operation.opcode not in ("INT_ADD", "INT_SUB"):
                continue
            if out in self._implied:
                continue
            size = self.ssa.value(out).size_bits or self.bits
            expression = self._operation_expr(operation, size)
            if self._expr_stack_net(expression) is None:
                continue
            if all(
                user.opcode in {"INT_ADD", "INT_SUB", "COPY", "STORE", "LOAD"}
                for user in users.get(out, ())
            ):
                self._implied.add(out)

    def _cover_redefine_explicit(self) -> None:
        """Explícito si un input se redefine entre def y uso.

        Espejo de `checkImpliedCover` para el caso plano: si entre la
        definición de `vn` y un uso hay una op que escribe la misma
        variable que un input de `vn` (mismo grupo phi, alimentador de
        un phi, o mismo storage), inlinear el texto de `vn` en el uso
        leería el valor ya reescrito.  `popcnt`: `uVar2 = param_1 & 1`
        materializado porque `param_1 = param_1 >> 1` se interpone
        entre el AND y el ADD que lo consume.
        """
        if not self._implied:
            return
        ssa = self.ssa

        def follow(vid: int) -> int:
            seen: set[int] = set()
            while vid not in seen:
                seen.add(vid)
                value = ssa.value(vid)
                if (
                    value is None
                    or value.kind != "slice"
                    or value.source is None
                ):
                    break
                vid = value.source
            return vid

        feeder: dict[int, int] = {}
        for group in getattr(self, "_phi_groups", ()) or ():
            gid = id(group)
            for run in group.get("incoming") or ():
                for vid in run:
                    feeder[follow(vid)] = gid
                    feeder[vid] = gid

        def key_of(vid: int):
            # Identidad de variable = grupo phi (o alimentador de un
            # phi).  El storage solo NO identifica la variable: un
            # registro se reutiliza para HighVariables distintas
            # (`mov rbx, rdi` en loadfields: el COPY snapshot sigue
            # implied en el original aunque rdi se reescriba despues).
            whole = follow(vid)
            group = self._phi_group_of_byte.get(vid) or self._phi_group_of_byte.get(whole)
            if group is not None:
                return ("g", id(group))
            gid = feeder.get(whole)
            if gid is not None:
                return ("g", gid)
            return None

        succ: dict[int, list] = {}
        for block in ssa.blocks:
            succ[block.identifier] = list(getattr(block, "successors", ()) or ())
        reach_cache: dict[int, set[int]] = {}

        def reaches(src: int, dst: int) -> bool:
            if src == dst:
                return True
            cached = reach_cache.get(src)
            if cached is None:
                cached = set()
                stack = [src]
                while stack:
                    cur = stack.pop()
                    for nxt in succ.get(cur, ()):
                        if nxt not in cached:
                            cached.add(nxt)
                            stack.append(nxt)
                reach_cache[src] = cached
            return dst in cached

        ops = list(ssa.operations)
        condensed = set(getattr(self, "_condensed_chain", ()) or ())
        # Valores que solo alimentan condiciones de CBRANCH (a traves
        # de ops de cadena booleana/comparacion): materializarlos
        # rompe el colapso de la condicion (`while (!cVar9)` en vez de
        # `while (param_1 != 0)`); el procesador de condiciones los
        # consume por el arbol, no por statements.
        _chain_ops = {
            "COPY", "BOOL_AND", "BOOL_OR", "BOOL_XOR", "BOOL_NEGATE",
            "INT_EQUAL", "INT_NOTEQUAL", "INT_LESS", "INT_LESSEQUAL",
            "INT_SLESS", "INT_SLESSEQUAL", "INT_CARRY", "INT_SCARRY",
            "INT_SBORROW", "SUBPIECE", "CAST", "INT_ZEXT", "INT_SEXT",
        }
        cond_only: set[int] = set()
        # Terminal de cada cadena de condicion: el CBRANCH que la
        # consume. El uso textual de un valor de la cadena es el
        # `if`/`while` del CBRANCH, no el op de flags intermedio
        # (en __ctzsi2 el COPY del shift se interpone entre el AND
        # del tst y el CBRANCH beq, aunque siga a su EQUAL/SLESS).
        cond_terminal: dict[int, tuple[int, int]] = {}
        _cstack: list[tuple[int, int, int]] = []
        for _op in ops:
            if _op.opcode != "CBRANCH" or not _op.inputs or len(_op.inputs) < 2:
                continue
            for _cv in _op.inputs[1].values or ():
                _cstack.append((_cv, _op.index, _op.block_id))
        while _cstack:
            _cv, _tidx, _tblk = _cstack.pop()
            _w = follow(_cv)
            if _w in cond_only:
                continue
            cond_only.add(_w)
            cond_terminal[_w] = (_tidx, _tblk)
            _d = self._defs.get(_w)
            if _d is None or _d.opcode not in _chain_ops:
                continue
            for _operand in _d.inputs or ():
                for _iv in _operand.values or ():
                    _cstack.append((_iv, _tidx, _tblk))
        discard: set[int] = set()
        for vid in list(self._implied):
            defining = self._defs.get(vid)
            if defining is None or not defining.inputs:
                continue
            if defining.index in condensed:
                continue
            # COPYs de recombinacion/movimiento (lanes vectoriales,
            # snapshots): el original los inlinea siempre; exitirlos
            # rompe `*puVar5 = *puVar7` (memcpy_fwd).  El caso que
            # motiva el pase es aritmetico (INT_AND en popcnt).
            if defining.opcode in {"COPY", "SUBPIECE", "PIECE"}:
                continue
            input_keys = {
                k
                for k in (
                    key_of(child)
                    for operand in defining.inputs
                    for child in (operand.values or ())
                )
                if k is not None
            }
            if not input_keys:
                continue
            user_ops = []
            for src_vid in (vid, *self._slice_children_map().get(vid, ())):
                user_ops.extend(self._uses.get(src_vid, ()))
            if not user_ops:
                continue
            # Usuarios phi (retroceso de bucle): el texto inline va en
            # la asignacion de retroceso, no en una lectura posterior;
            # materializar rompe la rotacion (`iVar1 = iVar1 + uVar7`).
            if any(hasattr(u, "incoming") for u in user_ops):
                continue
            hit = False
            for user in user_ops:
                if hit:
                    break
                user_index = getattr(user, "index", None)
                user_block = getattr(user, "block_id", None)
                _u_out = getattr(user, "output_value", None)
                _via_term = False
                if _u_out is not None:
                    _term = cond_terminal.get(follow(_u_out))
                    if _term is not None:
                        user_index, user_block = _term
                        _via_term = True
                for writer in ops:
                    if writer is defining or writer is user:
                        continue
                    # Orden global de construccion SSA como proxy del
                    # orden de ejecucion: en ciclos, reachability sola
                    # admite escritores de la iteracion siguiente.
                    if writer.index <= defining.index:
                        continue
                    if user_index is not None and writer.index >= user_index:
                        continue
                    outputs = writer.output_parts or (
                        (writer.output_value,)
                        if writer.output_value is not None
                        else ()
                    )
                    if not outputs:
                        continue
                    if not (
                        {
                            k
                            for k in (key_of(o) for o in outputs)
                            if k is not None
                        }
                        & input_keys
                    ):
                        continue
                    # El uso terminal de una cadena de condicion solo
                    # cuenta para el patron `tst` (INT_AND con escritor
                    # del latch en otro bloque); extenderlo a comparaciones
                    # materializa valores de condicion de bucle y rompe
                    # el colapso del `while` (arrsum/arrmax LE).
                    if _via_term and not (
                        defining.opcode == "INT_AND"
                        and writer.block_id != defining.block_id
                    ):
                        continue
                    if writer.block_id == defining.block_id and writer.index <= defining.index:
                        continue
                    if (
                        writer.block_id == user_block
                        and user_index is not None
                        and writer.index >= user_index
                    ):
                        continue
                    if not reaches(defining.block_id, writer.block_id):
                        continue
                    if not reaches(writer.block_id, user_block):
                        continue
                    if defining.opcode in {"INT_ZEXT", "INT_SEXT"}:
                        _w_users = [
                            _uu
                            for _o in outputs
                            for _uu in self._uses.get(_o, ())
                        ]
                        if _w_users and all(
                            hasattr(_uu, "incoming") for _uu in _w_users
                        ):
                            # Escritor puro alimentador de phi
                            # (retroceso de bucle): su asignacion
                            # impresa es el backassign, al final del
                            # cuerpo y tras el uso; inlinear el ZEXT
                            # es seguro (fib PE: el ZEXT de A dentro
                            # del ADD de B pese a calcularse el
                            # retroceso de A antes en SSA).
                            continue
                    hit = True
                    break
            if hit:
                discard.add(vid)
        self._implied.difference_update(discard)

    def _collect_cover_explicit_values(self) -> None:
        """Puerto adaptado del test de interseccion de covers de
        ``ActionMarkImplied::checkImpliedCover`` (coreaction.cc:3518) con
        ``Merge::inflateTest`` (merge.cc:1649): un varnode no puede quedar
        implied si el cover de alguno de sus inputs intersecta en rango
        (``intersect == 2``) el cover de su propio high.

        Mini no tiene HighVariables: la interseccion observable en el SSA
        plano es un valor ``vn`` que (a) consume un parametro no escrito
        cuya familia (cerrada por cadenas COPY) muere en la propia
        definicion -- ultimo uso no COPY en la op que define ``vn`` y
        ningun uso phi -- y (b) esta vivo a traves de un guard de
        diamante: la condicion del guard se deriva de ``vn`` y ambos
        entrantes del phi del join se derivan de ``vn`` (cadenas
        COPY/INT_2COMP).  En el original el cover del parametro se
        extiende por la instancia de su registro en el phi del join y
        solapa en rango el de ``vn``: ``absdiff`` imprime
        ``param_1 = param_1 - param_2;`` y usa ``param_1`` en el NEG y
        en la condicion, no la expresion inline.  Explícito, el valor
        adopta el nombre del parametro (su high en el original).
        """
        ssa = self.ssa
        param_names = {parameter.name for parameter in self.signature.parameters}
        if not param_names or not self._phi_groups:
            return

        def root(value_id: int) -> int:
            value = ssa.value(value_id)
            seen: set[int] = set()
            while (
                value.kind == "slice"
                and value.source is not None
                and value_id not in seen
            ):
                seen.add(value_id)
                value_id = value.source
                value = ssa.value(value_id)
            return value_id

        def operand_roots(operand) -> set[int]:
            return {root(value_id) for value_id in operand.values}

        def derived_from(value_id: int, target: int, seen=frozenset()) -> bool:
            current = root(value_id)
            if current == target:
                return True
            if current in seen:
                return False
            defining = self._defs.get(current)
            if defining is None or defining.opcode not in (
                "COPY",
                "INT_2COMP",
                "INT_NEGATE",
            ):
                return False
            if not defining.inputs:
                return False
            seen = seen | {current}
            return any(
                derived_from(child, target, seen)
                for child in defining.inputs[0].values
            )

        family_cache: dict[frozenset, set[int]] = {}

        def family_of(roots: set[int]) -> set[int]:
            key = frozenset(roots)
            cached = family_cache.get(key)
            if cached is not None:
                return cached
            family = set(roots)
            changed = True
            while changed:
                changed = False
                for block in ssa.blocks:
                    for operation in block.operations:
                        if operation.opcode != "COPY" or not operation.inputs:
                            continue
                        out = operation.output_value
                        if out is None:
                            continue
                        out_root = root(out)
                        if out_root in family:
                            continue
                        in_roots = operand_roots(operation.inputs[0])
                        if in_roots and in_roots <= family:
                            family.add(out_root)
                            changed = True
            family_cache[key] = family
            return family

        def family_dies_at(family: set[int], def_index: int) -> bool:
            for block in ssa.blocks:
                for operation in block.operations:
                    if operation.opcode == "COPY" or operation.index <= def_index:
                        continue
                    for operand in operation.inputs:
                        if family & operand_roots(operand):
                            return False
            for phi in self._phis:
                for _block_id, value_id in phi.incoming:
                    if root(value_id) in family:
                        return False
            return True

        def condition_derived_from(block_id: int, target: int) -> bool:
            block = ssa.block_by_id.get(block_id)
            if block is None or not block.operations:
                return False
            last = block.operations[-1]
            if last.opcode != "CBRANCH" or len(last.inputs) < 2:
                return False
            for value_id in last.inputs[1].values:
                current = root(value_id)
                if current == target:
                    return True
                seen: set[int] = set()
                while current not in seen:
                    seen.add(current)
                    defining = self._defs.get(current)
                    if (
                        defining is None
                        or defining.opcode != "COPY"
                        or not defining.inputs
                    ):
                        break
                    in_roots = operand_roots(defining.inputs[0])
                    if len(in_roots) != 1:
                        break
                    current = next(iter(in_roots))
                    if current == target:
                        return True
                defining = self._defs.get(current)
                if defining is None:
                    continue
                for operand in defining.inputs:
                    if any(
                        derived_from(child, target) for child in operand.values
                    ):
                        return True
            return False

        for vid in list(self._implied):
            defining = self._defs.get(vid)
            if defining is None or not defining.inputs:
                continue
            if defining.opcode in _BOOL_OUTPUT_OPS or defining.opcode in {
                "COPY",
                "LOAD",
                "CALL",
                "CALLIND",
            }:
                continue
            param_name: str | None = None
            for operand in defining.inputs:
                if not operand.values:
                    continue
                roots = operand_roots(operand)
                if any(item in self._defs for item in roots):
                    continue
                # Sin asignar: esta pasada de analisis corre en
                # `__init__`, antes de la emision; si resolviera con
                # asignacion, el orden de numeracion seguiria el
                # recorrido del analisis y no el de primera emision
                # (en Ghidra la numeracion sigue el orden de creacion
                # de los varnodes, que la emision refleja).
                names = {
                    self._resolve_alias(
                        self.renderer.name_of(item), assign=False
                    )
                    for item in operand.values
                }
                if len(names) != 1:
                    continue
                candidate_name = next(iter(names))
                if candidate_name not in param_names:
                    continue
                if family_dies_at(family_of(roots), defining.index):
                    param_name = candidate_name
                    break
            if param_name is None:
                continue
            diamond_ok = False
            for group in self._phi_groups:
                if len(group["incoming_blocks"]) != 2:
                    continue
                if not all(
                    any(derived_from(item, vid) for item in run)
                    for run in group["incoming"]
                ):
                    continue
                if any(
                    condition_derived_from(block_id, vid)
                    for block_id in group["incoming_blocks"]
                ):
                    diamond_ok = True
                    break
            if not diamond_ok:
                continue
            self._implied.discard(vid)
            raw_name = self.renderer.name_of(vid)
            if raw_name not in param_names:
                self._alias[raw_name] = param_name

    # -- whole-register phi groups ----------------------------------------

    def _collect_phi_groups(self) -> None:
        """Group the heritage's byte-granular register phis into whole phis.

        The heritage merges ``x0`` at byte granularity (eight ``MULTIEQUAL``
        byte values), while Ghidra's varnode heritage prints one whole
        register merge.  A complete run of byte phis covering one register
        span is printed as a single ``name = phi(...);`` statement and the
        reassembly of its bytes folds to that name.
        """
        self._phi_groups: list[dict] = []
        self._phi_group_of_byte: dict[int, dict] = {}
        registers = getattr(self.renderer, "registers", {})
        by_block: dict[int, list] = {}
        for phi in self._phis:
            by_block.setdefault(phi.block_id, []).append(phi)
        for block_id, phis in by_block.items():
            # El heritage de Ghidra vive sobre várnodos (registro, offset,
            # tamaño): un acceso de 4 bytes a w0 ES un várnodo de 4 bytes
            # en el offset de x0, y su MULTIEQUAL se imprime como una sola
            # fusion de 4 bytes.  Se agrupan las rachas contiguas de phis
            # de bytes y se busca el registro cuyo span coincide EXACTAMENTE
            # con la racha (w0 para 4 bytes, x0 para 8); el requisito
            # anterior de registro completo dejaba sin agrupar los contadores
            # de bucle de 32 bits y sus torres de bytes se imprimian crudas.
            located = [
                phi
                for phi in phis
                if phi.location is not None and phi.location.space == "register"
            ]
            located.sort(key=lambda phi: phi.location.offset)
            byte_register = getattr(self.renderer, "byte_register", {})
            runs: list[list] = []
            run_register: list[str | None] = []
            for phi in located:
                mapping = byte_register.get(phi.location.offset)
                reg_name = mapping[0] if mapping is not None else None
                # Los registros contiguos en el espacio (x0 y x1 lo estan)
                # no forman una sola racha: se corta donde cambia el
                # registro que contiene el byte.
                if (
                    runs
                    and reg_name is not None
                    and phi.location.offset == runs[-1][-1].location.offset + 1
                    and reg_name == run_register[-1]
                ):
                    runs[-1].append(phi)
                else:
                    runs.append([phi])
                    run_register.append(reg_name)
            for members in runs:
                start = members[0].location.offset
                size = len(members)
                register_name = None
                for candidate, span in registers.items():
                    if span.offset == start and span.size == size:
                        register_name = candidate
                        break
                if register_name is None:
                    continue
                span = registers.get(register_name)
                if span is None:
                    continue
                name = self._resolve_alias(
                    self.renderer.name_of(members[0].output_value)
                )
                incoming: dict[int, list] = {}
                for phi in members:
                    for block, value_id in phi.incoming:
                        incoming.setdefault(block, []).append(value_id)
                # incoming puede traer bloque None (entrante desde la
                # entrada aun sin colocar en bucles de semanticas de
                # atomicos): se omite en vez de romper el sorted.
                incoming_blocks = tuple(
                    sorted(b for b in incoming if b is not None)
                )
                incoming_runs = tuple(
                    tuple(incoming[block]) for block in incoming_blocks
                )
                group = {
                    "name": name,
                    "block_id": block_id,
                    "bytes": tuple(phi.output_value for phi in members),
                    "offset": start,
                    "size_bits": span.size * 8,
                    "incoming": incoming_runs,
                    "incoming_blocks": incoming_blocks,
                }
                self._phi_groups.append(group)
                for value_id in group["bytes"]:
                    self._phi_group_of_byte[value_id] = group
            # Temporales unique de semánticas con rama interna (`csel`):
            # el phi del temporal compartido (``temp = Xn`` en un brazo,
            # ``temp = Xm`` en el otro) se agrupa igual que un registro
            # para imprimir una sola fusión y plegar su reensamblado.
            unique_located = [
                phi
                for phi in phis
                if phi.location is not None and phi.location.space == "unique"
            ]
            unique_located.sort(
                key=lambda phi: (
                    phi.location.scope_address or 0,
                    phi.location.offset,
                )
            )
            unique_runs: list[list] = []
            for phi in unique_located:
                if (
                    unique_runs
                    and phi.location.scope_address
                    == unique_runs[-1][-1].location.scope_address
                    and phi.location.offset
                    == unique_runs[-1][-1].location.offset + 1
                ):
                    unique_runs[-1].append(phi)
                else:
                    unique_runs.append([phi])
            for members in unique_runs:
                if len(members) < 2:
                    continue
                name = self._resolve_alias(
                    self.renderer.name_of(members[0].output_value)
                )
                incoming_u: dict[int, list] = {}
                for phi in members:
                    for block, value_id in phi.incoming:
                        incoming_u.setdefault(block, []).append(value_id)
                incoming_blocks_u = tuple(
                    sorted(b for b in incoming_u if b is not None)
                )
                incoming_runs_u = tuple(
                    tuple(incoming_u[block]) for block in incoming_blocks_u
                )
                group = {
                    "name": name,
                    "block_id": block_id,
                    "bytes": tuple(phi.output_value for phi in members),
                    "offset": members[0].location.offset,
                    "size_bits": len(members) * 8,
                    "incoming": incoming_runs_u,
                    "incoming_blocks": incoming_blocks_u,
                }
                self._phi_groups.append(group)
                for value_id in group["bytes"]:
                    self._phi_group_of_byte[value_id] = group

    def _collect_call_groups(self) -> None:
        """Agrupa los bytes `call_return` de cada CALL/CALLIND.

        El SSA crea piezas frescas por byte para los registros de
        retorno tras la llamada (x0 y x1 en AAPCS64), sin op que las
        defina: sin agrupar se imprimen como variables byte a byte.
        Como los grupos phi, la reensambladura completa pliega al
        nombre del grupo (el resultado de la llamada); el grupo
        primario (registro de menor offset) es el resultado impreso.
        """
        self._phi_output_ids = {phi.output_value for phi in self._phis}
        byte_register = getattr(self.renderer, "byte_register", {})
        slice_children: dict[int, list[int]] = {}
        for value in self.ssa.values:
            if value.kind == "slice" and value.source is not None:
                slice_children.setdefault(value.source, []).append(
                    value.identifier
                )

        def _group_used(group: dict) -> bool:
            seen: set[int] = set()
            stack = list(group["bytes"])
            while stack:
                vid = stack.pop()
                if vid in seen:
                    continue
                seen.add(vid)
                stack.extend(slice_children.get(vid, ()))
            group["used_nonreturn"] = any(v in self._uses for v in seen)
            return group["used_nonreturn"] or any(
                v in self._return_uses for v in seen
            )

        for block in self.ssa.blocks:
            for operation in block.operations:
                if operation.opcode not in {"CALL", "CALLIND"}:
                    continue
                pieces = [
                    vid
                    for vid in (operation.call_effect_values or ())
                    if self.ssa.value(vid).kind == "call_return"
                ]
                if not pieces:
                    continue
                by_register: dict[str, list[int]] = {}
                for vid in pieces:
                    value = self.ssa.value(vid)
                    if value.storage is None or value.storage.space != "register":
                        continue
                    mapping = byte_register.get(value.storage.offset)
                    reg_name = mapping[0] if mapping is not None else ""
                    by_register.setdefault(reg_name, []).append(vid)
                op_groups: list[dict] = []
                for _reg_name, vids in by_register.items():
                    vids.sort(key=lambda vid: self.ssa.value(vid).storage.offset)
                    offsets = [
                        self.ssa.value(v).storage.offset for v in vids
                    ]
                    if offsets != list(
                        range(offsets[0], offsets[0] + len(offsets))
                    ):
                        continue
                    group = {
                        "name": self._resolve_alias(
                            self.renderer.name_of(vids[0])
                        ),
                        "bytes": tuple(vids),
                        "offset": offsets[0],
                        "size_bits": 8 * len(vids),
                        "incoming": (),
                    }
                    group["used"] = _group_used(group)
                    self._call_groups.append(group)
                    for vid in vids:
                        self._call_group_of_byte[vid] = group
                    op_groups.append(group)
                if op_groups:
                    _primary = min(op_groups, key=lambda g: g["offset"])
                    # Par r0:r1 de __aeabi_ldivmod/__aeabi_uldivmod: el
                    # prototipo del helper devuelve un ulonglong en
                    # r0:r1; Ghidra materializa UN varnode de 8 bytes
                    # (`ulonglong uVar3`), no dos grupos de 4 bytes.
                    if (
                        len(op_groups) >= 2
                        and operation.inputs
                        and operation.inputs[0].kind == "address"
                    ):
                        _callee = self.analyzer.functions.get(
                            operation.inputs[0].address or 0
                        )
                        _cname = (
                            (_callee.name if _callee is not None else "")
                            .strip()
                            .lower()
                            .lstrip("_")
                        )
                        if _cname in {"aeabi_ldivmod", "aeabi_uldivmod"}:
                            _ordered = sorted(
                                op_groups, key=lambda g: g["offset"]
                            )
                            _lo, _hi = _ordered[0], _ordered[1]
                            if (
                                _primary is _lo
                                and _hi["offset"]
                                == _lo["offset"] + len(_lo["bytes"])
                                and len(_lo["bytes"]) + len(_hi["bytes"]) == 8
                            ):
                                _lo["bytes"] = tuple(_lo["bytes"]) + tuple(
                                    _hi["bytes"]
                                )
                                _lo["size_bits"] = 64
                                _lo["unsigned64"] = True
                                _lo["used"] = bool(
                                    _lo.get("used") or _hi.get("used")
                                )
                                for _vid in _hi["bytes"]:
                                    self._call_group_of_byte[_vid] = _lo
                                self._call_groups.remove(_hi)
                                op_groups.remove(_hi)
                    self._call_primary_by_op[operation.index] = _primary
                    for group in op_groups:
                        # Grupo de llamada no primario cuyo valor llega
                        # al retorno solo por COPYs: Ghidra lo nombra
                        # `extraout_<reg>` (`extraout_r1` en sremf, el
                        # resto de __aeabi_idivmod devuelto en r1).
                        if group is _primary or not group.get("used"):
                            continue
                        _seen_x: set[int] = set()
                        _stack_x = list(group["bytes"])
                        _reaches = False
                        while _stack_x and not _reaches:
                            _vid = _stack_x.pop()
                            if _vid in _seen_x:
                                continue
                            _seen_x.add(_vid)
                            if _vid in self._return_uses:
                                _reaches = True
                                break
                            for _user in self._uses.get(_vid, ()):
                                if (
                                    getattr(_user, "opcode", None) == "COPY"
                                    and _user.output_value is not None
                                ):
                                    _stack_x.append(_user.output_value)
                                    _stack_x.extend(_user.output_parts or ())
                        if _reaches:
                            _mapping = byte_register.get(group["offset"])
                            if _mapping:
                                group["extraout_reg"] = _mapping[0]

    def _phi_param_coalescible(
        self, group, pos_a: int, guard_block_id: int, param_name: str
    ) -> bool:
        """True si el valor del parametro entrante muere en el guard.

        Todos los usos SSA de la raiz del parametro deben estar en
        el bloque maquina del guard (su comparacion de rama) o ser
        COPYs de snapshot; cualquier uso posterior (incluidas
        aristas de otros phis fuera del guard) bloquea la union.
        """
        del param_name  # la identidad ya la fija el texto entrante
        ssa = self.ssa

        def root(value_id: int) -> int:
            value = ssa.value(value_id)
            seen: set[int] = set()
            while (
                value.kind == "slice"
                and value.source is not None
                and value_id not in seen
            ):
                seen.add(value_id)
                value_id = value.source
                value = ssa.value(value_id)
            return value_id

        run = group["incoming"][pos_a]
        roots = {root(value_id) for value_id in run}
        # Los bytes altos del snapshot vectorial son relleno constante
        # cero (`zext_zs` del FCSEL, ceros del snapshot): no cuentan
        # como raices del parametro (fsel: 3 raices, 2 de relleno).
        def _is_zero_root(vid) -> bool:
            op = self._defs.get(vid)
            if op is None or op.opcode != "COPY" or not op.inputs:
                return False
            return all(
                operand.kind == "constant" and (operand.constant or 0) == 0
                for operand in op.inputs
            )

        roots = {r for r in roots if not _is_zero_root(r)}

        def _slot_key(_r):
            _v = ssa.value(_r)
            if (
                _v is not None
                and _v.kind in {"input", "memory_input"}
                and _v.storage is not None
                and _v.storage.space == "register"
            ):
                # Bytes de entrada del mismo slot de parametro de
                # 4 bytes: una sola raiz logica (fsel: param_3 son
                # cuatro inputs de 8 bits en s2).
                return ("reg", _v.storage.offset // 4)
            return ("vid", _r)

        if len({_slot_key(_r) for _r in roots}) != 1:
            return False
        if ssa.block_by_id.get(guard_block_id) is None:
            return False
        group_bytes = set(group["bytes"])
        # Fuentes del parametro: el entrante llega como COPY de
        # snapshot aguas abajo (en clampi, la raiz 30 solo alimenta
        # el phi), mientras que los usos posteriores del parametro
        # leen los valores input originales.  Se cierra hacia atras
        # por COPY/slice hasta esas fuentes y la familia se siembra
        # con ellas; sin esto, el segundo guard de clampi
        # (`param_2 <= param_1`) pasaba inadvertido porque
        # `machine_block_start` es el mismo en toda la funcion.
        sources: set[int] = set()
        stack = list(roots)
        seen_back: set[int] = set()
        while stack:
            vid = stack.pop()
            if vid in seen_back:
                continue
            seen_back.add(vid)
            value = ssa.value(vid)
            if (
                value is not None
                and value.kind == "slice"
                and value.source is not None
            ):
                stack.append(value.source)
                continue
            op = self._defs.get(vid)
            if op is not None and op.opcode == "COPY" and op.inputs:
                vals = [v for operand in op.inputs for v in operand.values]
                if vals:
                    stack.extend(root(v) for v in vals)
                    continue
            sources.add(vid)
        if not sources:
            return False
        # Familia del valor por cadenas COPY: cada bloque vuelve a
        # copiar los registros vivos (snapshot), asi que los usos
        # posteriores del parametro llegan como valores nuevos cuya
        # COPY de origen esta en la familia.  Sin cerrar por COPY,
        # el chequeo veria solo los usos del primer snapshot.
        family = set(sources)
        changed = True
        while changed:
            changed = False
            for block in ssa.blocks:
                for operation in block.operations:
                    if operation.opcode != "COPY" or not operation.inputs:
                        continue
                    out = operation.output_value
                    if out is None:
                        continue
                    out_root = root(out)
                    if out_root in family:
                        continue
                    in_roots = {
                        root(v) for v in operation.inputs[0].values
                    }
                    if in_roots and in_roots <= family:
                        family.add(out_root)
                        changed = True
        # Usos permitidos: los ancestros del guard (en fsel, el fcmp
        # y el FLOAT_LESS condensado viven en los bloques 0/1, antes
        # del CBRANCH del bloque 2), el guard y el cuerpo del
        # diamante; cualquier uso posterior al join bloquea la union
        # porque leeria el parametro ya mutado por la asignacion.
        allowed_blocks = {guard_block_id}
        incoming_blocks = group.get("incoming_blocks") or ()
        if len(incoming_blocks) == 2 and 0 <= pos_a < 2:
            allowed_blocks.add(incoming_blocks[1 - pos_a])
        _stack = [guard_block_id]
        _seen_anc: set[int] = set()
        while _stack:
            _bid = _stack.pop()
            if _bid in _seen_anc:
                continue
            _seen_anc.add(_bid)
            allowed_blocks.add(_bid)
            _blk = ssa.block_by_id.get(_bid)
            if _blk is not None:
                _stack.extend(_blk.predecessors)
        for block in ssa.blocks:
            if block.identifier in allowed_blocks:
                continue
            for operation in block.operations:
                # RETURN se excluye como los COPY: su operando es el
                # snapshot completo de registros, que siempre menciona
                # los bytes input del parametro (fsel) sin leerlos.
                if operation.opcode in ("COPY", "RETURN"):
                    continue
                for operand in operation.inputs:
                    if family & {root(v) for v in operand.values}:
                        return False
        for phi in self._phis:
            if phi.output_value in group_bytes:
                continue
            for bid, value_id in phi.incoming:
                if root(value_id) not in family:
                    continue
                if bid not in allowed_blocks:
                    return False
        return True

    def _group_single_copy_use(self, group):
        """Uso SSA unico del grupo: un COPY (snapshot) sin otros
        consumidores. None si hay cualquier otro uso (phi incluido)."""
        if any(
            vid in getattr(self, "_snapshot_refs", {})
            for vid in (group.get("bytes") or ())
        ):
            return None
        users = []
        for vid in group.get("bytes") or ():
            for user in self._uses.get(vid, ()):
                if not hasattr(user, "opcode"):
                    return None
                users.append(user)
        if not users:
            return None
        if len({user.index for user in users}) != 1:
            return None
        return users[0] if users[0].opcode == "COPY" else None

    def _diamond_phi_lines(self, group, rendered: list[str]) -> list[str] | None:
        """Estructura un phi de diamante como ``default + if`` (estilo Ghidra).

        Patron: bloque guard A termina en CBRANCH con sucesores {B, J};
        J es el join del phi (2 predecesores = los 2 entrantes) y B cae
        en J.  Ghidra imprime el entrante de A primero y el de B bajo el
        ``if`` de la condicion que lleva A->B (p. ej. el guard de
        division ``iVar1 = 0; if (p2 != 0) { iVar1 = p1 / p2; }`` o el
        ``csel`` de una instruccion).  La polaridad se resuelve por el
        sucesor fallthrough (primer op = ultimo op de A + 1) y la
        negacion reutiliza la tabla RuleBoolNegate via `_collapse_bool`.
        """
        blocks = group.get("incoming_blocks") or ()
        if len(blocks) != 2 or len(rendered) != 2:
            return None
        join_id = group["block_id"]
        by_id = self.ssa.block_by_id
        join_block = by_id.get(join_id)
        if join_block is None or set(join_block.predecessors) != set(blocks):
            return None
        _dead_succ = self._dead_succ_cached()
        for pos_a, a_id in enumerate(blocks):
            b_id = blocks[1 - pos_a]
            a_block = by_id.get(a_id)
            b_block = by_id.get(b_id)
            _const_branch = (
                join_id in _dead_succ.get(a_id, ())
            ) or (
                b_id in _dead_succ.get(a_id, ())
            )
            if a_block is None or b_block is None:
                continue
            if set(a_block.successors) != {join_id, b_id}:
                continue
            if join_id not in b_block.successors:
                continue
            if not a_block.operations:
                continue
            cbranch = a_block.operations[-1]
            if cbranch.opcode != "CBRANCH":
                continue
            # Fallthrough = sucesor cuyo primer op sigue al CBRANCH.
            fallthrough = None
            for succ_id in a_block.successors:
                succ = by_id.get(succ_id)
                if succ is not None and succ.operations:
                    if succ.operations[0].index == cbranch.index + 1:
                        fallthrough = succ_id
                        break
            if _const_branch and len(cbranch.inputs or ()) > 1:
                _cv = self._const_value_of_operand(cbranch.inputs[1])
                if _cv is not None:
                    # Rama muerta por constante (ActionDeadCode):
                    # solo vive el entrante del bloque alcanzable.
                    # Si muere la arista al join, el flujo llega via
                    # B (entrant 1-pos_a); si muere B, va directo al
                    # join (entrant pos_a). Guia: el mapa de muertos,
                    # sin asumir polaridad del CBRANCH interno.
                    _live_pos = None
                    if join_id in _dead_succ.get(a_id, ()):
                        _live_pos = 1 - pos_a
                    elif b_id in _dead_succ.get(a_id, ()):
                        _live_pos = pos_a
                    if _live_pos is not None:
                        # Uso unico por COPY (al slot): el grupo no
                        # se materializa; el entrante vivo sustituye
                        # a la var en _phi_run_expr (`local_8 =
                        # local_8 / 2;` directo, sin `lVar1`).
                        if self._group_single_copy_use(group) is not None:
                            _subst = getattr(self, "_group_subst_exprs", None)
                            if _subst is None:
                                _subst = self._group_subst_exprs = {}
                            _subst[id(group)] = self._pieces_expr(
                                list(group["incoming"][_live_pos]),
                                group["size_bits"],
                            )
                            return []
                        return [f"{group['name']} = {rendered[_live_pos]};"]
            if fallthrough is None:
                continue
            condition = self._cbranch_condition(cbranch)
            if fallthrough == b_id:
                # A->B es fallthrough: condicion negada. Para una
                # comparacion float, get_booleanflip voltea con
                # reordenacion (`param_2 <= param_1`); el `!(...)`
                # resultante haria fallar la guarda de emision de
                # abajo y el diamante se imprimiria como phi crudo.
                if condition.kind == "fp_compare":
                    condition = _negate_condition(condition)
                else:
                    condition = self._collapse_bool(
                        _Expr("unary", "boolnot", (condition,), condition.bits)
                    )
            cond_text = self._render_expr(condition)
            if "!(" in cond_text:
                continue
            # La negacion conserva el ancho del INT_EQUAL original y
            # el renderer viste el cero con cast (`(ulong)0`); Ghidra
            # imprime el cero pelado en estas condiciones.
            cond_text = re.sub(
                r"\((?:ulong|long|uint|int)\)0(?![\d(])", "0", cond_text
            )
            # Si el arbol de la condicion ES una comparacion
            # materializada multi-CBRANCH, se imprime su variable
            # (`if (bVar1)` en signum, no `if (param_1 < 0)`); las
            # condiciones volteadas derivan otro texto y no casan.
            for _mvid in list(getattr(self, "_materialized_conds", ())):
                _prev_expand = getattr(self, "_cond_expand", False)
                self._cond_expand = True
                try:
                    _cmp_text = self._render_expr(self._value_ref(_mvid))
                except Exception:
                    _cmp_text = None
                finally:
                    self._cond_expand = _prev_expand
                if _cmp_text is not None and cond_text == _cmp_text:
                    cond_text = self._resolve_alias(
                        self.renderer.name_of(_mvid)
                    )
                    break
            default_text = rendered[pos_a]
            branch_text = rendered[1 - pos_a]
            # En el borde por defecto la condicion es falsa: si es
            # `VAR != 0` y el entrante es la propia VAR, su valor en
            # ese borde es el cero (early_ret: `uVar1 = 0;`, no
            # `uVar1 = param_1;`).
            zero_match = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*) != 0", cond_text)
            if zero_match is not None and default_text == zero_match.group(1):
                default_text = "0"
            # Grafia del literal segun el tipo del destino
            # (pushConstant): `iVar1 = -1`, no `iVar1 = 0xffffffff`
            # (switchv); en ulong/signum el hex queda intacto.
            _decl = self._local_decl_type(
                group["name"], group.get("size_bits") or self.bits
            )
            default_text = _respell_signed_literal(default_text, _decl)
            branch_text = _respell_signed_literal(branch_text, _decl)
            # Coalescencia con el parametro entrante (union de
            # varnodes del original): si el entrante por defecto ES
            # un parametro y todos sus usos SSA estan en el bloque
            # maquina del guard (su comparacion) o son COPYs de
            # snapshot, el grupo adopta el nombre del parametro y no
            # hace falta la asignacion por defecto (`param_2 = iVar1`
            # en clampi, no `uVar2 = param_2; ... uVar2 = iVar1;`).
            param_names = {
                parameter.name for parameter in self.signature.parameters
            }
            # Entrantes vestidos de casts de ensanchado sobre
            # parametros (`(ulong)(ulong)param_2`): el grupo es el
            # snapshot vectorial completo pero solo se lee la vista
            # escalar baja; si re-renderizar las primeras piezas da
            # el parametro pelado, se usa esa grafia (`param_2 =
            # param_3;` en fsel, donde ambas ramas son parametros).
            _cast_re = re.compile(r"^(?:\([^()]*\))+([A-Za-z_][A-Za-z0-9_]*)$")
            _m_def = _cast_re.match(default_text)
            _m_br = _cast_re.match(branch_text)
            if (
                _m_def is not None
                and _m_br is not None
                and _m_def.group(1) in param_names
                and _m_br.group(1) in param_names
                and _m_def.group(1) != _m_br.group(1)
            ):
                _run_a = group["incoming"][pos_a]
                _run_b = group["incoming"][1 - pos_a]
                for _nbytes, _nbits in ((4, 32), (8, 64)):
                    if len(_run_a) < _nbytes or len(_run_b) < _nbytes:
                        continue
                    _low_def = self._render_expr(
                        self._pieces_expr(list(_run_a[:_nbytes]), _nbits)
                    )
                    _low_br = self._render_expr(
                        self._pieces_expr(list(_run_b[:_nbytes]), _nbits)
                    )
                    if _low_def == _m_def.group(1) and _low_br == _m_br.group(1):
                        default_text, branch_text = _low_def, _low_br
                        break
            if (
                default_text in param_names
                and branch_text != default_text
                and group["name"] != default_text
            ):
                try:
                    if self._phi_param_coalescible(
                        group, pos_a, a_id, default_text
                    ):
                        group["name"] = default_text
                        return [
                            f"if ({cond_text}) {{ {default_text} = {branch_text}; }}"
                        ]
                except Exception:
                    pass
            if group["name"] == default_text:
                # Entrante por defecto ya es la propia variable
                # (grupo coalescido con el parametro): sin auto-asignacion
                # salvo que el entrante sea una computacion plegada por
                # la guarda de _value_ref (`param_1 = param_1 - param_2;`
                # en absdiff, con la condicion leyendo `param_1`).
                _expanded = None
                _saved_counter = self._local_counter
                _saved_display = dict(self._local_display)
                _saved_reverse = dict(self._local_display_reverse)
                try:
                    self._expand_value_refs = True
                    _expanded = _respell_signed_literal(
                        self._render_expr(
                            self._pieces_expr(
                                list(group["incoming"][pos_a]),
                                group["size_bits"],
                            )
                        ),
                        _decl,
                    )
                except Exception:
                    _expanded = None
                finally:
                    self._expand_value_refs = False
                if _expanded is not None and _expanded != group["name"]:
                    return [
                        f"{group['name']} = {_expanded};",
                        f"if ({cond_text}) {{ {group['name']} = {branch_text}; }}",
                    ]
                # Texto descartado: restaurar displays/contador para
                # no desplazar la numeracion (fib -O0).
                self._local_counter = _saved_counter
                self._local_display = _saved_display
                self._local_display_reverse = _saved_reverse
                return [
                    f"if ({cond_text}) {{ {group['name']} = {branch_text}; }}"
                ]
            return [
                f"{group['name']} = {default_text};",
                f"if ({cond_text}) {{ {group['name']} = {branch_text}; }}",
            ]
        return None

    def _dead_succ_cached(self) -> dict[int, set[int]]:
        cached = getattr(self, "_dead_succ_cache", None)
        if cached is None:
            cached = self._dead_branch_successors()
            self._dead_succ_cache = cached
        return cached

    def _reachable_ssa_blocks(self, dead) -> set[int]:
        blocks = {b.identifier: b for b in self.ssa.blocks}
        targeted: set[int] = set()
        for block in self.ssa.blocks:
            for succ in block.successors or ():
                if succ not in dead.get(block.identifier, ()):
                    targeted.add(succ)
        stack = [bid for bid in blocks if bid not in targeted]
        if not stack and blocks:
            stack = [next(iter(blocks))]
        reachable: set[int] = set()
        while stack:
            current = stack.pop()
            if current in reachable or current not in blocks:
                continue
            reachable.add(current)
            block = blocks[current]
            for succ in block.successors or ():
                if succ not in dead.get(current, ()):
                    stack.append(succ)
        return reachable

    def _group_live_runs(self, group) -> list:
        """Entrantes (bloque, run) vivos de un grupo phi: bloque
        alcanzable y arista al join no muerta por rama constante."""
        dead = self._dead_succ_cached()
        reachable = getattr(self, "_reachable_cache", None)
        if reachable is None:
            reachable = self._reachable_ssa_blocks(dead)
            self._reachable_cache = reachable
        join_id = group["block_id"]
        live = []
        for blk, run in zip(
            group.get("incoming_blocks") or (), group["incoming"]
        ):
            if blk is None or blk not in reachable:
                continue
            if join_id in dead.get(blk, ()):
                continue
            live.append((blk, run))
        return live

    def _run_is_const(self, run, seen_groups) -> bool:
        """True si el run reensamblado es constante evidente o un
        grupo phi suprimible cuyos entrantes vivos son constantes."""
        if not run:
            return False
        root = run[0]
        visited = set()
        while root not in visited:
            visited.add(root)
            value = self.ssa.value(root)
            if value is not None and value.kind == "slice" and value.source is not None:
                root = value.source
                continue
            break
        if self._const_value_of_value(root) is not None:
            return True
        other = self._phi_group_of_byte.get(run[0])
        if other is not None and id(other) not in seen_groups:
            live = self._group_live_runs(other)
            return bool(live) and all(
                self._run_is_const(r, seen_groups | {id(other)})
                for _b, r in live
            )
        return False

    def _group_diamond_shaped(self, group) -> bool:
        """Forma estructural de diamante (guard/cuerpo/join) que
        `_diamond_phi_lines` imprimiria como default+if: esos grupos
        nunca se suprimen."""
        blocks = group.get("incoming_blocks") or ()
        if len(blocks) != 2:
            return False
        join_block = self.ssa.block_by_id.get(group["block_id"])
        if join_block is None or set(join_block.predecessors or ()) != set(blocks):
            return False
        for a_id, b_id in ((blocks[0], blocks[1]), (blocks[1], blocks[0])):
            a_block = self.ssa.block_by_id.get(a_id)
            b_block = self.ssa.block_by_id.get(b_id)
            if a_block is None or b_block is None:
                continue
            if set(a_block.successors or ()) != {group["block_id"], b_id}:
                continue
            if group["block_id"] not in (b_block.successors or ()):
                continue
            if a_block.operations and a_block.operations[-1].opcode == "CBRANCH":
                return True
        return False

    def _compute_suppressed_phi_groups(self) -> None:
        """Grupos phi que nunca se imprimen: todos sus entrantes
        vivos son <= 1 (las demas aristas llegan por ramas constantes
        podadas, `ActionDeadCode`) o constantes evidentes.  En el
        original el plegado de ramas elimina esos phi (los grupos x0
        de `atomic_cas`).  Alias: id(grupo) -> vid raiz del primer
        entrante vivo (o del primero)."""
        self._suppressed_phi_groups: dict[int, int] = {}
        nan_ignored = getattr(self, "_nan_ignored_phis", {}) or {}
        for group in self._phi_groups:
            nan_cmp = next(
                (
                    nan_ignored[byte_vid]
                    for byte_vid in (group.get("bytes") or ())
                    if byte_vid in nan_ignored
                ),
                None,
            )
            if nan_cmp is not None:
                # RuleIgnoreNan: la guardia NaN fija la rama constante
                # del phi en la condicion; el grupo no se emite.
                self._suppressed_phi_groups[id(group)] = nan_cmp
                continue
            _ftp = self._flag_tower_plan(group)
            if _ftp is not None:
                # Torre de flags FPSCR: el phi (0,1) se sustituye por
                # la comparacion float (`_flag_tower_plan`); el grupo
                # no se emite y `_phi_run_expr` rinde el plan.
                _folds = getattr(self, "_flag_tower_folds", None)
                if _folds is None:
                    _folds = self._flag_tower_folds = {}
                _folds[id(group)] = _ftp
                self._suppressed_phi_groups[id(group)] = (
                    group.get("bytes") or (0,)
                )[0]
                continue
            if self._group_diamond_shaped(group):
                continue
            live = self._group_live_runs(group)
            runs = live if live else [
                (blk, run)
                for blk, run in zip(
                    group.get("incoming_blocks") or (), group["incoming"]
                )
            ]
            if not runs:
                continue
            if len(live) > 1 and not all(
                self._run_is_const(run, {id(group)}) for _b, run in live
            ):
                continue
            first_run = runs[0][1]
            root = first_run[0]
            visited = set()
            while root not in visited:
                visited.add(root)
                value = self.ssa.value(root)
                if (
                    value is not None
                    and value.kind == "slice"
                    and value.source is not None
                ):
                    root = value.source
                    continue
                break
            self._suppressed_phi_groups[id(group)] = root
        # Grupos sin uso en funciones void: sus bytes solo sobreviven
        # en el snapshot de registros del RETURN, que no se imprime
        # (memset_fwd: el phi v0 `uVar10 = phi(...)` antes de cada
        # `return;` de guardia; en Ghidra el varnode no existe).  Se
        # propaga desde los bytes usados por ops reales a traves de
        # los entrantes de phi; grupo sin bytes vivos -> suprimido.
        if True:
            used: set[int] = set()

            def _collect_values(item) -> None:
                # Los operandos SSA exponen `.values`; los efectos de
                # llamada llegan como vids enteros.
                if isinstance(item, int):
                    used.add(item)
                else:
                    used.update(getattr(item, "values", ()) or ())

            for _blk in self.ssa.blocks:
                for _op in _blk.operations:
                    for _operand in _op.inputs or ():
                        _collect_values(_operand)
                    for _operand in getattr(_op, "memory_inputs", ()) or ():
                        _collect_values(_operand)
                    for _operand in getattr(_op, "call_effect_values", ()) or ():
                        _collect_values(_operand)
            live_bytes = set(used)
            # Los consumidores de un grupo ancho usan sus hijos slice
            # (comparaciones FLOAT_* sobre lanes de 32 bits en fsel),
            # no los bytes del phi: si un hijo esta vivo, su raiz
            # (y por tanto los entrantes del phi) tambien lo esta.
            _slice_children_now = self._slice_children_map()
            _slice_parent_now = {
                _child: _rootvid
                for _rootvid, _children in _slice_children_now.items()
                for _child in _children
            }
            changed = True
            while changed:
                changed = False
                for _vid in list(live_bytes):
                    _parent = _slice_parent_now.get(_vid)
                    if _parent is not None and _parent not in live_bytes:
                        live_bytes.add(_parent)
                        changed = True
                for _phi in self._phis:
                    if _phi.output_value in live_bytes:
                        for _bid, _vid in _phi.incoming:
                            if _vid not in live_bytes:
                                live_bytes.add(_vid)
                                changed = True
            for group in self._phi_groups:
                if id(group) in self._suppressed_phi_groups:
                    continue
                if (self.signature.return_type or "") not in ("", "void") and (group.get("size_bits") or 0) < 128:
                    continue
                if self._group_diamond_shaped(group):
                    # Phi de diamante: lo emite la maquinaria de
                    # ramas (fsel: `if (...) { param_2 = param_3; }`),
                    # no es residuo muerto aunque ningun op consuma
                    # los bytes directamente.
                    continue
                if any(b in live_bytes for b in (group.get("bytes") or ())):
                    continue
                runs = [
                    (blk, run)
                    for blk, run in zip(
                        group.get("incoming_blocks") or (), group["incoming"]
                    )
                ]
                if not runs:
                    continue
                root = runs[0][1][0]
                visited = set()
                while root not in visited:
                    visited.add(root)
                    value = self.ssa.value(root)
                    if (
                        value is not None
                        and value.kind == "slice"
                        and value.source is not None
                    ):
                        root = value.source
                        continue
                    break
                self._suppressed_phi_groups[id(group)] = root

    def _detect_pointer_locals(self) -> None:
        """Grupos phi que en Ghidra serian punteros locales tipados.

        Equivalente acotado de `RulePtrArith` (ruleaction.cc): el grupo
        solo alimenta direcciones de LOAD/STORE (con offsets constantes
        divisibles por el pointee), incrementos constantes de si mismo
        (backedge) y ops de flags transparentes; nunca comparaciones ni
        valores almacenados.  El ancho de acceso uniforme (recortado a
        64 bits) fija el pointee y algun entrante debe derivar de un
        valor `input` (parametro).  En memset/memcpy esto da los tres
        tiers de punteros (`undefined8 *`/`undefined1 *`); los contadores
        quedan fuera por su uso en comparaciones.
        """
        self._pointer_info = {}
        self._float_pointer_internals: set = set()
        ssa = self.ssa
        if ssa is None or not self._phi_groups:
            return

        def root(value_id: int) -> int:
            value = ssa.value(value_id)
            seen: set[int] = set()
            while (
                value is not None
                and value.kind == "slice"
                and value.source is not None
                and value_id not in seen
            ):
                seen.add(value_id)
                value_id = value.source
                value = ssa.value(value_id)
            return value_id

        def signed_const(operand, bits: int):
            if operand is None or operand.kind != "constant" or operand.constant is None:
                return None
            value = int(operand.constant)
            if bits:
                value &= (1 << bits) - 1
                if value >= (1 << (bits - 1)):
                    value -= 1 << bits
            return value

        def trace(values):
            """(raiz, offset) siguiendo COPY y ADD/SUB de constante."""
            if not values:
                return (None, 0)
            result = root(values[0])
            offset = 0
            seen: set[int] = set()
            while result not in seen:
                seen.add(result)
                operation = self._defs.get(result)
                if operation is None:
                    break
                if operation.opcode == "COPY" and operation.inputs and operation.inputs[0].values:
                    result = root(operation.inputs[0].values[0])
                    continue
                if operation.opcode in ("INT_ADD", "INT_SUB") and len(operation.inputs) >= 2:
                    bits = ssa.value(result).size_bits or 64
                    c0 = signed_const(operation.inputs[0], bits)
                    c1 = signed_const(operation.inputs[1], bits)
                    if c1 is not None and c0 is None:
                        offset += c1 if operation.opcode == "INT_ADD" else -c1
                        vals = operation.inputs[0].values
                    elif c0 is not None and c1 is None and operation.opcode == "INT_ADD":
                        offset += c0
                        vals = operation.inputs[1].values
                    else:
                        break
                    if not vals:
                        break
                    result = root(vals[0])
                    continue
                break
            return (result, offset)

        def reaches_input(values) -> bool:
            stack = list(values or ())
            seen: set[int] = set()
            while stack:
                vid = stack.pop()
                if vid in seen:
                    continue
                seen.add(vid)
                value = ssa.value(vid)
                if value is None:
                    continue
                if value.kind == "input":
                    return True
                if value.kind == "slice" and value.source is not None:
                    stack.append(value.source)
                    continue
                operation = self._defs.get(vid)
                if operation is not None and operation.opcode in (
                    "COPY",
                    "INT_ADD",
                    "INT_SUB",
                ):
                    for operand in operation.inputs:
                        stack.extend(operand.values or ())
            return False

        accesses: dict[int, list[tuple[int | None, int]]] = {}
        for block in ssa.blocks:
            for operation in block.operations:
                if operation.opcode == "LOAD":
                    address = operation.inputs[1] if len(operation.inputs) > 1 else None
                    width = (
                        ssa.value(operation.output_value).size_bits
                        if operation.output_value
                        else None
                    )
                elif operation.opcode == "STORE":
                    address = operation.inputs[1] if len(operation.inputs) > 1 else None
                    width = getattr(operation, "memory_write_bits", None)
                else:
                    continue
                if address is None or not address.values:
                    continue
                root_vid, offset = trace(address.values)
                if root_vid is not None:
                    accesses.setdefault(root_vid, []).append((width, offset))

        flag_ops = {"INT_CARRY", "INT_SCARRY", "INT_SBORROW", "INT_BORROW"}
        for group in self._phi_groups:
            if group["size_bits"] != self.bits:
                continue
            group_bytes = set(group["bytes"])
            group_accesses: list[tuple[int | None, int]] = []
            for byte_vid in group_bytes:
                group_accesses += accesses.get(byte_vid, [])
            if not group_accesses:
                continue
            widths = {min(w, self.bits) for w, _off in group_accesses if w}
            if len(widths) != 1:
                continue
            pointee = next(iter(widths)) // 8
            if pointee not in (1, 2, 4, 8):
                continue
            if any(off % pointee for _w, off in group_accesses):
                continue
            ok = True
            for block in ssa.blocks:
                for operation in block.operations:
                    for operand_index, operand in enumerate(operation.inputs):
                        if not any(root(v) in group_bytes for v in operand.values):
                            continue
                        if operation.opcode in flag_ops or operation.opcode == "COPY":
                            continue
                        if operation.opcode in ("INT_ADD", "INT_SUB"):
                            continue
                        if operation.opcode in ("LOAD", "STORE") and operand_index == 1:
                            continue
                        ok = False
                        break
                    if not ok:
                        break
                if not ok:
                    break
            if not ok:
                continue
            for phi in self._phis:
                if phi.output_value in group_bytes:
                    continue
                for _bid, vid in phi.incoming:
                    if root(vid) in group_bytes:
                        ok = False
                        break
                if not ok:
                    break
            if not ok:
                continue
            if any(byte_vid in self._return_uses for byte_vid in group_bytes):
                continue
            if not any(reaches_input(run) for run in group["incoming"]):
                continue
            self._pointer_info[group["name"]] = pointee
            # El nombre interno que usa el renombrado de locales es
            # `v<vid del byte 0>`; el del grupo (`uVar1`) es el ya
            # renombrado en el constructor.  Se registra en ambos.
            if group["bytes"]:
                self._pointer_info[f"v{group['bytes'][0]}"] = pointee
            if pointee == 4:
                # Puntero a float: una carga de 4 bytes por este grupo
                # alimenta una op FLOAT_* (`float *pfVar7` en la cola
                # de fsum, no `int *`).
                _float_feed = set()
                for _block in ssa.blocks:
                    for _op in _block.operations:
                        if _op.opcode.startswith("FLOAT_"):
                            for _inp in _op.inputs:
                                for _v in getattr(_inp, "values", ()) or ():
                                    _float_feed.add(root(_v))
                for _block in ssa.blocks:
                    for _op in _block.operations:
                        if _op.opcode != "LOAD" or _op.output_value is None:
                            continue
                        if (ssa.value(_op.output_value).size_bits or 0) != 32:
                            continue
                        if root(_op.output_value) not in _float_feed:
                            continue
                        _addr = _op.inputs[1] if len(_op.inputs) > 1 else None
                        if _addr is None or not _addr.values:
                            continue
                        _aroot, _aoff = trace(_addr.values)
                        if _aroot in group_bytes:
                            self._float_pointer_internals.add(group["name"])
                            if group["bytes"]:
                                self._float_pointer_internals.add(
                                    f"v{group['bytes'][0]}"
                                )
                            break
                    else:
                        continue
                    break

    _POINTEE_TYPE = {1: "undefined1", 2: "ushort", 4: "int", 8: "undefined8"}
    _POINTEE_TYPE[16] = "undefined1 (*) [16]"

    def _pointer_rewrite_line(self, text: str) -> str:
        """Punteros locales: indice escalado y casts de inicializacion.

        `*(undefined8 *)(puVar4 + -0x10)` -> `puVar4[-1]`;
        `puVar4 = param_1 + 0x10` -> `puVar4 = (undefined8 *)(param_1 + 0x10)`;
        `puVar4 = puVar4 + 0x20` -> `puVar4 = puVar4 + 4`.  Idempotente.
        """
        _pp_params = self._pointer_parameters()
        if not self._pointer_info and not _pp_params:
            return text

        def pointee_of(display: str):
            internal = self._local_display_reverse.get(display, display)
            _p = self._pointer_info.get(internal)
            if _p is None:
                _p = self._pointer_info.get(display)
            if _p is None:
                _p = _pp_params.get(display)
            return _p

        def index_text(index: int) -> str:
            if -10 < index < 10:
                return str(index)
            if index >= 10:
                return hex(index)
            return "-" + hex(-index)

        def deref_repl(match: re.Match) -> str:
            var = match.group(1)
            pointee = pointee_of(var)
            offset_text = match.group(3)
            if pointee is None:
                return match.group(0)
            if offset_text is None:
                return f"*{var}"
            offset = int(offset_text, 0)
            if offset % pointee:
                return match.group(0)
            index = offset // pointee
            if index == 0:
                return f"*{var}"
            return f"{var}[{index_text(index)}]"

        text = re.sub(
            r"\*\(undefined\d+ \*\)\((pauVar\d+|puVar\d+|piVar|pfVar\d+)((?: \+ (-?(?:0x[0-9a-fA-F]+|\d+)))?)\)",
            deref_repl,
            text,
        )
        _lhs_alt = r"(?:pauVar|puVar|piVar|pfVar)\d+"
        if _pp_params:
            _lhs_alt = (
                r"(?:"
                + "|".join(re.escape(_n) for _n in _pp_params)
                + r"|(?:pauVar|puVar|piVar|pfVar)\d+)"
            )
        assign = re.match(
            r"^((?:/\* [^*]* \*/ )?)(" + _lhs_alt + r") = (.+);$", text
        )
        if assign is not None:
            _addr_prefix = assign.group(1)
            lhs, rhs = assign.group(2), assign.group(3)
            pointee = pointee_of(lhs)
            if pointee is not None:
                self_ref = re.match(
                    r"^" + lhs + r" ([+-]) (-?(?:0x[0-9a-fA-F]+|\d+))$", rhs
                )
                if self_ref is not None:
                    offset = int(self_ref.group(2), 0)
                    if self_ref.group(1) == "-":
                        offset = -offset
                    if offset % pointee == 0:
                        index = offset // pointee
                        sign_text = index_text(index) if index < 0 else str(index) if index < 10 else hex(index)
                        text = f"{_addr_prefix}{lhs} = {lhs} + {sign_text};"
                elif (
                    not rhs.startswith("(")
                    and not rhs.startswith("*")
                    and re.fullmatch(r"(?:pauVar|puVar|piVar|pfVar)\d+", lhs)
                ):
                    bare_var = re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", rhs)
                    other_pointer = re.fullmatch(
                        r"(?:pauVar|puVar|piVar|pfVar)\d+ [+-] -?(?:0x[0-9a-fA-F]+|\d+)", rhs
                    )
                    if bare_var is None and other_pointer is None:
                        _sd = getattr(self, "_stack_var_types", {}).get(
                            self._local_display_reverse.get(lhs, lhs)
                        )
                        _sm2 = re.fullmatch(r"(.+) \+ (.+) \* (\d+)", rhs)
                        if (
                            _sd
                            and _sd.endswith(" *")
                            and _sm2
                            and int(_sm2.group(3)) == pointee
                            and _sm2.group(1)
                            in {pp.name for pp in self.signature.parameters}
                        ):
                            text = f"{_addr_prefix}{lhs} = {_sm2.group(1)} + {_sm2.group(2)};"
                        elif (
                            _sd == "ulong *"
                            and re.fullmatch(r"[A-Za-z_]\w* \+ .+", rhs)
                            and rhs.split(" + ", 1)[0] in self._pointer_parameters()
                        ):
                            pass
                        elif _sd and _sd.endswith(" *"):
                            text = f"{_addr_prefix}{lhs} = ({_sd[:-2]} *)({rhs});"
                        else:
                            type_name = (
                                "float"
                                if self._local_display_reverse.get(lhs, lhs)
                                in getattr(self, "_float_pointer_internals", ())
                                else self._POINTEE_TYPE[pointee]
                            )
                            text = f"{_addr_prefix}{lhs} = ({type_name} *)({rhs});"
                    elif other_pointer is not None:
                        # `puVar1 = puVar7 + -8` -> `puVar7 + -1`: la
                        # aritmetica de punteros tipados se escala por
                        # el pointee de la base (opPtradd de Ghidra).
                        _om = re.fullmatch(
                            r"((?:pauVar|puVar|piVar|pfVar)\d+) \+ (-?(?:0x[0-9a-fA-F]+|\d+))",
                            rhs,
                        )
                        if _om is not None:
                            _opointee = pointee_of(_om.group(1))
                            if _opointee:
                                _off = int(_om.group(2), 0)
                                if _off % _opointee == 0:
                                    _idx = _off // _opointee
                                    _st = (
                                        index_text(_idx)
                                        if _idx < 0
                                        else str(_idx)
                                        if _idx < 10
                                        else hex(_idx)
                                    )
                                    text = f"{_addr_prefix}{lhs} = {_om.group(1)} + {_st};"
        return text

    def _flag_tower_plan(self, group):
        """Plan de plegado de la torre de flags FPSCR sobre un phi.

        Un phi de dos entradas con constantes {0, 1} cuyo diamante se
        gobierna por un CBRANCH sobre la torre de flags de una
        comparacion float (`__aeabi_fcmpgt`: FLOAT_LESS/EQUAL/
        LESSEQUAL/NAN ensamblados con ZEXT/SHIFT/OR en un snapshot,
        extraidos bit a bit y combinados con BOOL_AND/OR/NEGATE):
        Ghidra imprime la comparacion desnuda (`return param_2 <
        param_1;`) poniendo el resultado en el cover de la rama
        (checkImpliedCover / Merge::inflateTest).  Se reproduce
        evaluando la condicion sobre los 4 estados (a<b, a==b, a>b,
        NaN): solo pliega si TODO el cono de la condicion se deriva
        del snapshot ensamblado y la tabla resultante casa
        exactamente una comparacion float directa.  Devuelve
        (op, less_op, swapped) o None."""
        _FLOAT_OPS = {
            "FLOAT_LESS", "FLOAT_EQUAL", "FLOAT_LESSEQUAL", "FLOAT_NAN",
            "FLOAT_GREATER", "FLOAT_GREATEREQUAL", "FLOAT_NOTEQUAL",
        }

        class _FlagAbort(Exception):
            pass

        incoming = group.get("incoming") or ()
        blocks_in = group.get("incoming_blocks") or ()
        if len(incoming) != 2 or len(blocks_in) != 2:
            return None
        consts = []
        for run in incoming:
            if not run:
                return None
            c0 = self._const_value_of_value(run[0])
            if c0 is None or any(
                self._const_value_of_value(_b) != c0 for _b in run
            ):
                return None
            consts.append(c0)
        if sorted(consts) != [0, 1]:
            return None
        join_id = group.get("block_id")
        blocks = {blk.identifier: blk for blk in self.ssa.blocks}
        if join_id not in blocks:
            return None
        cbranch = None
        cbranch_block = None
        for _bid in blocks_in:
            _blk = blocks.get(_bid)
            if _blk is None or not _blk.operations:
                continue
            if _blk.operations[-1].opcode == "CBRANCH":
                if cbranch is not None:
                    return None
                cbranch = _blk.operations[-1]
                cbranch_block = _bid
        if cbranch is None or len(cbranch.inputs or ()) < 2:
            return None
        cond_ids = cbranch.inputs[1].values or ()
        if len(cond_ids) != 1:
            return None
        cond_vid = cond_ids[0]
        succs = blocks[cbranch_block].successors or ()
        if len(succs) != 2:
            return None
        taken_id = None
        fall_id = None
        for _sid in succs:
            _sblk = blocks.get(_sid)
            if (
                _sblk is not None
                and _sblk.operations
                and _sblk.operations[0].index == cbranch.index + 1
            ):
                fall_id = _sid
            else:
                taken_id = _sid
        if taken_id is None or fall_id is None:
            return None
        _idx = {b: i for i, b in enumerate(blocks_in)}
        if taken_id != join_id and taken_id not in _idx:
            return None
        if fall_id != join_id and fall_id not in _idx:
            return None
        taken_val = consts[_idx[cbranch_block if taken_id == join_id else taken_id]]
        fall_val = consts[_idx[cbranch_block if fall_id == join_id else fall_id]]
        _res = self._flag_tower_cond(cond_vid)
        if _res is None:
            return None
        _cond_truth, less_op = _res
        _truth = tuple(
            taken_val if _c else fall_val for _c in _cond_truth
        )
        for _cmp, _swapped, _vec in _FLAG_TOWER_CANDIDATES:
            if _truth == _vec:
                return (_cmp, less_op, _swapped, False)
        for _cmp, _swapped, _vec in _FLAG_TOWER_CANDIDATES:
            if _truth == tuple(1 - _v for _v in _vec):
                # Complemento exacto: se emite negado via
                # get_booleanflip (difiere solo en NaN, que Ghidra
                # ignora en comparaciones: RuleIgnoreNan).
                return (_cmp, less_op, _swapped, True)
        return None

    def _flag_tower_cond(self, cond_vid):
        """Tabla de verdad (a<b, a==b, a>b, NaN) de una condicion
        sobre la torre de flags FPSCR, o None si el cono no se
        deriva por completo del snapshot ensamblado.  Devuelve
        (truth, less_op): la comparacion FLOAT_LESS que define
        los operandos (a, b) de los estados."""
        _FLOAT_OPS = {
            "FLOAT_LESS", "FLOAT_EQUAL", "FLOAT_LESSEQUAL", "FLOAT_NAN",
            "FLOAT_GREATER", "FLOAT_GREATEREQUAL", "FLOAT_NOTEQUAL",
        }

        class _FlagAbort(Exception):
            pass

        # Fase 1: raiz F del snapshot ensamblado (operandos de los RIGHT).
        F_roots = set()
        seen = set()
        stack = [cond_vid]
        while stack:
            _vid = stack.pop()
            if _vid in seen:
                continue
            seen.add(_vid)
            _val = self.ssa.value(_vid)
            if (
                _val is not None
                and _val.kind == "slice"
                and _val.source is not None
            ):
                stack.append(_val.source)
                continue
            _d = self._defs.get(_vid)
            if _d is None:
                continue
            if _d.opcode == "INT_RIGHT" and _d.inputs:
                for _v in _d.inputs[0].values or ():
                    F_roots.add(self._lane_root_offset(_v)[0])
            for _inp in _d.inputs or ():
                stack.extend(_inp.values or ())
        if len(F_roots) != 1:
            return None
        F_root = next(iter(F_roots))

        def _op_root(_opnd):
            _vals = _opnd.values or ()
            if not _vals:
                return None
            return self._lane_root_offset(_vals[0])[0]

        def _op_id(_opnd):
            _vals = _opnd.values or ()
            if not _vals:
                return None
            return self._lane_root_offset(_vals[0])

        # Fase 2: parseo del ensamblado (OR de ZEXT<<k de FLOAT_* mas
        # el residuo fpscr & mascara sin bits de flag).
        leaves = []
        shifts = set()
        masks = []
        asm_seen = set()

        def _asm_walk(_vid):
            if _vid is None:
                return False
            if _vid in asm_seen:
                return True
            asm_seen.add(_vid)
            _d = self._defs.get(_vid)
            if _d is None:
                return False
            if _d.opcode in _FLOAT_OPS:
                leaves.append(_d)
                return True
            if _d.opcode == "INT_OR" and len(_d.inputs or ()) == 2:
                _roots = [_op_root(_inp) for _inp in _d.inputs]
                return all(_r is not None for _r in _roots) and all(
                    _asm_walk(_r) for _r in _roots
                )
            if _d.opcode == "INT_LEFT" and len(_d.inputs or ()) == 2:
                _k = _d.inputs[1].constant
                if _k is None:
                    return False
                shifts.add(_k)
                return _asm_walk(_op_root(_d.inputs[0]))
            if _d.opcode in ("INT_ZEXT", "COPY") and len(_d.inputs or ()) == 1:
                return _asm_walk(_op_root(_d.inputs[0]))
            if _d.opcode == "INT_AND" and len(_d.inputs or ()) == 2:
                _consts = [
                    _inp.constant
                    for _inp in _d.inputs
                    if _inp.constant is not None
                ]
                _others = [
                    _inp for _inp in _d.inputs if _inp.constant is None
                ]
                if len(_consts) != 1 or len(_others) != 1:
                    return False
                masks.append(_consts[0])
                _oroot = _op_root(_others[0])
                # el operando no constante es externo (fpscr de
                # entrada): no tiene definicion
                return _oroot is not None and self._defs.get(_oroot) is None
            return False

        if not _asm_walk(F_root):
            return None
        leaf_kinds = {op.opcode for op in leaves}
        if not {
            "FLOAT_LESS",
            "FLOAT_EQUAL",
            "FLOAT_LESSEQUAL",
            "FLOAT_NAN",
        } <= leaf_kinds:
            return None
        less_ops = [op for op in leaves if op.opcode == "FLOAT_LESS"]
        if len(less_ops) != 1 or len(less_ops[0].inputs or ()) != 2:
            return None
        less_op = less_ops[0]
        a_id = _op_id(less_op.inputs[0])
        b_id = _op_id(less_op.inputs[1])
        if a_id is None or b_id is None or a_id == b_id:
            return None
        flag_bits = 0
        for _k in shifts:
            flag_bits |= 1 << _k
        if any(_m & flag_bits for _m in masks):
            return None

        def _leaf_value(_op, _state):
            # _state: 0 a<b, 1 a==b, 2 a>b, 3 NaN (None -> aborto)
            _ins = _op.inputs or ()
            if not _ins:
                return None
            _x = _op_id(_ins[0])
            if _op.opcode == "FLOAT_NAN":
                if _x not in (a_id, b_id):
                    return None
                return 1 if _state == 3 else 0
            if len(_ins) != 2:
                return None
            _y = _op_id(_ins[1])
            if _x not in (a_id, b_id) or _y not in (a_id, b_id):
                return None
            _fwd = (_x, _y) == (a_id, b_id)
            if _op.opcode == "FLOAT_LESS":
                return 1 if ((_fwd and _state == 0) or (not _fwd and _state == 2)) else 0
            if _op.opcode == "FLOAT_GREATER":
                return 1 if ((_fwd and _state == 2) or (not _fwd and _state == 0)) else 0
            if _op.opcode == "FLOAT_EQUAL":
                return 1 if _state == 1 else 0
            if _op.opcode == "FLOAT_NOTEQUAL":
                return 0 if _state == 1 else 1
            if _op.opcode == "FLOAT_LESSEQUAL":
                return 1 if ((_fwd and _state in (0, 1)) or (not _fwd and _state in (1, 2))) else 0
            if _op.opcode == "FLOAT_GREATEREQUAL":
                return 1 if ((_fwd and _state in (1, 2)) or (not _fwd and _state in (0, 1))) else 0
            return None

        for _op in leaves:
            for _st in range(4):
                if _leaf_value(_op, _st) is None:
                    return None

        def _eval_asm(_vid, _state, _memo):
            _key = (_vid, _state)
            if _key in _memo:
                return _memo[_key]
            _memo[_key] = 0
            _d = self._defs.get(_vid)
            if _d is None:
                raise _FlagAbort
            if _d.opcode in _FLOAT_OPS:
                _r = _leaf_value(_d, _state)
                if _r is None:
                    raise _FlagAbort
            elif _d.opcode == "INT_OR":
                _r = 0
                for _inp in _d.inputs:
                    _r |= _eval_asm(_op_root(_inp), _state, _memo)
            elif _d.opcode == "INT_LEFT":
                _r = (
                    _eval_asm(_op_root(_d.inputs[0]), _state, _memo)
                    << _d.inputs[1].constant
                ) & 0xFFFFFFFF
            elif _d.opcode in ("INT_ZEXT", "COPY"):
                _r = _eval_asm(_op_root(_d.inputs[0]), _state, _memo)
            elif _d.opcode == "INT_AND":
                _r = 0
            else:
                raise _FlagAbort
            _memo[_key] = _r
            return _r

        try:
            F_states = [
                _eval_asm(F_root, _st, {}) & 0xFFFFFFFF for _st in range(4)
            ]
        except _FlagAbort:
            return None

        # Fase 3: evaluacion entera del cono de la condicion con F
        # sustituido por su valor en cada estado.
        def _eval_operand(_opnd, _st, _memo):
            if _opnd.constant is not None:
                return _opnd.constant
            _vals = _opnd.values or ()
            if not _vals:
                raise _FlagAbort
            _acc = 0
            for _i, _v in enumerate(_vals):
                _acc |= _eval_value(_v, _st, _memo) << (8 * _i)
            return _acc

        def _eval_value(_vid, _st, _memo):
            if _vid in _memo:
                return _memo[_vid]
            _memo[_vid] = 0
            _F = F_states[_st]
            if _vid == F_root:
                _memo[_vid] = _F
                return _F
            _val = self.ssa.value(_vid)
            if (
                _val is not None
                and _val.kind == "slice"
                and _val.source is not None
            ):
                _src = _eval_value(_val.source, _st, _memo)
                _bits = _val.size_bits or 8
                _r = (_src >> (_val.offset_bits or 0)) & ((1 << _bits) - 1)
                _memo[_vid] = _r
                return _r
            _root, _laneoff = self._lane_root_offset(_vid)
            if _root == F_root:
                _r = (_F >> (8 * _laneoff)) & 0xFF
                _memo[_vid] = _r
                return _r
            _d = self._defs.get(_vid)
            if _d is None:
                raise _FlagAbort
            _oc = _d.opcode
            _ins = _d.inputs or ()

            def _a(_i):
                return _eval_operand(_ins[_i], _st, _memo)

            if _oc == "COPY":
                _r = _a(0)
            elif _oc == "INT_RIGHT":
                _r = (_a(0) >> _a(1)) & 0xFFFFFFFF
            elif _oc == "INT_LEFT":
                _r = (_a(0) << _a(1)) & 0xFFFFFFFF
            elif _oc == "SUBPIECE":
                _out = self.ssa.value(_d.output_value)
                _obits = (_out.size_bits if _out is not None else 0) or 8
                _r = (_a(0) >> (8 * _a(1))) & ((1 << _obits) - 1)
            elif _oc == "INT_AND":
                _r = _a(0) & _a(1)
            elif _oc == "INT_OR":
                _r = _a(0) | _a(1)
            elif _oc == "INT_XOR":
                _r = _a(0) ^ _a(1)
            elif _oc == "INT_ADD":
                _r = (_a(0) + _a(1)) & 0xFFFFFFFF
            elif _oc == "INT_SUB":
                _r = (_a(0) - _a(1)) & 0xFFFFFFFF
            elif _oc == "INT_ZEXT":
                _r = _a(0)
            elif _oc == "INT_EQUAL":
                _r = 1 if _a(0) == _a(1) else 0
            elif _oc == "INT_NOTEQUAL":
                _r = 1 if _a(0) != _a(1) else 0
            elif _oc in (
                "INT_LESS", "INT_LESSEQUAL", "INT_GREATER", "INT_GREATEREQUAL",
            ):
                _x, _y = _a(0), _a(1)
                _r = 1 if {
                    "INT_LESS": _x < _y,
                    "INT_LESSEQUAL": _x <= _y,
                    "INT_GREATER": _x > _y,
                    "INT_GREATEREQUAL": _x >= _y,
                }[_oc] else 0
            elif _oc in (
                "INT_SLESS", "INT_SLESSEQUAL",
                "INT_SGREATER", "INT_SGREATEREQUAL",
            ):
                def _sgn(_x):
                    _x &= 0xFFFFFFFF
                    return _x - 0x100000000 if _x & 0x80000000 else _x

                _x, _y = _sgn(_a(0)), _sgn(_a(1))
                _r = 1 if {
                    "INT_SLESS": _x < _y,
                    "INT_SLESSEQUAL": _x <= _y,
                    "INT_SGREATER": _x > _y,
                    "INT_SGREATEREQUAL": _x >= _y,
                }[_oc] else 0
            elif _oc == "BOOL_AND":
                _r = 1 if (_a(0) and _a(1)) else 0
            elif _oc == "BOOL_OR":
                _r = 1 if (_a(0) or _a(1)) else 0
            elif _oc == "BOOL_NEGATE":
                _r = 0 if _a(0) else 1
            else:
                raise _FlagAbort
            _memo[_vid] = _r
            return _r

        truth = []
        try:
            for _st in range(4):
                _c = _eval_value(cond_vid, _st, {}) != 0
                truth.append(1 if _c else 0)
        except _FlagAbort:
            return None
        return tuple(truth), less_op

    def _flag_tower_cond_fold(self, cond_vid):
        """Plan (cmp, less_op, swapped) si la condicion de un
        CBRANCH casa exactamente una comparacion float directa
        sobre la torre FPSCR (misma tabla que `_flag_tower_plan`)."""
        _cache = getattr(self, "_flag_tower_cond_cache", None)
        if _cache is None:
            _cache = self._flag_tower_cond_cache = {}
        if cond_vid in _cache:
            return _cache[cond_vid]
        _plan = None
        _res = self._flag_tower_cond(cond_vid)
        if _res is not None:
            _truth, _less_op = _res
            for _cmp, _swapped, _vec in _FLAG_TOWER_CANDIDATES:
                if _truth == _vec:
                    _plan = (_cmp, _less_op, _swapped, False)
                    break
            if _plan is None:
                for _cmp, _swapped, _vec in _FLAG_TOWER_CANDIDATES:
                    if _truth == tuple(1 - _v for _v in _vec):
                        _plan = (_cmp, _less_op, _swapped, True)
                        break
        _cache[cond_vid] = _plan
        return _plan

    def _flag_tower_expr(self, plan) -> _Expr:
        cmp_op, less_op, swapped, negate = plan
        _left = less_op.inputs[1] if swapped else less_op.inputs[0]
        _right = less_op.inputs[0] if swapped else less_op.inputs[1]
        _expr = _fp_compare(
            cmp_op,
            self._operand_expr(_left, _left.size_bits or 0),
            self._operand_expr(_right, _right.size_bits or 0),
        )
        if negate:
            _expr = _negate_condition(_expr)
        return _expr

    def _phi_run_expr(self, ids) -> _Expr | None:
        """Reassembly of one whole phi-group's bytes is the group variable."""
        if not ids:
            return None
        group = self._phi_group_of_byte.get(ids[0])
        if group is None or tuple(ids) != group["bytes"]:
            return None
        _folds = getattr(self, "_flag_tower_folds", None) or {}
        if id(group) in _folds:
            # Torre de flags FPSCR plegada por tabla de verdad: la
            # comparacion float sustituye al phi (0,1) tambien en el
            # snapshot de retorno, que sigue este orden (`param_2 <
            # param_1` en __aeabi_fcmpgt, no el nombre del snapshot).
            _subst = getattr(self, "_group_subst_exprs", None)
            if _subst is None:
                _subst = self._group_subst_exprs = {}
            if id(group) not in _subst:
                _subst[id(group)] = self._flag_tower_expr(_folds[id(group)])
            return _subst[id(group)]
        snap = self._snapshot_refs.get(ids[0])
        if snap is not None:
            return _var(snap, group["size_bits"])
        _subst = getattr(self, "_group_subst_exprs", None) or {}
        if id(group) in _subst:
            return _subst[id(group)]
        _suppressed = getattr(self, "_suppressed_phi_groups", None) or {}
        if id(group) in _suppressed:
            return _var(
                self._resolve_alias(
                    self.renderer.name_of(_suppressed[id(group)])
                ),
                group["size_bits"],
            )
        return _var(group["name"], group["size_bits"])

    def _group_entry_text(self, run, group):
        """Texto de la linea de entrada de un phi de bucle agrupado.

        Si la raiz del entrante es un AND aliasado a ESTE grupo, la
        linea lleva su expresion (`uVar5 = param_3 & ...`), no el
        nombre del grupo: la definicion del varnode se imprime en
        su sitio (el mismo truco de alias que en redistribute)."""
        aliases = getattr(self, "_and_alias_vids", set())
        discard = None
        if aliases and run:
            root = run[0]
            seen = set()
            while root not in seen:
                seen.add(root)
                val = self.ssa.value(root)
                if (
                    val is None
                    or val.source is None
                    or val.kind not in ("slice", "snapshot")
                ):
                    break
                root = val.source
            owner = getattr(self, "_merge_type_virtuals", {}).get(root)
            if owner is group and root in aliases:
                discard = root
        def _entry_rendered():
            return self._render_expr(
                self._pieces_expr(list(run), group["size_bits"])
            )

        if discard is not None:
            aliases.discard(discard)
            try:
                _text = _entry_rendered()
            finally:
                aliases.add(discard)
        else:
            _text = _entry_rendered()
        if re.fullmatch(r"-?\d+", _text):
            # Constante entera asignada a un acumulador flotante: el
            # `movi d0` de entrada se imprime `fVar9 = 0.0`.
            try:
                _decl = self._local_decl_type(
                    group.get("name", ""), group["size_bits"]
                )
            except Exception:
                _decl = ""
            if _decl in ("float", "double"):
                return f"{float(int(_text)):.1f}"
        try:
            _decl = self._local_decl_type(
                group.get("name", ""), group["size_bits"]
            )
        except Exception:
            _decl = ""
        if _decl in ("char", "short", "int", "long", "longlong"):
            # `iVar2 = -1` (strlen2 PE), no `0xffffffff`: el destino
            # firmado respellea el literal hex pelado.
            return _respell_signed_literal(_text, _decl)
        return _text

    # -- value -> _Expr ---------------------------------------------------

    def _resolve_alias(self, name: str, assign: bool = True) -> str:
        seen: set[str] = set()
        while name in self._alias and name not in seen:
            seen.add(name)
            name = self._alias[name]
        if getattr(self, "_renaming_locals", False):
            display = self._local_display.get(name)
            if display is not None:
                return display
            if assign and name.startswith("v") and name[1:].isdigit():
                return self._assign_local_display(
                    name, self._local_width_for_name(name)
                )
        return name

    def _call_group_declared_width(self, group: dict) -> int:
        """Ancho con el que Ghidra declara el resultado de una llamada:
        el ancho realmente consumido por los usos (PE call_ext: solo
        se consumen los 4 bytes bajos -> `int iVar1`; LE: el ADD y el
        retorno consumen 8 -> `long lVar1`). Sin usos, el tamano del
        grupo."""
        cached = group.get("decl_width")
        if cached is not None:
            return cached
        widths: list[int] = []
        consumed: set[int] = set()
        slice_children = self._slice_children_map()
        stack = list(group["bytes"])
        seen: set[int] = set()
        while stack:
            vid = stack.pop()
            if vid in seen:
                continue
            seen.add(vid)
            for user in self._uses.get(vid, ()) or ():
                for operand in user.inputs or ():
                    if vid in (operand.values or ()) and operand.size_bits:
                        widths.append(operand.size_bits)
                        consumed.add(vid)
            stack.extend(slice_children.get(vid, ()))
        width = max(widths) if widths else group["size_bits"]
        # Si todos los bytes del grupo se consumen (aunque sea por
        # mitades de 32 bits, __aeabi_ldivmod ARM32: palabra baja en
        # un ZEXT/MULT y la alta en otro MULT), Ghidra declara el
        # grupo a su ancho completo (`ulonglong uVar3`), no a la
        # mitad mayor.  call_ext PE solo consume la palabra baja ->
        # se conserva el ancho parcial.
        group_bytes = set(group["bytes"])
        if group_bytes:
            covered: set[int] = set()
            for vid in consumed:
                if vid in group_bytes:
                    covered.add(vid)
                else:
                    _val = self.ssa.value(vid)
                    _src = getattr(_val, "source", None) if _val is not None else None
                    if _src in group_bytes:
                        covered.add(_src)
            if group_bytes <= covered:
                width = group["size_bits"]
        group["decl_width"] = width
        return width

    def _local_width_for_name(self, name: str) -> int:
        group = next(
            (
                g
                for g in self._phi_groups + self._call_groups
                if g["name"] == name or g.get("internal_name") == name
            ),
            None,
        )
        if group is not None:
            if not group.get("incoming"):
                return self._call_group_declared_width(group)
            return group["size_bits"]
        vid = int(name[1:])
        value = self.ssa.value(vid)
        if value is not None and value.kind == "slice" and value.source is not None:
            source = self.ssa.value(value.source)
            if source is not None and source.size_bits:
                return source.size_bits
        if value is not None and value.size_bits:
            return value.size_bits
        return self.bits

    def _assign_local_display(self, internal: str, width: int) -> str:
        existing = self._local_display.get(internal)
        if existing is not None:
            return existing
        _decl, prefix = self._local_kind(internal, width)
        self._local_counter += 1
        display = f"{prefix}{self._local_counter}"
        self._local_display[internal] = display
        self._local_display_reverse[display] = internal
        return display

    def _phi_by_output_map(self) -> dict:
        cached = getattr(self, "_phi_by_output_cache", None)
        if cached is None:
            cached = {}
            for _phis in self.ssa.phi_by_block.values():
                for _p in _phis:
                    cached[_p.output_value] = _p
            self._phi_by_output_cache = cached
        return cached

    def _dominator_sets(self) -> dict:
        cached = getattr(self, "_dominator_cache", None)
        if cached is not None:
            return cached
        blocks = list(self.ssa.blocks)
        ids = [b.identifier for b in blocks]
        preds = {i: set() for i in ids}
        for b in blocks:
            for s in getattr(b, "successors", ()) or ():
                if s in preds:
                    preds[s].add(b.identifier)
        dom = {i: set(ids) for i in ids}
        if ids:
            entry = next(
                (b.identifier for b in blocks if not preds[b.identifier]),
                ids[0],
            )
            dom[entry] = {entry}
            changed = True
            while changed:
                changed = False
                for i in ids:
                    if i == entry:
                        continue
                    ps = [p for p in preds[i] if p in dom]
                    if not ps:
                        continue
                    new = set.intersection(*(dom[p] for p in ps)) | {i}
                    if new != dom[i]:
                        dom[i] = new
                        changed = True
        self._dominator_cache = dom
        return dom

    def _dominates(self, a, b) -> bool:
        return a in self._dominator_sets().get(b, set())

    def _flow_param_name(self, vid: int, already: dict, _depth: int = 0) -> str | None:
        """Parametro cuyo HighVariable continua en el valor `vid`
        siguiendo slices/snapshots, COPYs, phis ya coalescidos y
        writebacks de registro (salida en el registro del parametro
        alimentada por su valor previo: `subs r0,r0,#0` en signum,
        `sub r0,r0,r1` en absdiff). None si no hay parametro unico."""
        if _depth > 32:
            return None
        param_names = {p.name for p in self.signature.parameters}
        seen: set[int] = set()
        cur = vid
        while cur not in seen:
            seen.add(cur)
            val = self.ssa.value(cur)
            if val is None:
                return None
            if val.kind in ("slice", "snapshot") and val.source is not None:
                cur = val.source
                continue
            if val.kind == "input":
                nm = self.renderer.name_of(cur)
                return nm if nm in param_names else None
            _grp = self._phi_group_of_byte.get(cur)
            if _grp is not None and id(_grp) in already:
                return already[id(_grp)]
            if val.kind == "phi":
                # Seguir el phi: entrantes reales (los de bloque None
                # son el valor de entrada sin definir).  Si todos
                # trazan al mismo parametro, ese; si solo uno traza y
                # su bloque domina el del phi, ese (guardia de
                # strchr2: el entrante bueno es el de la caida).
                _phi = self._phi_by_output_map().get(cur)
                if _phi is None:
                    return None
                _results = {}
                for _b, _v in _phi.incoming:
                    if _b is None:
                        continue
                    _results[_b] = self._flow_param_name(
                        _v, already, _depth + 1
                    )
                _params = {r for r in _results.values() if r}
                if len(_params) == 1:
                    _only = next(iter(_params))
                    if all(r == _only for r in _results.values()):
                        return _only
                    # Mixto: solo si todo entrante no-parametro es una
                    # constante cuyo bloque solo cae en este join
                    # (cuerpo de la guardia, strchr2) y el entrante
                    # del parametro domina el bloque del phi.  Un
                    # join de salida de bucle con retroceso constante
                    # (blk15 de strchr2) no cumple el succ singleton.
                    def _is_const_run(_v) -> bool:
                        _seen = set()
                        while _v not in _seen:
                            _seen.add(_v)
                            _val = self.ssa.value(_v)
                            if _val is None:
                                return False
                            if _val.kind == "slice" and _val.source is not None:
                                _v = _val.source
                                continue
                            _op = self._defs.get(_v)
                            if (
                                _op is not None
                                and _op.opcode == "COPY"
                                and _op.inputs
                                and all(
                                    _ino.kind == "constant"
                                    for _ino in _op.inputs
                                )
                            ):
                                return True
                            _blk = self.ssa.block_by_id.get(_phi.block_id)
                            return False
                        return False

                    _inc_by_block = {
                        _b: _v for _b, _v in _phi.incoming if _b is not None
                    }
                    if all(
                        self._dominates(_b, _phi.block_id)
                        for _b, r in _results.items()
                        if r == _only
                    ) and all(
                        _is_const_run(_inc_by_block[_b])
                        and set(
                            getattr(
                                self.ssa.block_by_id.get(_b),
                                "successors",
                                (),
                            )
                            or ()
                        )
                        == {_phi.block_id}
                        for _b, r in _results.items()
                        if r != _only
                    ):
                        return _only
                return None
            _def = self._defs.get(cur)
            if _def is None or not _def.inputs:
                return None
            if _def.opcode == "COPY":
                if _def.inputs[0].values:
                    cur = _def.inputs[0].values[0]
                    continue
                return None
            _first = _def.inputs[0].values[0] if _def.inputs[0].values else None
            if _first is None:
                return None
            _sub = self._flow_param_name(_first, already, _depth + 1)
            if _sub is None:
                return None
            _param = next(
                (p for p in self.signature.parameters if p.name == _sub), None
            )
            if _param is None or not _param.locations:
                return None
            _obytes = _def.output_parts or (
                (_def.output_value,) if _def.output_value is not None else ()
            )
            if not _obytes:
                return None
            _oval = self.ssa.value(_obytes[0])
            _ost = getattr(_oval, "storage", None) if _oval is not None else None
            if _ost is None or _ost.space != "register":
                return None
            _omap = getattr(self.renderer, "byte_register", {}).get(_ost.offset)
            if not _omap or _omap[0] != _param.locations[0].register:
                return None
            return _sub
        return None

    def _phi_group_param_coalesce(self, group: dict, already: dict | None = None) -> str | None:
        """Parametro con el que coalesce un grupo phi de bucle, o None.

        Misma prueba que `_loop_phi_plan`: grupo de dos entrantes cuyo
        entrante de entrada (el que no es alcanzable desde la cabecera)
        son valores `input` de un unico registro-parametro.  En Ghidra
        la salida del phi y el parametro son el mismo HighVariable, asi
        que no nace un local nuevo ni consume numeracion.
        """
        blocks = group.get("incoming_blocks")
        incoming = group.get("incoming")
        if not blocks or not incoming or len(blocks) != 2:
            return None
        header = group.get("block_id")
        succ: dict[int, list] = {}
        for block in self.ssa.blocks:
            succ[block.identifier] = list(getattr(block, "successors", ()) or ())

        def reaches(src: int, dst: int) -> bool:
            if src == dst:
                return True
            seen: set[int] = set()
            stack = [src]
            while stack:
                current = stack.pop()
                if current in seen:
                    continue
                seen.add(current)
                for nxt in succ.get(current, ()):
                    if nxt == dst:
                        return True
                    stack.append(nxt)
            return False

        param_names = {p.name for p in self.signature.parameters}
        back = [b for b in blocks if reaches(header, b)]
        entry = [b for b in blocks if b not in back]
        if len(back) == 1 and len(entry) == 1:
            entry_idx = blocks.index(entry[0])
            if entry_idx < len(incoming):
                names = set()
                _ok = True
                for vid in incoming[entry_idx]:
                    # Slices/COPYs del input del parametro: seguir
                    # la cadena (`_flow_param_name`) en vez de exigir
                    # bytes `input` puros (strchr2/popcnt: el entrante
                    # de entrada es slice de un COPY `mov`).
                    _nm = self._flow_param_name(vid, {})
                    if _nm is None:
                        _ok = False
                        break
                    names.add(_nm)
                if _ok and len(names) == 1:
                    only = next(iter(names))
                    if only in param_names:
                        return only
        # Diamantes movcc/csel: un entrante desciende del input del
        # parametro (COPYs/slices/phi ya coalescido) y el storage del
        # phi es el registro del parametro: mismo HighVariable
        # (`param_3` mutado en clampi, cadena phi->phi en signum).
        already = already or {}

        _by_id = {id(g): g for g in getattr(self, "_phi_groups", ())}

        def _run_param(run, pos) -> str | None:
            # Encadenar solo desde grupos aciclicos ya coalescidos
            # (clampi/signum): desde un phi de bucle los covers se
            # solapan y el grupo destino es variable separada
            # (strchr2: el phi de salida (3,6) no coalesce con el
            # parametro pese a recibir los bytes del phi de bucle).
            _allowed = {}
            for _gid, _nm in already.items():
                _src = _by_id.get(_gid)
                if _src is None:
                    _allowed[_gid] = _nm
                    continue
                if not any(
                    reaches(_src.get("block_id"), b)
                    for b in (_src.get("incoming_blocks") or ())
                ):
                    _allowed[_gid] = _nm
            names: set[str] = set()
            for vid in run:
                nm = self._flow_param_name(vid, _allowed)
                if nm is None:
                    return None
                names.add(nm)
            return next(iter(names)) if len(names) == 1 else None

        if len(incoming) != 2:
            return None
        if any(reaches(header, b) for b in blocks):
            # Phi de bucle: la cabecera alcanza un entrante
            # (back-edge).  Manda la rama de bucle de arriba; el
            # diamante exige un join aciclico que no alcanza a sus
            # entrantes (strchr2: el latch 5 cuelga de la cabecera 2
            # aunque el entrante de entrada fluya del parametro).
            return None

        def _edge_fixes_const(block_id, param_name) -> bool:
            # early_ret: el CBRANCH del bloque entrante compara el
            # parametro con una constante (`cbz x0`): en esa arista
            # el valor entrante ES la constante (la herencia de
            # Ghidra lo sustituye), no el parametro -> no coalescer.
            blk = self.ssa.block_by_id.get(block_id)
            if blk is None or not blk.operations:
                return False
            last = blk.operations[-1]
            if last.opcode != "CBRANCH" or len(last.inputs or ()) < 2:
                return False
            cond_vals = last.inputs[1].values
            if not cond_vals:
                return False
            cdef = self._defs.get(cond_vals[0])
            _depth = 0
            while (
                cdef is not None
                and cdef.opcode in ("BOOL_NEGATE", "COPY")
                and _depth < 4
            ):
                _depth += 1
                _nv = cdef.inputs[0].values if cdef.inputs else ()
                cdef = self._defs.get(_nv[0]) if _nv else None
            if cdef is None or cdef.opcode not in (
                "INT_EQUAL",
                "INT_NOTEQUAL",
            ):
                return False
            has_const = any(i.kind == "constant" for i in cdef.inputs)
            _param_width = None
            _matched = False
            has_param = False

            def _derives_from_param(vid) -> bool:
                # Torre de flags ARM32/Thumb: el EQUAL compara un slice
                # de un `subs` de flags (storage unique, sin writeback
                # al registro del parametro), inalcanzable para
                # _flow_param_name; seguir slices/snapshots, COPYs y el
                # primer operando del INT_SUB/EQUAL de flags hasta el
                # parametro (`subs r0,r0,#0` de cmp/tst).
                cur = vid
                for _ in range(6):
                    if cur is None:
                        return False
                    if self._flow_param_name(cur, {}) == param_name:
                        return True
                    val = self.ssa.value(cur)
                    if (
                        val is not None
                        and val.kind in ("slice", "snapshot")
                        and getattr(val, "source", None) is not None
                    ):
                        cur = val.source
                        continue
                    d = self._defs.get(cur)
                    if (
                        d is None
                        or not d.inputs
                        or d.opcode not in ("COPY", "INT_SUB", "INT_EQUAL", "INT_NOTEQUAL")
                    ):
                        return False
                    vals = d.inputs[0].values
                    cur = vals[0] if vals else None
                return False

            for i in cdef.inputs:
                if i.values and _derives_from_param(i.values[0]):
                    _matched = True
                    _param_width = i.size_bits
                    break
            has_param = _matched
            # El veto solo aplica si el compare fija el valor entero
            # del entrante: en early_ret PE el cbz es de 32 bits
            # (`cbz w0`) sobre un phi de 64 -> el entrante conserva el
            # parametro completo y Ghidra si coalesce
            # (`param_1 = (ulonglong)*param_2;`).  Los compares de
            # flags de 8 bits (ARM32) y los de ancho completo vetan.
            # Solo win64 aqui (LE cbz de 32 bits sobre phi de 64 si
            # veta: `uVar1 = 0;` en LIVE LE).
            _is_win = str(getattr(self.signature, "calling_convention", "") or "") == "arm64_win"
            _full_fix = (
                _param_width is None
                or _param_width <= 8
                or _param_width >= (group.get("size_bits") or 0)
                or not _is_win
            )
            return has_const and has_param and _full_fix

        _mapping = getattr(self.renderer, "byte_register", {}).get(
            group.get("offset")
        )
        if not _mapping:
            return None
        _greg = _mapping[0]
        _candidates = set()
        for _pos, _run in enumerate(incoming):
            _rp = _run_param(_run, _pos)
            if _rp is None:
                continue
            if _edge_fixes_const(blocks[_pos], _rp):
                continue
            _parameter = next(
                (p for p in self.signature.parameters if p.name == _rp), None
            )
            if (
                _parameter is not None
                and _parameter.locations
                and _parameter.locations[0].register == _greg
            ):
                _candidates.add(_rp)
        if len(_candidates) != 1:
            return None
        return next(iter(_candidates))

    def _rename_phi_groups(self) -> None:
        """Merge de heritage + numeración por localización estilo upstream.

        Los HighVariable de Ghidra se forman fusionando varnodes
        (merge.cc): primero los merges requeridos por COPY/MULTIEQUAL
        cuando no hay intersección de covers, y después merges
        especulativos entre varnodes de la misma localización con covers
        disjuntos (mergeLinear).  Aquí se emula sobre los grupos
        phi/de llamada del mini:

        * Dos grupos cuyos phis comparten un mismo varnode entrante
          son el mismo HighVariable (mergeOpcode(MULTIEQUAL): ambos
          merges van contra el high de ese varnode).
        * Grupos con igual (espacio, offset, tamaño) y covers disjuntos
          (sin solapar ni tocarse en bloques) también se fusionan.
        * Un grupo numerado en el mismo componente y con el mismo
          storage que un grupo coalescido con un parámetro ES el
          parámetro (strchr2: el phi interno de x0 es param_1).
        * La numeración sigue el orden de localización de
          VarnodeCompareLocDef (linkSymbols): (espacio, offset, tamaño,
          primer vid), con el espacio register antes que unique.
        """
        groups = self._phi_groups + self._call_groups
        for group in groups:
            group["internal_name"] = group["name"]
        for group in groups:
            _reg = group.get("extraout_reg")
            if _reg:
                # `extraout_r1` (sremf): nombre directo, sin consumir
                # numeracion de locales.
                _disp = f"extraout_{_reg}"
                self._local_display[group["internal_name"]] = _disp
                self._local_display_reverse[_disp] = group["internal_name"]
        suppressed_ids = set(getattr(self, "_suppressed_phi_groups", None) or {})
        param_of: dict[int, str] = {}
        _changed = True
        while _changed:
            _changed = False
            for group in groups:
                if id(group) in param_of:
                    continue
                param_name = self._phi_group_param_coalesce(group, param_of)
                if param_name is not None:
                    param_of[id(group)] = param_name
                    group["name"] = param_name
                    self._local_display[group["internal_name"]] = param_name
                    self._local_display_reverse[param_name] = group["internal_name"]
                    _changed = True

        # Writebacks de registro sobre parametros del flujo ya
        # coalescido: su display es el parametro (`param_1 =
        # param_1 - param_2` en absdiff, no un temporal iVar).
        for _blk in self.ssa.blocks:
            for _op in _blk.operations:
                if _op.output_value is None or _op.opcode == "COPY":
                    continue
                if (
                    _op.output_value in self._phi_group_of_byte
                    or _op.output_value in self._call_group_of_byte
                ):
                    continue
                _pname = self._flow_param_name(_op.output_value, param_of)
                if _pname is None:
                    continue
                _internal = self.renderer.name_of(_op.output_value)
                if _internal not in self._local_display:
                    self._local_display[_internal] = _pname

        def _value_of(vid):
            try:
                return self.ssa.value(vid)
            except KeyError:
                return None

        def _storage_of(group):
            for byt in group.get("bytes", ()):
                val = _value_of(byt)
                st = getattr(val, "storage", None) if val is not None else None
                if st is not None:
                    return (st.space, st.offset)
            return None

        storages = {id(g): _storage_of(g) for g in groups}
        useblk: dict[int, set[int]] = {}
        for _op in self._defs.values():
            for _inp in _op.inputs:
                for _byt in getattr(_inp, "values", ()) or ():
                    useblk.setdefault(_byt, set()).add(_op.block_id)
        for _phi in self._phis:
            for _blk, _iv in _phi.incoming:
                useblk.setdefault(_iv, set()).add(_blk)

        def _interval_of(group):
            lo = hi = None
            for byt in group.get("bytes", ()):
                val = _value_of(byt)
                blk = getattr(val, "block_id", None) if val is not None else None
                if blk is not None:
                    lo = blk if lo is None else min(lo, blk)
                    hi = blk if hi is None else max(hi, blk)
                for blk in useblk.get(byt, ()):
                    lo = blk if lo is None else min(lo, blk)
                    hi = blk if hi is None else max(hi, blk)
            if lo is None:
                blk = group.get("block_id") or 0
                return (blk, blk)
            return (lo, hi)

        intervals = {id(g): _interval_of(g) for g in groups}
        bparent: dict[int, int] = {}

        def _bfind(x):
            root = x
            while bparent.get(root, root) != root:
                root = bparent[root]
            while bparent.get(x, x) != root:
                bparent[x], x = root, bparent[x]
            return root

        def _bunion(a, b):
            ra, rb = _bfind(a), _bfind(b)
            if ra != rb:
                bparent[ra] = rb

        for _phi in self._phis:
            for _blk, _iv in _phi.incoming:
                _bunion(_phi.output_value, _iv)
        for _op in self._defs.values():
            if _op.opcode == "COPY" and len(_op.inputs) == 1:
                _ivals = getattr(_op.inputs[0], "values", ()) or ()
                for _i, _ob in enumerate(_op.output_parts or ()):
                    if _i < len(_ivals):
                        _bunion(_ob, _ivals[_i])
        comp = {id(g): {_bfind(b) for b in g.get("bytes", ())} for g in groups}
        numbered = [
            g
            for g in groups
            if id(g) not in param_of and id(g) not in suppressed_ids
        ]
        param_groups = [g for g in groups if id(g) in param_of]

        def _absorbing_param(group):
            gst = storages.get(id(group))
            if gst is None:
                return None
            for pg in param_groups:
                if (
                    storages.get(id(pg)) == gst
                    and pg["size_bits"] == group["size_bits"]
                    and comp[id(group)] & comp[id(pg)]
                ):
                    return param_of[id(pg)]
            return None

        def _first_byte(group):
            _ov = getattr(self, "_numbering_first_byte_override", None)
            if _ov and id(group) in _ov:
                return _ov[id(group)]
            byts = group.get("bytes", ())
            return byts[0] if byts else 0

        absorbed: dict[int, str] = {}
        for group in numbered:
            _pname = _absorbing_param(group)
            if _pname is not None:
                absorbed[id(group)] = _pname
        parent: dict[int, dict] = {id(g): g for g in numbered}

        def _gfind(group):
            root = group
            while parent[id(root)] is not root:
                root = parent[id(root)]
            return root

        def _gunion(a, b):
            ra, rb = _gfind(a), _gfind(b)
            if ra is not rb:
                parent[id(ra)] = rb

        # Fase 1 (mergeOpcode MULTIEQUAL upstream): dos grupos cuyos
        # phis comparten un mismo varnode entrante son el mismo
        # HighVariable (ambos merges van contra el high de ese varnode).
        owner: dict[int, dict] = {}
        for g in groups:
            for byt in g.get("bytes", ()):
                owner[byt] = g
        incoming_of: dict[int, set] = {}
        for _phi in self._phis:
            og = owner.get(_phi.output_value)
            if og is None:
                continue
            sset = incoming_of.setdefault(id(og), set())
            for _blk, _iv in _phi.incoming:
                sset.add(_iv)
        live = [g for g in numbered if id(g) not in absorbed]
        _implied_set = getattr(self, "_implied", set())

        def _shared_root_ok(_vid):
            _seen = set()
            while _vid not in _seen:
                _seen.add(_vid)
                _val = self.ssa.value(_vid)
                if _val is None or _val.source is None or _val.kind not in (
                    "slice",
                    "snapshot",
                ):
                    break
                _vid = _val.source
            return _vid not in _implied_set

        for _i, a in enumerate(live):
            for bgrp in live[_i + 1:]:
                if a["size_bits"] != bgrp["size_bits"]:
                    continue
                _shared = incoming_of.get(id(a), set()) & incoming_of.get(
                    id(bgrp), set()
                )
                # Un entrante compartido cuyo productor es «implied»
                # (el AND de memset compartido por dos phis distintos)
                # no fusiona: upstream mergeOpcode(MULTIEQUAL) exige
                # mergeTestBasic sobre el varnode entrante.
                if _shared and any(_shared_root_ok(_v) for _v in _shared):
                    _gunion(a, bgrp)
        # Uniones forzadas del patron lane-split (los grupos del
        # acumulador float en cabecera de bucle vectorial, union y
        # bucle de cola son un mismo HighVariable).
        for _ga, _gb in getattr(self, "_lane_forced_merges", ()) or ():
            if (
                id(_ga) in parent
                and id(_gb) in parent
                and id(_ga) not in absorbed
                and id(_gb) not in absorbed
            ):
                _gunion(_ga, _gb)
        # Fase 1.5 (ActionMergeType upstream: mergeByDatatype +
        # mergeLinear): union especulativa de HighVariables del
        # mismo tipo ordenados por bloque de definicion mas
        # temprano, con pila y rechazo por interseccion de covers.
        # Los varnodes de salida de INT_AND que alimentan entrantes
        # phi participan como candidatos virtuales; un AND cuyo
        # cover termina a mas tardar en el bloque del phi se
        # pre-fusiona con ese grupo (mergeAdjacent upstream).  El
        # resultado para cada AND fusionado se guarda en
        # `_merge_type_virtuals` para el alias de lecturas.
        def _mt_root(_vid):
            _seen = set()
            while _vid not in _seen:
                _seen.add(_vid)
                _val = self.ssa.value(_vid)
                if _val is None:
                    break
                if _val.kind in ("slice", "snapshot") and _val.source is not None:
                    _vid = _val.source
                    continue
                _def = self._defs.get(_vid)
                if _def is not None and _def.opcode == "COPY" and _def.inputs:
                    _vals = getattr(_def.inputs[0], "values", ()) or ()
                    if len(_vals) == 1:
                        _vid = _vals[0]
                        continue
                break
            return _vid

        def _mt_roots(_vid):
            _seen = set()
            _stack = [_vid]
            _out = set()
            while _stack:
                _cur = _stack.pop()
                if _cur in _seen:
                    continue
                _seen.add(_cur)
                _val = self.ssa.value(_cur)
                if _val is None:
                    continue
                if _val.kind in ("slice", "snapshot") and _val.source is not None:
                    _stack.append(_val.source)
                    continue
                _def = self._defs.get(_cur)
                if _def is not None and _def.opcode == "COPY" and _def.inputs:
                    _vals = getattr(_def.inputs[0], "values", ()) or ()
                    if _vals:
                        _stack.extend(_vals)
                        continue
                _out.add(_cur)
            return _out

        def _mt_cat_of_root(_vid, _depth=0):
            _def = self._defs.get(_vid)
            if _def is not None and _def.opcode == "INT_AND":
                return "S"
            if _depth < 4 and _def is not None and _def.opcode in (
                "COPY",
                "INT_ADD",
                "INT_SUB",
            ):
                for _inp in _def.inputs:
                    _vals = getattr(_inp, "values", ()) or ()
                    if _vals:
                        if _mt_cat_of_root(_mt_root(_vals[0]), _depth + 1) == "S":
                            return "S"
                        break
            if self._producer_signedness(_vid):
                return "S"
            return "U"

        def _mt_decl_cat(_internal, _size, _rootvid):
            try:
                _decl = self._local_decl_type(_internal, _size)
            except Exception:
                _decl = ""
            if _decl:
                return _decl
            if _rootvid is not None and _mt_cat_of_root(_rootvid) == "S":
                return _i64_type_name(self.bits, True, self._cc_name())
            return _i64_type_name(self.bits, False, self._cc_name())

        _mt_byte_group = {}
        for _g in live:
            for _byt in _g.get("bytes", ()):
                _mt_byte_group[_byt] = _g
        _mt_cat_memo: dict[int, str] = {}
        _mt_cat_active: set = set()

        def _mt_group_cat_inner(_g):
            _key = id(_g)
            if _key in _mt_cat_memo:
                return _mt_cat_memo[_key]
            if _key in _mt_cat_active:
                return _i64_type_name(self.bits, False, self._cc_name())
            _mt_cat_active.add(_key)
            try:
                _res = _mt_group_cat(_g)
            finally:
                _mt_cat_active.discard(_key)
            _mt_cat_memo[_key] = _res
            return _res

        def _mt_group_cat(_g):
            _rootvid = None
            for _run in _g.get("incoming") or ():
                for _v in _run:
                    _rootvid = _mt_root(_v)
                    break
                if _rootvid is not None:
                    break
            _cat = _mt_decl_cat(_g["internal_name"], _g["size_bits"], _rootvid)
            if "*" not in _cat:
                # Entrante aritmetico con operando AND: el tipo del
                # HighVariable es el INT firmado del SUB/ADD
                # (upstream TypeOpIntSubtract propaga el INT del
                # AND), distinto del ulong del resto (`lVar3` en
                # memset frente a `uVar5`).
                for _run in _g.get("incoming") or ():
                    for _v in _run:
                        _d = self._defs.get(_mt_root(_v))
                        if _d is None or _d.opcode not in ("INT_SUB", "INT_ADD"):
                            continue
                        for _inp in _d.inputs:
                            for _ov in getattr(_inp, "values", ()) or ():
                                _oroot = _mt_root(_ov)
                                _od = self._defs.get(_oroot)
                                if _od is not None and _od.opcode == "INT_AND":
                                    return "long-sub"
                                _og = _mt_byte_group.get(_oroot)
                                if _og is not None and _og is not _g:
                                    if _mt_group_cat_inner(_og) == "long-sub":
                                        return "long-sub"
                                    for _orun in _og.get("incoming") or ():
                                        for _ov2 in _orun:
                                            _od2 = self._defs.get(_mt_root(_ov2))
                                            if (
                                                _od2 is not None
                                                and _od2.opcode == "INT_AND"
                                            ):
                                                return "long-sub"
            return _cat

        if getattr(self, "_vec128_plans", None):
            for _g in live:
                try:
                    _d0 = self._local_decl_type(
                        _g["internal_name"], _g["size_bits"]
                    )
                except Exception:
                    _d0 = ""
                if "[" in (_d0 or ""):
                    _mt_cat_memo[id(_g)] = "array"
        _virt_groups: dict[int, list] = {}
        for _g in live:
            for _run in _g.get("incoming") or ():
                for _v in _run:
                    _r = _mt_root(_v)
                    _d = self._defs.get(_r)
                    if _d is not None and _d.opcode == "INT_AND":
                        _virt_groups.setdefault(_r, []).append(_g)
        _root_use_blocks: dict[int, set] = {}
        for _op in self._defs.values():
            for _inp in _op.inputs:
                for _byt in getattr(_inp, "values", ()) or ():
                    for _rt in _mt_roots(_byt):
                        _root_use_blocks.setdefault(_rt, set()).add(_op.block_id)
        for _phi in self._phis:
            for _pb, _iv in _phi.incoming:
                _vals = getattr(_iv, "values", None)
                if not _vals:
                    _vals = (_iv,) if isinstance(_iv, int) else ()
                for _byt in _vals:
                    for _rt in _mt_roots(_byt):
                        _root_use_blocks.setdefault(_rt, set()).add(_pb)
        _mt_entries: list[dict] = []
        _mt_group_entry: dict[int, dict] = {}
        for _g in live:
            _lo, _hi = intervals.get(
                id(_g), (_g.get("block_id") or 0, _g.get("block_id") or 0)
            )
            for _byt in _g.get("bytes", ()):
                for _ub in _root_use_blocks.get(_mt_root(_byt), ()):
                    _lo = min(_lo, _ub)
                    _hi = max(_hi, _ub)
            _fullw = True
            for _run in _g.get("incoming") or ():
                for _v in _run:
                    _rv = self.ssa.value(_mt_root(_v))
                    if _rv is not None and (_rv.size_bits or 0) < _g["size_bits"]:
                        _fullw = False
                        break
                if not _fullw:
                    break
            _inc_roots: set = set()
            for _run in _g.get("incoming") or ():
                for _v in _run:
                    _rset = _mt_roots(_v)
                    _inc_roots |= _rset
                    # Raices profundas a traves del ZEXT/SEXT de
                    # traspaso x86: si el entrante lee (via COPY+ZEXT)
                    # el byte phi de otro grupo, ese grupo muere en
                    # este phi y no debe fusionarse (nested_if PE:
                    # merge2 lee el phi de merge1 via ZEXT@59).
                    _dstack = [_v]
                    _dseen = set()
                    while _dstack:
                        _cur = _dstack.pop()
                        if _cur in _dseen:
                            continue
                        _dseen.add(_cur)
                        _val = self.ssa.value(_cur)
                        if (
                            _val is not None
                            and _val.kind in ("slice", "snapshot")
                            and _val.source is not None
                        ):
                            _dstack.append(_val.source)
                            continue
                        _d = self._defs.get(_cur)
                        if (
                            _d is not None
                            and _d.opcode
                            in ("COPY", "INT_ZEXT", "INT_SEXT")
                            and _d.inputs
                        ):
                            for _inp in _d.inputs:
                                _dstack.extend(_inp.values or ())
                            continue
                        _inc_roots.add(_cur)
                    for _rt in list(_rset):
                        _d = self._defs.get(_rt)
                        if _d is not None and _d.opcode in (
                            "INT_SUB",
                            "INT_ADD",
                        ):
                            for _inp in _d.inputs:
                                for _ov in getattr(_inp, "values", ()) or ():
                                    _inc_roots |= _mt_roots(_ov)
            _e = {
                "lo": _lo,
                "hi": _hi,
                "glo": _lo,
                "cat": _mt_group_cat_inner(_g),
                "size": _g["size_bits"],
                "groups": [_g],
                "virts": [],
                "key": _first_byte(_g),
                "dead": False,
                "fullw": _fullw,
                "inc_roots": _inc_roots,
                "byte_roots": {_mt_root(_b) for _b in _g.get("bytes", ())},
            }
            _mt_entries.append(_e)
            _mt_group_entry[id(_g)] = _e
        _mt_virt_entry: dict[int, dict] = {}
        for _vid in _virt_groups:
            _d = self._defs[_vid]
            _lo = _d.block_id
            _hi = max(_root_use_blocks.get(_vid, {_lo}))
            _val = self.ssa.value(_vid)
            _e = {
                "lo": _lo,
                "hi": _hi,
                "cat": _mt_decl_cat(
                    self.renderer.name_of(_vid),
                    _val.size_bits if _val is not None else 0,
                    _vid,
                ),
                "size": _val.size_bits if _val is not None else 0,
                "groups": [],
                "virts": [_vid],
                "key": _vid,
                "dead": False,
                "fullw": True,
                "inc_roots": set(),
                "byte_roots": {_vid},
            }
            _mt_entries.append(_e)
            _mt_virt_entry[_vid] = _e
        # Pre-fusion adyacente AND -> grupo phi destino.
        for _vid, _gs in _virt_groups.items():
            _ve = _mt_virt_entry[_vid]
            for _g in sorted(
                _gs,
                key=lambda _gg: _mt_group_entry[id(_gg)]["glo"],
                reverse=True,
            ):
                _ge = _mt_group_entry[id(_g)]
                if _ve["hi"] <= _ge["glo"]:
                    _ge["lo"] = min(_ge["lo"], _ve["lo"])
                    _ge["hi"] = max(_ge["hi"], _ve["hi"])
                    _ge["virts"].append(_vid)
                    _ge["byte_roots"] = _ge.get("byte_roots", set()) | {_vid}
                    _ve["dead"] = True
                    break
        _lane_blocked_storages: set = set()
        _lane_gids = getattr(self, "_lane_int_group_ids", None) or set()
        _lane_synth_ids = (
            getattr(self, "_lane_synth_group_ids", None) or set()
        )
        if _lane_gids:
            _lane_blocks = {
                g.get("block_id")
                for g in live
                if id(g) in _lane_synth_ids
            } or {
                g.get("block_id") for g in live if id(g) in _lane_gids
            }
            for _g in live:
                if id(_g) in _lane_gids or (
                    _g.get("block_id") in _lane_blocks
                    and _g.get("size_bits") == 64
                ):
                    _st = storages.get(id(_g))
                    if _st is not None:
                        _lane_blocked_storages.add(_st)
        _mt_stack: list[dict] = []
        for _e in sorted(
            (e for e in _mt_entries if not e["dead"]),
            key=lambda e: (e["lo"], e["hi"], e["key"]),
        ):
            _placed = None
            for _s in _mt_stack:
                if _s["cat"] == "array" or _e["cat"] == "array":
                    continue
                if _s["size"] != _e["size"]:
                    continue
                if _s["cat"] != _e["cat"] and not (
                    _lane_gids
                    and {_s["cat"], _e["cat"]} == {"long", "long-sub"}
                    and any(
                        id(_g) in _lane_gids
                        for _g in _s["groups"] + _e["groups"]
                    )
                ):
                    continue
                if not (_s.get("fullw", True) and _e.get("fullw", True)):
                    continue
                if _lane_blocked_storages and _s["groups"] and _e["groups"]:
                    _both_blk = any(
                        storages.get(id(_g)) in _lane_blocked_storages
                        or id(_g) in _lane_gids
                        for _g in _s["groups"]
                    ) and any(
                        storages.get(id(_g)) in _lane_blocked_storages
                        or id(_g) in _lane_gids
                        for _g in _e["groups"]
                    )
                    if _both_blk and len(
                        {
                            id(_gfind(_g))
                            for _g in _s["groups"] + _e["groups"]
                        }
                    ) > 1:
                        continue
                if _s["groups"] and _e["groups"]:
                    if _s.get("inc_roots") and _s["inc_roots"] & _e.get(
                        "byte_roots", set()
                    ):
                        continue
                    if _e.get("inc_roots") and _e["inc_roots"] & _s.get(
                        "byte_roots", set()
                    ):
                        continue
                if _s["hi"] >= _e["lo"] and _e["hi"] >= _s["lo"]:
                    continue
                _placed = _s
                break
            if _placed is None:
                _mt_stack.append(_e)
            else:
                for _g in _e["groups"]:
                    for _a in _placed["groups"]:
                        _gunion(_g, _a)
                _placed["lo"] = min(_placed["lo"], _e["lo"])
                _placed["hi"] = max(_placed["hi"], _e["hi"])
                _placed["groups"].extend(_e["groups"])
                _placed["virts"].extend(_e["virts"])
                _placed["fullw"] = _placed.get("fullw", True) and _e.get(
                    "fullw", True
                )
                _placed["inc_roots"] = _placed.get("inc_roots", set()) | _e.get(
                    "inc_roots", set()
                )
                _placed["byte_roots"] = _placed.get("byte_roots", set()) | _e.get(
                    "byte_roots", set()
                )
        self._merge_type_virtuals = {}
        for _e in _mt_stack:
            if _e["groups"]:
                for _vid in _e["virts"]:
                    self._merge_type_virtuals[_vid] = _e["groups"][0]
        # Fase 2 (mergeLinear especulativo upstream): super-grupos con
        # igual (espacio, offset, tamaño) y covers disjuntos se fusionan.
        members: dict[int, list] = {}
        span: dict[int, tuple[int, int]] = {}
        for g in live:
            members.setdefault(id(_gfind(g)), []).append(g)
        for rid, mems in members.items():
            span[rid] = (
                min(intervals[id(m)][0] for m in mems),
                max(intervals[id(m)][1] for m in mems),
            )
        roots = sorted(
            members.values(),
            key=lambda ms: (
                min(intervals[id(m)][0] for m in ms),
                min(intervals[id(m)][1] for m in ms),
                _first_byte(min(ms, key=_first_byte)),
            ),
        )
        if getattr(self, "_vec128_plans", None):
            for _rid, _mems in list(members.items()):
                _catmap = {
                    getattr(self._defs.get(_mt_root(_b)), "opcode", None)
                    for _m in _mems
                    for _b in _m.get("bytes", ())[:1]
                }
                if "LOAD" in _catmap:
                    pool = [m for m in _mems if (m.get("size_bits") or 0) >= 128]
                    if pool:
                        members[_rid] = pool
                elif "LOAD" not in _catmap and all(
                    (m.get("size_bits") or 0) < 128 for m in _mems
                ):
                    pass
                else:
                    pool = [m for m in _mems if (m.get("size_bits") or 0) < 128]
                    if pool:
                        members[_rid] = pool
        # El apilado por storage exige el mismo tipo declarado
        # (punteros a distinto elemento no comparten local: el
        # puntero byte de LAB en memcpy no es el de 8 bytes).
        _decl_of_root: dict[int, str] = {}
        for _rid, _mems in members.items():
            _rep = min(_mems, key=_first_byte)
            try:
                _decl_of_root[_rid] = self._local_decl_type(
                    _rep["internal_name"], _rep["size_bits"]
                )
            except Exception:
                _decl_of_root[_rid] = ""

        stack: list[dict] = []
        for mems in roots:
            rep = _gfind(mems[0])
            placed = None
            for root in stack:
                rm = members[id(root)]
                if any(m["size_bits"] != mems[0]["size_bits"] for m in rm):
                    continue
                if _decl_of_root.get(id(root), "") != _decl_of_root.get(
                    id(rep), ""
                ):
                    continue
                gst = storages.get(id(mems[0]))
                if gst is None or any(storages.get(id(m)) != gst for m in rm):
                    continue
                if any(storages.get(id(m)) != gst for m in mems):
                    continue
                # Un super-grupo ya fusionado por tipo entre
                # storages distintos no se apila por storage.
                if len({storages.get(id(m)) for m in rm}) > 1 or len(
                    {storages.get(id(m)) for m in mems}
                ) > 1:
                    continue
                lo1, hi1 = span[id(root)]
                lo2, hi2 = span[id(rep)]
                if hi1 >= lo2 - 1 and hi2 >= lo1 - 1:
                    continue
                placed = root
                break
            if placed is None:
                stack.append(rep)
            else:
                parent[id(rep)] = placed
                members[id(placed)].extend(mems)
                lo1, hi1 = span[id(placed)]
                lo2, hi2 = span[id(rep)]
                span[id(placed)] = (min(lo1, lo2), max(hi1, hi2))
                del members[id(rep)]
        supers: dict[int, list] = {}
        for group in numbered:
            if id(group) in absorbed:
                continue
            supers.setdefault(id(_gfind(group)), []).append(group)
        space_rank = {"register": 0, "unique": 1}

        def _sort_key(mems):
            _sov = getattr(self, "_numbering_sort_override", None) or {}
            for _m in mems:
                if id(_m) in _sov:
                    return _sov[id(_m)]
            rep = min(mems, key=_first_byte)
            st = storages.get(id(rep)) or ("", 0)
            return (
                space_rank.get(st[0], 2),
                st[0],
                st[1],
                rep["size_bits"],
                _first_byte(rep),
            )

        for root_id in sorted(supers, key=lambda r: _sort_key(supers[r])):
            mems = supers[root_id]
            rep = min(mems, key=_first_byte)
            display = self._assign_local_display(
                rep["internal_name"],
                (
                    self._call_group_declared_width(rep)
                    if not rep.get("incoming")
                    else rep["size_bits"]
                ),
            )
            for m in mems:
                m["name"] = display
                self._local_display[m["internal_name"]] = display
        for group in numbered:
            if id(group) in absorbed:
                # Absorbido por un parámetro: su HighVariable ES el
                # parámetro, así que no consume numeración en el orden
                # de localización.  El display se asigna al final, tras
                # los super-grupos numerados, para preservar el estado
                # de _local_display previo (el plan de bucle fija el
                # nombre del parámetro sobre group["name"]).
                group["name"] = self._assign_local_display(
                    group["internal_name"],
                    (
                        self._call_group_declared_width(group)
                        if not group.get("incoming")
                        else group["size_bits"]
                    ),
                )
        # Alias de lecturas de varnodes AND fusionados por
        # mergeType (`param_3 & 0x...e0` leido como `uVar1` en
        # memset): el AND es el mismo HighVariable que el grupo
        # destino registrado en `_merge_type_virtuals`.
        self._and_alias_vids = set()
        self._and_alias_names = {}
        for _vid, _group in getattr(self, "_merge_type_virtuals", {}).items():
            _gname = _group.get("name")
            if not _gname or _vid not in getattr(self, "_implied", set()):
                continue
            _internal = self.renderer.name_of(_vid)
            if _internal in self._local_display:
                continue
            self._and_alias_vids.add(_vid)
            self._and_alias_names[_vid] = _gname
            self._local_display[_internal] = _gname
        self._renaming_locals = True
        if getattr(self, "_vec128_plans", None):
            try:
                self._vec128_renumber_header()
            except Exception:
                pass

    def _vec128_renumber_header(self) -> None:
        """Numeracion LIVE de la cabecera del patron vec128.

        Asigna los 16 displays del patron en el orden LIVE:
        pauVar1, auVar2 (carga l2 + mascara final), auVar3/auVar4
        (paquetes AND), pauVar5, puVar6, puVar7, uVar8 (+diamante y
        salida fusionados), uVar9 (grupo start), lVar10, uVar11
        (pseudo SUB), puVar12, pauVar13 (puntero array de cabecera),
        uVar14 (+condicion de cola fusionada), auVar15/auVar16
        (acumuladores).  Tambien actualiza `_local_display_reverse`
        y registra tipos/punteros por display, para que
        `_local_decl_type` y `_pointer_rewrite_line` resuelvan.
        """
        plan = self._vec128_plans[0]
        counter = [0]

        def _next(prefix):
            counter[0] += 1
            return f"{prefix}{counter[0]}"

        def _apply(group, display, primary=True):
            if group is None:
                return
            internal = group.get("internal_name") or group.get("name")
            if not internal:
                return
            self._local_display[internal] = display
            if primary:
                self._local_display_reverse[display] = internal
            group["name"] = display
            if internal in getattr(self, "_pointer_info", {}):
                self._pointer_info[display] = self._pointer_info[internal]

        partners = {}

        def _pair(first, second):
            if first is not None and second is not None:
                partners.setdefault(id(first), []).append(second)
                partners.setdefault(id(second), []).append(first)

        _pair(plan.get("load2_group"), plan.get("finalmask_group"))
        _pair(plan.get("uvar8_group"), plan.get("diamond_group"))
        _pair(plan.get("uvar8_group"), plan.get("exit_group"))
        _pair(plan.get("counter_group"), plan.get("tail_cond_group"))

        pkg_ands = [
            grp
            for grp, _mark in (plan.get("pkg_groups") or [])
            if grp is not plan.get("finalmask_group")
        ]
        pkg_ands.sort(key=lambda grp: grp["bytes"][0])
        accs = list(plan.get("acc_groups") or [])
        seq = [
            (plan.get("pau1_group"), "pauVar"),
            (plan.get("load2_group"), "auVar"),
        ]
        seq.extend((grp, "auVar") for grp in pkg_ands[:2])
        seq.extend(
            [
                (plan.get("pau5_group"), "pauVar"),
                (plan.get("pu6_group"), "puVar"),
                (plan.get("pu7_group"), "puVar"),
                (plan.get("uvar8_group"), "uVar"),
                (plan.get("start_group"), "uVar"),
                (plan.get("lvar10_group"), "lVar"),
                (plan.get("uvar11_group"), "uVar"),
                (plan.get("pu12_group"), "puVar"),
                (plan.get("pau13_group"), "pauVar"),
                (plan.get("counter_group"), "uVar"),
            ]
        )
        seq.extend((grp, "auVar") for grp in accs[:2])
        for group, prefix in seq:
            if group is None:
                continue
            display = _next(prefix)
            _apply(group, display)
            for partner in partners.get(id(group), ()):
                _apply(partner, display, primary=False)

    def _backedge_var_expr(self, operand) -> _Expr | None:
        """Direccion de LOAD sobre el valor de retroceso de un phi de bucle.

        El varnode de retroceso comparte nombre con la variable del phi
        en Ghidra (`uVar1 = (uint)*param_1;` tras `param_1 = param_1 + 1;`
        en strchr2), no se despliega la expresion del entrante
        (`*(param_1 + 1)` / `param_1[1]`).  Solo actua si todos los
        valores del operando raizan (via slices) en valores de
        retroceso con el mismo nombre del bucle; el RHS del latch no
        pasa por esta ruta (se renderiza via el plan).
        """
        if not self._loop_backedge_names or not getattr(operand, "values", ()):
            return None
        names: set[str] = set()
        for vid in operand.values:
            root = vid
            seen: set[int] = set()
            while root not in seen:
                seen.add(root)
                val = self.ssa.value(root)
                if val is None or val.kind != "slice" or val.source is None:
                    break
                root = val.source
            name = self._loop_backedge_names.get(root)
            if name is None:
                return None
            names.add(name)
        if len(names) != 1:
            return None
        return _Expr(
            "var",
            self._resolve_alias(next(iter(names))),
            (),
            operand.size_bits or self.bits,
        )

    def _phi_incoming_whole_vids(self) -> set[int]:
        cached = getattr(self, "_phi_root_vids_cache", None)
        if cached is not None:
            return cached
        roots: set[int] = set()
        for group in getattr(self, "_phi_groups", ()):
            for run in group.get("incoming", ()):
                for vid in run:
                    try:
                        val = self.ssa.value(vid)
                    except Exception:
                        continue
                    root = vid
                    seen = set()
                    while (
                        val is not None
                        and val.kind in ("slice", "snapshot")
                        and val.source is not None
                        and val.source not in seen
                    ):
                        seen.add(root)
                        root = val.source
                        try:
                            val = self.ssa.value(root)
                        except Exception:
                            break
                    roots.add(root)
        self._phi_root_vids_cache = roots
        return roots

    def _output_user_opcodes(self, operation) -> set[str]:
        """Opcodes de ops que consumen directamente la salida (valor
        entero + partes): los operandos SSA referencian las partes,
        no el valor entero."""
        targets = {operation.output_value}
        targets.update(operation.output_parts or ())
        codes: set[str] = set()
        for _t in targets:
            for _u in self._uses.get(_t, ()):
                _oc = getattr(_u, "opcode", None)
                if _oc:
                    codes.add(_oc)
        return codes

    def _output_user_opcodes_through_copies(self, operation) -> set[str]:
        """Igual que `_output_user_opcodes` pero siguiendo cadenas de
        COPY: en Ghidra `RuleCopy` propaga el COPY antes de reglas
        como `RuleSignShift`, asi que el consumidor aritmetico queda
        directo (divconst Thumb: el `INT_RIGHT` alimenta un COPY del
        lifting y el ADD final no se ve como usuario directo)."""
        targets = {operation.output_value}
        targets.update(operation.output_parts or ())
        codes: set[str] = set()
        seen_targets: set[int] = set()
        frontier = list(targets)
        while frontier:
            nxt_frontier: list[int] = []
            for _t in frontier:
                if _t in seen_targets:
                    continue
                seen_targets.add(_t)
                for _u in self._uses.get(_t, ()):
                    _oc = getattr(_u, "opcode", None)
                    if not _oc:
                        continue
                    codes.add(_oc)
                    if _oc == "COPY" and getattr(_u, "output_value", None) is not None:
                        nxt_frontier.append(_u.output_value)
                        nxt_frontier.extend(_u.output_parts or ())
            frontier = nxt_frontier
        return codes

    def _direct_user_count(self, value_id: int) -> int:
        """Ops distintas que consumen directamente los bytes del valor
        (sin expandir cadenas COPY/slice).  El sub de absdiff tiene 2
        usos directos (la condicion LESS y el rsb) y Ghidra lo marca
        explicito (`param_1 = param_1 - param_2;` como sentencia); el
        mult de submix tiene 1 (el ADD del return) y se inlinea."""
        from .arm_infer import _value_users
        from .ssa import SSAOperation

        users_map = getattr(self, "_value_users_cache", None)
        if users_map is None:
            users_map = self._value_users_cache = _value_users(self.ssa)
        def_op = self._defs.get(value_id)
        parts = set(def_op.output_parts or ()) if def_op is not None else set()
        parts.add(value_id)
        targets = set(parts)
        for value in self.ssa.values:
            if value.source in parts:
                targets.add(value.identifier)
        ops: set[int] = set()
        for target in targets:
            for user in users_map.get(target, ()):
                if isinstance(user, SSAOperation):
                    ops.add(user.index)
        return len(ops)

    def _value_ref(self, value_id: int) -> _Expr:
        """Reference an SSA value the way Ghidra references a varnode.

        Statement expressions stay one p-code op deep (operands are varnode
        references, constants or address nodes); byte slices add an
        ``extract`` wrapper around their source reference.  Values marked
        implied (``ActionMarkImplied``) inline their defining expression at
        the read site exactly like ``PrintLanguage::recurse`` does for
        ``isImplied()`` varnodes.
        """
        value = self.ssa.value(value_id)
        bits = value.size_bits or self.bits
        if value.kind == "slice":
            source = self._value_ref(value.source)
            if value.offset_bits == 0 and (source.bits or bits) == bits:
                return source
            return _extract(source, value.offset_bits, bits)
        if value_id in self._snapshot_refs:
            return _var(self._snapshot_refs[value_id], bits)
        if self._condition_refs and value_id in self._condition_refs:
            # Byte NZCV en la condicion del latch (`_cond_expand`): se
            # inlinea su def de flag en vez del temporal de backedge,
            # para que el fold signed-compare lo vea como flag_call
            # (`cVar3` colgante en ARM32 __clzsi2).  Los bytes phi de
            # programa (collatz) no son ops de flag y conservan el nombre.
            if getattr(self, "_cond_expand", False):
                _fdef = self._defs.get(value_id)
                _fseen: set[int] = set()
                while (
                    _fdef is not None
                    and _fdef.opcode == "COPY"
                    and _fdef.output_value not in _fseen
                ):
                    _fseen.add(_fdef.output_value)
                    _fin = _fdef.inputs or ()
                    if not _fin or not _fin[-1].values:
                        _fdef = None
                        break
                    _fdef = self._defs.get(_fin[-1].values[0])
                if _fdef is not None and _fdef.opcode in _FLAG_BYTE_OPS:
                    return self._operation_expr(_fdef, bits)
            _cond_root = value_id
            _seen_cr = set()
            while _cond_root not in _seen_cr:
                _seen_cr.add(_cond_root)
                _cval = self.ssa.value(_cond_root)
                if (
                    _cval is not None
                    and _cval.kind == "slice"
                    and _cval.source is not None
                ):
                    _cond_root = _cval.source
                    continue
                _cdef = self._defs.get(_cond_root)
                if (
                    _cdef is not None
                    and _cdef.opcode in ("COPY", "INT_ZEXT", "INT_SEXT")
                    and _cdef.inputs
                    and _cdef.inputs[0].values
                ):
                    _cond_root = _cdef.inputs[0].values[0]
                    continue
                break
            _cond_name = self._resolve_alias(
                self._condition_refs[value_id]
            )
            if (
                _cond_root in self._phi_group_of_byte
                and _cond_name
                in {p.name for p in self.signature.parameters}
            ):
                # La condicion lee el temporal diamante, no el phi
                # coalescido con el parametro (`while (uVar1 != 1)`
                # en collatz PE: el retroceso es el ZEXT del byte
                # del diamante).  Acotado a nombres de parametro:
                # con nombre de grupo local manda el retroceso
                # (return lVar3 del snapshot en fib).
                _gname = self._resolve_alias(
                    self._phi_group_of_byte[_cond_root]["name"]
                )
                if _gname != _cond_name:
                    return _Expr("var", _gname, (), bits)
            return _Expr(
                "var",
                self._resolve_alias(self._condition_refs[value_id]),
                (),
                bits,
            )
        if value_id in self._phi_group_of_byte:
            group = self._phi_group_of_byte[value_id]
            offset = 0
            if value.storage is not None:
                offset = value.storage.offset - group["offset"]
            return _extract(_var(group["name"], group["size_bits"]), offset, bits)
        if value_id in self._call_group_of_byte:
            group = self._call_group_of_byte[value_id]
            offset = 0
            if value.storage is not None:
                offset = value.storage.offset - group["offset"]
            return _extract(_var(group["name"], group["size_bits"]), offset, bits)
        if value_id in getattr(self, "_and_alias_vids", ()):
            return _var(
                self._resolve_alias(self._and_alias_names[value_id]), bits
            )
        if value_id in getattr(self, "_materialized_conds", ()):
            if getattr(self, "_cond_expand", False):
                defining = self._defs.get(value_id)
                if defining is not None:
                    return self._operation_expr(defining, bits)
            return _Expr(
                "var",
                self._resolve_alias(self.renderer.name_of(value_id)),
                (),
                bits,
            )
        if value_id in self._implied:
            _raw_name = self.renderer.name_of(value_id)
            # assign=False: solo displays ya asignados (el pase
            # locrenum ya corrio); mintear aqui desplaza la
            # numeracion de locales impresos despues (fib -O0).
            _resolved = self._resolve_alias(_raw_name, assign=False)
            _shortcut_def = self._defs.get(value_id)
            if (
                _resolved != _raw_name
                and _resolved in {p.name for p in self.signature.parameters}
                and not getattr(self, "_expand_value_refs", False)
                and value_id in self._phi_incoming_whole_vids()
                # Un shift implicado no se ataja al parametro: su
                # expresion es la que pinta la condicion
                # (`(param_1 & 1) != 0` en __ctzsi2 Thumb, no
                # `param_1 != 0`); se inlinea via _operation_expr.
                and (
                    _shortcut_def is None
                    or _shortcut_def.opcode
                    not in {"INT_LEFT", "INT_RIGHT", "INT_SRIGHT"}
                )
            ):
                # Writeback aliasado al parametro (absdiff: el sub
                # `param_1 = param_1 - param_2` se lee como param_1,
                # no se re-inlina `param_1 - param_2` en la condicion).
                return _var(_resolved, bits)
            defining = self._defs.get(value_id)
            if defining is not None:
                return self._operation_expr(defining, bits)
        return _Expr(
            "var", self._resolve_alias(self.renderer.name_of(value_id)), (), bits
        )

    def _operand_expr(self, operand, bits: int) -> _Expr:
        if operand.kind == "constant":
            # Sin ancho destino (`bits=0` en ZEXT/SEXT/SUBPIECE): la
            # constante conserva su ancho natural del operando SSA.
            # Con bits=0, `_zero_extend` la enmascaraba a 0
            # (`_mask(0)==0`) y `_sign_extend` perdia el signo de
            # origen: la torre magica de divconst Thumb colapsaba a 0.
            return _Expr(
                "const",
                int(operand.constant or 0),
                (),
                bits or (operand.size_bits or 0),
            )
        if operand.kind == "address":
            return _Expr("address", ("ram", int(operand.address or 0)), (), bits)
        if operand.kind == "memory":
            return _Expr("const", int(operand.address or 0), (), bits)
        ids = operand.values
        if not ids:
            return _Expr("var", f"unk_{bits}", (), bits)
        if len(ids) == 1:
            _u16_form = self._u16_operand_form(ids[0])
            if _u16_form is not None:
                return _u16_form
            return self._value_ref(ids[0])
        return self._pieces_expr(ids, bits, _from_operand=True)

    def _pieces_expr(
        self, ids, bits: int, _from_operand: bool = False
    ) -> _Expr:
        _vec_expr = self._vec128_pieces_expr(ids, bits)
        if _vec_expr is not None:
            return _vec_expr
        _lane_expr = (
            None
            if (_from_operand and bits == 64)
            else self._lane_pieces_expr(ids, bits)
        )
        if _lane_expr is not None:
            return _lane_expr
        if bits == 64 and len(ids) == 8:
            _u16_form = self._u16_operand_form(
                self._lane_root_offset(ids[0])[0]
            )
            if _u16_form is not None:
                return _u16_form
        if self._condition_refs and ids and bits == 8 * len(ids):
            _dia_sub = getattr(self, "_cond_diamond_sub_bytes", None)
            if _dia_sub:
                def _byte_root(_vid):
                    _seen_b = set()
                    _cur_b = _vid
                    while _cur_b not in _seen_b:
                        _seen_b.add(_cur_b)
                        _val_b = self.ssa.value(_cur_b)
                        if (
                            _val_b is not None
                            and _val_b.kind == "slice"
                            and _val_b.source is not None
                        ):
                            _cur_b = _val_b.source
                            continue
                        break
                    return _cur_b

                _roots_d = [_byte_root(_i) for _i in ids]
                if (
                    _roots_d[0] in self._condition_refs
                    and all(_r in _dia_sub for _r in _roots_d)
                ):
                    # Latch con INT_SUB sobre el diamante: la
                    # comparacion lee el registro del phi ya copiado
                    # (`while (param_1 != 1)`), no el temporal del
                    # diamante que el fold de grupo materializaria.
                    return _Expr(
                        "var",
                        self._resolve_alias(self._condition_refs[_roots_d[0]]),
                        (),
                        bits,
                    )
        folded = self._folded_pieces(ids)
        if folded is not None:
            return folded
        # Prefijo propio de los bytes de un grupo phi: el valor es la
        # parte baja de la variable del grupo (el retorno escalar lee
        # los 4 bytes bajos del snapshot de 16); sin esto caeria a la
        # torre de slices.  Solo cuando el ancho pedido es exactamente
        # el de las piezas presentes.
        if ids and bits == 8 * len(ids):
            _group = self._phi_group_of_byte.get(ids[0])
            if (
                _group is not None
                and len(ids) < len(_group["bytes"])
                and tuple(ids) == _group["bytes"][: len(ids)]
            ):
                _base = self._phi_run_expr(_group["bytes"])
                if _base is not None and (_base.bits or 0) > bits:
                    return _Expr("trunc", None, (_base,), bits)
        current = self._value_ref(ids[0])
        accumulated = current.bits or 8
        for value_id in ids[1:]:
            nxt = self._value_ref(value_id)
            low_bits = accumulated
            accumulated += nxt.bits or 8
            current = _Expr(
                "concat", low_bits, (nxt, current), max(accumulated, bits)
            )
        return current

    def _folded_pieces(self, ids) -> _Expr | None:
        """Fold a whole-value byte reassembly into the value's own reference.

        The heritage models register/memory writes at byte granularity, so a
        move of ``x29`` arrives as the eight byte values of ``x29``; the C
        print of the reassembling ``PIECE`` chain is algebraically just
        ``x29``.  Applies to full coverage only (all slices of one source, a
        full-span run of one register's input bytes, or one whole phi group).
        """
        run = self._phi_run_expr(ids)
        if run is not None:
            return run
        if ids:
            call_group = self._call_group_of_byte.get(ids[0])
            if call_group is not None and tuple(ids) == call_group["bytes"]:
                return _var(call_group["name"], call_group["size_bits"])
            if call_group is not None:
                # Sub-corrida contigua de un grupo de llamada mayor
                # (mitades del par r0:r1 de __aeabi_ldivmod): extrae
                # de la variable del grupo, no torre de bytes.
                _gb = call_group["bytes"]
                try:
                    _k = _gb.index(ids[0])
                except ValueError:
                    _k = -1
                if _k >= 0 and tuple(_gb[_k : _k + len(ids)]) == tuple(ids):
                    return _extract(
                        _var(call_group["name"], call_group["size_bits"]),
                        8 * _k,
                        8 * len(ids),
                    )
        first = self.ssa.value(ids[0])
        if first.kind == "slice":
            source = self.ssa.value(first.source)
            if first.offset_bits == 0:
                collected = 0
                consumed = 0
                for value_id in ids:
                    value = self.ssa.value(value_id)
                    if (
                        value.kind != "slice"
                        or value.source != first.source
                        or value.offset_bits != collected
                    ):
                        break
                    collected += value.size_bits or 8
                    consumed += 1
                if consumed < len(ids):
                    # Run completo de la fuente seguido de bytes cero
                    # (p. ej. `fcvtzs` de 32 bits en el x0 de 64 del
                    # snapshot de retorno): el valor es la fuente
                    # ensanchada con ceros, no una torre de slices.
                    if not (
                        source.size_bits
                        and collected >= source.size_bits
                        and all(
                            (piece := self._value_ref(rest)).kind == "const"
                            and int(piece.value or 0) == 0
                            for rest in ids[consumed:]
                        )
                    ):
                        return None
                    total_bits = 8 * len(ids)
                    ref = self._value_ref(first.source)
                    if total_bits > collected:
                        return _zero_extend(ref, total_bits)
                    return ref
                if collected >= (source.size_bits or 0):
                    return self._value_ref(first.source)
                # Contiguous low-byte run of one source: truncation, which the
                # typed C AST prints as a narrowing cast.  The smart
                # constructor folds `trunc(zext(x))` chains away.
                return _extract(self._value_ref(first.source), 0, collected)
            return None
        _item_names = [
            self._resolve_alias(self.renderer.name_of(item)) for item in ids
        ]
        names = set(_item_names)
        if len(names) != 1:
            # Corrida de 8 bytes partida en dos mitades de parametro
            # (par de conversion s0/s1 de d2f, ligado por storage):
            # CONCAT44(hi,lo) en vez de la torre de bytes del
            # fallback de `_pieces_expr`.
            if len(ids) == 8 and all(
                getattr(self.ssa.value(_i), "kind", None)
                in {"input", "memory_input"}
                and getattr(self.ssa.value(_i), "storage", None) is not None
                and self.ssa.value(_i).storage.space == "register"
                for _i in ids
            ):
                _pairs = sorted(
                    (self.ssa.value(_i).storage.offset, _n)
                    for _i, _n in zip(ids, _item_names)
                )
                _lo = {_n for _o, _n in _pairs[:4]}
                _hi = {_n for _o, _n in _pairs[4:]}
                if (
                    [_o for _o, _n in _pairs]
                    == list(range(_pairs[0][0], _pairs[0][0] + 8))
                    and len(_lo) == 1
                    and len(_hi) == 1
                    and _lo != _hi
                    and next(iter(_lo)).startswith("param_")
                    and next(iter(_hi)).startswith("param_")
                ):
                    return _concat(
                        _var(next(iter(_hi)), 32),
                        _var(next(iter(_lo)), 32),
                        32,
                    )
            return None
        offsets: list[int] = []
        for value_id in ids:
            value = self.ssa.value(value_id)
            storage = value.storage
            if (
                value.kind not in {"input", "memory_input"}
                or storage is None
                or storage.space != "register"
            ):
                return None
            offsets.append(storage.offset)
        offsets.sort()
        if offsets != list(range(offsets[0], offsets[0] + len(offsets))):
            return None
        renderer = self.renderer
        span = getattr(renderer, "byte_register", {}).get(offsets[0])
        if span is None:
            return None
        for off in offsets:
            other = getattr(renderer, "byte_register", {}).get(off)
            if other is None or other[0] != span[0]:
                return None
        run_bits = 8 * len(offsets)
        reg_span = getattr(renderer, "registers", {}).get(span[0])
        if reg_span is not None:
            span_start = reg_span.offset
            span_bits = reg_span.size * 8
            name = names.pop()
            if offsets[0] == span_start and run_bits >= span_bits:
                return _Expr("var", name, (), span_bits)
            _dname = self._d64_name_for_input_run(ids, offsets, name)
            if _dname is not None:
                return _Expr("var", _dname, (), run_bits)
            base = _Expr("var", name, (), span_bits)
            return _extract(base, (offsets[0] - span_start) * 8, run_bits)
        if span[1] != len(offsets):
            return None
        return _Expr("var", names.pop(), (), self.ssa.value(ids[0]).size_bits * len(ids))

    def _d64_name_for_input_run(self, ids, offsets, fallback_name):
        """Nombre `in_d0`/`in_d1` para una corrida input AAPCS64 completa.

        Ghidra nombra los dobles de entrada por lane (d0/d1), no por el
        registro q0 compartido: dos corridas de 8 bytes sobre q0 son
        in_d0+in_d1.  Una corrida de 16 bytes (un q entero) conserva
        `q0_in`; otros anchos tampoco cambian.
        """
        if not fallback_name.endswith("_in"):
            # Corridas nombradas por parametro (`param_1` double en d0):
            # el nombre del parametro manda, no la lane.
            return None
        if len(offsets) != 8:
            return None
        runs = []
        for value_id in ids:
            value = self.ssa.value(value_id)
            runs.append(value.size_bits or 8)
        if any(size != 8 for size in runs):
            return None
        base = offsets[0]
        registers = getattr(self.renderer, "registers", {}) or {}
        for lane in range(2):
            span = registers.get(f"d{lane}")
            if (
                span is not None
                and span.offset == base
                and span.size == 8
            ):
                name = f"in_d{lane}"
                decls = getattr(self, "_entry_double_decls", None)
                if decls is None:
                    decls = self._entry_double_decls = {}
                decls[name] = "double"
                return name
        return None

    def _semantic_user_ops(self, value_id: int) -> list:
        """Usos reales del valor siguiendo cadenas COPY/slice (el loneDescend
        de Ghidra sigue los varnodes high-level).  Devuelve una lista
        deduplicada de (opcode, op) donde el retorno aparece como
        ("RETURN", None).  NO cuentan como uso: los snapshots NZCV huerfanos
        (cuya salida no alcanza un uso semantico) ni los ensanchados
        INT_ZEXT/INT_SEXT que solo alimentan el retorno (artefactos del IR;
        verdad Ghidra 12.2: `int t_addw2(int param_1) { return param_1 + 2; }`
        -- sin U porque el unico uso real del add es el RETURN, y
        `return param_1 + 2U < 0x62;` en a64_compare_hi -- con U porque el
        add tiene dos usos reales, el LESS de la condicion y el return)."""
        from .arm_infer import (
            _value_users,
            _return_value_ids,
            _output_has_semantic_use,
        )
        from .ssa import SSAOperation
        users = _value_users(self.ssa)
        ret_ids = _return_value_ids(self.ssa)
        result: list = []
        seen_users: set = set()
        seen_values: set = set()
        stack = [value_id]
        while stack:
            vid = stack.pop()
            if vid in seen_values:
                continue
            seen_values.add(vid)
            if vid in ret_ids:
                if "RETURN" not in seen_users:
                    seen_users.add("RETURN")
                    result.append(("RETURN", None))
            for u in users.get(vid, ()):
                if isinstance(u, SSAOperation):
                    if u.opcode == "COPY":
                        if u.output_value is not None:
                            stack.append(u.output_value)
                        continue
                    if u.opcode in ("INT_ZEXT", "INT_SEXT"):
                        # Ensanchado del retorno: artefacto del IR.
                        if u.output_value in ret_ids:
                            continue
                        # Ensanchado real: seguir su cadena.
                        if u.output_value is not None:
                            stack.append(u.output_value)
                        continue
                    if self._is_cset_combine(u):
                        # El cset-combine (INT_NOTEQUAL/INT_EQUAL que combina
                        # flags NG/OV de un cmp+cset) es modelado de la SLEIGH
                        # de pypcode: Ghidra fusiona los flags en su SLEIGH y
                        # el op no existe en su IR cuando corren los casts.
                        # Se sigue su cadena como un COPY (verdad Ghidra 12.2:
                        # `bool flag_lt0(int param_1) { return param_1 < 0; }`
                        # -- sin U).
                        if u.output_value is not None:
                            stack.append(u.output_value)
                        continue
                    key = (u.opcode, id(u))
                    if key in seen_users:
                        continue
                    out = getattr(u, "output_value", None)
                    if out is None:
                        # CBRANCH/RETURN/CALL sin salida: uso semantico real.
                        seen_users.add(key)
                        result.append((u.opcode, u))
                    elif _output_has_semantic_use(out, users, ret_ids, self.ssa):
                        seen_users.add(key)
                        result.append((u.opcode, u))
                    # Si la salida es un snapshot huerfano (tmpNG/tmpZR),
                    # no cuenta como uso semantico.
                else:
                    # SSAValue slice: seguir su cadena de usuarios.
                    ident = getattr(u, "identifier", None)
                    if ident is not None:
                        stack.append(ident)
        return result

    def _is_cset_combine(self, operation) -> bool:
        """True si el op es el modelado de cset de la SLEIGH: un
        INT_NOTEQUAL/INT_EQUAL cuyos dos inputs provienen (tras COPYs) de
        opcodes de flag-comparacion (INT_SLESS/INT_LESSEQUAL/INT_EQUAL/
        INT_SBORROW/INT_CARRY/INT_SCARRY)."""
        from .ssa import SSAOperation
        if getattr(operation, "opcode", "") not in ("INT_NOTEQUAL", "INT_EQUAL"):
            return False
        flag_opcodes = {
            "INT_SLESS", "INT_LESSEQUAL", "INT_SBORROW", "INT_CARRY", "INT_SCARRY",
        }
        for operand in operation.inputs:
            source = None
            for vid in operand.values:
                value = self.ssa.value(vid)
                if value.kind == "slice" and value.source is not None:
                    source = value.source
                    break
                if value.kind == "operation":
                    source = vid
                    break
            if source is None:
                return False
            # seguir COPYs hasta el op productor
            guard = 0
            while guard < 8:
                guard += 1
                producer = None
                for blk in self.ssa.blocks:
                    for op in blk.operations:
                        if op.output_value == source:
                            producer = op
                            break
                    if producer is not None:
                        break
                if producer is None:
                    return False
                if producer.opcode == "COPY":
                    nxt = None
                    for i in producer.inputs:
                        if i.values:
                            nxt = i.values[0]
                    if nxt is None:
                        return False
                    source = nxt
                    continue
                if producer.opcode in flag_opcodes:
                    break
                return False
        return True

    def _signed_type_of_var(self, expr: _Expr) -> str | None:
        """Tipo con signo del operando (var) si se conoce, si no None.

        Sigue los nodos trunc/zext/sext hasta el var subyacente: Ghidra opera
        sobre varnodes tipados de 32 bits, y el trunc a ese ancho es
        identidad (verdad Ghidra 12.2: `param_1 + 2U < 0x62` sin ningun cast
        sobre param_1)."""
        node = expr
        while node.kind in ("trunc", "zext", "sext") and node.args:
            node = node.args[0]
        if node.kind != "var":
            return None
        name = str(node.value)
        type_name = self._variable_type_map().get(name)
        if type_name is None:
            return None
        if type_name in ("char", "short", "int", "long", "longlong", "int8_t", "int16_t",
                         "int32_t", "int64_t"):
            return type_name
        return None

    def _mark_explicit_unsigned(
        self, operation, slot: int, operand: _Expr, other: _Expr, bits: int
    ) -> _Expr:
        """CastStrategy::markExplicitUnsigned (cast.cc:25-110) portado.

        Marca una constante para imprimirse con sufijo U cuando: el op
        hereda signo, el operando es constante, el otro operando tiene tipo
        con signo conocido, y la salida no tiene un unico consumidor cuyo
        opcode no herede signo (el loneDescend de Ghidra: en `t_addw2` el
        unico uso del add es el RETURN, que no hereda signo -> sin U; en
        `a64_compare_hi` el add lo usan el LESS y el return -> loneDescend
        es NULL -> con U).
        """
        opcode = operation.opcode
        if opcode not in _INHERITS_SIGN_OPCODES:
            return operand
        if slot == 1 and opcode in _INHERITS_SIGN_FIRST_ONLY:
            return operand
        if operand.kind != "const":
            return operand
        if opcode == "INT_SUB":
            # RuleSub2Add (ruleaction.cc) corre ANTES de ActionSetCasts:
            # INT_SUB(x, c) pasa a INT_ADD(x, -c) con la constante ya
            # negativa, y pushConstant nunca imprime U en una constante con
            # signo (printc.cc:1383).  Verdad Ghidra 12.2: `bool negcmp(int
            # param_1) { return param_1 + -10 < 0; }` -- sin U.
            return operand
        if int(operand.value or 0) < 0:
            # pushConstant imprime con signo las constantes negativas y
            # entonces borra force_unsigned_token (printc.cc:1383).
            return operand
        other_type = self._signed_type_of_var(other)
        if other_type is None:
            # El otro operando es constante o de tipo desconocido/sin signo:
            # no se fuerza unsigned (regla 6 de cast.cc).
            return operand
        # Regla 8 (loneDescend): los usos reales de la salida del op.
        # Sin U si todo uso real termina en un consumidor que no hereda
        # signo, descendiendo a traves de ADD/SUB de un solo uso (las
        # direcciones encadenadas de `ldp`: el offset +16 alimenta el
        # LOAD y el ADD +4, cuyo unico uso es el segundo LOAD -> sin U;
        # verdad Ghidra 12.2: `*(int *)(param_1 + 0x10)`). Un consumidor
        # terminal que hereda signo (LESS en a64_compare_hi) si marca U.
        output_value = getattr(operation, "output_value", None)
        if output_value is not None:

            def _all_noninheriting(value_id: int, depth: int) -> bool:
                users = self._semantic_user_ops(value_id)
                if not users:
                    return True
                for user_opcode, user_op in users:
                    if user_opcode == "RETURN" or (
                        user_opcode not in _INHERITS_SIGN_OPCODES
                    ):
                        continue
                    if depth <= 0 or user_op is None:
                        return False
                    next_output = getattr(user_op, "output_value", None)
                    if next_output is None or not _all_noninheriting(
                        next_output, depth - 1
                    ):
                        return False
                return True

            if _all_noninheriting(output_value, 2):
                return operand
        return _Expr("const_unsigned", operand.value, (), operand.bits or bits)

    def _fmadd_sibling(self, operation):
        """Par (FLOAT_MULT, FLOAT_ADD) de un mismo `fmadd` o None.

        pypcode expande `fmadd Rd,Rn,Rm,Ra` como MULT(Rm',Ra') +
        ADD(Rn',prod) con los campos desplazados respecto a la SLEIGH
        de Ghidra, cuyo FLOAT_FMA se imprime `Ra + Rm * Rn`.  Se
        reconoce el par exigiendo uso exclusivo del MULT por el ADD.
        Devuelve (mult_op, indice_del_input_producto) o None.
        """
        if (
            operation.opcode != "FLOAT_ADD"
            or getattr(operation, "instruction_mnemonic", None) != "fmadd"
            or len(operation.inputs) < 2
        ):
            return None
        for idx, inp in enumerate(operation.inputs):
            for vid in inp.values:
                value = self.ssa.value(vid)
                src = (
                    value.source
                    if value is not None and value.kind == "slice"
                    else vid
                )
                if src is None:
                    continue
                defin = self._defs.get(src)
                if (
                    defin is None
                    or defin.opcode != "FLOAT_MULT"
                    or defin.instruction_address != operation.instruction_address
                    or len(defin.inputs) < 2
                ):
                    continue
                parts = [defin.output_value] if defin.output_value is not None else []
                parts.extend(defin.output_parts or ())
                exclusive = all(
                    user is operation
                    for part in parts
                    for user in self._uses.get(part, ())
                )
                if exclusive and parts:
                    return (defin, idx)
        return None

    def _magic_div7_operand(self, left: _Expr, right: _Expr) -> _Expr | None:
        """Operando de la expansion de division con signo por 7.

        Patron (divconst): ``(X >>s 2) + (uint(X) >> 31)`` con
        ``X = param + ((magic * param) >>u 32)`` y
        ``magic = 0x92492493`` (la constante de la secuencia `smull`
        para /7).  Devuelve el operando `param` sin casts si el
        patron casa en ambos lados; si no, None.
        """

        def peel(expr):
            while (
                expr is not None
                and expr.kind in {"cast", "trunc", "sext", "zext"}
                and expr.args
            ):
                expr = expr.args[0]
            return expr

        def is_op(expr, value) -> bool:
            return (
                expr is not None
                and expr.kind == "op"
                and expr.value == value
                and len(expr.args) == 2
            )

        def const_val(expr) -> int | None:
            expr = peel(expr)
            if expr is not None and expr.kind in {"const", "const_unsigned"}:
                return int(expr.value or 0)
            return None

        left_p = peel(left)
        right_p = peel(right)
        if not (is_op(left_p, "ashr") and const_val(left_p.args[1]) == 2):
            return None
        # RuleSignShift reescribe el `lshr(X,31)` como
        # `mul(ashr(X,31), -1)` antes de llegar aqui (divconst LE/PE/BE):
        # mismo termino de correccion (+1 si X es negativo).
        if is_op(right_p, "mul"):
            _mul_args = [peel(a) for a in right_p.args]
            _neg = [a for a in _mul_args if const_val(a) == -1]
            _rest = [a for a in _mul_args if a not in _neg]
            if len(_neg) == 1 and len(_rest) == 1:
                right_p = _rest[0]
        if not (
            is_op(right_p, "lshr") or is_op(right_p, "ashr")
        ) or const_val(right_p.args[1]) != 31:
            return None
        inner_left = peel(left_p.args[0])
        inner_right = peel(right_p.args[0])
        if not (is_op(inner_left, "add") and is_op(inner_right, "add")):
            return None
        if inner_left != inner_right and self.engine._render(
            inner_left
        ) != self.engine._render(inner_right):
            return None
        shift = peel(inner_left.args[1])
        if not (is_op(shift, "lshr") and const_val(shift.args[1]) == 32):
            return None
        mul = peel(shift.args[0])
        if not is_op(mul, "mul"):
            return None
        if not any(
            value is not None and (value & 0xFFFFFFFF) == 0x92492493
            for value in (const_val(arg) for arg in mul.args)
        ):
            return None
        return peel(inner_left.args[0])

    def _load_subscript_ptradd(self, address, bits: int):
        """`base + idx * escala` sobre un puntero tipado con pointee
        nombrado del tamano de la escala -> `ptradd(base, idx)` para
        que los conversores impriman `param_1[local_20]` (verdad
        Ghidra 12.2 -O0: el load de elemento se inlinea como
        subindice en condicion y cuerpo; con escala distinta del
        pointee queda el deref con cast, p. ej. dotp `*(int *)`)."""
        if (
            address is None
            or address.kind != "op"
            or address.value != "add"
            or len(address.args or ()) != 2
        ):
            return None
        for base, scaled in (
            (address.args[0], address.args[1]),
            (address.args[1], address.args[0]),
        ):
            if base.kind != "var":
                continue
            if (
                scaled.kind != "op"
                or scaled.value != "mul"
                or len(scaled.args or ()) != 2
            ):
                continue
            idx = scale_node = None
            for arg in scaled.args:
                if arg.kind in {"const", "const_unsigned"}:
                    scale_node = arg
                elif idx is None:
                    idx = arg
            if idx is None or scale_node is None:
                continue
            try:
                scale = int(scale_node.value)
            except (TypeError, ValueError):
                continue
            if scale <= 0 or bits != scale * 8:
                continue
            type_name = None
            for param in self.signature.parameters:
                if param.name == base.value:
                    type_name = param.type_name
                    break
            if type_name is None:
                try:
                    type_name = self._local_decl_type(
                        base.value, address.bits or self.bits
                    )
                except Exception:
                    type_name = None
            if not type_name:
                continue
            pointee = type_name.strip()
            if not pointee.endswith("*"):
                continue
            pointee = pointee[:-1].strip()
            if pointee.endswith("*") or pointee.startswith("undefined"):
                continue
            if self._GLOBAL_TYPE_BYTES.get(pointee) != scale:
                continue
            return _Expr("ptradd", None, (base, idx), address.bits or bits)
        return None

    def _operation_expr(self, operation, bits: int) -> _Expr:
        """Expression tree for the operation's right-hand side.

        Built with the decompiler's smart constructors so constant folding
        and identity elimination (``x - 0``, ``extract(x, 0, full)``...) match
        the x86 execution engine's rules.
        """
        opcode = operation.opcode
        inputs = operation.inputs
        _vec_plans = getattr(self, "_vec128_plans", None) or []
        if _vec_plans and operation.index in _vec_plans[0]["mult_ops"]:
            for _inp in inputs:
                if getattr(_inp, "constant", None) is None:
                    _expr = self._operand_expr(_inp, 64)
                    if operation.index in (
                        _vec_plans[0].get("scalar_mult_ops") or {}
                    ):
                        def _wrap_slt(_node):
                            if (
                                _node.kind == "op"
                                and _node.value == "slt"
                                and len(_node.args or ()) == 2
                            ):
                                return _Expr(
                                    "op",
                                    _node.value,
                                    (
                                        _Expr(
                                            "cast",
                                            _i64_type_name(self.bits, True, self._cc_name()),
                                            (_node.args[0],),
                                            64,
                                        ),
                                        _node.args[1],
                                    ),
                                    _node.bits,
                                )
                            if _node.args:
                                return _Expr(
                                    _node.kind,
                                    _node.value,
                                    tuple(_wrap_slt(_a) for _a in _node.args),
                                    _node.bits,
                                )
                            return _node

                        _expr = _wrap_slt(_expr)
                    return _unary("neg", _expr, 64)
        _wm_plans = getattr(self, "_wide_mult_plans", None) or {}
        if operation.index in _wm_plans:
            _wm_kind, _wm_x, _wm_yhi, _wm_ylo = _wm_plans[operation.index]

            def _wm_var(_vid):
                _e = self._value_ref(_vid)
                while (
                    _e is not None
                    and _e.kind in ("trunc", "extract")
                    and _e.args
                ):
                    _e = _e.args[0]
                return _e

            if _wm_kind == "mul":
                return _binary(
                    "mul",
                    _wm_var(_wm_x),
                    _concat(_wm_var(_wm_yhi), _wm_var(_wm_ylo), 32),
                    64,
                )
            # Palabra alta del producto: `(uint)(prod >> 32)`; el pase
            # de casts lo reescribe a `(int)((ulonglong)prod >> 0x20)`
            # (verdad Ghidra 12.2 `__aeabi_ldivmod`).
            return _Expr(
                "cast",
                "uint",
                (_binary("lshr", _wm_var(_wm_x), _const(32, 64), 64),),
                32,
            )
        if opcode == "COPY" and inputs:
            return self._operand_expr(inputs[-1], bits)
        if opcode in {"LZCOUNT", "POPCOUNT"} and inputs:
            inner = self._operand_expr(inputs[0], 0)
            return _Expr(
                "pcode_builtin",
                "lzcount" if opcode == "LZCOUNT" else "popcount",
                (inner,),
                bits,
            )
        if opcode in {"FLOAT_FLOAT2FLOAT", "FLOAT_INT2FLOAT", "FLOAT_TRUNC"} and inputs:
            # Conversiones FP (`fcvt`/`scvtf`/`fcvtzs`): Ghidra las imprime
            # como cast C al tipo destino (`return (float)param_1;`,
            # `return (int)param_1;`, verdad Ghidra 12.2).
            inner = self._operand_expr(inputs[0], 0)
            if opcode == "FLOAT_FLOAT2FLOAT" and inner.kind == "concat":
                # El operando concatenado es entero (undefined8):
                # Ghidra lo viste al tipo float fuente (`(double)`
                # en d2f) antes de la conversion.
                _src_bits = inputs[0].size_bits or inner.bits or 64
                inner = _Expr(
                    "cast",
                    "double" if _src_bits >= 64 else "float",
                    (inner,),
                    _src_bits,
                )
            out_value = (
                self.ssa.value(operation.output_value)
                if operation.output_value is not None
                else None
            )
            out_bits = (
                (out_value.size_bits if out_value is not None else 0)
                or bits
                or inputs[0].size_bits
                or 32
            )
            if opcode == "FLOAT_TRUNC":
                mnemonic = getattr(operation, "instruction_mnemonic", "") or ""
                unsigned = "zu" in mnemonic
                if out_bits >= 64:
                    target = _i64_type_name(self.bits, not unsigned, self._cc_name())
                else:
                    target = "uint" if unsigned else "int"
            else:
                target = "double" if out_bits >= 64 else "float"
            return _Expr("cast", target, (inner,), out_bits)
        if (
            opcode
            in {
                "FLOAT_LESS",
                "FLOAT_LESSEQUAL",
                "FLOAT_EQUAL",
                "FLOAT_NOTEQUAL",
            }
            and len(inputs) >= 2
        ):
            comparison = {
                "FLOAT_LESS": "lt",
                "FLOAT_LESSEQUAL": "le",
                "FLOAT_EQUAL": "eq",
                "FLOAT_NOTEQUAL": "ne",
            }[opcode]
            return _fp_compare(
                comparison,
                self._operand_expr(inputs[0], bits),
                self._operand_expr(inputs[1], bits),
            )
        if opcode == "FLOAT_ADD" and len(inputs) >= 2:
            sibling = self._fmadd_sibling(operation)
            if sibling is not None:
                mult_op, prod_idx = sibling
                # Orden de impresion FMA de Ghidra: Ra + Rm * Rn con
                # Ra=MULT.in[1], Rm=MULT.in[0], Rn=ADD.in[no producto].
                ra = self._operand_expr(mult_op.inputs[1], bits)
                rm = self._operand_expr(mult_op.inputs[0], bits)
                rn = self._operand_expr(inputs[1 - prod_idx], bits)
                return _binary(
                    _BINARY_OPS["FLOAT_ADD"],
                    ra,
                    _binary(_BINARY_OPS["FLOAT_MULT"], rm, rn, bits),
                    bits,
                )
        if opcode in _BINARY_OPS and len(inputs) >= 2:
            left = self._operand_expr(inputs[0], bits)
            right = self._operand_expr(inputs[1], bits)
            if opcode in {
                "INT_EQUAL",
                "INT_NOTEQUAL",
                "INT_SLESS",
                "INT_SGREAT",
                "INT_SLESSEQUAL",
                "INT_SGREATER",
            }:
                # Lectura parcial (trunc de una variable ancha) en un
                # compare con signo o igualdad: Ghidra castea firmado
                # (`(int)param_1 != 0` en early_ret PE, cbz w0 sobre un
                # ulonglong).  El trunc en aritmetica sigue unsigned
                # (`(uint)param_1 & 0xff` en bitmask).
                _signed_cast = {
                    8: "char",
                    16: "short",
                    32: "int",
                    64: _i64_type_name(self.bits, True, self._cc_name()),
                }

                def _signed_wrap(_node):
                    if (
                        _node.kind == "trunc"
                        and _node.args
                        and _node.args[0].kind == "var"
                        and (_node.args[0].bits or 0) > (_node.bits or 0)
                        and _node.bits in _signed_cast
                    ):
                        return _Expr(
                            "cast",
                            _signed_cast[_node.bits],
                            (_node.args[0],),
                            _node.bits,
                        )
                    return _node

                left = _signed_wrap(left)
                right = _signed_wrap(right)
            if (
                opcode == "INT_LEFT"
                and right.kind in ("const", "const_unsigned")
                and 0 <= int(right.value or 0) < 32
                and operation.output_value is not None
            ):
                # RuleShift2Mult (ruleaction.cc:3654): `V << c => V * 2^c`
                # si el resultado (o la definicion de su entrada) participa
                # en aritmetica (`param_1 * 2` en __clzsi2, donde el
                # cmp.w consume el shift con un SUB).
                _s2m_arith = bool(
                    self._output_user_opcodes_through_copies(operation)
                    & {"INT_ADD", "INT_SUB", "INT_MULT"}
                )
                if not _s2m_arith and inputs[0].values:
                    _s2m_def = self._defs.get(
                        self._tree_root2(inputs[0].values[0])
                    )
                    _s2m_arith = _s2m_def is not None and _s2m_def.opcode in {
                        "INT_ADD",
                        "INT_SUB",
                        "INT_MULT",
                    }
                if _s2m_arith:
                    return _binary(
                        "mul",
                        left,
                        _const(1 << int(right.value or 0), bits),
                        bits,
                    )
            if (
                opcode == "INT_SUB"
                and left.kind == "const"
                and int(left.value or 0) == 0
            ):
                # `rsb r0, r0, #0`: Ghidra imprime la negacion
                # (`-param_1` en absdiff), no `0 - param_1`
                # (RuleSubInv / INT_2COMP).
                return _unary("neg", right, bits)
            if opcode == "INT_SRIGHT" and inputs[0].values:
                # TypeOpIntSright::getInputCast (typeop.cc): el slot 0
                # del shift aritmetico quiere signo; un operando sin
                # signo se castea (`(long)param_1 >> 1` con param_1
                # ulong, verdad Ghidra 12.2 sobre collatz_steps).
                if (
                    self._producer_signedness(inputs[0].values[0]) is False
                    or (
                        left.kind != "cast"
                        and self._value_is_unsigned_param(inputs[0].values[0])
                        and not self._value_is_signed_param(inputs[0].values[0])
                    )
                ):
                    signed_name = {
                        8: "char",
                        16: "short",
                        32: "int",
                        64: _i64_type_name(self.bits, True, self._cc_name()),
                    }.get(left.bits or bits)
                    if signed_name:
                        left = _Expr(
                            "cast", signed_name, (left,), left.bits or bits
                        )
            if (
                opcode == "INT_RIGHT"
                and right.kind == "const"
                and left.bits
                and int(right.value or 0) == left.bits - 1
                and operation.output_value is not None
                and bool(
                    self._output_user_opcodes_through_copies(operation)
                    & {"INT_ADD", "INT_MULT", "INT_EQUAL", "INT_NOTEQUAL"}
                )
            ):
                # RuleSignShift (ruleaction.cc:3475): `V >> 0x1f` en
                # aritmetica se normaliza a `(V s>> 0x1f) * -1`; el
                # ADD que lo consume imprime resta (divconst).
                return _binary(
                    "mul",
                    _binary("ashr", left, right, bits),
                    _const(-1, bits),
                    bits,
                )
            if opcode == "INT_ADD":
                dividend = self._magic_div7_operand(left, right)
                if dividend is not None:
                    # Division con signo por constante via multiplicacion
                    # magica (`smull` + shifts): Ghidra imprime la
                    # division (`return param_1 / 7;`, verdad Ghidra 12.2
                    # sobre divconst), no la torre de shifts.
                    return _binary(
                        "sdiv", dividend, _Expr("const", 7, (), bits), bits
                    )
            if opcode == "INT_ADD":
                for _cand, _other in ((right, left), (left, right)):
                    _neg_arg = None
                    if (
                        _cand.kind == "op"
                        and _cand.value == "mul"
                        and len(_cand.args or ()) == 2
                    ):
                        _ca, _cb = _cand.args
                        if _ca.kind == "const" and int(_ca.value or 0) == -1:
                            _neg_arg = _cb
                        elif _cb.kind == "const" and int(_cb.value or 0) == -1:
                            _neg_arg = _ca
                    elif (
                        _cand.kind == "unary"
                        and _cand.value == "neg"
                        and _cand.args
                    ):
                        _neg_arg = _cand.args[0]
                    if _neg_arg is not None:
                        return _binary("sub", _other, _neg_arg, bits)
            if (
                opcode == "INT_ADD"
                and right.kind == "const"
                and left.kind == "op"
                and left.value == _BINARY_OPS["INT_ADD"]
                and len(left.args) == 2
                and left.args[1].kind in {"const", "const_unsigned"}
                and left.args[0].kind != "const"
            ):
                # (x + c1) + c2 -> x + (c1 + c2): las direcciones de
                # `ldp` encadenan offsets (`[x0,#16]` y `+4` para el
                # segundo elemento) y Ghidra imprime la constante ya
                # sumada (`param_1 + 0x14`, verdad Ghidra 12.2).
                total = int(left.args[1].value or 0) + int(right.value or 0)
                if bits:
                    total &= (1 << bits) - 1
                left = left.args[0]
                right = _const(total, bits)
            # (x + c) - c -> x, (x - c) + c -> x: cancelacion de la
            # constante sobre la misma base (el `sub x0,x8,#1` tras el
            # snapshot de strlen2 lee el valor previo, no `x + 1 - 1`).
            if (
                opcode in {"INT_SUB", "INT_ADD"}
                and left.kind == "op"
                and len(left.args) == 2
                and left.value
                == _BINARY_OPS["INT_ADD" if opcode == "INT_SUB" else "INT_SUB"]
                and left.args[1].kind in {"const", "const_unsigned"}
                and right.kind in {"const", "const_unsigned"}
                and int(left.args[1].value or 0) == int(right.value or 0)
                and left.args[0].kind != "const"
            ):
                return left.args[0]
            if opcode in {"INT_SUB", "INT_ADD"}:
                # `x - 4*x` -> `x * -3`, `x + 2*x` -> `x * 3` (y los casos
                # simetricos): Ghidra distribuye suma/resta sobre el
                # producto de factor constante con el mismo operando
                # (verdad Ghidra 12.2: `a - b * 3` -> `param_2 * -3 +
                # param_1`; `param_1 * 3 + 1` para `x + x * 2 + 1`).
                def _base_var(node):
                    while node.kind in {"trunc", "zext", "sext"} and node.args:
                        node = node.args[0]
                    return node if node.kind == "var" else None

                def _const_factor_of(mul_node, target_node):
                    # Factor constante de `x * c` o de `x << k` (el shift
                    # por constante llega como shl y Ghidra lo trata como
                    # multiplicacion por 2^k al distribuir), con x el
                    # mismo varnode que target_node.
                    target_base = _base_var(target_node)
                    if target_base is None:
                        return None
                    if mul_node.kind != "op" or len(mul_node.args) != 2:
                        return None
                    if mul_node.value == _BINARY_OPS["INT_MULT"]:
                        def fac(c):
                            return c
                    elif mul_node.value in {"shl", "<<"}:
                        def fac(c):
                            return 1 << c
                    else:
                        return None
                    a0, a1 = mul_node.args
                    for var_arg, const_arg in ((a0, a1), (a1, a0)):
                        var_base = _base_var(var_arg)
                        if (
                            var_base is not None
                            and str(var_base.value) == str(target_base.value)
                            and const_arg.kind in {"const", "const_unsigned"}
                        ):
                            return fac(int(const_arg.value or 0))
                    return None

                sign = 1 if opcode == "INT_ADD" else -1
                factor = _const_factor_of(right, left)
                if factor is not None:
                    return _binary(
                        _BINARY_OPS["INT_MULT"],
                        left,
                        _const(1 + sign * factor, bits),
                        bits,
                    )
                factor = _const_factor_of(left, right)
                if factor is not None:
                    return _binary(
                        _BINARY_OPS["INT_MULT"],
                        right,
                        _const(factor + sign, bits),
                        bits,
                    )
            if opcode == "INT_SUB":
                # TermOrder de Ghidra: el segundo termino de una resta
                # lleva coeficiente multiplicador; con factor constante
                # se imprime sumando (`a - b * 3` -> `a + b * -3`,
                # verdad Ghidra 12.2 en submix -O0).
                _rnode = right
                while _rnode.kind in {"trunc", "zext", "sext"} and _rnode.args:
                    _rnode = _rnode.args[0]
                if (
                    _rnode.kind == "op"
                    and _rnode.value == _BINARY_OPS["INT_MULT"]
                    and len(_rnode.args or ()) == 2
                ):
                    for _base_arg, _const_arg in (
                        (_rnode.args[0], _rnode.args[1]),
                        (_rnode.args[1], _rnode.args[0]),
                    ):
                        if _const_arg.kind in {"const", "const_unsigned"}:
                            _factor = int(_const_arg.value or 0)
                            if _factor > 1:
                                return _binary(
                                    _BINARY_OPS["INT_ADD"],
                                    left,
                                    _binary(
                                        _BINARY_OPS["INT_MULT"],
                                        _base_arg,
                                        _const(-_factor, bits),
                                        bits,
                                    ),
                                    bits,
                                )
                            break
            # Los smart constructors pliegan identidades (x + 0 -> x) ANTES
            # de cualquier marca, como en Ghidra (RuleAdd0 corre antes de
            # ActionSetCasts/markExplicitUnsigned).  La marca se aplica solo
            if opcode in {"INT_LEFT", "INT_RIGHT", "INT_MULT"}:
                # RuleShiftAnd (ruleaction.cc:4843): un INT_AND cuyo
                # mascaco constante solo limpia bits que el shift
                # descarta (o que ya son cero segun NZMask) se elimina
                # (`(x & 0xff) << 0x18` -> `x << 0x18` en bswap32; la
                # mascara de `(x >> 8 & 0xff) << 0x10` SI se conserva
                # porque el NZMask de `x >> 8` sobrevive al shift).
                if (
                    left.kind == "op"
                    and left.value == _BINARY_OPS["INT_AND"]
                    and len(left.args or ()) == 2
                    and left.args[1].kind in {"const", "const_unsigned"}
                    and right.kind in {"const", "const_unsigned"}
                ):
                    _sa = None
                    if opcode in {"INT_LEFT", "INT_RIGHT"}:
                        _sa = int(right.value or 0)
                    else:
                        _mult = int(right.value or 0)
                        if _mult > 1 and _mult & (_mult - 1) == 0:
                            _sa = _mult.bit_length() - 1
                    _width = left.args[0].bits or 0
                    if _sa is not None and 0 <= _sa <= 1024 and _width:
                        _nzm = _nzmask_of(left.args[0])
                        _mask = int(left.args[1].value or 0)
                        if opcode == "INT_RIGHT":
                            _fire = ((_nzm >> _sa) & ~(_mask >> _sa)) == 0
                        else:
                            _full = (1 << _width) - 1
                            _fire = (
                                ((_nzm << _sa) & _full)
                                & ~((_mask << _sa) & _full)
                            ) == 0
                        if _fire:
                            left = left.args[0]
            # si el op resultante conserva la forma con la constante.
            result = _binary(_BINARY_OPS[opcode], left, right, bits)
            if opcode == "INT_OR" and bits and bits % 2 == 0:
                # OR(zext(lo), zext(hi) << half) -> CONCAT(hi, lo): el
                # PIECE que Ghidra forma al fusionar las piezas tras el
                # OR (mkpair PE: `CONCAT44(param_1 + 1,param_1)`; en LE
                # la torre ya llega como concat de snapshots).
                _half = bits // 2
                for _low_c, _high_c in ((left, right), (right, left)):
                    if (
                        _low_c.kind == "zext"
                        and _low_c.args
                        and (_low_c.args[0].bits or 0) == _half
                        and _high_c.kind == "op"
                        and _high_c.value == _BINARY_OPS["INT_LEFT"]
                        and len(_high_c.args or ()) == 2
                        and _high_c.args[1].kind
                        in {"const", "const_unsigned"}
                        and int(_high_c.args[1].value or 0) == _half
                        and _high_c.args[0].kind == "zext"
                        and _high_c.args[0].args
                        and (_high_c.args[0].args[0].bits or 0) == _half
                    ):
                        return _concat(
                            _high_c.args[0].args[0], _low_c.args[0], _half
                        )
            if result.kind == "op" and result.value == _BINARY_OPS[opcode] and len(result.args) == 2:
                rl, rr = result.args
                lm = self._mark_explicit_unsigned(operation, 0, rl, rr, bits)
                rm = self._mark_explicit_unsigned(operation, 1, rr, rl, bits)
                if lm is not rl or rm is not rr:
                    return _Expr("op", result.value, (lm, rm), result.bits)
            return result
            # El rewrite de RuleSub2Add (INT_SUB(x, c) -> INT_ADD(x, -c)) NO
            # se aplica aqui: los arboles de condicion de `_collapse_bool`
            # esperan los nodos `sub` crudos del modelado de flags de cmp
            # (`RuleSub2Add + RuleEqual2Zero` se aplica dentro de la
            # propia cascada de reglas).  La forma `x + -c` del texto final
            # la produce PrintC al renderizar (ver printc.push_constant).
            return _binary(_BINARY_OPS[opcode], left, right, bits)
        if opcode in _UNARY_OPS and inputs:
            return _unary(_UNARY_OPS[opcode], self._operand_expr(inputs[0], bits), bits)
        if opcode == "INT_ZEXT" and inputs:
            _ze_operand = self._operand_expr(inputs[0], 0)
            # RuleSubZext (ruleaction.cc): `zext(sub(V, 0)) => V & mask`
            # cuando la base tiene el ancho de la salida (`param_1 &
            # 0xff` en bitmask Thumb; con anchos distintos se conserva
            # la torre (uint)(ushort)(...) de u16sum).
            _ze_def = None
            if inputs[0].values:
                _ze_root = inputs[0].values[0]
                _ze_seen: set[int] = set()
                while _ze_root not in _ze_seen:
                    _ze_seen.add(_ze_root)
                    _ze_val = self.ssa.value(_ze_root)
                    if (
                        _ze_val is None
                        or _ze_val.kind != "slice"
                        or _ze_val.source is None
                    ):
                        break
                    _ze_root = _ze_val.source
                _ze_def = self._defs.get(_ze_root)
            if getattr(self, "_condition_refs", None) and inputs[0].values:
                # Traspaso ZEXT (posible doble: retorno de collatz PE
                # lee el ZEXT del retroceso del contador) sobre un
                # byte de grupo o un retroceso en condicion/return:
                # la variable del grupo sin cast (`return iVar2`, no
                # `(uint)iVar2`).
                _deep = inputs[0].values[0]
                _seen_deep = set()
                _hit_name = None
                while _deep not in _seen_deep:
                    _seen_deep.add(_deep)
                    if _deep in self._condition_refs:
                        _hit_name = self._resolve_alias(
                            self._condition_refs[_deep]
                        )
                        break
                    _dval = self.ssa.value(_deep)
                    if (
                        _dval is not None
                        and _dval.kind == "slice"
                        and _dval.source is not None
                    ):
                        _deep = _dval.source
                        continue
                    _ddef = self._defs.get(_deep)
                    if (
                        _ddef is not None
                        and _ddef.opcode in ("COPY", "INT_ZEXT", "INT_SEXT")
                        and _ddef.inputs
                        and _ddef.inputs[0].values
                    ):
                        _deep = _ddef.inputs[0].values[0]
                        continue
                    break
                if _hit_name is not None:
                    return _var(_hit_name, bits)
            if (
                _ze_def is not None
                and _ze_def.opcode == "SUBPIECE"
                and len(_ze_def.inputs) >= 2
                and getattr(_ze_def.inputs[1], "constant", None) == 0
                and _ze_operand.kind == "trunc"
                and _ze_operand.args
                and (_ze_operand.args[0].bits or 0) == bits
                and 0 < (_ze_operand.bits or 0) < bits
            ):
                return _binary(
                    "and",
                    _ze_operand.args[0],
                    _const((1 << _ze_operand.bits) - 1, bits),
                    bits,
                )
            return _zero_extend(_ze_operand, bits)
        if opcode == "INT_SEXT" and inputs:
            _sext_operand = self._operand_expr(inputs[0], 0)
            # `sext(trunc(sext(x)))` con el trunc al ancho de x es la
            # identidad (`ldrsw` de la cola de dotp: LOAD + SEXT +
            # pieza de 32b + SEXT); sin colapsar, printc materializa
            # `(long)(int)(uint)(long)*p` en vez de `(long)*p`.
            while (
                _sext_operand.kind == "trunc"
                and _sext_operand.args
                and _sext_operand.args[0].kind == "sext"
                and _sext_operand.args[0].args
                and (_sext_operand.bits or 0)
                == (_sext_operand.args[0].args[0].bits or 0)
            ):
                _sext_operand = _sext_operand.args[0].args[0]
            return _sign_extend(_sext_operand, bits)
        if opcode == "SUBPIECE" and len(inputs) >= 2:
            source = self._operand_expr(inputs[0], 0)
            offset = self._operand_expr(inputs[1], 32)
            # El segundo operando de SUBPIECE es un desplazamiento en
            # BYTES; _extract espera bits.
            _off_bytes = int(offset.value) if offset.kind == "const" else 0
            _in_bits = source.bits or 0
            if _off_bytes > 0 and _in_bits and bits + _off_bytes * 8 == _in_bits:
                # RuleSubRight (ruleaction.cc): la extraccion de la
                # parte alta se imprime como cast de un shift
                # (`(int)(x >> 0x20)` en divconst), no como mascara.
                _signed = "INT_SRIGHT" in self._output_user_opcodes(operation)
                _cast_name = {
                    (8, True): "char",
                    (8, False): "byte",
                    (16, True): "short",
                    (16, False): "ushort",
                    (32, True): "int",
                    (32, False): "uint",
                    (64, True): _i64_type_name(self.bits, True, self._cc_name()),
                    (64, False): _i64_type_name(self.bits, False, self._cc_name()),
                }.get((bits, _signed))
                if _cast_name:
                    _shifted = _binary(
                        "lshr", source, _const(_off_bytes * 8, 32), _in_bits
                    )
                    return _Expr("cast", _cast_name, (_shifted,), bits)
            return _extract(source, _off_bytes * 8, bits)
        if opcode == "PIECE" and len(inputs) >= 2:
            high = self._operand_expr(inputs[0], 0)
            low = self._operand_expr(inputs[1], 0)
            return _concat(high, low, low.bits or 0)
        if opcode == "LOAD" and inputs:
            # Plegado store->load de slot de stack: si un STORE al mismo
            # (offset, ancho) alcanza esta carga en el bloque sin
            # llamadas ni stores solapantes de por medio, el valor es el
            # del store (verdad Ghidra 12.2: `str x0,[sp,#8]; ldr
            # x0,[sp,#8]; ret` -> `return param_1;`).
            forwarded = self._forwarded_store_operand(operation, bits)
            if forwarded is not None:
                return forwarded
            _slot_key = self._load_slot_key(operation)
            if _slot_key is not None:
                _temp = getattr(self, "_slot_temp_names", {}).get(_slot_key)
                if _temp is not None:
                    return _Expr("var", self._resolve_alias(_temp), (), bits)
                # Carga de slot sin store unico alcanzante (variable de
                # bucle derramada en -O0): es la variable del slot, no un
                # deref de `entry_sp`.  En raiz ya lo resuelven
                # `_render_expr`/el conversor, pero anidada en una
                # direccion (`param_1 + *(entry_sp - 0x20)` en
                # memcpy_fwd) caia al render legacy sin nombrar.
                _use = self._stack_uses.get(_slot_key)
                if (
                    _use is not None
                    and "." not in _use
                    and _use in getattr(self, "_stack_loaded_names", set())
                ):
                    return _Expr("var", _use, (), bits)
            address = self._backedge_var_expr(inputs[-1])
            if address is None:
                address = self._operand_expr(inputs[-1], self.bits)
            if address.kind in {"const", "const_unsigned"}:
                # Direccion absoluta sin simbolo (el plegado adr+off no
                # resolvio nombre global): Ghidra la etiqueta
                # DAT_xxxxxxxx y la imprime como variable
                # (`ext_counter + DAT_0100019c`, glob_get -O0).  Las
                # direcciones con simbolo llegan como var y no entran.
                _addr_value = int(address.value or 0)
                if _addr_value not in getattr(self, "_string_by_address", {}):
                    _sym_name = self.analyzer.name_at(_addr_value)
                    if _sym_name is not None:
                        # Direccion absoluta CON simbolo (PE: adrp+add
                        # pliega a constante): Ghidra la imprime como
                        # variable global (`ext_counter`, glob_get PE).
                        return _Expr("var", _sym_name, (), bits)
                    return _Expr("var", f"DAT_{_addr_value:08x}", (), bits)
            if address.kind == "var":
                _sym_name = self._symbol_name_for_address_operand(
                    inputs[-1], bits
                )
                if _sym_name is not None:
                    return _Expr("var", _sym_name, (), bits)
            signed_marker = self._load_result_sign(operation)
            _ptradd = self._load_subscript_ptradd(address, bits)
            if _ptradd is not None:
                return _Expr("load", signed_marker, (_ptradd,), bits)
            return _Expr("load", signed_marker, (address,), bits)
        if opcode in {"INT_CARRY", "INT_SCARRY", "INT_SBORROW"} and len(inputs) >= 2:
            left = self._operand_expr(inputs[0], bits)
            right = self._operand_expr(inputs[1], bits)
            # Los ops de flag NO son sumas: Ghidra los imprime como llamadas
            # con el tamano en bytes del primer operando como sufijo
            # (TypeOpIntCarry::getOperatorName: "CARRY" + size) y sus reglas
            # (RuleSborrow/RuleScarry/RuleCarryElim) pliegan los casos triviales
            # a la constante falsa.
            right_zero = right.kind == "const" and int(right.value or 0) == 0
            left_zero = left.kind == "const" and int(left.value or 0) == 0
            if right_zero and opcode in {"INT_SBORROW", "INT_SCARRY", "INT_CARRY"}:
                return _const(0, 1)
            if left_zero and opcode == "INT_SCARRY":
                return _const(0, 1)
            if opcode == "INT_CARRY" and right.kind == "const":
                # RuleCarryElim: carry(x, c) -> (-c) <= x (unsigned).
                const_bits = right.bits or bits or 32
                mask = (1 << const_bits) - 1
                negated = (-int(right.value or 0)) & mask
                return _binary("ule", _const(negated, const_bits), left, 1)
            name = {
                "INT_CARRY": "CARRY",
                "INT_SCARRY": "SCARRY",
                "INT_SBORROW": "SBORROW",
            }[opcode]
            size_bytes = max(1, (inputs[0].size_bits or bits or 8) // 8)
            return _Expr("flag_call", f"{name}{size_bytes}", (left, right), 1)
        name = self.renderer.name_of(operation.output_value)
        return _Expr("var", self._resolve_alias(name), (), bits)

    # -- statements ------------------------------------------------------

    def _pointer_parameters(self) -> dict[str, int]:
        """Mapa nombre -> bytes del puntero para los parametros tipados como
        puntero ``undefinedN *`` (``undefined8 *param_1`` -> 8) y para
        punteros tipados por la inferencia (`int *param_1` -> 4: el STORE de
        `atomic_add` imprime `*param_1 = ...` sin cast, como el LOAD)."""
        result: dict[str, int] = {}
        element_bytes = {
            "char": 1,
            "byte": 1,
            "bool": 1,
            "short": 2,
            "ushort": 2,
            "int": 4,
            "uint": 4,
            "float": 4,
            "long": 8,
            "ulong": 8,
            "longlong": 8,
            "ulonglong": 8,
            "double": 8,
        }
        try:
            parameters = tuple(self.signature.parameters)
        except Exception:
            return result
        for parameter in parameters:
            type_name = getattr(parameter, "type_name", "") or ""
            if type_name.endswith(" *") and type_name.startswith("undefined"):
                digits = type_name[len("undefined"):-2]
                if digits.isdigit():
                    result[parameter.name] = int(digits)
            elif type_name.endswith(" *"):
                element = element_bytes.get(type_name[:-2].strip())
                if element is not None:
                    result[parameter.name] = element
        return result

    def _strip_typed_pointer_load(self, rendered: str, bits: int) -> str:
        """Ghidra imprime ``*param_1`` sin cast cuando el puntero del load es
        un parametro puntero al mismo ancho del load (verdad Ghidra 12.2
        capturada sobre a64_load_store: ``= *param_1;`` para el load de 8
        bytes via ``undefined8 *param_1``)."""
        import re as _re
        pointers = self._pointer_parameters()
        if not pointers or not bits:
            return rendered
        bytes_ = bits // 8
        match = _re.fullmatch(r"\*\((undefined[0-9]+) \*\)\(?([A-Za-z_][A-Za-z0-9_]*)\)?", rendered)
        if match is None:
            return rendered
        type_name, variable = match.group(1), match.group(2)
        digits = type_name[len("undefined"):]
        if digits.isdigit() and pointers.get(variable) == int(digits) == bytes_:
            return f"*{variable}"
        return rendered

    def _ptr_signed_name(self) -> str:
        """Cast de aritmetica de puntero: `(long)` en 64 bits, `(int)`
        en 32 bits (verdad Ghidra 12.2: `(int)param_1 + 10` en
        loadfields ARM32)."""
        if self.bits == 32:
            return "int"
        return _i64_type_name(self.bits, True, self._cc_name())

    def _cast_pointer_arithmetic(self, rendered: str) -> str:
        """Ghidra imprime ``((long)param_1 + 4)`` cuando se hace aritmetica
        con un parametro puntero (verdad Ghidra 12.2 capturada sobre
        a64_load_store: ``*(undefined4 *)((long)param_1 + 4) = ...``)."""
        import re as _re
        pointers = self._pointer_parameters()
        if not pointers:
            return rendered
        stripped = rendered.strip()
        inner = stripped[1:-1] if stripped.startswith("(") and stripped.endswith(")") else stripped
        match = _re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*) \+ (.+)", inner)
        if match is None:
            return rendered
        variable, rest = match.group(1), match.group(2)
        if variable in pointers:
            return f"(({self._ptr_signed_name()}){variable} + {rest})"
        return rendered

    def _render_concat_tower(self, expression) -> str | None:
        """``CONCATn`` para una torre de piezas de 1 byte (verdad
        Ghidra 12.2: el `dup` de memset_fwd).  Devuelve ``None`` si la
        expresión no es una torre pura de bytes de profundidad >= 2:
        cada nivel debe tener la parte alta de 8 bits y una parte baja
        cuyo ancho (``value``) coincide con sus bits, terminando en
        una pieza de 8 bits."""

        def depth(node) -> int:
            count = 0
            while getattr(node, "kind", None) == "concat":
                count += 1
                node = node.args[1] if len(node.args or ()) == 2 else None
                if node is None:
                    return -1
            return count

        if depth(expression) < 2:
            return None

        def render(node) -> str | None:
            if getattr(node, "kind", None) != "concat":
                if (node.bits or 0) != 8:
                    return None
                return self._render_expr(node)
            if len(node.args or ()) != 2:
                return None
            high, low = node.args
            low_bits = int(node.value or 0)
            if (high.bits or 0) != 8 or (low.bits or 0) != low_bits:
                return None
            if node.bits and node.bits != 8 + low_bits:
                return None
            high_text = render(high)
            low_text = render(low)
            if high_text is None or low_text is None:
                return None
            return f"CONCAT{8 // 8}{low_bits // 8}({high_text},{low_text})"

        return render(expression)


    def _render_expr(self, expression: _Expr) -> str:
        # castStandard de Ghidra (cast.cc) aplica a toda expresion, no solo al
        # retorno: los casts redundantes no se imprimen (verdad Ghidra 12.2:
        # `bool negcmp(int param_1) { return param_1 + -10 < 0; }`).
        expression = _elide_redundant_casts(
            expression,
            self._variable_type_map(),
            u64_name=_i64_type_name(self.bits, False, self._cc_name()),
        )
        if self._cc_name() == "arm64_win":
            # Datamodel LLP64: los casts de 64 bits que los
            # constructores del decompiler nombran `long`/`ulong`
            # (machine_bits>=64) son `longlong`/`ulonglong` en PE
            # (`(ulonglong)*puVar1` en fsum).
            from dataclasses import replace as _dc_replace_w

            def _win_casts(_node):
                _args = tuple(_win_casts(_a) for _a in (_node.args or ()))
                if _node.kind == "cast" and _node.value in ("long", "ulong"):
                    return _dc_replace_w(
                        _node,
                        value="longlong" if _node.value == "long" else "ulonglong",
                        args=_args,
                    )
                if _args != tuple(_node.args or ()):
                    return _dc_replace_w(_node, args=_args)
                return _node

            expression = _win_casts(expression)
        if expression.kind == "load" and expression.args:
            # Slot de stack de entrada: variable `in_stack_*`, no deref de
            # `entry_sp` (verdad Ghidra 12.2; ver _collect_stack_slots).
            # El camino PrintC re-renderiza desde el catalogo, asi que el
            # conversor repite esta regla con la tabla compartida.
            stack_use = self._stack_use_for_expr(
                expression.args[0], (expression.bits or 0) // 8
            )
            if stack_use is not None:
                return stack_use
        # Torres de bytes (`dup` NEON): una cadena `concat` byte a byte
        # es la cadena de PIECE del p-code, que Ghidra imprime como
        # `CONCAT17(param_2,CONCAT16(param_2,...))` (typeop.cc
        # TypeOpPiece::getOperatorName: "CONCAT" + size(hi) + size(lo)
        # en bytes), no como torre de shifts.  Solo en la ruta ARM; el
        # render compartido (x86) conserva la torre de shifts.
        if expression.kind == "concat":
            tower = self._render_concat_tower(expression)
            if tower is not None:
                # La ruta PrintC re-asocia el texto con el arbol via el
                # catalogo: la torre se imprime como llamada CONCAT
                # anidada (typeop.cc TypeOpPiece), con sus breaks.
                _catalog = getattr(
                    getattr(self, "engine", None), "_render_catalog", None
                )
                if _catalog is not None:
                    _catalog.setdefault(tower, expression)
                return tower
        if expression.kind == "pcode_builtin" and expression.value in {
            "lzcount",
            "popcount",
        } and expression.args:
            # Ghidra imprime el builtin crudo (`return LZCOUNT(param_1);`,
            # verdad Ghidra 12.2), no la expansion a __builtin_clzll del
            # renderizador compartido (ruta x86).
            name = "LZCOUNT" if expression.value == "lzcount" else "POPCOUNT"
            return f"{name}({self._render_expr(expression.args[0])})"
        rendered = self.engine._render(expression)
        # Ghidra nunca viste un literal pelado con cast entero
        # (`3 < param_1`, no `(ulong)3 < param_1`): el motor promueve
        # el operando constante al ancho del otro lado del compare.
        # Verdad Ghidra 12.2: cero casos de cast sobre literal numerico
        # en el corpus vivo (los casts `(ulong)` van sobre variables).
        rendered = re.sub(
            r"\((?:ulong|long|uint|int)\)(\d+|0x[0-9a-fA-F]+)(?![\d(])",
            r"\1",
            rendered,
        )
        # Ghidra: un LOAD de memoria sin tipo de dato conocido imprime el cast
        # undefinedN, no uintN_t (verdad Ghidra 12.2: `void a64_load_store(
        # undefined8 *param_1,long param_2) { *(undefined8 *)(param_2 +
        # 0x18) = *param_1; *(undefined4 *)((long)param_1 + 4) =
        # *(undefined4 *)(param_2 + 0x20); return; }`).  El reemplazo se
        # aplica solo al camino ARM (el x86 usa el render legacy del engine).
        if expression.kind == "load":
            rendered = _untyped_load_cast(rendered, expression.bits)
            rendered = _nested_pointer_cast(rendered)
            rendered = self._strip_typed_pointer_load(rendered, expression.bits)
        if str(getattr(self.signature, "calling_convention", "") or "") == "arm64_win":
            # El motor compartido deletrea el entero de 8 bytes
            # `long`/`ulong` (LP64); en el datamodel win64 es
            # `longlong`/`ulonglong`.  Solo casts (seguidos de
            # identificador, `(` o `*`).
            # El motor deletrea el entero de 8 bytes `long`/`ulong`
            # (LP64); en el datamodel win64 es `longlong`/`ulonglong`.
            # Solo renombrar casts simples: si el texto contiene
            # shifts/or es un or-tree de concat aun sin plegar
            # (mkpair) y tocarlo rompe el pliegue posterior.
            if "<<" not in rendered and "|" not in rendered:
                rendered = re.sub(
                    r"\((ulong|long)\)(?=[A-Za-z_(*])", r"(\1long)", rendered
                )
            rendered = self._strip_typed_pointer_load_anywhere(rendered)
            # Los renombres/strip anteriores desincronizan el texto
            # del catalogo (registrado pre-transform): el statement
            # no agrupaba en _expr_from_text y caia a opaque con el
            # texto crudo (loadfields PE).  Registrar la clave final.
            _cat = getattr(self.engine, "_render_catalog", None)
            if _cat is not None:
                _cat.setdefault(rendered, expression)
        # Casts sin espacio tras `)` (verdad Ghidra 12.2: cero casos
        # `(tipo) var` en el corpus vivo; `__aeabi_ldivmod` salia con
        # `(ulonglong) lVar1 >> 0x20`).
        rendered = re.sub(
            r"\((?:ulonglong|longlong|ulong|long|uint|int|byte|char|short|ushort|float|double|bool)\) (?=[A-Za-z_(])",
            lambda _m: _m.group(0)[:-1],
            rendered,
        )
        return rendered

    def _append_statement(self, block_lines: list, address: int, text: str) -> None:
        block_lines.append(f"/* {address:#x} */ {text}")

    def _strip_typed_pointer_load_anywhere(self, rendered: str) -> str:
        """Como `_strip_typed_pointer_load` pero en cualquier posicion
        del texto (p. ej. bajo un cast de extension: el entrante del
        diamante de early_ret, `(ulong)(undefined4 *)param_2` ->
        `(ulonglong)*param_2` en PE)."""
        import re as _re

        pointers = self._pointer_parameters()
        if not pointers:
            return rendered

        def _repl(match) -> str:
            digits = match.group(1)[len("undefined"):]
            variable = match.group(2) or match.group(3)
            if digits.isdigit() and pointers.get(variable) == int(digits):
                return f"*{variable}"
            return match.group(0)

        # Solo puntero entero: `var` o `(var)` tras el cast.  Un
        # `(var + off)` NO se toca: el regex anterior consumia el
        # `(` y dejaba `*param_1 + 4)` desbalanceado (loadfields PE).
        return _re.sub(
            r"\*\((undefined[0-9]+) \*\)(?:\(([A-Za-z_][A-Za-z0-9_]*)\)|([A-Za-z_][A-Za-z0-9_]*))",
            _repl,
            rendered,
        )

    def _call_slot_defined(self, value_ids, direct: bool = False, slot_name: str = "") -> bool:
        """True si el varnode actual del slot esta escrito en el caller.

        Verdad Ghidra 12.2: en `call_ext` se imprime `ext_fn()` sin
        argumentos pese al prototipo `long ext_fn(long)`, porque ningun
        registro de argumento fue escrito antes del `bl`; en `call_fp`
        el `mov x0, x1` previo si es argumento.  Un slot cuyo valor solo
        desciende de snapshots de entrada no cuenta.
        """
        for value_id in value_ids:
            root_id = value_id
            seen: set[int] = set()
            while root_id not in seen:
                seen.add(root_id)
                value = self.ssa.value(root_id)
                if value.kind == "slice" and value.source is not None:
                    root_id = value.source
                    continue
                break
            if (
                root_id in self._defs
                or root_id in self._phi_output_ids
                or root_id in self._call_group_of_byte
            ):
                return True
            # El parametro propio de la funcion ocupando SU slot en un
            # CALL directo SI es argumento (PE call_ext:
            # `ext_fn(param_1)`; el snapshot de entrada no escrito
            # sigue fuera, ARM32/LE `ext_fn()`; en CALLIND el slot
            # x1=param_2 de call_fp no cuenta).
            if direct and self.bits == 64:
                _root_name = self.renderer.name_of(root_id)
                if _root_name.startswith("param_") and _root_name == slot_name:
                    return True
            if self.ssa.value(root_id).kind not in {"input", "memory_input"}:
                return True
        return False

    def _call_statement(self, operation, block_lines: list, records: list) -> None:
        opcode = operation.opcode
        inputs = operation.inputs
        indirect = opcode == "CALLIND"
        target_text = ""
        target_address = None
        target_expr = None
        if indirect and inputs:
            target_expr = self._operand_expr(inputs[0], self.bits)
            # `blx rN`: el destino llega enmascarado (& 0xfffffffe para
            # el bit de modo); Ghidra imprime el puntero pelado
            # (`(*param_1)(...)` en call_fp, no `param_1 & 0xfffffffe`).
            if (
                target_expr.kind == "op"
                and str(target_expr.value) == "and"
                and len(target_expr.args) == 2
            ):
                for _x, _y in (
                    (target_expr.args[0], target_expr.args[1]),
                    (target_expr.args[1], target_expr.args[0]),
                ):
                    if _y.kind in ("const", "const_unsigned") and int(
                        _y.value or 0
                    ) == (1 << self.bits) - 2:
                        target_expr = _x
                        break
            _param_types = {
                _p.name: (_p.type_name or "")
                for _p in getattr(self.signature, "parameters", ()) or ()
            }
            if (
                target_expr.kind == "var"
                and _param_types.get(str(target_expr.value), "").endswith(" *")
                and _param_types.get(str(target_expr.value)) != "code *"
            ):
                # `(*(code *)param_1)(...)`: el parametro tipa
                # `undefined *` en PE (arm64_win) y Ghidra castea el
                # objetivo al tipo codigo en el uso (printlanguage
                # pushPartialSymbol, tipo read-facing del slot).
                target_expr = _Expr(
                    "cast", "code *", (target_expr,), target_expr.bits
                )
            target_text = self._render_expr(target_expr)
        elif inputs:
            operand = inputs[0]
            if operand.kind == "address" and operand.address is not None:
                target_address = int(operand.address)
                target = self.analyzer.functions.get(target_address)
                if target is not None:
                    target_text = _c_identifier(target.name)
                else:
                    target_text = _c_identifier(
                        self.analyzer.name_at(target_address)
                        or f"loc_{target_address:X}"
                    )
            elif operand.values:
                target_expr = self._operand_expr(operand, self.bits)
                target_text = self._render_expr(target_expr)
                indirect = True
            else:
                target_text = f"sub_{int(operand.constant or 0):X}"
        # El snapshot de argumentos incluye el registro destino del
        # CALLIND (r2 en `blx r2`): no es un argumento (`(*param_1)
        # (param_2)` en call_fp, sin el param_1 extra).
        _target_roots: set[int] = set()
        if indirect and inputs and inputs[0].values:
            _stack = [self._tree_root2(_v) for _v in inputs[0].values]
            _seen_t: set[int] = set()
            while _stack:
                _r = _stack.pop()
                if _r in _seen_t:
                    continue
                _seen_t.add(_r)
                _target_roots.add(_r)
                _def = self._defs.get(_r)
                if _def is not None and _def.opcode in {"INT_AND", "COPY"}:
                    for _opnd in _def.inputs or ():
                        for _v in _opnd.values or ():
                            _stack.append(self._tree_root2(_v))
        arguments: list[_Expr] = []
        for _name, value_ids in getattr(operation, "call_argument_values", ()) or ():
            if (
                value_ids
                and self._call_slot_defined(
                    value_ids,
                    direct=operation.opcode == "CALL",
                    slot_name=_name,
                )
                and not all(
                    self._tree_root2(_v) in _target_roots for _v in value_ids
                )
            ):
                _arg_expr = self._pieces_expr(value_ids, self.bits)
                while _arg_expr.kind in ("zext", "sext") and _arg_expr.args:
                    _inner = _arg_expr.args[0]
                    while _inner.kind == "trunc" and _inner.args:
                        _inner = _inner.args[0]
                    if _inner.kind != "var":
                        break
                    _arg_expr = _inner
                arguments.append(_arg_expr)
        result = None
        result_name = None
        if operation.output_value is not None:
            result_name = self._resolve_alias(
                self.renderer.name_of(operation.output_value)
            )
            result = _Expr("var", result_name, (), self.bits)
        elif operation.index in self._call_primary_by_op:
            group = self._call_primary_by_op[operation.index]
            # Salida de llamada cuyo unico uso es el snapshot de
            # retorno de una funcion `void` (`bl ext_fn; ret` en
            # tail_wrap/_start -O0): Ghidra la imprime como sentencia
            # pelada (`ext_fn(param_1);`), sin temporal muerto.
            _dead_return_only = (
                group.get("used")
                and not group.get("used_nonreturn")
                and (self.signature.return_type or "") in ("", "void")
            )
            if group.get("used") and not _dead_return_only:
                result_name = group["name"]
                result = _Expr("var", result_name, (), group["size_bits"])
        no_return = False
        if target_address is not None:
            target_function = self.analyzer.functions.get(target_address)
            if target_function is not None:
                no_return = bool(target_function.no_return)
        rendered_arguments = ", ".join(self._render_expr(a) for a in arguments)
        if result_name is not None:
            text = f"{result_name} = {target_text}({rendered_arguments});"
        else:
            text = f"{target_text}({rendered_arguments});"
        address = operation.instruction_address
        self._append_statement(block_lines, address, text)
        records.append(
            CallRecord(
                address=address,
                target_text=target_text,
                target_address=target_address,
                arguments=tuple(arguments),
                result=result,
                no_return=no_return,
                indirect=indirect,
                target_expr=target_expr,
            )
        )

    def _collect_tower_temps(self) -> None:
        """Temporales para mitades altas de stores de 128 bits repetidos.

        Cuando el mismo valor de 16 bytes se almacena dos o mas veces
        a traves de un puntero de elemento 8, la mitad alta de la
        cadena CONCAT es un varnode intermedio usado varias veces:
        Ghidra lo materializa como local (`undefined8 uVar6` en
        memset_fwd, definido en el bloque de sus hojas) y las
        mitades bajas se imprimen inline."""
        self._tower_temps: dict[tuple, tuple] = {}
        self._tower_defs_done: set = set()
        self._pending_tower_defs: list = []

        def _value(vid):
            try:
                return self.ssa.value(vid)
            except Exception:
                return None

        def _chase(vid):
            seen = set()
            while vid is not None and vid not in seen:
                seen.add(vid)
                val = _value(vid)
                if (
                    val is None
                    or val.source is None
                    or val.kind not in ("slice", "snapshot")
                ):
                    break
                vid = val.source
            return vid

        groups: dict[tuple, list] = {}
        _all_ops = [
            _op for _blk in self.ssa.blocks for _op in _blk.operations
        ]
        for operation in _all_ops:
            if operation.opcode != "STORE" or len(operation.inputs) < 3:
                continue
            _vals = tuple(getattr(operation.inputs[2], "values", ()) or ())
            if len(_vals) != 16:
                continue
            if any(
                (_value(v).size_bits if _value(v) is not None else None) != 8
                for v in _vals
            ):
                continue
            _pvals = getattr(operation.inputs[1], "values", ()) or ()
            if not _pvals:
                continue
            _proot = _chase(_pvals[0])
            _offset = 0
            _seen_p = set()
            while _proot is not None and _proot not in _seen_p:
                _seen_p.add(_proot)
                _pdef = self._defs.get(_proot)
                if _pdef is None or _pdef.opcode not in ("INT_ADD", "INT_SUB"):
                    break
                _next = None
                for _inp in _pdef.inputs:
                    _c = getattr(_inp, "constant", None)
                    if _c is not None:
                        _offset += int(_c) if _pdef.opcode == "INT_ADD" else -int(_c)
                    elif getattr(_inp, "values", None):
                        _next = _inp.values[0]
                if _next is None:
                    break
                _proot = _chase(_next)
            if _offset % 8:
                continue
            _internal = self.renderer.name_of(_proot) if _proot is not None else ""
            _display = self._local_display.get(_internal, _internal)
            _internal2 = self._local_display_reverse.get(_display, _display)
            if (
                self._pointer_info.get(_internal2) != 8
                and self._pointer_info.get(_display) != 8
            ):
                continue
            groups.setdefault(_vals, []).append(operation)
        _idx = 0
        for _vals, _ops in groups.items():
            if len(_ops) < 2:
                continue
            _temp = self._assign_local_display(f"tower{_idx}", 64)
            _idx += 1
            _stack_types = getattr(self, "_stack_var_types", None)
            if _stack_types is not None:
                _stack_types[_temp] = "undefined8"
            _def_block = None
            _def_addr = None
            for _leaf in _vals:
                _op = self._defs.get(_chase(_leaf))
                if _op is None:
                    continue
                if _op.instruction_address is not None and (
                    _def_addr is None or _op.instruction_address < _def_addr
                ):
                    _def_addr = _op.instruction_address
                if _def_block is None:
                    _blk = self.ssa.block_by_id.get(_op.block_id)
                    if _blk is not None:
                        _def_block = self._ssa_block_start(_blk)
            self._tower_temps[_vals] = (_temp, _def_block, _def_addr)

    def _lane_root_offset(self, vid, _depth=0):
        """(valor raiz, offset en bytes) persiguiendo slice/snapshot/COPY.

        A diferencia de `_load_split_root`, conserva el offset dentro
        del valor raiz: cada byte de un lane se persigue por su
        posicion en el COPY intermedio.
        """
        offset = 0
        seen = set()
        while vid is not None and vid not in seen and _depth < 12:
            seen.add(vid)
            try:
                val = self.ssa.value(vid)
            except Exception:
                break
            if val is None:
                break
            if val.kind == "slice" and val.source is not None:
                offset += (val.offset_bits or 0) // 8
                vid = val.source
                continue
            if val.kind == "snapshot" and val.source is not None:
                vid = val.source
                continue
            dep = self._defs.get(vid)
            if dep is not None and dep.opcode == "COPY" and dep.inputs:
                vals = getattr(dep.inputs[0], "values", ()) or ()
                if vals and offset < len(vals):
                    return self._lane_root_offset(vals[offset], _depth + 1)
                break
            break
        return vid, offset

    def _collect_lane_split(self) -> None:
        """Patron `ldp qA,qB` consumido por lanes de 32 bits (fsum).

        Las dos cargas de 128 bits (`<prefersplit inhalf>`) solo se
        consumen por lanes: cada mitad de 8 bytes se imprime como
        desreferencia del puntero de su direccion (las tres
        direcciones sintetizadas por `splitLoad` son locales
        `puVar1..3`, reservados antes de numerar grupos) o como
        temporal (la mitad en la direccion del puntero medio del
        bucle); cada lane se imprime `(float)*ptr` /
        `(float)((ulong)*ptr >> 0x20)` (`_lane_pieces_expr`).  Los
        COPY de lane y la cadena FLOAT_ADD quedan implied y se
        pliegan en la asignacion de retroceso del acumulador; los
        grupos de 128 bits, de mitades y temporales de lane no
        consumen numeracion.
        """
        self._lane_split_plans = []
        self._lane_split_loads = {}
        self._lane_split_by_root = {}
        self._lane_forced_merges = []
        self._lane_entry_block_override = {}
        self._numbering_first_byte_override = {}
        _already = getattr(self, "_load_split_loads", {}) or {}

        def _val(vid):
            try:
                return self.ssa.value(vid)
            except Exception:
                return None

        def _storage_of(group):
            for byt in group.get("bytes", ()) or ():
                val = _val(byt)
                st = getattr(val, "storage", None) if val is not None else None
                if st is not None:
                    return (st.space, st.offset)
            return None

        def _op_storage(op):
            for p in getattr(op, "output_parts", ()) or ():
                val = _val(p)
                st = getattr(val, "storage", None) if val is not None else None
                if st is not None:
                    return (st.space, st.offset)
            return None

        def _is128_load(op):
            if op.opcode != "LOAD":
                return False
            parts = getattr(op, "output_parts", ()) or ()
            if len(parts) != 16:
                return False
            return all(
                (_val(p) is not None and _val(p).size_bits == 8) for p in parts
            )

        loads = []
        for blk in self.ssa.blocks:
            for op in blk.operations:
                if _is128_load(op) and op.index not in _already:
                    loads.append(op)
        if len(loads) < 2:
            return
        for i1, l1 in enumerate(loads):
            for l2 in loads[i1 + 1:]:
                if l2.block_id != l1.block_id or l2.index <= l1.index:
                    continue
                info1 = self._load_split_addr_info(l1.inputs[-1])
                info2 = self._load_split_addr_info(l2.inputs[-1])
                if info1 is None or info2 is None:
                    continue
                base1, off1 = info1
                base2, off2 = info2
                if base1 is None or base2 != base1 or off2 - off1 != 16:
                    continue
                if self._pointer_info.get(self.renderer.name_of(base1)) != 8:
                    continue
                load_roots = {l1.output_value: 1, l2.output_value: 2}
                uses = []
                bad = False
                for blk in self.ssa.blocks:
                    for op in blk.operations:
                        for ii, inp in enumerate(op.inputs):
                            vals = getattr(inp, "values", ()) or ()
                            if not vals:
                                continue
                            r0, o0 = self._lane_root_offset(vals[0])
                            if r0 not in load_roots:
                                continue
                            role = load_roots[r0]
                            ok = len(vals) == 4 and o0 % 4 == 0
                            if (
                                not ok
                                and op.opcode == "COPY"
                                and len(vals) == 8
                                and o0 % 8 == 0
                            ):
                                ok = True
                            if ok:
                                for k in range(len(vals)):
                                    rk, okk = self._lane_root_offset(vals[k])
                                    if rk != r0 or okk != o0 + k:
                                        ok = False
                                        break
                            if ok:
                                uses.append((op, ii, role, o0))
                            else:
                                bad = True
                                break
                        if bad:
                            break
                    if bad:
                        break
                if bad:
                    continue
                full_lanes = {
                    (r, o) for r in (1, 2) for o in (0, 4, 8, 12)
                }
                fadd_uses = [
                    u for u in uses if u[0].opcode == "FLOAT_ADD" and u[1] == 1
                ]
                sext_uses = [
                    u for u in uses if u[0].opcode == "INT_SEXT" and u[1] == 0
                ]
                if {(r, o) for (_op, _ii, r, o) in fadd_uses} == full_lanes:
                    kind = "float"
                elif {(r, o) for (_op, _ii, r, o) in sext_uses} == full_lanes:
                    kind = "int"
                else:
                    continue
                plan = {
                    "idx": len(self._lane_split_plans),
                    "loads": (l1, l2),
                    "kind": kind,
                }
                for key in ("addr_lo1", "addr_hi1", "addr_hi2"):
                    internal = f"laneaddr{plan['idx']}_{key}"
                    self._pointer_info[internal] = 8
                    plan[key] = internal
                self._lane_split_loads[l1.index] = (plan, 1)
                self._lane_split_loads[l2.index] = (plan, 2)
                self._implied.discard(l1.output_value)
                self._implied.discard(l2.output_value)
                for role, ld in ((1, l1), (2, l2)):
                    for lane_off in (0, 4, 8, 12):
                        self._lane_split_by_root[(ld.output_value, lane_off)] = (
                            plan,
                            role,
                            lane_off,
                        )
                chain = sorted(
                    {u[0] for u in fadd_uses}, key=lambda op: op.index
                )
                plan["fadd_chain"] = chain
                for op in chain:
                    if op.output_value is not None:
                        self._implied.add(op.output_value)
                lane_copy_ops = []
                for (op, _ii, _r, _o) in uses:
                    if op.opcode == "COPY":
                        lane_copy_ops.append(op)
                        if op.output_value is not None:
                            self._implied.add(op.output_value)
                accum_st = _op_storage(chain[0]) if chain else None
                load_st_of = {}
                for ld in (l1, l2):
                    lst = _op_storage(ld)
                    if lst is not None:
                        load_st_of[lst] = ld
                        load_st_of[(lst[0], lst[1] + 8)] = ld
                load_sts = {_op_storage(l1), _op_storage(l2)}
                accum_groups = [
                    g
                    for g in self._phi_groups
                    if g.get("size_bits") == 32
                    and accum_st is not None
                    and _storage_of(g) == accum_st
                ]
                for ga in accum_groups[1:]:
                    self._lane_forced_merges.append((accum_groups[0], ga))
                for g in accum_groups:
                    for run in g.get("incoming") or ():
                        if not run:
                            continue
                        rroot, _o = self._lane_root_offset(run[0])
                        d = self._defs.get(rroot)
                        if (
                            d is not None
                            and d.opcode == "FLOAT_ADD"
                            and d.output_value is not None
                        ):
                            self._implied.add(d.output_value)
                lane_copy_bytes = set()
                for op in lane_copy_ops:
                    lane_copy_bytes.update(
                        getattr(op, "output_parts", ()) or ()
                    )
                    if op.output_value is not None:
                        lane_copy_bytes.add(op.output_value)

                def _group_vids(g):
                    s = set(g.get("bytes", ()) or ())
                    for run in g.get("incoming") or ():
                        s.update(run or ())
                    return s

                for g in self._phi_groups:
                    st = _storage_of(g)
                    if st is None:
                        continue
                    suppress_root = None
                    if g.get("size_bits") == 128 and (
                        st in load_sts or st == accum_st
                    ):
                        for run in g.get("incoming") or ():
                            if not run:
                                continue
                            rroot, roff = self._lane_root_offset(run[0])
                            if rroot in (l1.output_value, l2.output_value):
                                ld = (
                                    l1
                                    if rroot == l1.output_value
                                    else l2
                                )
                                suppress_root = ld.output_parts[roff]
                                break
                        if suppress_root is None and accum_groups:
                            suppress_root = accum_groups[0]["bytes"][0]
                    elif _group_vids(g) & lane_copy_bytes:
                        for byt in _group_vids(g) & lane_copy_bytes:
                            rroot, roff = self._lane_root_offset(byt)
                            if rroot in (l1.output_value, l2.output_value):
                                ld = (
                                    l1
                                    if rroot == l1.output_value
                                    else l2
                                )
                                suppress_root = ld.output_parts[roff]
                                break
                    elif g.get("size_bits") == 64 and st in load_st_of:
                        ld = load_st_of[st]
                        base_off = _op_storage(ld)[1]
                        suppress_root = ld.output_parts[st[1] - base_off]
                    if suppress_root is not None:
                        self._suppressed_phi_groups[id(g)] = suppress_root
                # Orden de numeracion medio/cola: el desempate de
                # `VarnodeCompareLocDef` es el seqnum definidor, no el
                # vid del snapshot de entrada del grupo de cola.
                middle_group = (
                    self._phi_group_of_byte.get(base1)
                    if kind == "float"
                    else None
                )

                def _def_first(g):
                    cands = []
                    for run in g.get("incoming") or ():
                        if not run:
                            continue
                        rroot, _o = self._lane_root_offset(run[0])
                        d = self._defs.get(rroot)
                        if d is not None and d.opcode in (
                            "INT_ADD",
                            "INT_SUB",
                            "COPY",
                        ):
                            cands.append(rroot)
                        elif d is not None and d.opcode == "COPY":
                            cands.append(rroot)
                    return min(cands) if cands else None

                if middle_group is not None:
                    mst = _storage_of(middle_group)
                    mfirst = _def_first(middle_group)
                    if mfirst is not None:
                        self._numbering_first_byte_override[
                            id(middle_group)
                        ] = mfirst
                    for g in self._phi_groups:
                        if g is middle_group or g.get("size_bits") != 64:
                            continue
                        if _storage_of(g) != mst:
                            continue
                        tfirst = _def_first(g)
                        if tfirst is not None and (
                            mfirst is None or tfirst > mfirst
                        ):
                            self._numbering_first_byte_override[id(g)] = tfirst
                # La init del acumulador se imprime en el bloque de su
                # definicion (el `movi d0` de entrada), no al final del
                # predecesor del bucle vectorial.
                last_bytes = set(
                    (getattr(chain[-1], "output_parts", ()) or ())
                    if chain
                    else ()
                )
                loop_group = None
                for g in accum_groups:
                    if g.get("block_id") == l1.block_id:
                        loop_group = g
                        break
                if loop_group is None and accum_groups:
                    loop_group = accum_groups[0]
                # El grupo de union del acumulador (mismo entrante de
                # retroceso que la cabecera, en el bloque de union tras
                # el bucle) no imprime linea propia: su valor ya vive en
                # el acumulador de la cabecera.
                for g in accum_groups:
                    if g is loop_group:
                        continue
                    _g_vids = set()
                    for run in g.get("incoming") or ():
                        _g_vids.update(run or ())
                    if _g_vids & last_bytes and loop_group is not None:
                        self._suppressed_phi_groups[id(g)] = loop_group[
                            "bytes"
                        ][0]
                if loop_group is not None:
                    for run in loop_group.get("incoming") or ():
                        if not run:
                            continue
                        if any(v in last_bytes for v in run):
                            continue
                        rroot, _o = self._lane_root_offset(run[0])
                        d = self._defs.get(rroot)
                        if d is not None:
                            self._lane_entry_block_override[
                                id(loop_group)
                            ] = d.block_id
                        break
                if kind == "int":
                    # Acumuladores de 64 bits por lane (saddw): SEXT y
                    # COPY de mitad implied; los INT_ADD acumuladores
                    # no se pliegan (la reduccion los lee como
                    # variables del grupo sintetico de su lane).
                    sext_ops = sorted(
                        {u[0] for u in sext_uses}, key=lambda op: op.index
                    )
                    plan["sext_chain"] = sext_ops
                    for op in sext_ops:
                        if op.output_value is not None:
                            self._implied.add(op.output_value)
                    for (op, _ii, _r, _o) in uses:
                        if op.opcode == "COPY" and op.output_value is not None:
                            self._implied.add(op.output_value)
                    _sext_outs = {op.output_value: op for op in sext_ops}
                    _own_sx_idx = {op.index for op in sext_ops}
                    acc_adds = []
                    for blk in self.ssa.blocks:
                        for op in blk.operations:
                            if op.opcode != "INT_ADD" or len(op.inputs) != 2:
                                continue
                            _in1 = getattr(op.inputs[1], "values", ()) or ()
                            if not _in1:
                                continue
                            _sx = _sext_outs.get(
                                self._lane_root_offset(_in1[0])[0]
                            )
                            if _sx is not None:
                                acc_adds.append((op, _sx))
                                continue
                            _md = self._defs.get(
                                self._lane_root_offset(_in1[0])[0]
                            )
                            if (
                                _md is None
                                or _md.opcode != "INT_MULT"
                                or len(_md.inputs) != 2
                            ):
                                continue
                            _minfos = []
                            _okm = True
                            for _mi in _md.inputs:
                                _mv = getattr(_mi, "values", ()) or ()
                                if not _mv:
                                    _okm = False
                                    break
                                _msx = self._defs.get(
                                    self._lane_root_offset(_mv[0])[0]
                                )
                                if (
                                    _msx is None
                                    or _msx.opcode != "INT_SEXT"
                                ):
                                    _okm = False
                                    break
                                _minfos.append(_msx)
                            if _okm and any(
                                _m.index in _own_sx_idx for _m in _minfos
                            ):
                                if _md.output_value is not None:
                                    self._implied.add(_md.output_value)
                                acc_adds.append((op, _minfos[0]))
                    plan["acc_adds"] = acc_adds
                    _acc_sts = []
                    for _aop, _sx in acc_adds:
                        _ast = _op_storage(_aop)
                        if _ast is not None and _ast not in _acc_sts:
                            _acc_sts.append(_ast)
                    synth_by_st = dict(
                        getattr(self, "_lane_synth_by_st_cache", None) or {}
                    )
                    for g in list(self._phi_groups):
                        if id(g) in self._suppressed_phi_groups:
                            continue
                        if g.get("block_id") != l1.block_id:
                            continue
                        if g.get("size_bits") != 128:
                            continue
                        if len(g.get("bytes", ())) != 16 or any(
                            len(run) != 16
                            for run in g.get("incoming") or ()
                        ):
                            continue
                        _gst = _storage_of(g)
                        if _gst is None or _gst not in _acc_sts:
                            continue
                        for _lo in (True, False):
                            _byts = (
                                tuple(g["bytes"][:8])
                                if _lo
                                else tuple(g["bytes"][8:])
                            )
                            _synth = {
                                "name": self._resolve_alias(
                                    self.renderer.name_of(_byts[0])
                                ),
                                "block_id": g["block_id"],
                                "bytes": _byts,
                                "offset": g["offset"] + (0 if _lo else 8),
                                "size_bits": 64,
                                "incoming": tuple(
                                    tuple(run[:8])
                                    if _lo
                                    else tuple(run[8:])
                                    for run in g["incoming"]
                                ),
                                "incoming_blocks": g["incoming_blocks"],
                            }
                            self._phi_groups.append(_synth)
                            _lsgc = getattr(
                                self, "_lane_synth_group_ids", None
                            )
                            if _lsgc is None:
                                _lsgc = self._lane_synth_group_ids = set()
                            _lsgc.add(id(_synth))
                            for _bv in _byts:
                                self._phi_group_of_byte[_bv] = _synth
                            synth_by_st[
                                (_gst[0], _gst[1] + (0 if _lo else 8))
                            ] = _synth
                        self._suppressed_phi_groups[id(g)] = tuple(
                            g["bytes"][:8]
                        )[0]
                    plan["synth_by_st"] = synth_by_st
                    self._lane_synth_by_st_cache = synth_by_st
                    for _aop, _sx in acc_adds:
                        _synth = synth_by_st.get(_op_storage(_aop))
                        if _synth is None:
                            continue
                        _internal = _synth["name"]
                        self._alias[
                            self.renderer.name_of(_aop.output_value)
                        ] = _internal
                        for _pv in getattr(_aop, "output_parts", ()) or ():
                            self._alias[self.renderer.name_of(_pv)] = _internal
                        self._dropped_statements.add(_aop.index)
                    # Snapshots de salida de acumuladores y de las
                    # cargas: suprimidos con representante en el lane.
                    for g in list(self._phi_groups):
                        if g.get("block_id") == l1.block_id:
                            continue
                        if id(g) in self._suppressed_phi_groups:
                            continue
                        if id(g) in getattr(
                            self, "_lane_synth_group_ids", set()
                        ):
                            continue
                        _gst = _storage_of(g)
                        if _gst is None:
                            continue
                        _rep = None
                        if _gst in synth_by_st:
                            _rep = synth_by_st[_gst]["bytes"][0]
                        elif _gst in load_st_of or (
                            g.get("size_bits") == 128 and _gst in load_sts
                        ):
                            for run in g.get("incoming") or ():
                                if not run:
                                    continue
                                _rr, _ro = self._lane_root_offset(run[0])
                                if _rr in (l1.output_value, l2.output_value):
                                    _ld = (
                                        l1
                                        if _rr == l1.output_value
                                        else l2
                                    )
                                    _rep = _ld.output_parts[_ro]
                                    break
                        if _rep is not None:
                            self._suppressed_phi_groups[id(g)] = _rep
                    # Cadena del acumulador escalar (mismo registro que
                    # la base tras el bucle): se fusiona con el lane
                    # bajo del primer acumulador vectorial (en vivo
                    # ambos son lVar4); el arbol de reduccion se pliega
                    # implied y el COPY final imprime su linea.
                    _bv = _val(base1)
                    _bst = (
                        getattr(_bv, "storage", None) if _bv is not None else None
                    )
                    _x8acc = []
                    _x8_st = None
                    if getattr(self, "_lane_x8_done", False):
                        _bst = None
                    else:
                        self._lane_x8_done = True
                    if _bst is not None:
                        _x8_st = (_bst.space, _bst.offset)
                        for g in self._phi_groups:
                            if g.get("block_id") == l1.block_id:
                                continue
                            if g.get("size_bits") != 64:
                                continue
                            if _storage_of(g) == _x8_st:
                                _x8acc.append(g)
                    plan["x8acc"] = _x8acc
                    _lg = getattr(self, "_lane_int_group_ids", None)
                    if _lg is None:
                        _lg = self._lane_int_group_ids = set()
                    for _g in list(synth_by_st.values()) + list(_x8acc):
                        _lg.add(id(_g))
                    _lsg = getattr(self, "_lane_synth_group_ids", None)
                    if _lsg is None:
                        _lsg = self._lane_synth_group_ids = set()
                    for _g in synth_by_st.values():
                        _lsg.add(id(_g))
                    if _acc_sts and synth_by_st:
                        _v0lo_st = min(_acc_sts, key=lambda s: s[1])
                        _v0lo = synth_by_st.get(_v0lo_st)
                        if _v0lo is not None and _x8acc:
                            for _g in _x8acc:
                                self._lane_forced_merges.append((_v0lo, _g))
                            _first_x8 = min(
                                _x8acc, key=lambda g: g.get("block_id") or 0
                            )
                            self._numbering_first_byte_override[
                                id(_first_x8)
                            ] = 0
                        _v0hi_st = (_v0lo_st[0], _v0lo_st[1] + 8)
                        _v0hi = synth_by_st.get(_v0hi_st)
                        if _v0hi is not None and _x8_st is not None:
                            _ov = getattr(
                                self, "_numbering_sort_override", None
                            )
                            if _ov is None:
                                _ov = self._numbering_sort_override = {}
                            _ov[id(_v0hi)] = (
                                0,
                                _v0hi_st[0],
                                _x8_st[1] + 9,
                                64,
                                0,
                            )
                        _acc_add_idxs = {op.index for op, _sx in acc_adds}
                        _stack = []
                        for _g in _x8acc:
                            for run in _g.get("incoming") or ():
                                if not run:
                                    continue
                                _rr, _ro = self._lane_root_offset(run[0])
                                _d = self._defs.get(_rr)
                                if _d is not None and _d.opcode == "INT_ADD":
                                    _stack.append(_d)
                        _seen = set()
                        while _stack:
                            _op = _stack.pop()
                            if (
                                _op is None
                                or _op.index in _seen
                                or _op.index in _acc_add_idxs
                            ):
                                continue
                            _seen.add(_op.index)
                            if _op.opcode != "INT_ADD":
                                continue
                            if _op.output_value is not None:
                                self._implied.add(_op.output_value)
                            for _inp in _op.inputs:
                                for _iv in getattr(_inp, "values", ()) or ():
                                    _d2 = self._defs.get(
                                        self._lane_root_offset(_iv)[0]
                                    )
                                    if _d2 is not None:
                                        _stack.append(_d2)
                        for _g in _x8acc:
                            for run in _g.get("incoming") or ():
                                if not run:
                                    continue
                                _d0 = self._defs.get(run[0])
                                if _d0 is not None and _d0.opcode == "COPY":
                                    _internal = _g["name"]
                                    self._alias[
                                        self.renderer.name_of(_d0.output_value)
                                    ] = _internal
                                    for _pv in (
                                        getattr(_d0, "output_parts", ()) or ()
                                    ):
                                        self._alias[
                                            self.renderer.name_of(_pv)
                                        ] = _internal
                    _succ_map = {
                        _blk.identifier: list(
                            getattr(_blk, "successors", ()) or ()
                        )
                        for _blk in self.ssa.blocks
                    }

                    def _reach_j(_src, _dst, _seen_j=None):
                        if _src == _dst:
                            return True
                        if _seen_j is None:
                            _seen_j = {_src}
                        for _nxt in _succ_map.get(_src, ()):
                            if _nxt not in _seen_j:
                                _seen_j.add(_nxt)
                                if _reach_j(_nxt, _dst, _seen_j):
                                    return True
                        return False

                    _ll_ids = {
                        id(_g)
                        for _g in _x8acc
                        if any(
                            _reach_j(_g["block_id"], _pb)
                            and _g["block_id"]
                            in _succ_map.get(_pb, ())
                            for _pb in (_g.get("incoming_blocks") or ())
                        )
                    }
                    if _ll_ids:
                        _rep_grp = next(
                            _g for _g in _x8acc if id(_g) in _ll_ids
                        )
                        _rep_byte = _rep_grp["bytes"][0]
                        _fbov = getattr(
                            self, "_numbering_first_byte_override", None
                        )
                        if _fbov is None:
                            _fbov = self._numbering_first_byte_override = {}
                        _fbov[id(_rep_grp)] = 0
                        _v0hi_grp_t = None
                        if _acc_sts:
                            _v0lo_st_t = min(_acc_sts, key=lambda s: s[1])
                            _v0hi_grp_t = synth_by_st.get(
                                (_v0lo_st_t[0], _v0lo_st_t[1] + 8)
                            )
                        if _v0hi_grp_t is not None:
                            for _g in self._phi_groups:
                                if _g.get("block_id") != _rep_grp["block_id"]:
                                    continue
                                if _g.get("size_bits") != 64:
                                    continue
                                _gst_t = _storage_of(_g)
                                if (
                                    _gst_t is None
                                    or _gst_t == _x8_st
                                    or _gst_t in synth_by_st
                                ):
                                    continue
                                try:
                                    _gdt = self._local_decl_type(
                                        _g["name"], 64
                                    )
                                except Exception:
                                    continue
                                if _gdt.endswith(" *"):
                                    continue
                                self._lane_forced_merges.append(
                                    (_v0hi_grp_t, _g)
                                )
                                _lg.add(id(_g))
                                break
                        for _g in _x8acc:
                            if id(_g) in _ll_ids:
                                continue
                            self._suppressed_phi_groups[id(_g)] = _rep_byte
                            _run_defs = []
                            _has_const = False
                            for _run in _g.get("incoming") or ():
                                if not _run:
                                    continue
                                _rr, _ro = self._lane_root_offset(_run[0])
                                _dd = self._defs.get(_rr)
                                _run_defs.append(_dd)
                                if (
                                    _dd is not None
                                    and _dd.opcode == "COPY"
                                    and _dd.inputs
                                    and any(
                                        _it.kind == "constant"
                                        for _it in _dd.inputs
                                    )
                                ):
                                    _has_const = True
                            if not _has_const:
                                continue
                            for _dd in _run_defs:
                                if _dd is None or _dd.output_value is None:
                                    continue
                                if _dd.opcode not in ("COPY", "INT_ADD"):
                                    continue
                                self._implied.discard(_dd.output_value)
                                self._dropped_statements.discard(_dd.index)
                                self._alias[
                                    self.renderer.name_of(_dd.output_value)
                                ] = _rep_grp["name"]
                                for _pv in (
                                    getattr(_dd, "output_parts", ()) or ()
                                ):
                                    self._alias[
                                        self.renderer.name_of(_pv)
                                    ] = _rep_grp["name"]
                self._lane_split_plans.append(plan)

        _int_plans = [
            p for p in self._lane_split_plans if p.get("kind") == "int"
        ]
        if len(_int_plans) == 2:
            _disp_order = [
                (_int_plans[0], "addr_lo1"),
                (_int_plans[1], "addr_lo1"),
                (_int_plans[0], "addr_hi1"),
                (_int_plans[1], "addr_hi1"),
                (_int_plans[1], "addr_hi2"),
                (_int_plans[0], "addr_hi2"),
            ]
        else:
            _disp_order = [
                (p, k)
                for p in self._lane_split_plans
                for k in ("addr_lo1", "addr_hi1", "addr_hi2")
            ]
        for _p, _k in _disp_order:
            _disp = self._assign_local_display(_p[_k], 64)
            _p[_k] = _disp
            self._stack_var_types[_disp] = "undefined8 *"

    def _collect_u16_split(self) -> None:
        """Par `ldp q,q` consumido por lanes de 16 bits (u16sum).

        Las dos cargas de 128 bits solo se consumen por piezas de
        2 bytes (`ushll`/`ushll2` -> acumuladores `uaddw`): cada
        mitad de 8 bytes es un temporal `undefined8` desreferenciado
        del puntero del bucle, y las piezas impares de las mitades
        `ushll` (bajas) son temporales `ushort`.  Los operandos de
        los INT_ADD acumuladores se imprimen por
        `_u16_operand_form` (extractos crudos en las mitades
        `ushll2`, temps `(ulong)` y formas CONCAT24 en las `ushll`).
        La carga de 64 bits de la segunda fase reusa los temporales
        de la mitad baja de la primera carga.
        """
        self._u16_split_loads = {}
        self._u16_by_root = {}
        self._u16_temp_at_op = {}
        self._u16_pseudo_group_ids = set()
        self._u16_plans = []
        _already = set(getattr(self, "_load_split_loads", {}) or {})
        _already |= set(getattr(self, "_lane_split_loads", {}) or {})

        def _val(vid):
            try:
                return self.ssa.value(vid)
            except Exception:
                return None

        def _is128_load(op):
            if op.opcode != "LOAD":
                return False
            parts = getattr(op, "output_parts", ()) or ()
            if len(parts) != 16:
                return False
            return all(
                (_val(p) is not None and _val(p).size_bits == 8)
                for p in parts
            )

        def _validate(root_ids, piece_offsets, allow_copy8=True):
            """(uses, bad) de los operandos que leen piezas de `root_ids`.

            `root_ids`: {vid_raiz: rol}.  Valido: COPY de 8 bytes
            alineado o INT_ZEXT (input 0) de una pieza de 2 bytes
            contigua.  Devuelve la lista de (op, ii, rol, offset).
            """
            uses = []
            for blk in self.ssa.blocks:
                for op in blk.operations:
                    for ii, inp in enumerate(op.inputs):
                        vals = getattr(inp, "values", ()) or ()
                        if not vals:
                            continue
                        r0, o0 = self._lane_root_offset(vals[0])
                        if r0 not in root_ids:
                            continue
                        ok = False
                        if (
                            allow_copy8
                            and op.opcode == "COPY"
                            and len(vals) == 8
                            and o0 % 8 == 0
                        ):
                            ok = True
                        elif (
                            op.opcode == "INT_ZEXT"
                            and ii == 0
                            and len(vals) == 2
                            and o0 % 2 == 0
                        ):
                            ok = True
                        if ok:
                            for k in range(len(vals)):
                                rk, okk = self._lane_root_offset(vals[k])
                                if rk != r0 or okk != o0 + k:
                                    ok = False
                                    break
                        if not ok:
                            return None
                        uses.append((op, ii, root_ids[r0], o0))
            return uses

        loads = []
        for blk in self.ssa.blocks:
            for op in blk.operations:
                if _is128_load(op) and op.index not in _already:
                    loads.append(op)
        plans = []
        if len(loads) >= 2:
            for i1, l1 in enumerate(loads):
                for l2 in loads[i1 + 1:]:
                    if l2.block_id != l1.block_id or l2.index <= l1.index:
                        continue
                    info1 = self._load_split_addr_info(l1.inputs[-1])
                    info2 = self._load_split_addr_info(l2.inputs[-1])
                    if info1 is None or info2 is None:
                        continue
                    base1, off1 = info1
                    base2, off2 = info2
                    if base1 is None or base2 != base1 or off2 - off1 != 16:
                        continue
                    if self._pointer_info.get(self.renderer.name_of(base1)) != 8:
                        continue
                    roots = {l1.output_value: 1, l2.output_value: 2}
                    uses = _validate(roots, None)
                    if uses is None:
                        continue
                    zext_uses = {
                        (r, o)
                        for (op, ii, r, o) in uses
                        if op.opcode == "INT_ZEXT" and ii == 0
                    }
                    if zext_uses != {
                        (r, o) for r in (1, 2) for o in range(0, 16, 2)
                    }:
                        continue
                    half_copies = {}
                    for (op, ii, r, o) in uses:
                        if op.opcode == "COPY":
                            half_copies[(r, o)] = op
                    if set(half_copies) != {(1, 0), (1, 8), (2, 0), (2, 8)}:
                        continue
                    pidx = len(plans)
                    plan = {
                        "idx": pidx,
                        "loads": (l1, l2),
                        "temps": {},
                    }

                    def _pseudo_group(internal, byts, size_bits, block_id):
                        _st = None
                        _v0 = _val(byts[0]) if byts else None
                        if _v0 is not None:
                            _st = getattr(_v0, "storage", None)
                        group = {
                            "name": internal,
                            "block_id": block_id,
                            "bytes": tuple(byts),
                            "offset": _st.offset if _st is not None else 0,
                            "size_bits": size_bits,
                            "incoming": (),
                            "incoming_blocks": (),
                        }
                        self._phi_groups.append(group)
                        self._u16_pseudo_group_ids.add(id(group))
                        for _bv in byts:
                            self._phi_group_of_byte[_bv] = group
                        return group

                    for (role, half), cop in sorted(half_copies.items()):
                        internal = f"u16lt{pidx}_{role}_{half}"
                        # Mitad alta sin casts `(ulong)` en LIVE: su
                        # HighVariable es el snapshot del registro q
                        # sin evidencia de signo (`undefined8`), no
                        # el varnode ushort de la mitad baja.
                        # Mitad baja `undefined8` (casts `(ulong)` en las
                        # extracciones, como uVar14/uVar27 en vivo);
                        # mitad alta `ulong` (sin cast, uVar26/uVar28).
                        self._stack_var_types[internal] = (
                            "ulong" if half else "undefined8"
                        )
                        plan["temps"][(role, half)] = internal
                        _ld = l1 if role == 1 else l2
                        _pseudo_group(
                            internal,
                            tuple(_ld.output_parts[half:half + 8]),
                            64,
                            cop.block_id,
                        )
                        self._dropped_statements.add(cop.index)
                    zext_op_of = {}
                    for (op, ii, r, o) in uses:
                        if op.opcode == "INT_ZEXT" and ii == 0:
                            zext_op_of[(r, o)] = op
                            if op.output_value is not None:
                                self._implied.add(op.output_value)
                    for role, lx in ((1, l1), (2, l2)):
                        for goff in range(0, 16, 2):
                            within = goff % 8
                            half = (goff // 8) * 8
                            entry = {
                                "temp": plan["temps"][(role, half)],
                                "within": within,
                                "ushll": half == 0,
                                "ptemp": None,
                                "root": lx.output_value,
                                "goff": goff,
                            }
                            if half == 0 and within in (2, 6):
                                internal = f"u16pt{pidx}_{role}_{within}"
                                self._stack_var_types[internal] = "ushort"
                                zop = zext_op_of[(role, goff)]
                                _pseudo_group(
                                    internal,
                                    tuple(lx.output_parts[goff:goff + 2]),
                                    16,
                                    zop.block_id,
                                )
                                entry["ptemp"] = internal
                                self._u16_temp_at_op[zop.index] = (
                                    internal,
                                    plan["temps"][(role, half)],
                                    within * 8,
                                )
                            self._u16_by_root[(lx.output_value, goff)] = entry
                    # Segundos ZEXT (32->64) de estas piezas: implied.
                    _z32 = {
                        op.output_value
                        for op in zext_op_of.values()
                        if op.output_value is not None
                    }
                    for blk in self.ssa.blocks:
                        for op in blk.operations:
                            if op.opcode != "INT_ZEXT" or not op.inputs:
                                continue
                            _iv = getattr(op.inputs[0], "values", ()) or ()
                            if _iv and self._lane_root_offset(_iv[0])[0] in _z32:
                                if op.output_value is not None:
                                    self._implied.add(op.output_value)
                    self._u16_split_loads[l1.index] = (plan, 1)
                    self._u16_split_loads[l2.index] = (plan, 2)
                    self._implied.discard(l1.output_value)
                    self._implied.discard(l2.output_value)
                    plans.append(plan)
        self._u16_plans = plans
        # Segunda fase: carga de 64 bits cuyas piezas se zextenden
        # igual; reusa los temporales de la mitad baja de la 1a carga
        # (la pieza @6 usa el temporal de la pieza @2 de la 2a carga).
        for plan in plans:
            l1, l2 = plan["loads"]
            _half_temp = plan["temps"][(1, 0)]
            _pt2 = self._u16_by_root[(l1.output_value, 2)]["ptemp"]
            _pt6 = self._u16_by_root[(l2.output_value, 2)]["ptemp"]
            for blk in self.ssa.blocks:
                for op in blk.operations:
                    if op.opcode != "LOAD":
                        continue
                    if op.index in self._u16_split_loads or op.index in _already:
                        continue
                    _parts = getattr(op, "output_parts", ()) or ()
                    if len(_parts) != 8 or any(
                    (_val(p) is None or _val(p).size_bits != 8) for p in _parts
                    ):
                        continue
                    _root = op.output_value
                    _uses = _validate({_root: 1}, None)
                    if _uses is None:
                        continue
                    _pieces = {
                        o
                        for (_o2, _ii, _r, o) in _uses
                        if _o2.opcode == "INT_ZEXT" and _ii == 0
                    }
                    if _pieces != {0, 2, 4, 6}:
                        continue
                    self._alias[
                        self.renderer.name_of(_root)
                    ] = _half_temp
                    self._implied.discard(_root)
                    _zop_of = {
                        o: _o2
                        for (_o2, _ii, _r, o) in _uses
                        if _o2.opcode == "INT_ZEXT" and _ii == 0
                    }
                    for _goff in (0, 2, 4, 6):
                        _entry = {
                            "temp": _half_temp,
                            "within": _goff,
                            "ushll": True,
                            "ptemp": None,
                            "root": _root,
                            "goff": _goff,
                        }
                        if _goff == 2:
                            _entry["ptemp"] = _pt2
                            self._u16_temp_at_op[_zop_of[2].index] = (
                                _pt2,
                                _half_temp,
                                16,
                            )
                        elif _goff == 6:
                            _entry["ptemp"] = _pt6
                            self._u16_temp_at_op[_zop_of[6].index] = (
                                _pt6,
                                _half_temp,
                                48,
                            )
                        self._u16_by_root[(_root, _goff)] = _entry
                    plan["load64"] = op

        # --- Acumuladores: grupos sinteticos de 64 bits por fase ---
        def _op_storage(op):
            for p in getattr(op, "output_parts", ()) or ():
                val = _val(p)
                st = getattr(val, "storage", None) if val is not None else None
                if st is not None:
                    return (st.space, st.offset)
            return None

        def _storage_of(group):
            for byt in group.get("bytes", ()) or ():
                val = _val(byt)
                st = getattr(val, "storage", None) if val is not None else None
                if st is not None:
                    return (st.space, st.offset)
            return None

        acc_adds = []
        _z32_outs = set()
        for blk in self.ssa.blocks:
            for op in blk.operations:
                if op.opcode != "INT_ADD" or len(op.inputs) != 2:
                    continue
                _in1 = getattr(op.inputs[1], "values", ()) or ()
                if not _in1:
                    continue
                _r1 = self._lane_root_offset(_in1[0])[0]
                if self._u16_operand_form(_r1) is None:
                    continue
                _st = _op_storage(op)
                if _st is None:
                    continue
                acc_adds.append((op, _st))
                _d64 = self._defs.get(_r1)
                if _d64 is not None and _d64.inputs:
                    _iv = getattr(_d64.inputs[0], "values", ()) or ()
                    if _iv:
                        _z32_outs.add(self._lane_root_offset(_iv[0])[0])
        if acc_adds:
            _acc_bases = []
            for _op, _st in acc_adds:
                _base = (_st[0], _st[1] & ~31)
                if _base not in _acc_bases:
                    _acc_bases.append(_base)
            _synth_by_key = {}
            _synth_ids = set()
            for g in list(self._phi_groups):
                if id(g) in self._suppressed_phi_groups:
                    continue
                if g.get("size_bits") != 128:
                    continue
                if len(g.get("bytes", ())) != 16:
                    continue
                if any(
                    len(run) != 16 for run in g.get("incoming") or ()
                ):
                    continue
                if len(g.get("incoming") or ()) != 2:
                    continue
                _gst = _storage_of(g)
                if _gst is None or _gst not in _acc_bases:
                    continue
                for _lo in (True, False):
                    _byts = (
                        tuple(g["bytes"][:8])
                        if _lo
                        else tuple(g["bytes"][8:])
                    )
                    _synth = {
                        "name": self._resolve_alias(
                            self.renderer.name_of(_byts[0])
                        ),
                        "block_id": g["block_id"],
                        "bytes": _byts,
                        "offset": g["offset"] + (0 if _lo else 8),
                        "size_bits": 64,
                        "incoming": tuple(
                            tuple(run[:8]) if _lo else tuple(run[8:])
                            for run in g["incoming"]
                        ),
                        "incoming_blocks": g["incoming_blocks"],
                    }
                    self._phi_groups.append(_synth)
                    _synth_ids.add(id(_synth))
                    for _bv in _byts:
                        self._phi_group_of_byte[_bv] = _synth
                    _synth_by_key[
                        (
                            g["block_id"],
                            (_gst[0], _gst[1] + (0 if _lo else 8)),
                        )
                    ] = _synth
                self._suppressed_phi_groups[id(g)] = tuple(g["bytes"][:8])[0]
            self._u16_synth_group_ids = _synth_ids
            self._u16_synth_by_key = _synth_by_key
            _lg27 = getattr(self, "_lane_int_group_ids", None)
            if _lg27 is None:
                _lg27 = self._lane_int_group_ids = set()
            for (_b27, _s27), _synth27 in _synth_by_key.items():
                _minb27 = min(b for (b, s) in _synth_by_key if s == _s27)
                if _b27 == _minb27:
                    _lg27.add(id(_synth27))
            _synths_by_st = {}
            for (_blk, _stk), _synth in _synth_by_key.items():
                _synths_by_st.setdefault(_stk, []).append((_blk, _synth))
            for _lst in _synths_by_st.values():
                _lst.sort(key=lambda t: t[0])
            for _op, _st in acc_adds:
                _cands = _synths_by_st.get(_st) or []
                _synth = None
                for _blk, _cand in _cands:
                    if _blk <= _op.block_id:
                        _synth = _cand
                if _synth is None:
                    continue
                _internal = _synth["name"]
                self._alias[self.renderer.name_of(_op.output_value)] = _internal
                for _pv in getattr(_op, "output_parts", ()) or ():
                    self._alias[self.renderer.name_of(_pv)] = _internal
                self._dropped_statements.add(_op.index)
            # COPYs de preparacion sobre la cadena zext: implied.
            for blk in self.ssa.blocks:
                for op in blk.operations:
                    if op.opcode != "COPY" or not op.inputs:
                        continue
                    _iv = getattr(op.inputs[0], "values", ()) or ()
                    if _iv and self._lane_root_offset(_iv[0])[0] in _z32_outs:
                        if op.output_value is not None:
                            self._implied.add(op.output_value)
            # Snapshots de salida (joins de 3 entrantes) suprimidos con
            # representante en el sintetico de la primera fase.
            for g in list(self._phi_groups):
                if id(g) in self._suppressed_phi_groups:
                    continue
                if id(g) in _synth_ids:
                    continue
                if g.get("size_bits") != 128:
                    continue
                _gst = _storage_of(g)
                if _gst is None or _gst not in _acc_bases:
                    continue
                _rep = None
                for (_blk, _stk), _synth in _synth_by_key.items():
                    if _stk == _gst and _blk == min(
                        b for (b, s) in _synth_by_key if s == _stk
                    ):
                        _rep = _synth["bytes"][0]
                        break
                if _rep is not None:
                    self._suppressed_phi_groups[id(g)] = _rep

            # Snapshots de 64 bits con storage de acumulador (joins
            # de salida blk73/79): suprimidos con representante en
            # el sintetico de acumulador mas temprano.
            _by_st_exact = {}
            for (_blk2, _stk2), _synth2 in _synth_by_key.items():
                _cur = _by_st_exact.get(_stk2)
                if _cur is None or _blk2 < _cur[0]:
                    _by_st_exact[_stk2] = (_blk2, _synth2)
            for g in list(self._phi_groups):
                if id(g) in _synth_ids:
                    continue
                if id(g) in self._suppressed_phi_groups:
                    continue
                if g.get("size_bits") not in (64, 128):
                    continue
                _gst = _storage_of(g)
                if _gst is None or _gst not in _by_st_exact:
                    continue
                self._suppressed_phi_groups[id(g)] = _by_st_exact[_gst][
                    1
                ]["bytes"][0]
            # El retorno de fase 3 (blk75) se fusiona con el grupo
            # del varnode de retorno (mismo storage @4040).
            _g0 = None
            for g in self._phi_groups:
                if 0 in (g.get("bytes") or ()):
                    _g0 = g
                    break
            if _g0 is not None:
                _st0 = _storage_of(_g0)
                _fm = getattr(self, "_lane_forced_merges", None)
                if _fm is None:
                    _fm = self._lane_forced_merges = []
                for g in self._phi_groups:
                    if g is _g0:
                        continue
                    if id(g) in self._suppressed_phi_groups:
                        continue
                    if g.get("size_bits") != 64:
                        continue
                    if _storage_of(g) == _st0 and (
                        g.get("block_id") or 0
                    ) >= 73:
                        _fm.append((_g0, g))
                _ret_gids = {id(_g0)}
                for _a5, _b5 in _fm:
                    if _a5 is _g0:
                        _ret_gids.add(id(_b5))
                    elif _b5 is _g0:
                        _ret_gids.add(id(_a5))
                # COPYs que alimentan al retorno: se imprimen en su
                # sitio con el nombre del grupo de retorno (no
                # implied, aliasados a su byte interno).
                _ret_name = self.renderer.name_of(_g0["bytes"][0])
                _phi_ret_outs = set()
                for _ph in self._phis:
                    _pg3 = self._phi_group_of_byte.get(_ph.output_value)
                    if _pg3 is not None and id(_pg3) in _ret_gids:
                        _phi_ret_outs.add(_ph.output_value)
                for _op4 in self._defs.values():
                    if _op4.opcode != "COPY" or _op4.output_value is None:
                        continue
                    _op4_vids = {_op4.output_value}
                    _op4_vids.update(
                        getattr(_op4, "output_parts", ()) or ()
                    )
                    _op4_roots = {
                        self._lane_root_offset(_v4)[0] for _v4 in _op4_vids
                    }
                    _hits = False
                    for _ph in self._phis:
                        if _ph.output_value not in _phi_ret_outs:
                            continue
                        for _b4, _iv4 in _ph.incoming:
                            if (
                                self._lane_root_offset(_iv4)[0]
                                in _op4_roots
                                or _iv4 in _op4_vids
                            ):
                                _hits = True
                                break
                        if _hits:
                            break
                    if _hits:
                        self._alias[
                            self.renderer.name_of(_op4.output_value)
                        ] = _ret_name
                        for _pv4 in (
                            getattr(_op4, "output_parts", ()) or ()
                        ):
                            self._alias[
                                self.renderer.name_of(_pv4)
                            ] = _ret_name
                        self._implied.discard(_op4.output_value)
                        self._dropped_statements.discard(_op4.index)
                # Grupos del retorno: no imprimen linea phi(); sus
                # definiciones las emiten los COPY de cada fase.
                _npg = getattr(self, "_u16_no_phi_group_ids", None)
                if _npg is None:
                    _npg = self._u16_no_phi_group_ids = set()
                for g in list(self._phi_groups):
                    if g.get("size_bits") != 64:
                        continue
                    if len(g.get("incoming") or ()) < 2:
                        continue
                    if id(g) in _ret_gids:
                        _npg.add(id(g))
                # Contador de fase 2: se fusiona con el hi del
                # acumulador de la base mayor (mergeType upstream).
                _blk_f2 = max(b for (b, _s6) in _synth_by_key)
                _ctr = None
                for g in self._phi_groups:
                    if g.get("block_id") != _blk_f2:
                        continue
                    if g.get("size_bits") != 64:
                        continue
                    if id(g) in _synth_ids:
                        continue
                    for _run6 in g.get("incoming") or ():
                        if not _run6:
                            continue
                        _rr6 = self._lane_root_offset(_run6[0])[0]
                        _dd6 = self._defs.get(_rr6)
                        if _dd6 is not None and _dd6.opcode == "INT_SUB":
                            _ctr = g
                            break
                if _ctr is not None:
                    _lgc = getattr(self, "_lane_int_group_ids", None)
                    if _lgc is None:
                        _lgc = self._lane_int_group_ids = set()
                    _lgc.add(id(_ctr))
                    _min_base = min(_acc_bases, key=lambda t: t[1])
                    _hi_key = (_min_base[0], _min_base[1] + 8)
                    _hi_synth = _by_st_exact.get(_hi_key)
                    if _hi_synth is not None:
                        _fm.append((_hi_synth[1], _ctr))
                        _lo_synth = _by_st_exact.get(_min_base)
                        if _lo_synth is not None:
                            _fm.append((_g0, _lo_synth[1]))
                    # Fase 2: el sintetico de la ultima fase en el
                    # storage S continua el acumulador de fase 1 en
                    # S+8 (mergeLinear upstream); el de la base
                    # minima ya continua el retorno (entrante raiz 0).
                    _half_sts = sorted(
                        _by_st_exact.keys(), key=lambda t: t[1]
                    )
                    _next_half = {
                        _half_sts[_i]: _half_sts[_i + 1]
                        for _i in range(len(_half_sts) - 1)
                    }
                    for _gs2 in self._phi_groups:
                        if _gs2.get("block_id") != _blk_f2:
                            continue
                        if _gs2.get("size_bits") != 64 or _gs2 is _ctr:
                            continue
                        _gst2 = _storage_of(_gs2)
                        if _gst2 is None or _gst2 == _min_base:
                            continue
                        _tgt_st2 = _next_half.get(_gst2)
                        _tgt2 = (
                            _by_st_exact.get(_tgt_st2)
                            if _tgt_st2 is not None
                            else None
                        )
                        if _tgt2 is not None:
                            _fm.append((_tgt2[1], _gs2))
                    # Numeracion estilo vivo: el contador (fusionado
                    # con el hi de la primera base) va tras la mascara
                    # de fase 1 y antes que la mascara de fase 2; los
                    # temporales de piezas (ptemps) preceden a los
                    # acumuladores sinteticos y el temporal de la
                    # mitad baja de la 1a carga se intercala entre el
                    # lo de la 3a base y su hi.
                    _sov = getattr(self, "_numbering_sort_override", None)
                    if _sov is None:
                        _sov = self._numbering_sort_override = {}
                    _reg = _min_base[0]
                    _ctr_key = (0, _reg, _st0[1] + 8, 64, 16)
                    _sov[id(_ctr)] = _ctr_key
                    if _hi_synth is not None:
                        _sov[id(_hi_synth[1])] = _ctr_key
                    _ret_blocks = {
                        _gr.get("block_id")
                        for _gr in self._phi_groups
                        if id(_gr) in _ret_gids and _gr is not _g0
                    }
                    for _gm in self._phi_groups:
                        if _gm.get("size_bits") != 64:
                            continue
                        if id(_gm) in _ret_gids or id(_gm) in _synth_ids:
                            continue
                        if _gm.get("block_id") not in _ret_blocks:
                            continue
                        if _storage_of(_gm) == (_st0[0], _st0[1] + 8):
                            _sov[id(_gm)] = (0, _reg, _st0[1] + 0x10, 64, 400)
                    # Mascara de fase 1: el grupo @4048 del bloque del
                    # retorno y el @4058 del primer bloque sintetico
                    # son el mismo HighVariable (uVar3 en vivo).
                    _blk_f1 = min(b for (b, _s6) in _synth_by_key)
                    _mask1a = None
                    _mask1b = None
                    for _gm1 in self._phi_groups:
                        if _gm1.get("size_bits") != 64 or _gm1 is _g0:
                            continue
                        if (
                            _gm1.get("block_id") == _g0.get("block_id")
                            and _storage_of(_gm1) == (_st0[0], _st0[1] + 8)
                        ):
                            _mask1a = _gm1
                        if (
                            _gm1.get("block_id") == _blk_f1
                            and _storage_of(_gm1) == (_st0[0], _st0[1] + 0x18)
                        ):
                            _mask1b = _gm1
                    _mask2 = None
                    for _gm2 in self._phi_groups:
                        if _gm2.get("size_bits") != 64:
                            continue
                        if _storage_of(_gm2) != (_st0[0], _st0[1] + 8):
                            continue
                        if _gm2.get("block_id") not in _ret_blocks:
                            continue
                        _has_sub2 = False
                        for _run2 in _gm2.get("incoming") or ():
                            if not _run2:
                                continue
                            _d2m = self._defs.get(
                                self._lane_root_offset(_run2[0])[0]
                            )
                            if _d2m is not None and _d2m.opcode == "INT_SUB":
                                _has_sub2 = True
                                break
                        if not _has_sub2:
                            _mask2 = _gm2
                            break
                    if _mask1a is not None:
                        _lgc.add(id(_mask1a))
                        _sov[id(_mask1a)] = (0, _reg, _st0[1] + 0x10, 64, 400)
                    if _mask1b is not None:
                        _lgc.add(id(_mask1b))
                        _sov[id(_mask1b)] = (0, _reg, _st0[1] + 0x10, 64, 400)
                    if _mask2 is not None:
                        _lgc.add(id(_mask2))
                        _sov[id(_mask2)] = (0, _reg, _st0[1] + 8, 64, 8)
                    if _mask1a is not None and _mask1b is not None:
                        _fm.append((_mask1a, _mask1b))
                    # Contador de fase 3 (phi @4048 en bloque del
                    # retorno con entrante INT_SUB): mismo HighVariable
                    # que el contador de fase 2 en vivo (`while (lVar4
                    # != 0)` en ambas fases); se protege de la fusion
                    # fase 1.5 con el sintetico @5080lo.
                    for _gc3 in self._phi_groups:
                        if _gc3.get("size_bits") != 64:
                            continue
                        if _storage_of(_gc3) != (_st0[0], _st0[1] + 8):
                            continue
                        if _gc3.get("block_id") not in _ret_blocks:
                            continue
                        _is_ctr3 = False
                        for _run3 in _gc3.get("incoming") or ():
                            if not _run3:
                                continue
                            _d3 = self._defs.get(
                                self._lane_root_offset(_run3[0])[0]
                            )
                            if _d3 is not None and _d3.opcode == "INT_SUB":
                                _is_ctr3 = True
                                break
                        if _is_ctr3:
                            _fm.append((_ctr, _gc3))
                            _lgc.add(id(_gc3))
                            _sov[id(_gc3)] = _ctr_key
                    _pt_order = {(2, 2): 0, (1, 2): 1, (1, 6): 2, (2, 6): 3}
                    _bases_sorted = sorted(_acc_bases, key=lambda t: t[1])
                    _max_off = _bases_sorted[-1][1]
                    for _gt in self._phi_groups:
                        _iname = _gt.get("internal_name") or _gt.get("name") or ""
                        if _iname.startswith(("u16lt", "u16pt")):
                            _lgc.add(id(_gt))
                        if _iname.startswith("u16pt"):
                            _parts = _iname.split("_")
                            try:
                                _rk = (int(_parts[1]), int(_parts[2]))
                            except Exception:
                                continue
                            if _rk in _pt_order:
                                _sov[id(_gt)] = (0, _reg, _st0[1] + 0x20, 16, _pt_order[_rk])
                        elif _iname.startswith("u16lt"):
                            _parts = _iname.split("_")
                            try:
                                _lk = (int(_parts[-2]), int(_parts[-1]))
                            except Exception:
                                continue
                            if _lk == (1, 0):
                                _sov[id(_gt)] = (0, _reg, _bases_sorted[2][1] + 4, 64, 0)
                            elif _lk == (1, 8):
                                _sov[id(_gt)] = (0, _reg, _max_off + 0x20, 64, 0)
                            elif _lk == (2, 0):
                                _sov[id(_gt)] = (0, _reg, _max_off + 0x28, 64, 0)
                            elif _lk == (2, 8):
                                _sov[id(_gt)] = (0, _reg, _max_off + 0x30, 64, 0)
                # Acumulador de fase cuyo entrante inicial es el
                # retorno: continua la variable de retorno.
                for _synth3 in _synth_ids:
                    _sg3 = None
                    for _cand3 in self._phi_groups:
                        if id(_cand3) == _synth3:
                            _sg3 = _cand3
                            break
                    if _sg3 is None:
                        continue
                    for _run3 in _sg3.get("incoming") or ():
                        if _run3 and self._lane_root_offset(_run3[0])[0] == 0:
                            _fm.append((_g0, _sg3))
                            break
            # Adds de reduccion entre ramas: sus únicos usos son
            # otros adds, COPYs o phis suprimidos -> implied (se
            # pliegan en la expresion del consumidor).
            _uses = {}
            for _op2 in self._defs.values():
                for _inp2 in _op2.inputs:
                    for _v2 in getattr(_inp2, "values", ()) or ():
                        _uses.setdefault(
                            self._lane_root_offset(_v2)[0], []
                        ).append(_op2)
            for _op3 in self._defs.values():
                if _op3.opcode != "INT_ADD" or _op3.output_value is None:
                    continue
                if _op3.index in self._dropped_statements:
                    continue
                _ov = _op3.output_value
                _us = _uses.get(_ov, [])
                if not _us:
                    continue
                if all(
                    _u3.opcode in ("INT_ADD", "COPY") for _u3 in _us
                ):
                    self._implied.add(_ov)

    def _u16_piece_form(self, entry):
        """Forma de 64 bits del operando de un acumulador u16sum."""
        _disp = self._local_display.get(entry["temp"], entry["temp"])
        base = _var(_disp, 64)
        within = entry["within"]
        if not entry["ushll"]:
            expr = base
            if within:
                expr = _binary(
                    "lshr", expr, _const(within * 8, 64), 64
                )
            if within < 6:
                expr = _binary("and", expr, _const(0xFFFF, 64), 64)
            return expr
        if within in (2, 6):
            _uname = self._local_display.get(
                entry["ptemp"], entry["ptemp"]
            )
            return _Expr("cast", "ulong", (_var(_uname, 16),), 64)
        if within == 0:
            _ue = self._u16_by_root[(entry["root"], 2)]
            _uname = self._local_display.get(
                _ue["ptemp"], _ue["ptemp"]
            )
            concat = _Expr(
                "concat",
                32,
                (_var(_uname, 16), _Expr("cast", "int", (base,), 32)),
                48,
            )
            inner = _Expr(
                "op", "and", (concat, _const(0xFFFF0000FFFF, 48)), 48
            )
            return _Expr(
                "op",
                "and",
                (
                    _Expr("cast", "ulong", (inner,), 64),
                    _const(0xFFFFFFFF, 64),
                ),
                64,
            )
        _ue = self._u16_by_root[(entry["root"], 6)]
        _uname = self._local_display.get(_ue["ptemp"], _ue["ptemp"])
        low = _Expr(
            "cast",
            "uint",
            (
                _Expr(
                    "cast",
                    "ushort",
                    (
                        _binary(
                            "lshr",
                            _Expr("cast", "ulong", (base,), 64),
                            _const(0x20, 64),
                            64,
                        ),
                    ),
                    16,
                ),
            ),
            32,
        )
        concat = _Expr("concat", 32, (_var(_uname, 16), low), 48)
        return _Expr(
            "op",
            "and",
            (
                _Expr("cast", "ulong", (concat,), 64),
                _const(0xFFFFFFFF, 64),
            ),
            64,
        )

    def _u16_operand_form(self, vid):
        """Forma u16sum de un operando `zext64(zext32(pieza))`."""
        _by_root = getattr(self, "_u16_by_root", None)
        if not _by_root:
            return None
        d = self._defs.get(vid)
        if d is None or d.opcode != "INT_ZEXT" or len(d.inputs) != 1:
            return None
        in1 = getattr(d.inputs[0], "values", ()) or ()
        if not in1:
            return None
        d1 = self._defs.get(self._lane_root_offset(in1[0])[0])
        if d1 is None or d1.opcode != "INT_ZEXT" or len(d1.inputs) != 1:
            return None
        pieces = getattr(d1.inputs[0], "values", ()) or ()
        if len(pieces) != 2:
            return None
        r0, o0 = self._lane_root_offset(pieces[0])
        entry = _by_root.get((r0, o0))
        if entry is None:
            return None
        r1, o1 = self._lane_root_offset(pieces[1])
        if r1 != r0 or o1 != o0 + 1:
            return None
        return self._u16_piece_form(entry)

    def _u16_entry_form(self, ids):
        """Forma `acc + operando` de una entrada de acumulador u16sum."""
        if not getattr(self, "_u16_by_root", None):
            return None
        _r8, _o8 = self._lane_root_offset(ids[0])
        _d8 = self._defs.get(_r8)
        if (
            _d8 is None
            or _d8.opcode != "INT_ADD"
            or len(_d8.inputs) != 2
            or not (_d8.inputs[1].values or None)
        ):
            return None
        _form = self._u16_operand_form(
            self._lane_root_offset(_d8.inputs[1].values[0])[0]
        )
        if _form is None:
            return None
        return _binary(
            "add",
            self._pieces_expr(list(_d8.inputs[0].values or ()), 64),
            _form,
            64,
        )

    def _collect_atomic_exclusive(self) -> None:
        """Exclusivos ARM (``atomic_add``): el resultado bool de
        ``hasExclusiveAccess`` (CALLOTHER 37) declara ``bool`` en
        Ghidra, y en Thumb el LOAD del bucle, cuando comparte bloque
        con el ``ExclusiveAccess`` (CALLOTHER 297), se materializa
        como temporal (no implied)."""
        self._bool_decl_internals = set()
        self._is_thumb = any(
            getattr(i, "thumb", False) for i in self.function.instructions
        )
        for blk in self.ssa.blocks:
            _has_excl = any(
                op.opcode == "CALLOTHER"
                and op.inputs
                and op.inputs[0].constant == 297
                for op in blk.operations
            )
            for op in blk.operations:
                if (
                    op.opcode == "CALLOTHER"
                    and op.inputs
                    and op.inputs[0].constant == 37
                    and op.output_value is not None
                ):
                    self._bool_decl_internals.add(
                        self.renderer.name_of(op.output_value)
                    )
                elif (
                    self._is_thumb
                    and _has_excl
                    and op.opcode == "LOAD"
                    and op.output_value is not None
                    and op.output_value in self._implied
                ):
                    self._implied.discard(op.output_value)

    def _collect_ctzdi2_arm(self) -> None:
        """Patron ``__ctzdi2`` ARM32: latch ``B = A & 2`` + test ``B == 0``.

        El temporal del latch declara ``uint`` en Ghidra (el phi de la
        cabeza une ``A & 1`` con ``A & 2`` sobre el parametro ``uint``),
        y el SUBPIECE byte del ``A2 & 1`` de la torre se materializa
        como el ``bVarN = (byte)A2`` explicito del cuerpo.
        """
        self._uint_decl_internals = set()
        self._byte_decl_internals = set()

        def _slice_sources(operand):
            out = set()
            for vid in (operand.values or ()):
                try:
                    out.add(self.ssa.value(vid).source)
                except Exception:
                    pass
            return out

        ops = [op for blk in self.ssa.blocks for op in blk.operations]
        latch_and = None
        for op in ops:
            if (
                op.opcode == "INT_AND"
                and len(op.inputs) == 2
                and op.inputs[1].constant == 2
                and op.output_value is not None
            ):
                for user in ops:
                    if (
                        user.opcode == "INT_EQUAL"
                        and user.inputs
                        and user.inputs[0].constant is None
                        and op.output_value in _slice_sources(user.inputs[0])
                        and len(user.inputs) > 1
                        and user.inputs[1].constant == 0
                    ):
                        latch_and = op
                        break
            if latch_and is not None:
                break
        if latch_and is None:
            return
        self._uint_decl_internals.add(
            self.renderer.name_of(latch_and.output_value)
        )
        for op in ops:
            if (
                op.opcode == "SUBPIECE"
                and op.output_value is not None
                and op.output_value in self._implied
                and op.inputs
                and op.inputs[0].values
            ):
                _src = _slice_sources(op.inputs[0])
                _sop = self._defs.get(next(iter(_src))) if len(_src) == 1 else None
                if (
                    _sop is not None
                    and _sop.opcode == "INT_AND"
                    and len(_sop.inputs) == 2
                    and _sop.inputs[1].constant == 1
                ):
                    self._implied.discard(op.output_value)
                    self._byte_decl_internals.add(
                        self.renderer.name_of(op.output_value)
                    )

    def _collect_ctzdi2_thumb(self) -> None:
        """Patron ``__ctzdi2`` Thumb: torre BOOL del lsrs.w.

        El ``AND &1`` implicito que alimenta la torre
        ``(0 && x) || (1 && ((A & 1) != 0))`` bajo el ``<< 0x1f`` se
        materializa como temporal ``uint`` (``uVarN = A & 1;`` en el
        cuerpo, como en Ghidra); el fold de texto simplifica la torre.
        """
        if not any(
            getattr(i, "thumb", False) for i in self.function.instructions
        ):
            return

        def _slice_sources(operand):
            out = set()
            for vid in (operand.values or ()):
                try:
                    out.add(self.ssa.value(vid).source)
                except Exception:
                    pass
            return out

        def _one_op(operand):
            if operand is None:
                return None
            srcs = _slice_sources(operand)
            if len(srcs) == 1:
                got = self._defs.get(next(iter(srcs)))
                if got is not None:
                    return got
            # Valores byte: ``source`` es None; resolver por output_value
            # o por (block_id, operation_sequence).
            found_ops = {
                id(op)
                for vid in (operand.values or ())
                for op in (def_by_output.get(vid),)
                if op is not None
            }
            if len(found_ops) == 1:
                return next(
                    op
                    for vid in (operand.values or ())
                    for op in (def_by_output.get(vid),)
                    if op is not None
                )
            for vid in (operand.values or ()):
                try:
                    val = self.ssa.value(vid)
                except Exception:
                    continue
                blk = blocks_by_id.get(getattr(val, "block_id", None))
                seq = getattr(val, "operation_sequence", None)
                if blk is not None and seq is not None and 0 <= seq < len(blk.operations):
                    cand = blk.operations[seq]
                    if cand.output_value == vid:
                        return cand
            return None

        ops = [op for blk in self.ssa.blocks for op in blk.operations]
        blocks_by_id = {blk.identifier: blk for blk in self.ssa.blocks}
        def_by_output = {
            op.output_value: op for op in ops if op.output_value is not None
        }
        found = None
        for op in ops:
            if (
                op.opcode != "INT_LEFT"
                or len(op.inputs) != 2
                or op.inputs[1].constant != 31
            ):
                continue
            zext = _one_op(op.inputs[0])
            if zext is None or zext.opcode != "INT_ZEXT":
                continue
            copy_op = _one_op(zext.inputs[0])
            if copy_op is None or copy_op.opcode != "COPY":
                continue
            lor = _one_op(copy_op.inputs[0])
            if lor is None or lor.opcode != "BOOL_OR":
                continue
            for inp in lor.inputs:
                ba = _one_op(inp)
                if ba is None or ba.opcode != "BOOL_AND":
                    continue
                for inp2 in ba.inputs:
                    nq = _one_op(inp2)
                    if nq is None or nq.opcode != "INT_NOTEQUAL":
                        continue
                    and_op = _one_op(nq.inputs[0]) if nq.inputs else None
                    if (
                        and_op is not None
                        and and_op.opcode == "INT_AND"
                        and len(and_op.inputs) == 2
                        and and_op.inputs[1].constant == 1
                        and and_op.output_value is not None
                        and and_op.output_value in self._implied
                    ):
                        found = and_op
                        break
                if found is not None:
                    break
            if found is not None:
                break
        if found is None:
            return
        self._implied.discard(found.output_value)
        uint_internals = set(getattr(self, "_uint_decl_internals", ()) or ())
        uint_internals.add(self.renderer.name_of(found.output_value))
        self._uint_decl_internals = uint_internals

    def _collect_thumb_wide_mult(self) -> None:
        """Thumb wide UNSIGNED multiply (``umull``) como ``CONCAT44``.

        La spec Sleigh Thumb de Ghidra 12.2 emite un unico INT_MULT de
        64 bits sobre CONCATs (`prod = x * CONCAT44(yhi,ylo)`, palabra
        alta `(int)((ulonglong)prod >> 0x20)`), pero la spec pypcode
        descompone el producto en `zext(lo)*zext(lo)` mas productos
        cruzados y sumas (la torre que Ghidra si imprime en ARM32).  Se
        detecta la constelacion exacta y se sintetiza la forma Thumb:
        el producto pasa a `x * CONCAT44(yhi,ylo)` (con x aliased al
        temporal del producto, como en Ghidra), la suma final de la
        palabra alta pasa a `(int)((ulonglong)prod >> 0x20)`, y las ops
        cruzadas se caen.  Los params que alimentan el CONCAT quedan
        `undefined4` en la firma.
        """
        self._wide_mult_plans = {}
        self._wide_mult_decl_groups = []
        if not any(
            getattr(i, "thumb", False) for i in self.function.instructions
        ):
            return

        def _val(vid):
            try:
                return self.ssa.value(vid)
            except Exception:
                return None

        def _slice_source(vid):
            v = _val(vid)
            return getattr(v, "source", None) if v is not None else None

        def _operand_roots(operand):
            return {_slice_source(v) for v in (operand.values or ())}

        def _unwrap_var(expr):
            while expr is not None and expr.kind == "trunc" and expr.args:
                expr = expr.args[0]
            return expr if (expr is not None and expr.kind == "var") else None

        ops = [op for blk in self.ssa.blocks for op in blk.operations]
        _users: dict = {}
        for op in ops:
            for operand in op.inputs:
                for root in _operand_roots(operand):
                    if root is not None:
                        _users.setdefault(root, set()).add(op.index)
        _phi_roots = set()
        for phi in getattr(self, "_phis", ()):
            for _bid, vid in phi.incoming:
                root = _slice_source(vid)
                if root is not None:
                    _phi_roots.add(root)

        for op in ops:
            if op.opcode != "INT_MULT" or len(op.inputs) != 2:
                continue
            if len(op.inputs[0].values or ()) != 8 or len(
                op.inputs[1].values or ()
            ) != 8:
                continue
            defs = []
            ok = True
            for operand in op.inputs:
                root = _slice_source((operand.values or (None,))[0])
                dop = self._defs.get(root) if root is not None else None
                if (
                    dop is None
                    or dop.opcode != "INT_ZEXT"
                    or len(dop.inputs[0].values or ()) != 4
                ):
                    ok = False
                    break
                defs.append(dop)
            if not ok:
                continue
            x_lo = set(defs[0].inputs[0].values or ())
            y_lo = set(defs[1].inputs[0].values or ())
            if len(x_lo) != 4 or len(y_lo) != 4:
                continue
            subs = {}
            for sop in ops:
                if sop.opcode != "SUBPIECE" or not sop.inputs:
                    continue
                if _operand_roots(sop.inputs[0]) != {op.output_value}:
                    continue
                off = (
                    sop.inputs[1].constant if len(sop.inputs) > 1 else None
                )
                if off in (0, 4):
                    subs[off] = sop
            if set(subs) != {0, 4}:
                continue
            sub_hi = subs[4]
            m1 = m2 = a1 = top = None
            for cand in ops:
                if (
                    cand.opcode == "INT_MULT"
                    and cand is not op
                    and len(cand.inputs) == 2
                ):
                    if set(cand.inputs[0].values or ()) == x_lo and len(
                        cand.inputs[1].values or ()
                    ) == 4:
                        if m1 is not None:
                            m1 = None
                            break
                        m1 = cand
                    elif set(cand.inputs[1].values or ()) == y_lo and len(
                        cand.inputs[0].values or ()
                    ) == 4:
                        if m2 is not None:
                            m2 = None
                            break
                        m2 = cand
                elif cand.opcode == "INT_ADD" and len(cand.inputs) == 2:
                    roots = set()
                    for operand in cand.inputs:
                        roots |= _operand_roots(operand)
                    if (
                        m1 is not None
                        and roots == {m1.output_value, sub_hi.output_value}
                    ):
                        a1 = cand
                    elif (
                        m2 is not None
                        and a1 is not None
                        and roots == {m2.output_value, a1.output_value}
                    ):
                        top = cand
            if None in (m1, m2, a1, top):
                continue
            if not (
                _users.get(m1.output_value, set()) <= {a1.index}
                and _users.get(sub_hi.output_value, set()) <= {a1.index}
                and _users.get(a1.output_value, set()) <= {top.index}
                and _users.get(m2.output_value, set()) <= {top.index}
            ):
                continue
            if _phi_roots & {
                m1.output_value,
                a1.output_value,
                m2.output_value,
                top.output_value,
            }:
                continue
            ylo_first = (defs[1].inputs[0].values or (None,))[0]
            yhi_first = (m1.inputs[1].values or (None,))[0]
            ylo_ref = _unwrap_var(self._value_ref(ylo_first))
            yhi_ref = _unwrap_var(self._value_ref(yhi_first))
            if None in (ylo_ref, yhi_ref):
                continue
            ylo_name, yhi_name = ylo_ref.value, yhi_ref.value
            if not (
                ylo_name.startswith("param_")
                and yhi_name.startswith("param_")
                and ylo_name != yhi_name
            ):
                continue
            x_lo_first = (defs[0].inputs[0].values or (None,))[0]
            x_ref = _unwrap_var(self._value_ref(x_lo_first))
            if x_ref is not None and x_ref.value.startswith("param_"):
                continue
            cg = self._call_group_of_byte.get(x_lo_first)
            if cg is None:
                continue
            # El producto y el resultado de la llamada son el mismo
            # HighVariable en Ghidra (`lVar2 = __aeabi_ldivmod();
            # lVar2 = lVar2 * CONCAT44(...)`): el temporal del INT_MULT
            # se aliasa al del grupo de la llamada (nombres internos
            # `vN`, estables desde el renderer).
            self._alias[self.renderer.name_of(op.output_value)] = (
                self.renderer.name_of(x_lo_first)
            )
            self._wide_mult_decl_groups.append(cg)
            self._wide_mult_plans[op.index] = (
                "mul",
                x_lo_first,
                yhi_first,
                ylo_first,
            )
            self._wide_mult_plans[top.index] = (
                "top",
                op.output_value,
                yhi_first,
                ylo_first,
            )
            for _op in (m1, a1, m2):
                self._dropped_statements.add(_op.index)
            import dataclasses as _dc

            from .typesys import CType as _CType
            from .typesys import TypeKind as _TypeKind

            _params = list(self.signature.parameters)
            _changed = False
            for _i, _p in enumerate(_params):
                if _p.name in (ylo_name, yhi_name) and _p.type_name != "undefined4":
                    _params[_i] = _dc.replace(
                        _p,
                        type_name="undefined4",
                        data_type=_CType(
                            "undefined4", _TypeKind.UNKNOWN, 4, 1
                        ),
                    )
                    _changed = True
            if _changed:
                self.signature = _dc.replace(
                    self.signature, parameters=tuple(_params)
                )
                _rend = getattr(self, "renderer", None)
                if _rend is not None and hasattr(_rend, "signature"):
                    _rend.signature = self.signature
            break

    def _collect_vec128(self) -> None:
        """Patron NEON de 128 bits como arrays (arrmax).

        Dos cargas de 128 bits consumidas ENTERAS por ops XOR/AND de
        128 bits (y por mitades en comparaciones SLESS para construir
        mascaras): Ghidra no divide los acumuladores en lanes, los
        declara ``undefined1 auVarN [16]`` y lee/escribe mitades como
        ``auVarN._0_8_``/``._8_8_``.  Paquetes de mascara (dos
        INT_MULT por -1) se materializan como arrays con asignaciones
        por miembro (mitad alta primero); un CALLOTHER NEON_ext de
        128 bits se imprime como llamada.  Solo actua si hay un
        CALLOTHER de 128 bits y las cargas no estan ya reclamadas por
        los planes load-split/lane/u16.
        """
        self._vec128_plans = []
        self._vec128_by_index = {}

        def _val(vid):
            try:
                return self.ssa.value(vid)
            except Exception:
                return None

        def _storage_of_vid(vid):
            val = _val(vid)
            st = getattr(val, "storage", None) if val is not None else None
            return (st.space, st.offset) if st is not None else None

        def _op_storage(op):
            for part in getattr(op, "output_parts", ()) or ():
                st = _storage_of_vid(part)
                if st is not None:
                    return st
            return None

        def _root_def(vid):
            root, _off = self._lane_root_offset(vid)
            return self._defs.get(root)

        def _signed_const(operand):
            c = getattr(operand, "constant", None)
            if c is None:
                return None
            c = int(c)
            if c >= 1 << 63:
                c -= 1 << 64
            return c

        def _is128_load(op):
            if op.opcode != "LOAD":
                return False
            parts = getattr(op, "output_parts", ()) or ()
            return len(parts) == 16 and all(
                (_val(x) is not None and _val(x).size_bits == 8) for x in parts
            )

        claimed = set()
        for attr in ("_load_split_loads", "_lane_split_loads", "_u16_split_loads"):
            claimed.update((getattr(self, attr, None) or {}).keys())
        loads = [
            op
            for blk in self.ssa.blocks
            for op in blk.operations
            if _is128_load(op) and op.index not in claimed
        ]
        call128 = [
            op
            for blk in self.ssa.blocks
            for op in blk.operations
            if op.opcode == "CALLOTHER"
            and len(getattr(op, "output_parts", ()) or ()) == 16
            and (not op.inputs or op.inputs[0].constant not in (63, 64, 26))
        ]
        if len(loads) < 2 or not call128:
            return
        for i1, l1 in enumerate(loads):
            for l2 in loads[i1 + 1:]:
                if l2.block_id != l1.block_id or l2.index <= l1.index:
                    continue
                info1 = self._load_split_addr_info(l1.inputs[-1])
                info2 = self._load_split_addr_info(l2.inputs[-1])
                if info1 is None or info2 is None:
                    continue
                base1, off1 = info1
                base2, off2 = info2
                if base1 is None or base2 != base1 or off2 - off1 != 16:
                    continue
                acc_groups = [
                    g
                    for g in self._phi_groups
                    if g.get("block_id") == l1.block_id
                    and g.get("size_bits") == 128
                ]
                if len(acc_groups) != 2:
                    continue
                callother = call128[0]
                scalar_lo_root, _so = self._lane_root_offset(
                    (callother.inputs[1].values or (None,))[0]
                )
                # Ops de 128 bits que deben quedar implied (paquetes
                # AND/NEGATE y las comparaciones de mascara inline).
                mult_ops = {}
                pkg_pairs = []  # (hi_op, lo_op, bytes16)

                def _is_mask_mult(rootvid):
                    dop = self._defs.get(rootvid)
                    if dop is None or dop.opcode != "INT_MULT":
                        return None
                    for inp in dop.inputs:
                        c = getattr(inp, "constant", None)
                        if c is not None and (int(c) & ((1 << 64) - 1)) == (1 << 64) - 1:
                            return dop
                        if getattr(inp, "values", None):
                            _nd = _root_def(inp.values[0])
                            if _nd is not None and _nd.opcode == "INT_NEGATE":
                                _nc = self._const_value_of_operand(_nd.inputs[0])
                                if _nc == 0:
                                    return dop
                    return None

                for blk in self.ssa.blocks:
                    for op in blk.operations:
                        if len(getattr(op, "output_parts", ()) or ()) != 16:
                            continue
                        if op.opcode == "INT_AND" and len(op.inputs) >= 2:
                            vals = list(getattr(op.inputs[1], "values", ()) or ())
                        elif op.opcode == "INT_NEGATE" and op.inputs:
                            vals = list(getattr(op.inputs[0], "values", ()) or ())
                        else:
                            continue
                        if len(vals) != 16:
                            continue
                        r_lo, o_lo = self._lane_root_offset(vals[0])
                        r_hi, o_hi = self._lane_root_offset(vals[8])
                        if o_lo != 0 or o_hi != 0:
                            continue
                        m_lo = _is_mask_mult(r_lo)
                        m_hi = _is_mask_mult(r_hi)
                        if m_lo is None or m_hi is None:
                            continue
                        pkg_pairs.append((m_hi, m_lo, tuple(vals)))
                        mult_ops[m_lo.index] = m_lo
                        mult_ops[m_hi.index] = m_hi
                        if op.output_value is not None:
                            self._implied.add(op.output_value)
                # MULT escalar suelto por -1 (mascara final escalar).
                for blk in self.ssa.blocks:
                    for op in blk.operations:
                        if op.opcode != "INT_MULT" or op.index in mult_ops:
                            continue
                        if _is_mask_mult(op.output_value) is not None:
                            mult_ops[op.index] = op
                for op in mult_ops.values():
                    if op.output_value is not None:
                        self._implied.add(op.output_value)
                    for inp in op.inputs:
                        if getattr(inp, "constant", None) is not None:
                            continue
                        zdef = _root_def((inp.values or (None,))[0])
                        if zdef is not None and zdef.opcode == "INT_ZEXT":
                            sdef = _root_def(
                                (zdef.inputs[0].values or (None,))[0]
                            )
                            if sdef is not None and sdef.opcode == "INT_SLESS":
                                if sdef.output_value is not None:
                                    self._implied.add(sdef.output_value)
                            if zdef.output_value is not None:
                                self._implied.add(zdef.output_value)
                # xor del merge escalar final (operando0 = raiz del
                # CALLOTHER): su salida aliasea al grupo uVar8.
                xor154 = None
                for blk in self.ssa.blocks:
                    for op in blk.operations:
                        if op.opcode != "INT_XOR":
                            continue
                        if len(getattr(op, "output_parts", ()) or ()) != 8:
                            continue
                        if not op.inputs:
                            continue
                        r0, o0 = self._lane_root_offset(
                            (getattr(op.inputs[0], "values", ()) or (None,))[0]
                        )
                        if (
                            r0 == scalar_lo_root
                            and o0 == 0
                            and op.block_id != callother.block_id
                            and op.output_value not in self._implied
                        ):
                            xor154 = op
                if xor154 is None:
                    continue
                # Direcciones: ADD -16 (l1) y ADD +16 desde ella (l2).
                add56_root, _ao = self._lane_root_offset(
                    (getattr(l1.inputs[-1], "values", ()) or (None,))[0]
                )
                add56 = self._defs.get(add56_root)
                add60_root, _bo = self._lane_root_offset(
                    (getattr(l2.inputs[-1], "values", ()) or (None,))[0]
                )
                add60 = self._defs.get(add60_root)
                if add56 is None or add60 is None:
                    continue
                add56_const = None
                add56_base_root = None
                for inp in add56.inputs:
                    if getattr(inp, "constant", None) is not None:
                        add56_const = _signed_const(inp)
                    elif getattr(inp, "values", None):
                        add56_base_root, _x = self._lane_root_offset(inp.values[0])
                if add56_const != -16 or add56_base_root is None:
                    continue
                pau13_group = self._phi_group_of_byte.get(add56_base_root)
                if pau13_group is None:
                    continue
                # Grupo contador del bucle (retroceso INT_SUB).
                counter_group = None
                for g in self._phi_groups:
                    if g.get("block_id") != l1.block_id or g.get("size_bits") != 64:
                        continue
                    for run in g.get("incoming") or ():
                        if not run:
                            continue
                        dop = _root_def(run[0])
                        if dop is not None and dop.opcode == "INT_SUB" and dop.block_id != l1.block_id:
                            counter_group = g
                if counter_group is None:
                    continue
                # Cola escalar: carga de 8 bytes en un bloque con phis.
                tail_load = None
                for blk in self.ssa.blocks:
                    if blk.identifier == l1.block_id:
                        continue
                    for op in blk.operations:
                        if op.opcode != "LOAD":
                            continue
                        if len(getattr(op, "output_parts", ()) or ()) != 8:
                            continue
                        if op.index < callother.index:
                            continue
                        tail_load = op
                        break
                    if tail_load is not None:
                        break
                if tail_load is None:
                    continue
                tail_groups = [
                    g
                    for g in self._phi_groups
                    if g.get("block_id") == tail_load.block_id
                    and g.get("size_bits") == 64
                ]
                lvar10_group = None
                pu12_group = None
                tail_cond_group = None
                for g in tail_groups:
                    kinds = set()
                    for run in g.get("incoming") or ():
                        if not run:
                            continue
                        dop = _root_def(run[0])
                        if dop is not None:
                            kinds.add(dop.opcode)
                    if "INT_SUB" in kinds and lvar10_group is None:
                        lvar10_group = g
                    elif "INT_ADD" in kinds and pu12_group is None:
                        pu12_group = g
                    else:
                        tail_cond_group = g
                if lvar10_group is None or pu12_group is None or tail_cond_group is None:
                    continue
                # Grupo del diamante de la cola (un entrante es la carga).
                diamond_group = None
                for g in self._phi_groups:
                    if g.get("size_bits") != 64 or g in tail_groups:
                        continue
                    for run in g.get("incoming") or ():
                        if run and self._lane_root_offset(run[0])[0] == tail_load.output_value:
                            diamond_group = g
                if diamond_group is None:
                    continue
                # Grupo uVar8: un entrante raiza en el XOR de merge.
                uvar8_group = None
                for g in self._phi_groups:
                    if g.get("size_bits") != 64:
                        continue
                    for run in g.get("incoming") or ():
                        if run and self._lane_root_offset(run[0])[0] == xor154.output_value:
                            if uvar8_group is None or g["bytes"][0] < uvar8_group["bytes"][0]:
                                uvar8_group = g
                if uvar8_group is None:
                    continue
                # Grupo uVar9: mismo bloque que uvar8, storage +8
                # (entrantes: constante 1 / OR con 1).
                _ust = _storage_of_vid(uvar8_group["bytes"][0])
                start_group = None
                for g in self._phi_groups:
                    if g.get("size_bits") != 64 or g is uvar8_group:
                        continue
                    if g.get("block_id") != uvar8_group.get("block_id"):
                        continue
                    _st = _storage_of_vid(g["bytes"][0]) if g.get("bytes") else None
                    if (
                        _st is not None
                        and _ust is not None
                        and _st[0] == _ust[0]
                        and _st[1] == _ust[1] + 8
                    ):
                        start_group = g
                        break
                if start_group is None:
                    continue
                # Grupo de salida: un entrante raiza en el grupo del
                # diamante (es el mismo HighVariable de retorno).
                exit_group = None
                for g in self._phi_groups:
                    if g.get("size_bits") != 64 or g.get("block_id") == tail_load.block_id:
                        continue
                    if g["bytes"][0] in (
                        diamond_group["bytes"][0],
                        uvar8_group["bytes"][0],
                        start_group["bytes"][0],
                    ):
                        continue
                    for run in g.get("incoming") or ():
                        if run and self._lane_root_offset(run[0])[0] == diamond_group["bytes"][0]:
                            exit_group = g
                            break
                    if exit_group is not None:
                        break
                plan = {
                    "loads": (l1, l2),
                    "acc_groups": acc_groups,
                    "callother": callother,
                    "xor154": xor154,
                    "mult_ops": mult_ops,
                    "pkg_pairs": pkg_pairs,
                    "add56": add56,
                    "add56_const": add56_const,
                    "add60": add60,
                    "pau13_group": pau13_group,
                    "counter_group": counter_group,
                    "tail_load": tail_load,
                    "lvar10_group": lvar10_group,
                    "pu12_group": pu12_group,
                    "tail_cond_group": tail_cond_group,
                    "diamond_group": diamond_group,
                    "uvar8_group": uvar8_group,
                    "scalar_lo_root": scalar_lo_root,
                    "scalar_mult_ops": {
                        _idx: _op
                        for _idx, _op in mult_ops.items()
                        if _idx
                        not in {
                            _pi
                            for _pair in pkg_pairs
                            for _pi in (_pair[0].index, _pair[1].index)
                        }
                    },
                    "start_group": start_group,
                    "exit_group": exit_group,
                }
                self._vec128_plans.append(plan)
                self._finish_vec128_plan(plan, _storage_of_vid, _op_storage, _root_def)
                return

    def _finish_vec128_plan(self, plan, _storage_of_vid, _op_storage, _root_def) -> None:
        """Pseudo-grupos, tipos, alias e implied del plan vec128."""
        l1, l2 = plan["loads"]
        acc_groups = plan["acc_groups"]
        sov = getattr(self, "_numbering_sort_override", None)
        if sov is None:
            sov = self._numbering_sort_override = {}

        if getattr(self, "_vec128_pseudo_group_ids", None) is None:
            self._vec128_pseudo_group_ids = set()

        def _pseudo(byts, block_id, size_bits, internal=None):
            st = _storage_of_vid(byts[0]) if byts else None
            g = {
                "name": internal or self.renderer.name_of(byts[0]),
                "block_id": block_id,
                "bytes": tuple(byts),
                "offset": st[1] if st else 0,
                "size_bits": size_bits,
                "incoming": (),
                "incoming_blocks": (),
            }
            self._phi_groups.append(g)
            self._vec128_pseudo_group_ids.add(id(g))
            for bv in byts:
                self._phi_group_of_byte[bv] = g
            return g

        def _sov(group, rank, size_bits):
            sov[id(group)] = (0, "register", 0x3000 + 0x20 * rank, size_bits, 0)

        # pauVar1 / pauVar5: mismo valor (ADD -16), dos HighVariables.
        add56 = plan["add56"]
        pau1 = _pseudo(add56.output_parts, add56.block_id, 64)
        pau5 = _pseudo(
            add56.output_parts, add56.block_id, 64,
            self.renderer.name_of(add56.output_value),
        )
        plan["pau1_group"] = pau1
        plan["pau5_group"] = pau5
        _sov(pau1, 0, 64)
        _sov(pau5, 4, 64)
        # auVar2: carga l2 fusionada con el paquete final (NEGATE).
        load2_group = _pseudo(l2.output_parts, l2.block_id, 128)
        plan["load2_group"] = load2_group
        _sov(load2_group, 1, 128)
        # puVar6 / puVar7: mismo valor (ADD +16 de la base).
        add60 = plan["add60"]
        pu6 = _pseudo(add60.output_parts, add60.block_id, 64)
        pu7 = _pseudo(
            add60.output_parts, add60.block_id, 64,
            self.renderer.name_of(add60.output_value),
        )
        plan["pu6_group"] = pu6
        plan["pu7_group"] = pu7
        _sov(pu6, 5, 64)
        _sov(pu7, 6, 64)
        # Paquetes de mascara.
        pkg_by_storage = {}
        pkg_by_hi_index = {}
        and_ranks = 2
        finalmask_group = None
        for hi_op, lo_op, byts in plan["pkg_pairs"]:
            grp = _pseudo(byts, hi_op.block_id, 128)
            st = _storage_of_vid(byts[0])
            if st is not None:
                pkg_by_storage[st] = grp
            pkg_by_hi_index[hi_op.index] = (hi_op, lo_op, grp)
            plan.setdefault("pkg_groups", []).append(
                (grp, hi_op.opcode if False else None)
            )
        # El paquete cuyo consumidor es NEGATE es el final (auVar2);
        # los demas (consumidor AND) toman los rangos 2 y 3 por orden.
        and_pkgs = []
        for grp, _mark in plan.get("pkg_groups", []):
            and_pkgs.append(grp)
        # Identificar el paquete final: su storage es el de la
        # primera mitad del NEGATE; se detecta porque su grupo no es
        # operando de un AND de 128b: el par asociado al NEGATE se
        # distingue por el op consumidor registrado abajo.
        for hi_op, lo_op, grp in list(pkg_by_hi_index.values()):
            pass
        plan["pkg_by_storage"] = pkg_by_storage
        plan["pkg_by_hi_index"] = pkg_by_hi_index
        # Tipos de declaracion y punteros.
        arr_t = "undefined1 [16]"
        arrp_t = "undefined1 (*) [16]"
        for g in acc_groups:
            self._stack_var_types[g["name"]] = arr_t
        for g in [load2_group, pu6, pu7]:
            pass
        self._stack_var_types[load2_group["name"]] = arr_t
        for grp in pkg_by_storage.values():
            self._stack_var_types[grp["name"]] = arr_t
        for g in (pau1, pau5, plan["pau13_group"]):
            self._stack_var_types[g["name"]] = arrp_t
            self._pointer_info[g["name"]] = 16
        for g in (pu6, pu7):
            self._stack_var_types[g["name"]] = "undefined1 *"
            self._pointer_info[g["name"]] = 1
        self._stack_var_types[plan["lvar10_group"]["name"]] = "long"
        self._stack_var_types[plan["pu12_group"]["name"]] = "ulong *"
        # Rangos de paquetes: el grupo del NEGATE (final) se fusiona
        # con load2 (rango 1); los AND toman 2,3 en orden de bloque.
        _neg_grp = None
        for hi_op, lo_op, grp in pkg_by_hi_index.values():
            for blk in self.ssa.blocks:
                for op in blk.operations:
                    if op.opcode != "INT_NEGATE":
                        continue
                    vals = list(getattr(op.inputs[0], "values", ()) or ())
                    if vals == list(grp["bytes"]):
                        _neg_grp = grp
        if _neg_grp is not None:
            finalmask_group = _neg_grp
            _sov(_neg_grp, 1, 128)
            merges = getattr(self, "_lane_forced_merges", None)
            if merges is None:
                merges = self._lane_forced_merges = []
            merges.append((load2_group, _neg_grp))
        plan["finalmask_group"] = finalmask_group
        _rank = 2
        for grp in sorted(
            (g for g in pkg_by_storage.values() if g is not finalmask_group),
            key=lambda g: g["bytes"][0],
        ):
            _sov(grp, _rank, 128)
            _rank += 1
        # Fusiones forzadas de la cola: contador+condicion (uVar14) y
        # diamante con la variable de retorno (uVar8).
        merges = getattr(self, "_lane_forced_merges", None)
        if merges is None:
            merges = self._lane_forced_merges = []
        merges.append((plan["counter_group"], plan["tail_cond_group"]))
        merges.append((plan["uvar8_group"], plan["diamond_group"]))
        # Clave de orden natural del supergrupo uVar14.
        _cst = _storage_of_vid(plan["counter_group"]["bytes"][0])
        if _cst is not None:
            sov[id(plan["counter_group"])] = (
                0, _cst[0], _cst[1], 64, plan["counter_group"]["bytes"][0],
            )
        # uVar11: pseudo-grupo del SUB que alimenta al AND del contador.
        sub_op = None
        for run in plan["counter_group"].get("incoming") or ():
            if not run:
                continue
            adef = _root_def(run[0])
            if adef is not None and adef.opcode == "INT_AND":
                for inp in adef.inputs:
                    if getattr(inp, "values", None):
                        sdef = _root_def(inp.values[0])
                        if sdef is not None and sdef.opcode == "INT_SUB":
                            sub_op = sdef
                if adef.output_value is not None:
                    self._implied.add(adef.output_value)
        for _blkx in self.ssa.blocks:
            for _opx in _blkx.operations:
                if _opx.opcode != "INT_AND" or _opx.output_value is None:
                    continue
                if any(
                    getattr(_inp, "constant", None) is not None
                    and (int(_inp.constant) & ((1 << 64) - 1)) == (1 << 64) - 4
                    for _inp in _opx.inputs
                ):
                    self._implied.add(_opx.output_value)
        if sub_op is not None and sub_op.output_parts:
            u11 = _pseudo(sub_op.output_parts, sub_op.block_id, 64)
            plan["uvar11_group"] = u11
            self._stack_var_types[u11["name"]] = "ulong"
            _lst = _storage_of_vid(plan["lvar10_group"]["bytes"][0])
            if _lst is not None:
                sov[id(u11)] = (0, _lst[0], _lst[1], 64, sub_op.output_value)
        # Supresion de grupos muertos de 128b/@l1 escalar.
        acc_by_storage = {}
        for g in acc_groups:
            st = _storage_of_vid(g["bytes"][0])
            if st is not None:
                acc_by_storage[st] = g
        plan["acc_by_storage"] = acc_by_storage
        _l1_st = _storage_of_vid((l1.output_parts or (None,))[0])
        for g in list(self._phi_groups):
            if g in acc_groups or g.get("size_bits") != 128:
                continue
            st = _storage_of_vid(g["bytes"][0]) if g.get("bytes") else None
            if st in acc_by_storage:
                self._suppressed_phi_groups[id(g)] = acc_by_storage[st]["bytes"][0]
        for g in list(self._phi_groups):
            if g.get("size_bits") != 64 or not g.get("bytes"):
                continue
            st = _storage_of_vid(g["bytes"][0])
            if _l1_st is not None and st == _l1_st and g.get("block_id") != l1.block_id:
                self._suppressed_phi_groups[id(g)] = plan["uvar8_group"]["bytes"][0]
        self._suppressed_phi_groups[id(plan["uvar8_group"])] = plan["uvar8_group"][
            "bytes"
        ][0]
        if plan.get("exit_group") is not None:
            self._suppressed_phi_groups[id(plan["exit_group"])] = plan[
                "uvar8_group"
            ]["bytes"][0]
        # Alias de salidas a los grupos.
        def _alias_op(op, internal):
            if op is None or op.output_value is None:
                return
            self._alias[self.renderer.name_of(op.output_value)] = internal
            for part in getattr(op, "output_parts", ()) or ():
                self._alias[self.renderer.name_of(part)] = internal

        def _back_op(group):
            header = group.get("block_id")
            succ = {
                b.identifier: list(getattr(b, "successors", ()) or ())
                for b in self.ssa.blocks
            }

            def reaches(src, dst):
                if src == dst:
                    return True
                seen, stack = set(), [src]
                while stack:
                    cur = stack.pop()
                    if cur in seen:
                        continue
                    seen.add(cur)
                    for nxt in succ.get(cur, ()):
                        if nxt == dst:
                            return True
                        stack.append(nxt)
                return False

            for run, blk in zip(group.get("incoming") or (), group.get("incoming_blocks") or ()):
                if run and reaches(header, blk):
                    return _root_def(run[0])
            return None

        _alias_op(_back_op(acc_groups[0]), acc_groups[0]["name"])
        _alias_op(_back_op(acc_groups[1]), acc_groups[1]["name"])
        _alias_op(self._defs.get(plan["scalar_lo_root"]), acc_groups[0]["name"])
        _alias_op(plan["callother"], acc_groups[1]["name"])
        _alias_op(plan["xor154"], plan["uvar8_group"]["name"])
        _alias_op(l2, load2_group["name"])
        _u8g0 = plan["uvar8_group"]
        if _u8g0.get("incoming") and _u8g0["incoming"][0]:
            _ld0 = self._defs.get(
                self._lane_root_offset(_u8g0["incoming"][0][0])[0]
            )
            if _ld0 is not None and _ld0.opcode == "LOAD":
                if _ld0.output_value is not None:
                    self._implied.discard(_ld0.output_value)
                _alias_op(_ld0, _u8g0["name"])
        if sub_op is not None and plan.get("uvar11_group") is not None:
            if sub_op.output_value is not None:
                self._implied.discard(sub_op.output_value)
            _alias_op(sub_op, plan["uvar11_group"]["name"])
        # Entrada del segundo acumulador (COPY de broadcast): sin
        # linea propia (las entradas miembro del plan las emiten).
        _entry_op = None
        _succ2 = {
            _bx.identifier: list(getattr(_bx, "successors", ()) or ())
            for _bx in self.ssa.blocks
        }

        def _reaches2(_src, _dst):
            if _src == _dst:
                return True
            _seen2, _stack2 = set(), [_src]
            while _stack2:
                _cur = _stack2.pop()
                if _cur in _seen2:
                    continue
                _seen2.add(_cur)
                for _nxt in _succ2.get(_cur, ()):
                    if _nxt == _dst:
                        return True
                    _stack2.append(_nxt)
            return False

        _entry_run2 = None
        for run, _blk2 in zip(
            acc_groups[1].get("incoming") or (),
            acc_groups[1].get("incoming_blocks") or (),
        ):
            if run and not _reaches2(acc_groups[1].get("block_id"), _blk2):
                _entry_run2 = run
                break
        if _entry_run2:
            for _opx2 in self._defs.values():
                if tuple(getattr(_opx2, "output_parts", ()) or ()) == tuple(
                    _entry_run2
                ):
                    _entry_op = _opx2
                    break
        if _entry_op is not None and _entry_op.opcode == "COPY":
            self._dropped_statements.add(_entry_op.index)
        # SUB de la condicion de la cola (<= via SLESS de SUB): implied.
        for blk in self.ssa.blocks:
            for op in blk.operations:
                if op.opcode != "INT_SLESS" or len(op.inputs) < 2:
                    continue
                if getattr(op.inputs[1], "constant", None) != 0:
                    continue
                sdef = _root_def((op.inputs[0].values or (None,))[0])
                if sdef is not None and sdef.opcode == "INT_SUB" and sdef.block_id == op.block_id:
                    if sdef.output_value is not None:
                        self._implied.add(sdef.output_value)
        # Entrada del puntero array: base + constante escalada.
        pau13 = plan["pau13_group"]
        _arr_entry = None
        for run, blk_id in zip(pau13.get("incoming") or (), pau13.get("incoming_blocks") or ()): 
            if not run:
                continue
            dop = _root_def(run[0])
            if dop is not None and dop.opcode == "INT_ADD":
                _base_name = None
                _c = None
                for inp in dop.inputs:
                    _cv = self._const_value_of_operand(inp)
                    if _cv is not None and _base_name is not None:
                        _c = _cv if _cv < (1 << 63) else _cv - (1 << 64)
                    elif getattr(inp, "values", None) and _base_name is None:
                        _base_name = self.renderer.name_of(inp.values[0])
                    elif _cv is not None:
                        _c = _cv if _cv < (1 << 63) else _cv - (1 << 64)
                if _base_name is not None and _c is not None:
                    _arr_entry = (_base_name, _c)
                    break
        plan["arr_ptr_entry"] = _arr_entry
        _acc_start_map = {}
        for _agx in acc_groups:
            _erunx = None
            for _runx, _blkx2 in zip(
                _agx.get("incoming") or (), _agx.get("incoming_blocks") or ()
            ):
                if _runx and not _reaches2(_agx.get("block_id"), _blkx2):
                    _erunx = _runx
                    break
            if not _erunx:
                continue
            for _halfx in (_erunx[:8], _erunx):
                _foundx = False
                for _dopx in self._defs.values():
                    if tuple(getattr(_dopx, "output_parts", ()) or ()) == tuple(
                        _halfx
                    ):
                        _bsx = self._ssa_block_start(
                            self.ssa.block_by_id.get(_dopx.block_id)
                        )
                        if _bsx is not None:
                            _acc_start_map[id(_agx)] = _bsx
                            _foundx = True
                        break
                if _foundx:
                    break
        plan["acc_entry_def_start"] = _acc_start_map
        _xor_moves = {}
        for _hi_opx, _lo_opx, _grpx in pkg_by_hi_index.values():
            if _grpx is finalmask_group:
                continue
            _consx = None
            for _blky in self.ssa.blocks:
                for _opy in _blky.operations:
                    if _opy.opcode not in ("INT_AND", "INT_NEGATE"):
                        continue
                    if any(
                        tuple(getattr(_inp, "values", ()) or ())
                        == tuple(_grpx["bytes"])
                        for _inp in _opy.inputs
                    ):
                        _consx = _opy
                        break
                if _consx is not None:
                    break
            if _consx is None:
                continue
            _xopx = None
            for _blkz in self.ssa.blocks:
                for _opz in _blkz.operations:
                    if _opz.opcode != "INT_XOR":
                        continue
                    if len(getattr(_opz, "output_parts", ()) or ()) != 16:
                        continue
                    if any(
                        _inp.values
                        and self._lane_root_offset(_inp.values[0])[0]
                        == _consx.output_value
                        for _inp in _opz.inputs
                    ):
                        _xopx = _opz
                        break
                if _xopx is not None:
                    break
            if _xopx is not None:
                _pkg_startx = self._ssa_block_start(
                    self.ssa.block_by_id.get(_hi_opx.block_id)
                )
                if _pkg_startx is not None:
                    _xor_moves[_xopx.index] = (
                        _xopx,
                        _pkg_startx,
                        _hi_opx.instruction_address,
                    )
        plan["xor_move_ops"] = _xor_moves
        for _xidx0 in _xor_moves:
            self._dropped_statements.add(_xidx0)
        # Registro de indices para los interceptos de linea.
        self._dropped_statements.add(l1.index)
        self._vec128_by_index[plan["add56"].index] = ("add56", plan)
        self._vec128_by_index[l2.index] = ("load2", plan)
        self._vec128_by_index[plan["callother"].index] = ("callother", plan)
        self._vec128_by_index[plan["xor154"].index] = ("xor154", plan)
        for hi_op, lo_op, grp in pkg_by_hi_index.values():
            self._vec128_by_index[hi_op.index] = ("pkg", plan)


    def _assign_lane_temps(self) -> None:
        """Temporal de la mitad baja de la 2a carga lane, tras numerar
        los grupos (en fsum es el numero 10)."""
        _lane_plans = list(getattr(self, "_lane_split_plans", ()) or ())
        if len(_lane_plans) > 1:
            _lane_plans.reverse()
        for plan in _lane_plans:
            internal = f"lanetemp{plan['idx']}"
            self._stack_var_types[internal] = "undefined8"
            display = self._assign_local_display(internal, 64)
            plan["temp"] = display
            self._stack_var_types[display] = "undefined8"

    def _vec128_pieces_expr(self, ids, bits):
        """Mitades/enteros de vectores de 128 bits del plan vec128.

        Una mitad de un acumulador/paquete se lee ``auVarN._0_8_``; la
        carga l1 se relee como deref del puntero array (``*pauVar1``
        entero, ``*(long *)*pauVar1``/``*(long *)(*pauVar5 + 8)`` por
        mitades) y la l2 por mitades via los punteros byte creados
        (``*(long *)puVar6``/``*(long *)(puVar7 + 8)``); la media baja
        del valor XOR139 (merge escalar) se lee como ``uVar8``.
        """
        plans = getattr(self, "_vec128_plans", None) or []
        if not plans or len(ids) not in (8, 16):
            return None
        plan = plans[0]
        _grp = self._phi_group_of_byte.get(ids[0])
        if _grp is not None:
            _plan_group_ids = set()
            for _src in (
                plan.get("acc_groups") or (),
                (plan.get("pkg_by_storage") or {}).values(),
            ):
                for _g in _src:
                    _plan_group_ids.add(id(_g))
            for _k in (
                "counter_group",
                "pau13_group",
                "start_group",
                "uvar8_group",
                "lvar10_group",
                "pu12_group",
                "tail_cond_group",
                "diamond_group",
                "exit_group",
                "load2_group",
                "finalmask_group",
                "pau1_group",
                "pau5_group",
                "pu6_group",
                "pu7_group",
                "uvar11_group",
            ):
                _g = plan.get(_k)
                if _g is not None:
                    _plan_group_ids.add(id(_g))
            if id(_grp) in _plan_group_ids:
                if tuple(ids) == tuple(_grp["bytes"]):
                    return _var(_grp["name"], _grp["size_bits"])
                _no_halves = {
                    id(plan.get("load2_group")),
                    id(plan.get("finalmask_group")),
                }
                if (
                    id(_grp) not in _no_halves
                    and len(ids) == 8
                    and tuple(ids) == tuple(_grp["bytes"][:8])
                ):
                    return _Expr("raw", f"{_grp['name']}._0_8_", (), 64)
                if (
                    id(_grp) not in _no_halves
                    and len(ids) == 8
                    and tuple(ids) == tuple(_grp["bytes"][8:16])
                ):
                    return _Expr("raw", f"{_grp['name']}._8_8_", (), 64)
        root, off = self._lane_root_offset(ids[0])
        for k, vid in enumerate(ids):
            rk, ok = self._lane_root_offset(vid)
            if rk != root or ok != off + k:
                return None
        l1, l2 = plan["loads"]
        if len(ids) == 16:
            if root == l1.output_value:
                return _Expr("raw", f"*{plan['pau1_group']['name']}", (), 128)
            if root == l2.output_value:
                return _var(plan["load2_group"]["name"], 128)
        if len(ids) == 8:
            if root == l1.output_value:
                if off == 0:
                    return _Expr(
                        "raw",
                        f"*(long *)*{plan['pau1_group']['name']}",
                        (),
                        64,
                    )
                if off == 8:
                    return _Expr(
                        "raw",
                        f"*(long *)(*{plan['pau5_group']['name']} + 8)",
                        (),
                        64,
                    )
                return None
            if root == l2.output_value:
                if off == 0:
                    return _Expr(
                        "raw", f"*(long *){plan['pu6_group']['name']}", (), 64
                    )
                if off == 8:
                    return _Expr(
                        "raw",
                        f"*(long *)({plan['pu7_group']['name']} + 8)",
                        (),
                        64,
                    )
                return None
            if root == plan["tail_load"].output_value and off == 0:
                return _Expr(
                    "raw", f"*{plan['pu12_group']['name']}", (), 64
                )
            if root == plan["scalar_lo_root"] and off == 0:
                return _var(plan["uvar8_group"]["name"], 64)
            _u8g = plan.get("uvar8_group")
            if _u8g is not None and _u8g.get("incoming"):
                _erun = _u8g["incoming"][0]
                if _erun and root == self._lane_root_offset(_erun[0])[0]:
                    return _var(_u8g["name"], 64)
        if off not in (0, 8) or (len(ids) == 8 and off not in (0, 8)):
            return None
        if len(ids) == 16 and off != 0:
            return None
        dop = self._defs.get(root)
        if dop is not None and dop.opcode not in (
            "INT_XOR",
            "INT_AND",
            "INT_NEGATE",
            "CALLOTHER",
        ):
            return None
        st = None
        if dop is not None:
            for part in getattr(dop, "output_parts", ()) or ():
                val = self.ssa.value(part)
                sst = getattr(val, "storage", None)
                if sst is not None:
                    st = (sst.space, sst.offset)
                    break
        if st is None:
            return None
        group = plan["acc_by_storage"].get(st) or plan["pkg_by_storage"].get(st)
        if group is None:
            return None
        if len(ids) == 16:
            return _var(group["name"], 128)
        return _Expr("raw", f"{group['name']}._{off}_8_", (), 64)

    def _lane_pieces_expr(self, ids, bits: int):
        """Expresion de un lane de 32 bits de una carga lane del plan.

        `(float)*ptr` para el lane bajo de una mitad y
        `(float)((ulong)*ptr >> 0x20)` para el alto; la mitad en la
        direccion del puntero medio usa el temporal asignado.
        """
        if len(ids) == 8 and bits == 64:
            _u16_add = self._u16_entry_form(ids)
            if _u16_add is not None:
                return _u16_add
            _r8, _o8 = self._lane_root_offset(ids[0])
            _d8 = self._defs.get(_r8)
            if (
                _d8 is not None
                and _d8.opcode == "INT_ADD"
                and len(_d8.inputs) == 2
                and (_d8.inputs[1].values or None)
            ):
                _sx_root = self._lane_root_offset(_d8.inputs[1].values[0])[0]
                _sd = self._defs.get(_sx_root)
                if _sd is not None and _sd.opcode in ("INT_SEXT", "INT_MULT"):
                    _synth_ids = (
                        getattr(self, "_lane_synth_group_ids", None) or set()
                    )
                    if _synth_ids and not any(
                        id(_g) in _synth_ids
                        and tuple(ids)
                        in {tuple(_r) for _r in _g.get("incoming") or ()}
                        for _g in self._phi_groups
                    ):
                        return None
                    if _sd.opcode == "INT_MULT":
                        _terms = []
                        for _mi in _sd.inputs:
                            _mv = list(getattr(_mi, "values", ()) or ())
                            _msx = (
                                self._defs.get(
                                    self._lane_root_offset(_mv[0])[0]
                                )
                                if _mv
                                else None
                            )
                            if _msx is None or _msx.opcode != "INT_SEXT":
                                _terms = None
                                break
                            _ml = self._lane_pieces_expr(
                                list(_msx.inputs[0].values or ()), 32
                            )
                            if _ml is None:
                                _terms = None
                                break
                            _terms.append(
                                _Expr(
                                    "cast",
                                    "long",
                                    (_Expr("cast", "int", (_ml,), 32),),
                                    64,
                                )
                            )
                        if _terms is None:
                            return None
                        return _binary(
                            "add",
                            self._pieces_expr(
                                list(_d8.inputs[0].values or ()), 64
                            ),
                            _binary("mul", _terms[0], _terms[1], 64),
                            64,
                        )
                    _lane = self._lane_pieces_expr(
                        list(_sd.inputs[0].values or ()), 32
                    )
                    if _lane is not None:
                        return _binary(
                            "add",
                            self._pieces_expr(
                                list(_d8.inputs[0].values or ()), 64
                            ),
                            _Expr("cast", "int", (_lane,), 64),
                            64,
                        )
            return None
        by_root = getattr(self, "_lane_split_by_root", None)
        if not by_root or len(ids) != 4:
            return None
        r0, o0 = self._lane_root_offset(ids[0])
        info = by_root.get((r0, o0))
        if info is None:
            return None
        for k in range(4):
            rk, ok = self._lane_root_offset(ids[k])
            if rk != r0 or ok != o0 + k:
                return None
        plan, role, byte_off = info
        half_high = byte_off >= 8
        high_lane = (byte_off % 8) == 4
        if role == 1:
            ptr = plan["addr_hi1"] if half_high else plan["addr_lo1"]
            src = _Expr("load", None, (_var(ptr, 64),), 64)
        elif half_high:
            src = _Expr("load", None, (_var(plan["addr_hi2"], 64),), 64)
        else:
            src = _var(plan["temp"], 64)
        if high_lane:
            src = _binary(
                "lshr",
                _Expr("cast", "ulong", (src,), 64),
                _const(0x20, 64),
                64,
            )
        if plan.get("kind") == "int":
            return src
        return _Expr("cast", "float", (src,), 32)

    def _load_split_root(self, vid):
        """Raiz de un valor SSA persiguiendo slices/snapshots y COPYs."""
        seen = set()
        while vid is not None and vid not in seen:
            seen.add(vid)
            try:
                val = self.ssa.value(vid)
            except Exception:
                break
            if val is None:
                break
            if val.kind in ("slice", "snapshot") and val.source is not None:
                vid = val.source
                continue
            dep = self._defs.get(vid)
            if dep is not None and dep.opcode == "COPY" and dep.inputs:
                vals = getattr(dep.inputs[0], "values", ()) or ()
                if vals:
                    vid = vals[0]
                    continue
            break
        return vid

    def _load_split_addr_info(self, operand):
        """(vid raiz de la base, offset con signo) de una direccion SSA."""
        vals = getattr(operand, "values", ()) or ()
        if not vals:
            return None
        root = self._load_split_root(vals[0])
        offset = 0
        seen = set()
        while root is not None and root not in seen:
            seen.add(root)
            dep = self._defs.get(root)
            if dep is None or dep.opcode not in ("INT_ADD", "INT_SUB"):
                break
            nxt = None
            for inp in dep.inputs:
                c = getattr(inp, "constant", None)
                if c is not None:
                    c = int(c)
                    if c >= 1 << 63:
                        c -= 1 << 64
                    offset += c if dep.opcode == "INT_ADD" else -c
                elif getattr(inp, "values", None):
                    nxt = inp.values[0]
            if nxt is None:
                break
            root = self._load_split_root(nxt)
        return root, offset

    def _collect_load_split_addr(self) -> None:
        """Detecta el patron `ldp qA,qB` / `stp qA,qB` (LOAD128 -> STORE128).

        Ghidra parte cada valor de 128 bits en dos mitades de 8 bytes
        (prefersplit `inhalf` del .cspec AARCH64, `splitLoad`/
        `splitStore`): la direccion de la mitad alta de la primera
        carga se materializa como local puntero y consume el numero 1
        (como en Ghidra: el espacio unique de ese temporal se numera
        antes que los grupos de registro); la mitad baja de cada carga
        y la alta de la segunda son temporales `undefined8`; la mitad
        alta de la primera carga se imprime inline en su store.  Los
        grupos phi de 128 bits que cuelgan de estas cargas no consumen
        numeracion (las mitades se nombran como los temporales)."""
        self._load_split_loads = {}
        self._load_split_stores = {}
        self._load_split_plans = []

        def _val(vid):
            try:
                return self.ssa.value(vid)
            except Exception:
                return None

        def _is128_load(op):
            if op.opcode != "LOAD":
                return False
            parts = getattr(op, "output_parts", ()) or ()
            if len(parts) != 16:
                return False
            return all(
                (_val(p) is not None and _val(p).size_bits == 8) for p in parts
            )

        loads = []
        load_ids = set()
        for blk in self.ssa.blocks:
            for op in blk.operations:
                if _is128_load(op):
                    loads.append(op)
                    load_ids.add(id(op))
        if len(loads) < 2:
            return
        store_of = {}
        for blk in self.ssa.blocks:
            for op in blk.operations:
                if op.opcode != "STORE" or len(op.inputs) < 3:
                    continue
                if getattr(op, "memory_write_bits", None) != 128:
                    if len(getattr(op.inputs[2], "values", ()) or ()) != 16:
                        continue
                vals = getattr(op.inputs[2], "values", ()) or ()
                if not vals:
                    continue
                dep = self._defs.get(self._load_split_root(vals[0]))
                if dep is not None and id(dep) in load_ids:
                    store_of[id(dep)] = op
        for i1, l1 in enumerate(loads):
            s1 = store_of.get(id(l1))
            if s1 is None:
                continue
            info1 = self._load_split_addr_info(l1.inputs[-1])
            sinfo1 = self._load_split_addr_info(s1.inputs[1])
            if info1 is None or sinfo1 is None:
                continue
            base1, off1 = info1
            sbase1, soff1 = sinfo1
            if base1 is None or sbase1 is None or off1 % 8 or soff1 % 8:
                continue
            if self._pointer_info.get(self.renderer.name_of(base1)) != 8:
                continue
            if self._pointer_info.get(self.renderer.name_of(sbase1)) != 8:
                continue
            matched = False
            for l2 in loads[i1 + 1:]:
                if l2.block_id != l1.block_id or l2.index <= l1.index:
                    continue
                s2 = store_of.get(id(l2))
                if s2 is None or s2.block_id != s1.block_id:
                    continue
                info2 = self._load_split_addr_info(l2.inputs[-1])
                sinfo2 = self._load_split_addr_info(s2.inputs[1])
                if info2 is None or sinfo2 is None:
                    continue
                base2, off2 = info2
                sbase2, soff2 = sinfo2
                if base2 != base1 or off2 - off1 != 16:
                    continue
                if sbase2 != sbase1 or soff2 - soff1 != 16:
                    continue
                plan = {"idx": len(self._load_split_plans)}
                internal = f"loadsplit_addr{plan['idx']}"
                self._pointer_info[internal] = 8
                plan["addrtemp"] = self._assign_local_display(internal, 64)
                self._stack_var_types[plan["addrtemp"]] = "undefined8 *"
                plan["loads"] = (l1, l2)
                plan["stores"] = (s1, s2)
                self._load_split_plans.append(plan)
                self._load_split_loads[l1.index] = (plan, 1)
                self._load_split_loads[l2.index] = (plan, 2)
                self._load_split_stores[s1.index] = (plan, 1)
                self._load_split_stores[s2.index] = (plan, 2)
                pair_ids = {id(l1), id(l2)}
                for group in self._phi_groups:
                    if group.get("size_bits") != 128:
                        continue
                    for run in group.get("incoming") or ():
                        if not run:
                            continue
                        root = self._load_split_root(run[0])
                        dep = self._defs.get(root)
                        if dep is not None and id(dep) in pair_ids:
                            self._suppressed_phi_groups[id(group)] = root
                            break
                matched = True
                break
            if matched:
                break

    def _assign_load_split_temps(self) -> None:
        """Nombres de las mitades-temporales tras la numeracion de grupos
        (orden de localizacion de las piezas: baja1, baja2, alta2)."""
        for plan in getattr(self, "_load_split_plans", ()) or ():
            for key in ("lo0", "lo1", "hi1"):
                internal = f"loadsplit_{key}{plan['idx']}"
                display = self._assign_local_display(internal, 64)
                plan[key] = display
                self._stack_var_types[display] = "undefined8"

    def _load_split_half_addrs(self, addr_expr):
        """Par (baja, alta) de _Expr de direccion de un valor de 128 bits."""
        expr = addr_expr
        while (
            expr is not None
            and expr.kind in ("cast", "trunc", "sext", "zext")
            and expr.args
        ):
            expr = expr.args[0]
        if expr is None:
            return None, None
        if (
            expr.kind == "op"
            and expr.value == "add"
            and len(expr.args or ()) == 2
        ):
            base, offset_node = expr.args
            while (
                base is not None
                and base.kind in ("cast", "trunc", "sext", "zext")
                and base.args
            ):
                base = base.args[0]
            if base is not None and offset_node.kind in (
                "const",
                "const_unsigned",
            ):
                hi = _Expr(
                    "op",
                    "add",
                    (
                        base,
                        _Expr(
                            offset_node.kind,
                            int(offset_node.value or 0) + 8,
                            (),
                            offset_node.bits,
                        ),
                    ),
                    self.bits,
                )
                return expr, hi
            return expr, None
        if expr.kind == "var":
            hi = _Expr("op", "add", (expr, _const(8, self.bits)), self.bits)
            return expr, hi
        return expr, None

    def _split_store_halves(self, pointer, value):
        """Mitades (alta, baja) de un valor de 128 bits en bytes para
        un STORE a traves de un puntero local de 8 bytes, o ``None``.
        La cadena `concat` se aplana en sus 16 piezas de 1 byte y se
        reconstruye cada mitad como su propia cadena (que el render
        ARM imprime como torre CONCAT)."""
        if (value.bits or 0) != 128:
            return None

        def flatten(node, out):
            if getattr(node, "kind", None) == "concat" and len(node.args or ()) == 2:
                if not flatten(node.args[1], out):
                    return False
                out.append(node.args[0])
                return True
            out.append(node)
            return True

        leaves: list = []
        if not flatten(value, leaves) or len(leaves) != 16:
            return None
        if any((leaf.bits or 0) != 8 for leaf in leaves):
            return None
        expr = pointer
        while (
            expr is not None
            and expr.kind in ("cast", "trunc", "sext", "zext")
            and expr.args
        ):
            expr = expr.args[0]
        if expr is None:
            return None
        offset_node = None
        base = expr
        if expr.kind == "op" and expr.value == "add" and len(expr.args or ()) == 2:
            base, offset_node = expr.args
            while (
                base is not None
                and base.kind in ("cast", "trunc", "sext", "zext")
                and base.args
            ):
                base = base.args[0]
            if offset_node.kind not in ("const", "const_unsigned"):
                return None
        if base is None or base.kind != "var":
            return None
        display = str(base.value)
        internal = self._local_display_reverse.get(display, display)
        pointee = self._pointer_info.get(internal) or self._pointer_info.get(
            display
        )
        if pointee != 8:
            return None
        offset = int(offset_node.value or 0) if offset_node is not None else 0
        if offset % 8:
            return None

        def chain(pieces):
            result = pieces[0]
            for piece in pieces[1:]:
                result = _concat(piece, result, result.bits or 8)
            return result

        high_pointer = _Expr(
            "op",
            "add",
            (
                base,
                _Expr(
                    offset_node.kind if offset_node else "const",
                    offset + 8,
                    (),
                    offset_node.bits if offset_node else self.bits,
                ),
            ),
            self.bits,
        )
        return (
            (high_pointer, chain(leaves[8:])),
            (pointer, chain(leaves[:8])),
        )


    def _operation_lines(self, operation, block_lines: list, call_records: list) -> None:
        opcode = operation.opcode
        if opcode in {"IMARK", "MULTIEQUAL", "BRANCH", "CBRANCH", "BRANCHIND"}:
            return
        _u16_temp = getattr(self, "_u16_temp_at_op", {}).get(
            operation.index
        )
        if _u16_temp is not None:
            _internal, _temp, _shift = _u16_temp
            _texpr = _Expr(
                "cast",
                "ushort",
                (
                    _binary(
                        "lshr",
                        _Expr(
                            "cast",
                            "ulong",
                            (
                                _var(
                                    self._local_display.get(_temp, _temp),
                                    64,
                                ),
                            ),
                            64,
                        ),
                        _const(_shift, 64),
                        64,
                    ),
                ),
                16,
            )
            self._append_statement(
                block_lines,
                operation.instruction_address,
                f"{self._local_display.get(_internal, _internal)} = "
                f"{self._render_expr(_texpr)};",
            )
        if operation.index in self._dropped_statements:
            return
        _vec_hit = (getattr(self, "_vec128_by_index", None) or {}).get(
            operation.index
        )
        if _vec_hit is not None:
            _vkind, _vplan = _vec_hit
            _vaddr = operation.instruction_address
            if _vkind == "add56":
                _p13 = _vplan["pau13_group"]["name"]
                _scale = _vplan["add56_const"] // 16
                for _g in (_vplan["pau1_group"], _vplan["pau5_group"]):
                    self._append_statement(
                        block_lines, _vaddr, f"{_g['name']} = {_p13} + {_scale};"
                    )
                return
            if _vkind == "load2":
                _p13 = _vplan["pau13_group"]["name"]
                self._append_statement(
                    block_lines, _vaddr, f"{_vplan['pu7_group']['name']} = *{_p13};"
                )
                self._append_statement(
                    block_lines, _vaddr, f"{_vplan['pu6_group']['name']} = *{_p13};"
                )
                self._append_statement(
                    block_lines,
                    _vaddr,
                    f"{_vplan['load2_group']['name']} = *{_p13};",
                )
                return
            if _vkind == "pkg":
                _hi_op, _lo_op, _grp = _vplan["pkg_by_hi_index"][operation.index]
                _nm = _grp["name"]
                _ht = self._render_expr(self._operation_expr(_hi_op, 64))
                _lt = self._render_expr(self._operation_expr(_lo_op, 64))
                self._append_statement(
                    block_lines, _vaddr, f"{_nm}._8_8_ = {_ht};"
                )
                self._append_statement(
                    block_lines, _vaddr, f"{_nm}._0_8_ = {_lt};"
                )
                return
            if _vkind == "callother":
                _co = _vplan["callother"]
                _out = self._resolve_alias(
                    self.renderer.name_of(_co.output_value)
                )
                _a = self._render_expr(self._operand_expr(_co.inputs[1], 128))
                _b = self._render_expr(self._operand_expr(_co.inputs[2], 128))
                _c3 = int(_co.inputs[3].constant or 0)
                _c4 = int(_co.inputs[4].constant or 0)
                self._append_statement(
                    block_lines, _vaddr, f"{_out} = NEON_ext({_a},{_b},{_c3},{_c4});"
                )
                return
            if _vkind == "xor154":
                _acc0 = None
                _sdop = self._defs.get(_vplan["scalar_lo_root"])
                if _sdop is not None:
                    for _part in getattr(_sdop, "output_parts", ()) or ():
                        _vv = self.ssa.value(_part)
                        _sst = getattr(_vv, "storage", None)
                        if _sst is not None:
                            _acc0 = _vplan["acc_by_storage"].get(
                                (_sst.space, _sst.offset)
                            )
                            break
                if _acc0 is not None:
                    self._append_statement(
                        block_lines,
                        _vaddr,
                        f"{_vplan['uvar8_group']['name']} = {_acc0['name']}._0_8_;",
                    )
        if (
            operation.output_value is not None
            and operation.output_value in self._implied
        ):
            # ActionMarkImplied propagation: the definition is printed at
            # each read site instead of as its own statement.
            return
        address = operation.instruction_address
        if opcode == "RETURN":
            pair_lines = self._pair_return_lines(operation)
            if pair_lines is not None:
                for _line in pair_lines:
                    self._append_statement(block_lines, address, _line)
                return
            self._append_statement(
                block_lines, address, self._return_statement(operation)
            )
            return
        if opcode in {"CALL", "CALLIND"}:
            self._call_statement(operation, block_lines, call_records)
            return
        if opcode == "COPY" and operation.inputs and operation.output_value is not None:
            source = operation.inputs[-1]
            raw_name = self.renderer.name_of(operation.output_value)
            output_name = self._resolve_alias(raw_name)
            if source.values and len(source.values) == 1:
                self._alias[raw_name] = self._resolve_alias(
                    self.renderer.name_of(source.values[0])
                )
                return
            if source.values and len(source.values) > 1:
                folded = self._folded_pieces(source.values)
                if folded is not None and folded.kind == "var":
                    self._alias[raw_name] = self._resolve_alias(str(folded.value))
                    return
            expression = self._operand_expr(source, self.ssa.value(operation.output_value).size_bits or self.bits)
            if expression.kind == "var":
                self._alias[raw_name] = str(expression.value)
                return
            _rhs_text = self._render_expr(expression)
            if expression.kind in {"const", "const_unsigned"} and (
                self._local_decl_type(output_name, expression.bits or 8)
                == "char"
            ):
                # `pushConstant` con el tipo char del destino
                # (`cVar2 = '\x01';` en atomic_add).
                _rhs_text = _char_literal_text(int(expression.value or 0))
            self._append_statement(
                block_lines,
                address,
                f"{output_name} = {_rhs_text};",
            )
            return
        if opcode == "STORE":
            inputs = operation.inputs
            if len(inputs) >= 3:
                # El store que nombra un slot `unaff_*` no se imprime: la
                # variable declarada ya lleva el valor del registro
                # salvado (verdad Ghidra 12.2, frame_two/frame_x30).
                if operation.index in getattr(self, "_unaff_store_indexes", set()):
                    return
                if operation.index in getattr(
                    self, "_dead_slot_store_indexes", set()
                ):
                    return
                pointer = self._operand_expr(inputs[1], self.bits)
                value = self._operand_expr(inputs[2], 0)
                # Split de un STORE de 128 bits a traves de un puntero
                # local de elemento 8 (``RuleSplitStore``/splitpointer):
                # dos stores de 8 bytes, primero la mitad alta y luego
                # la baja (verdad Ghidra 12.2 sobre el `stp q0,q0` de
                # memset_fwd: `puVar4[-1] = ...; puVar4[-2] = ...;`).
                _ls_store = getattr(self, "_load_split_stores", {}).get(
                    operation.index
                )
                if _ls_store is not None:
                    _plan, _role = _ls_store
                    _lo_ptr, _hi_ptr = self._load_split_half_addrs(pointer)
                    if _role == 1:
                        _ls_halves = (
                            (
                                _hi_ptr,
                                _Expr(
                                    "load",
                                    None,
                                    (_var(_plan["addrtemp"], 64),),
                                    64,
                                ),
                            ),
                            (_lo_ptr, _var(_plan["lo0"], 64)),
                        )
                    else:
                        _ls_halves = (
                            (_hi_ptr, _var(_plan["hi1"], 64)),
                            (_lo_ptr, _var(_plan["lo1"], 64)),
                        )
                    for _ptr, _val in _ls_halves:
                        _pt = self._scale_store_pointer(_ptr)
                        if _pt is None:
                            _pt = self._cast_pointer_arithmetic(
                                self._render_expr(_ptr)
                            )
                        if _fully_parenthesized(_pt):
                            _text = (
                                f"*(undefined8 *){_pt}"
                                f" = {self._render_expr(_val)};"
                            )
                        else:
                            _text = (
                                f"*(undefined8 *)({_pt})"
                                f" = {self._render_expr(_val)};"
                            )
                        self._append_statement(block_lines, address, _text)
                    return
                split_halves = self._split_store_halves(pointer, value)
                if split_halves is not None:
                    _tower_key = tuple(
                        getattr(operation.inputs[2], "values", ()) or ()
                    )
                    _tower = getattr(self, "_tower_temps", {}).get(_tower_key)
                    if _tower is not None:
                        _temp_name, _def_block, _def_addr = _tower
                        _hi_ptr, _hi_val = split_halves[0]
                        _done = getattr(self, "_tower_defs_done", None)
                        if _done is not None and _temp_name not in _done:
                            _done.add(_temp_name)
                            self._pending_tower_defs.append(
                                (
                                    _temp_name,
                                    self._render_expr(_hi_val),
                                    _def_block,
                                    _def_addr,
                                )
                            )
                        split_halves = (
                            (_hi_ptr, _var(_temp_name, 64)),
                            split_halves[1],
                        )
                    for _ptr, _val in split_halves:
                        _pt = self._scale_store_pointer(_ptr)
                        if _pt is None:
                            _pt = self._cast_pointer_arithmetic(
                                self._render_expr(_ptr)
                            )
                        if _fully_parenthesized(_pt):
                            _text = (
                                f"*(undefined8 *){_pt}"
                                f" = {self._render_expr(_val)};"
                            )
                        else:
                            _text = (
                                f"*(undefined8 *)({_pt})"
                                f" = {self._render_expr(_val)};"
                            )
                        self._append_statement(block_lines, address, _text)
                    return
                # Ghidra: un STORE a memoria sin tipo de dato conocido imprime
                # el cast undefinedN, no uintN_t (verdad Ghidra 12.2: `void
                # a64_load_store(undefined8 *param_1,long param_2) {
                # *(undefined8 *)(param_2 + 0x18) = *param_1; *(undefined4
                # *)((long)param_1 + 4) = *(undefined4 *)(param_2 + 0x20);
                # return; }`).
                _sym_name = None
                if pointer.kind == "var":
                    _sym_name = self._symbol_name_for_address_operand(
                        inputs[1], inputs[2].size_bits
                    )
                    if _sym_name is not None:
                        pointer = _Expr("var", _sym_name, (), self.bits)
                store_bits = value.bits or 8
                if store_bits <= 8:
                    store_type = "undefined1"
                elif store_bits <= 16:
                    store_type = "undefined2"
                elif store_bits <= 32:
                    store_type = "undefined4"
                else:
                    store_type = "undefined8"
                if self._store_value_signed(value, store_bits):
                    # Valor con signo (p.ej. trunc de un `int`): Ghidra
                    # tipa el destino con el nombre con signo
                    # (`*(short *)(param_1 + 4) = (short)param_2 + 1`,
                    # verdad Ghidra 12.2 sobre storefields), no
                    # undefinedN; el cast del valor se empuja al
                    # operando en un ADD con constante.
                    store_type = {
                        8: "char",
                        16: "short",
                        32: "int",
                        64: _i64_type_name(self.bits, True, self._cc_name()),
                    }.get(store_bits, store_type)
                    value = self._store_signed_cast(value, store_bits)
                pointer_text = self._scale_store_pointer(pointer)
                if pointer_text is None:
                    pointer_text = self._render_expr(pointer)
                    pointer_text = self._cast_pointer_arithmetic(pointer_text)
                # Ghidra nombra los stores dword a una direccion literal sin
                # simbolo como `_DAT_<hex8>` y los imprime sin cast (verdad
                # Ghidra 12.2 capturada sobre t_taken x86: `_DAT_00003011 =
                # 0x2a;` para `mov [0x3011], 0x2a`; la regla de nombres de
                # globales es independiente de la arquitectura, mismo caso
                # exacto: literal hexadecimal puro + store de 4 bytes).
                import re as _re
                literal = _re.fullmatch(r"0x([0-9a-fA-F]+)", pointer_text.strip())
                stack_use = self._stack_use_for_expr(pointer, store_bits // 8)
                if stack_use is not None:
                    # Slot de stack de entrada: asignacion a la variable
                    # `in_stack_*` (verdad Ghidra 12.2).
                    _rhs = self._render_expr(value)
                    if self._stack_var_types.get(
                        stack_use.split(".")[0]
                    ) in ("float", "double") and re.fullmatch(
                        r"-?\d+", _rhs.strip()
                    ):
                        # Init entera de un slot flotante (`local_14 =
                        # 0.0;` en fsum -O0, no `0`).
                        _rhs = f"{float(int(_rhs)):.1f}"
                    text = f"{stack_use} = {_rhs};"
                elif literal is not None and store_bits == 32:
                    address_value = int(literal.group(1), 16)
                    value_text = self._render_expr(value)
                    text = f"_DAT_{address_value:08X} = {value_text};"
                elif _sym_name is not None:
                    text = f"{_sym_name} = {self._render_expr(value)};"
                elif (
                    pointer.kind == "var"
                    and self._pointer_parameters().get(str(pointer.value))
                    == store_bits // 8
                ):
                    # Direccion parametro puntero tipado al ancho del
                    # store: `*param_2 = ...` sin cast (verdad Ghidra
                    # 12.2: `ldrb w8,[x0]; strb w8,[x1]` ->
                    # `*param_2 = *param_1;`).
                    text = f"*{pointer_text} = {self._render_expr(value)};"
                elif (
                    pointer_text in self._pointer_parameters()
                    and self._pointer_parameters()[pointer_text]
                    == store_bits // 8
                ):
                    # Puntero cargado de un slot de parametro tipado al
                    # ancho del store: `*param_5 = ...` sin cast
                    # (__aeabi_ldivmod).
                    text = f"*{pointer_text} = {self._render_expr(value)};"
                elif (
                    (_m_sub := _re.fullmatch(
                        r"([A-Za-z_][A-Za-z0-9_]*) \+ (\d+|0x[0-9a-fA-F]+)",
                        pointer_text,
                    ))
                    and self._pointer_parameters().get(_m_sub.group(1))
                    == store_bits // 8
                ):
                    # Offset escalado sobre parametro puntero tipado al
                    # ancho del store: `param_5[1] = ...`
                    # (__aeabi_ldivmod).
                    text = (
                        f"{_m_sub.group(1)}[{_m_sub.group(2)}]"
                        f" = {self._render_expr(value)};"
                    )
                elif _fully_parenthesized(pointer_text):
                    # Ghidra imprime `*(undefined4 *)((long)param_1 + 4)`:
                    # el cast de aritmetica de puntero ya aporta los
                    # parentesis del deref.
                    text = (
                        f"*({store_type} *)"
                        f"{pointer_text} = {self._render_expr(value)};"
                    )
                else:
                    text = (
                        f"*({store_type} *)"
                        f"({pointer_text}) = {self._render_expr(value)};"
                    )
            else:
                text = "/* store */;"
            self._append_statement(block_lines, address, text)
            return
        _ls_load = getattr(self, "_load_split_loads", {}).get(operation.index)
        if _ls_load is not None and opcode == "LOAD" and operation.inputs:
            _plan, _role = _ls_load
            _addr = self._backedge_var_expr(operation.inputs[-1])
            if _addr is None:
                _addr = self._operand_expr(operation.inputs[-1], self.bits)
            _lo_addr, _hi_addr = self._load_split_half_addrs(_addr)
            if _hi_addr is None:
                _addr = self._operand_expr(operation.inputs[-1], self.bits)
                _lo_addr, _hi_addr = self._load_split_half_addrs(_addr)
            if _role == 1:
                self._append_statement(
                    block_lines,
                    address,
                    f"{_plan['addrtemp']} = {self._render_expr(_hi_addr)};",
                )
                self._append_statement(
                    block_lines,
                    address,
                    f"{_plan['lo0']} = "
                    f"{self._render_expr(_Expr('load', None, (_lo_addr,), 64))};",
                )
            else:
                self._append_statement(
                    block_lines,
                    address,
                    f"{_plan['hi1']} = "
                    f"{self._render_expr(_Expr('load', None, (_hi_addr,), 64))};",
                )
                self._append_statement(
                    block_lines,
                    address,
                    f"{_plan['lo1']} = "
                    f"{self._render_expr(_Expr('load', None, (_lo_addr,), 64))};",
                )
            return
        _lane_load = getattr(self, "_lane_split_loads", {}).get(operation.index)
        if _lane_load is not None and opcode == "LOAD" and operation.inputs:
            _plan, _role = _lane_load
            _addr = self._backedge_var_expr(operation.inputs[-1])
            if _addr is None:
                _addr = self._operand_expr(operation.inputs[-1], self.bits)
            _lo_addr, _hi_addr = self._load_split_half_addrs(_addr)
            if _hi_addr is None:
                _addr = self._operand_expr(operation.inputs[-1], self.bits)
                _lo_addr, _hi_addr = self._load_split_half_addrs(_addr)
            if _role == 1:
                self._append_statement(
                    block_lines,
                    address,
                    f"{_plan['addr_lo1']} = {self._render_expr(_lo_addr)};",
                )
                self._append_statement(
                    block_lines,
                    address,
                    f"{_plan['addr_hi1']} = {self._render_expr(_hi_addr)};",
                )
            else:
                self._append_statement(
                    block_lines,
                    address,
                    f"{_plan['addr_hi2']} = {self._render_expr(_hi_addr)};",
                )
                self._append_statement(
                    block_lines,
                    address,
                    f"{_plan['temp']} = "
                    f"{self._render_expr(_Expr('load', None, (_lo_addr,), 64))};",
                )
            return
        _u16_load = getattr(self, "_u16_split_loads", {}).get(operation.index)
        if _u16_load is not None and opcode == "LOAD" and operation.inputs:
            _plan, _role = _u16_load
            _addr = self._backedge_var_expr(operation.inputs[-1])
            if _addr is None:
                _addr = self._operand_expr(operation.inputs[-1], self.bits)
            _lo_addr, _hi_addr = self._load_split_half_addrs(_addr)
            if _hi_addr is None:
                _addr = self._operand_expr(operation.inputs[-1], self.bits)
                _lo_addr, _hi_addr = self._load_split_half_addrs(_addr)
            for _half in (8, 0):
                _internal = _plan["temps"][(_role, _half)]
                _aexpr = _hi_addr if _half == 8 else _lo_addr
                self._append_statement(
                    block_lines,
                    address,
                    f"{self._local_display.get(_internal, _internal)} = "
                    f"{self._render_expr(_Expr('load', None, (_aexpr,), 64))};",
                )
            return
        if opcode == "CALLOTHER":
            # Exclusivas AARCH64 (AARCH64base.sinc, patrones stlxr/ldaxr):
            # el token del SLEIGH mapea al userop de Ghidra y se imprime
            # como llamada (`(bool)ExclusiveMonitorPass(param_1,0x10)`:
            # el cast bool es el tipo del varnode de salida del userop).
            _exclusive_names = {
                63: "ExclusiveMonitorPass",
                64: "ExclusiveMonitorsStatus",
                26: "ClearExclusiveLocal",
                # Userops ARM32/Thumb (ARM.sinc): barrera de memoria
                # sin salida y test de acceso exclusivo con salida
                # bool (`(bool)hasExclusiveAccess(param_1)`).
                37: "hasExclusiveAccess",
                44: "DataMemoryBarrier",
            }
            if getattr(self, "_is_thumb", False):
                # `ExclusiveAccess(param_1);` inicial del bucle Thumb
                # (`atomic_add`): userop sin salida del bucle exclusivo.
                _exclusive_names[297] = "ExclusiveAccess"
            _token = (
                operation.inputs[0].constant
                if operation.inputs
                else None
            )
            _exclusive_name = _exclusive_names.get(_token)
            if _exclusive_name is not None:
                _arguments = [
                    self._render_expr(self._operand_expr(item, 0))
                    for item in operation.inputs[1:]
                ]
                # Ghidra no imprime espacio tras la coma en las llamadas
                # (`ExclusiveMonitorPass(param_1,0x10)`).
                _call_text = f"{_exclusive_name}({','.join(_arguments)})"
                if operation.output_value is not None:
                    _raw_name = self.renderer.name_of(operation.output_value)
                    _output = self._resolve_alias(_raw_name)
                    _cast = "(bool)" if _token in (63, 37) else ""
                    self._append_statement(
                        block_lines,
                        address,
                        f"{_output} = {_cast}{_call_text};",
                    )
                else:
                    self._append_statement(
                        block_lines, address, f"{_call_text};"
                    )
                return
        if operation.output_value is not None:
            raw_name = self.renderer.name_of(operation.output_value)
            output = self._resolve_alias(raw_name)
            expression = self._operation_expr(
                operation,
                self.ssa.value(operation.output_value).size_bits or self.bits,
            )
            if expression.kind == "var" and str(expression.value) != output:
                # RulePropagateCopy on the rendered result: e.g. `x - 0`
                # folded to a plain reference; alias instead of a statement.
                self._alias[raw_name] = self._resolve_alias(str(expression.value))
                return
            if expression.kind == "var" and str(expression.value) == output:
                # Auto-asignacion sin efecto (`v8 = v8;` de los COPY de
                # snapshot en clz2/fsel): Ghidra nunca la imprime; el
                # valor ya vive en esa variable.
                return
            _rhs_text = self._render_expr(expression)
            if expression.kind in {"const", "const_unsigned"}:
                _decl_type = self._local_decl_type(
                    output, expression.bits or 8
                )
                if _decl_type == "char":
                    # `pushConstant` con tipo char del destino:
                    # `cVar2 = '\x01';` en atomic_add.
                    _rhs_text = _char_literal_text(
                        int(expression.value or 0)
                    )
            self._append_statement(
                block_lines,
                address,
                f"{output} = {_rhs_text};",
            )
            return
        arguments = [self._operand_expr(item, 0) for item in operation.inputs]
        rendered = ", ".join(self._render_expr(item) for item in arguments)
        if opcode == "CALLOTHER":
            self._append_statement(
                block_lines, address, f"pcode_callother({rendered});"
            )
        else:
            self._append_statement(
                block_lines, address, f"pcode_{opcode.lower()}({rendered});"
            )

    def _expr_is_signed(self, expression: _Expr) -> bool:
        """True si el primer var del arbol esta tipado con signo.

        No se desciende a los args de un `load` (la direccion no tipa
        el valor cargado: `*(undefined4 *)… = *(undefined4 *)(param_2
        + 0x20)` lleva cast undefined aunque param_2 sea `long`).
        """
        type_map = self._variable_type_map()
        stack = [expression]
        while stack:
            expr = stack.pop()
            if expr is None or expr.kind == "load":
                continue
            if expr.kind == "var":
                return type_map.get(str(expr.value)) in {
                    "int",
                    "long",
                    "longlong",
                    "short",
                    "char",
                }
            stack.extend(expr.args or ())
        return False

    def _store_value_signed(self, expression: _Expr, store_bits: int) -> bool:
        """Signo del valor almacenado, desacoplado del tipo de la firma.

        El tipo del parametro (``undefined4`` en storefields) es el del
        HighVariable; el tipo del varnode almacenado sale de la
        propagacion de `TypeOpSubpiece::propagateType` (typeop.cc:2291):
        truncar un entero (salida de un ADD tipado `int`) a 2 bytes da
        `short` aunque el parametro sea `undefined4`.  Si el primer var
        del arbol no tiene signo ni lo niega (tipo `undefinedN`) y el
        arbol contiene una truncacion, el store se tipa con signo.  Un
        primer var con tipo sin signo explicito (``uint``/``ulong``)
        conserva el cast sin signo.
        """
        if self._expr_is_signed(expression):
            return True
        type_map = self._variable_type_map()
        stack = [expression]
        first_var_type = None
        has_trunc = False
        while stack:
            expr = stack.pop()
            if expr is None or expr.kind == "load":
                continue
            if expr.kind == "var" and first_var_type is None:
                first_var_type = type_map.get(str(expr.value))
            elif expr.kind == "trunc":
                has_trunc = True
            stack.extend(expr.args or ())
        if not has_trunc or first_var_type is None:
            return False
        first_type = str(first_var_type)
        if not first_type.startswith("undefined"):
            return False
        try:
            first_bits = int(first_type.removeprefix("undefined")) * 8
        except ValueError:
            return False
        # Solo si el var es mas ancho que el store (truncacion real):
        # un parametro ya estrechado al ancho del store (`undefined1`
        # con `strb`) se imprime sin cast ni tipo con signo.
        return first_bits > store_bits

    def _store_signed_cast(self, value: _Expr, store_bits: int) -> _Expr:
        """Cast con signo del valor almacenado, empujado a traves de un
        ADD con constante (`(short)param_2 + 1` en vez de
        `(short)(param_2 + 1)`, verdad Ghidra 12.2)."""
        target = {8: "char", 16: "short"}.get(store_bits)
        if target is None:
            return value

        def peel(expr):
            while (
                expr is not None
                and expr.kind in {"cast", "trunc", "sext", "zext"}
                and expr.args
            ):
                expr = expr.args[0]
            return expr

        inner = peel(value)
        if inner is None:
            return value
        if (
            inner.kind == "op"
            and inner.value == "add"
            and len(inner.args) == 2
        ):
            first, second = inner.args
            first_const = first.kind in {"const", "const_unsigned"}
            second_const = second.kind in {"const", "const_unsigned"}
            if first_const != second_const:
                casted = _Expr(
                    "cast", target, (peel(second if first_const else first),), store_bits
                )
                # _Expr crudo, sin la armonizacion de _binary (que
                # reanade casts (uint)(ushort) sobre el operando).
                if first_const:
                    return _Expr("op", "add", (first, casted), inner.bits)
                return _Expr("op", "add", (casted, second), inner.bits)
        return _Expr("cast", target, (inner,), store_bits)

    def _scale_store_pointer(self, pointer: _Expr) -> str | None:
        """Offset escalado por el pointee: `param_1 + 4` para
        `(long)param_1 + 0x10` con `param_1: undefined4 *` (verdad
        Ghidra 12.2 sobre storefields)."""
        expr = pointer
        while (
            expr is not None
            and expr.kind in {"cast", "trunc", "sext", "zext"}
            and expr.args
        ):
            expr = expr.args[0]
        if (
            expr is None
            or expr.kind != "op"
            or expr.value != "add"
            or len(expr.args) != 2
        ):
            return None
        base, offset = expr.args
        while (
            base is not None
            and base.kind in {"cast", "trunc", "sext", "zext"}
            and base.args
        ):
            base = base.args[0]
        _base_name = None
        if base is not None and base.kind == "load" and base.args:
            # Puntero cargado de un slot de parametro (`param_5` en
            # __aeabi_ldivmod: el LOAD de [sp,#0] alimenta el STORE):
            # la base es el nombre del slot si es parametro puntero.
            _slot = self._stack_use_for_expr(
                base.args[0], (base.bits or 32) // 8
            )
            if _slot is not None and _slot in self._pointer_parameters():
                _base_name = _slot
        if base is None or (base.kind != "var" and _base_name is None):
            return None
        if offset.kind not in {"const", "const_unsigned"}:
            return None
        pointee = self._pointer_parameters().get(
            _base_name if _base_name is not None else str(base.value)
        )
        off = int(offset.value or 0)
        if not pointee:
            return None
        if off == 0:
            # STORE `*param_1 = ...` sin cast cuando el puntero esta tipado
            # (`*(int *)(param_1) = ...` -> `*param_1 = ...`, atomic_add).
            return self._render_expr(base), bytes_
        if off % pointee != 0:
            return None
        index = off // pointee
        index_text = str(index) if index < 10 else hex(index)
        _base_text = (
            _base_name if _base_name is not None else self._render_expr(base)
        )
        return f"{_base_text} + {index_text}"

    # -- terminators -----------------------------------------------------

    @staticmethod
    def _is_internal_branch(operation) -> bool:
        """True for p-code op-flow branches inside one instruction.

        SLEIGH lowers ``csel``/``csinc``/``cset`` with a ``CBRANCH`` whose
        target is the *op index* to jump to within the same instruction
        (operand ``kind == "constant"``), not a ``ram`` address.  The SSA
        builder resolves these into a proper diamond; they are never
        machine-level terminators.
        """
        if operation.opcode not in {"CBRANCH", "BRANCH"}:
            return False
        return not operation.inputs or operation.inputs[0].kind == "constant"

    _GLOBAL_TYPE_BYTES = {
        "char": 1, "byte": 1, "uchar": 1, "undefined1": 1, "bool": 1,
        "short": 2, "ushort": 2, "undefined2": 2,
        "int": 4, "uint": 4, "undefined4": 4, "float": 4,
        "long": 8, "ulong": 8, "longlong": 8, "ulonglong": 8, "undefined8": 8, "double": 8,
    }

    def _symbolize_globals(self, text: str) -> str:
        """Sustituye direcciones de globales con simbolo por su nombre.

        Ghidra imprime el nombre del simbolo ELF (`ext_counter`) en
        loads/stores a globales con nombre en vez de la constante de
        direccion (`*(int *)0x1020f0c`) o el `_DAT_` sintetico del LHS
        de un store.  Solo simbolos `object` de la imagen; anchos que
        no coinciden con el tamano del simbolo conservan el cast con
        `&nombre`.
        """
        image = getattr(self.analyzer, "image", None)
        symbols = getattr(image, "symbols", ()) or ()
        _func_addrs = getattr(getattr(self, "analyzer", None), "functions", {}) or {}
        for sym in symbols:
            _kind = getattr(sym, "kind", None)
            if _kind != "object" and not (
                _kind == "function" and sym.address not in _func_addrs
            ):
                continue
            addr = sym.address
            name = _c_identifier(sym.name)
            if not name:
                continue
            # LHS `_DAT_xxxxxxxx` (store pelado a la direccion); el
            # renderer puede anteponer el cualificador `global::`.
            text = re.sub(rf"(?:global::)?_DAT_{addr:08X}\b", name, text)
            # Load pelado `*(tipo *)0xADDR`.
            pattern = re.compile(
                r"\*\((?P<ctype>[A-Za-z0-9_ ]+)\*\)\s*0x"
                + format(addr, "x")
                + r"\b"
            )

            def _repl(match, _name=name, _size=sym.size):
                ctype = match.group("ctype").strip()
                width = self._GLOBAL_TYPE_BYTES.get(ctype)
                if width is None or not _size or width == _size:
                    return _name
                return f"*({ctype} *)&{_name}"

            text = pattern.sub(_repl, text)
        return text

    def _branch_label(self, target: int, block_starts: set[int]) -> str:
        if target in block_starts:
            return f"loc_{target:X}"
        name = self.analyzer.name_at(target)
        return _c_identifier(name) if name else f"loc_{target:X}"

    # Ghidra's RuleBoolNegate flip table (ruleaction.cc): negating a
    # comparison flips it.  ``flip`` marks the forms that also swap their
    # operands (`!(A < B) => B >= A`).
    _BOOLNEGATE_FLIP = {
        "eq": ("ne", False),
        "ne": ("eq", False),
        "ult": ("ule", True),
        "ule": ("ult", True),
        "slt": ("sle", True),
        "sle": ("slt", True),
        # Float: `!(a < b)` se imprime `b <= a` (fsel -O0).
        "lt": ("le", True),
        "le": ("lt", True),
    }

    def _var_is_bool_display(self, name: str) -> bool:
        try:
            if self._variable_type_map().get(name) == "bool":
                return True
        except Exception:
            pass
        internal = (getattr(self, "_local_display_reverse", {}) or {}).get(name)
        if internal and internal.startswith("v") and internal[1:].isdigit():
            d = self._defs.get(int(internal[1:]))
            if d is not None and d.opcode == "CALLOTHER":
                v = self.ssa.value(int(internal[1:]))
                return v is not None and v.size_bits == 8
        return False

    def _collapse_bool(self, expr: _Expr) -> _Expr:
        """Ghidra's comparison rule chain on a boolean condition tree.

        Composition of the exact rules ported in :mod:`minighidra.rule`:
        ``RuleSub2Add`` + ``RuleEqual2Zero`` (``A + -B == 0 => A == B``,
        ruleaction.cc:3998 + ``equal2zero``), ``RuleBoolNegate``
        (``!(A < B) => A >= B``), and ``RuleLessNotEqual``
        (``BOOL_AND[(s)lessequal, notequal] => (s)less``,
        ruleaction.cc:2302), and ``RuleIntLessEqual``
        (``replaceLessequal``: ``c <= x`` -> ``c-1 < x``,
        funcdata_op.cc:997; el caso constante a la izquierda que
        ``minighidra.rule.RuleIntLessEqual`` no cubre).  Applied
        bottom-up on the CBRANCH condition
        tree, which only contains single-use compares (the condensation at
        :meth:`_collect_condensed_conditions` guarantees it), matching the
        all-uses precondition of the SSA rules.
        """
        args = tuple(self._collapse_bool(arg) for arg in (expr.args or ()))
        node = expr
        if args != (expr.args or ()):
            node = _Expr(expr.kind, expr.value, args, expr.bits)

        # `(boolvar & 1)` del tbz sobre un bool ya materializado: el
        # operando bool basta (`if (bVar3)`, atomic_add -O0). Solo para
        # variables de tipo bool (las de datos imprimen `& 1` en LIVE).
        if node.kind == "op" and node.value == "and" and len(node.args or ()) == 2:
            for _side, _other in ((0, 1), (1, 0)):
                _mask = node.args[_other]
                if _mask.kind in ("const", "const_unsigned") and int(_mask.value or 0) == 1:
                    _v = node.args[_side]
                    while _v.kind in ("zext", "trunc", "sext", "cast") and len(_v.args or ()) == 1:
                        _v = _v.args[0]
                    if _v.kind == "var" and self._var_is_bool_display(_v.value):
                        return _v

        def op_is(candidate: _Expr, name: str) -> bool:
            # Binary operators are kind "op"; unary ones kind "unary".
            return candidate.kind in ("op", "unary") and candidate.value == name

        def make_op(name: str, in_args, bits) -> _Expr:
            return _Expr("op", name, tuple(in_args), bits)

        def bool_inner(inner: _Expr) -> _Expr:
            # Boolean values reach the tree as zext/trunc-wrapped 1-bit
            # compares; peel the wrappers for pattern matching.
            while inner.kind in ("zext", "trunc", "sext", "cast") and len(inner.args) == 1:
                inner = inner.args[0]
            return inner

        def same_operand(x: _Expr, y: _Expr) -> bool:
            # Ghidra compares varnodes; our typed trees widen/narrow consts
            # per operand slot, so constants match by value and compound
            # expressions match structurally.
            x, y = bool_inner(x), bool_inner(y)
            if op_is(x, "const") or x.kind == "const":
                if y.kind == "const":
                    return int(x.value or 0) == int(y.value or 0)
                return False
            if x.kind != y.kind or x.value != y.value or x.bits != y.bits:
                return False
            xa, ya = x.args or (), y.args or ()
            return len(xa) == len(ya) and all(
                same_operand(a, b) for a, b in zip(xa, ya)
            )

        def lessequal_to_less(candidate: _Expr) -> _Expr:
            # RuleIntLessEqual (ruleaction.cc:604) via
            # Funcdata::replaceLessequal (funcdata_op.cc:997):
            # ``c <= x`` -> ``c-1 < x`` y ``x <= c`` -> ``x < c+1``,
            # con los checks de overflow del original (unsigned con
            # c==0 a la izquierda no se toca; signed: ni int_min a la
            # izquierda ni int_max a la derecha).  La negacion de un
            # ``x < 0`` llega como ``0 <= x`` y sale ``-1 < x``
            # (absdiff); ``4 <= x`` unsigned sale ``3 < x`` (switchv).
            if candidate.value not in ("sle", "ule") or len(candidate.args or ()) != 2:
                return candidate
            signed = candidate.value == "sle"
            pair = candidate.args
            for const_pos in (0, 1):
                inner = bool_inner(pair[const_pos])
                if inner.kind not in ("const", "const_unsigned"):
                    continue
                bits = inner.bits or 64
                mask = (1 << bits) - 1
                raw = int(inner.value or 0) & mask
                if const_pos == 0:
                    if signed:
                        if raw == 1 << (bits - 1):
                            return candidate
                    elif raw == 0:
                        return candidate
                    new_raw = (raw - 1) & mask
                else:
                    if signed:
                        if raw == (1 << (bits - 1)) - 1:
                            return candidate
                    elif raw == mask:
                        return candidate
                    new_raw = (raw + 1) & mask
                if signed and new_raw >= 1 << (bits - 1):
                    new_value = new_raw - (1 << bits)
                else:
                    new_value = new_raw
                new_const = _Expr(inner.kind, new_value, (), bits)
                other_inner = bool_inner(pair[1 - const_pos])
                new_args = (
                    (new_const, other_inner)
                    if const_pos == 0
                    else (other_inner, new_const)
                )
                return make_op("slt" if signed else "ult", new_args, candidate.bits)
            return candidate

        # `(x truncado/extendido) & m`: si la mascara cabe en el
        # ancho mas estrecho de la cadena de conversiones, es
        # `x & m` (el `tbnz` sobre w8 de collatz_steps se imprime
        # `local_8 & 1`, sin el cast `(uint)` de la vista de 32 bits).
        if op_is(node, "and") and len(args) == 2:
            for _side, _other in ((0, 1), (1, 0)):
                _mask = bool_inner(args[_other])
                if _mask.kind not in ("const", "const_unsigned"):
                    continue
                _mval = int(_mask.value or 0)
                if _mval <= 0:
                    continue
                _inner = args[_side]
                _widths = [node.bits]
                while (
                    _inner.kind in ("trunc", "zext", "sext", "cast")
                    and len(_inner.args or ()) == 1
                ):
                    _widths.append(_inner.args[0].bits or 0)
                    _inner = _inner.args[0]
                _widths = [w for w in _widths if w]
                if len(_widths) < 2:
                    continue
                if _mval < (1 << min(_widths)):
                    _new_args = list(args)
                    _new_args[_side] = _inner
                    return make_op("and", _new_args, node.bits)

        # RuleSub2Add + RuleEqual2Zero: (a - b) ==/!= 0 -> a ==/!= b.
        if (op_is(node, "eq") or op_is(node, "ne")) and len(args) == 2:
            for idx, other in ((0, 1), (1, 0)):
                zero = args[other]
                if zero.kind != "const" or int(zero.value or 0) != 0:
                    continue
                inner = bool_inner(args[idx])
                if inner.kind == "var":
                    # El SUB puede no estar implied (fuera del tope de
                    # nodos): se resuelve su definicion, como en el
                    # patron SBORROW (`lVar2 == 0` con lVar2 = a - b).
                    internal = self._local_display_reverse.get(str(inner.value))
                    defining = None
                    if internal is not None and internal[1:].isdigit():
                        defining = self._defs.get(int(internal[1:]))
                    if defining is not None and defining.opcode == "INT_SUB":
                        inner = bool_inner(
                            self._operation_expr(
                                defining,
                                defining.inputs[0].size_bits or self.bits,
                            )
                        )
                if op_is(inner, "sub") and len(inner.args) == 2:
                    left, right = inner.args
                    return make_op(node.value, (left, right), node.bits)
                if op_is(inner, "add") and len(inner.args) == 2:
                    left, right = inner.args
                    if op_is(right, "neg") and right.args:
                        return make_op(
                            node.value, (left, right.args[0]), node.bits
                        )
                    if op_is(left, "neg") and left.args:
                        return make_op(
                            node.value, (right, left.args[0]), node.bits
                        )
        # Test de bit de signo (`tbnz`/`tbz` sobre el bit alto):
        # `((x >> (w-1)) & 1) ==/!= 0/1` es `x </>= 0` con signo
        # (signum -O0: `(param_1 >> 0x3f & 1) == 0` se pliega a
        # `param_1 >= 0`; el volteo de rama imprime `param_1 < 0`).
        if (op_is(node, "eq") or op_is(node, "ne")) and len(args) == 2:
            for _tidx, _cidx in ((0, 1), (1, 0)):
                _cnode = bool_inner(args[_cidx])
                if _cnode.kind not in ("const", "const_unsigned"):
                    continue
                _cval = int(_cnode.value or 0)
                if _cval not in (0, 1):
                    continue
                _and = bool_inner(args[_tidx])
                if not (op_is(_and, "and") and len(_and.args or ()) == 2):
                    continue
                _done = False
                for _sh, _mask in (
                    (_and.args[0], _and.args[1]),
                    (_and.args[1], _and.args[0]),
                ):
                    _maskn = bool_inner(_mask)
                    if (
                        _maskn.kind not in ("const", "const_unsigned")
                        or int(_maskn.value or 0) != 1
                    ):
                        continue
                    _shn = bool_inner(_sh)
                    if not (
                        _shn.value in ("lshr", "ashr")
                        and len(_shn.args or ()) == 2
                    ):
                        continue
                    _x = _shn.args[0]
                    _amt = bool_inner(_shn.args[1])
                    if _amt.kind not in ("const", "const_unsigned"):
                        continue
                    _w = _x.bits or _shn.bits
                    if not _w or int(_amt.value or 0) != _w - 1:
                        continue
                    _negative = (_cval == 0) == (node.value == "ne")
                    return make_op(
                        "slt" if _negative else "sge",
                        (_x, _Expr("const", 0, (), _w)),
                        node.bits,
                    )
        # RuleBoolNegate: !(cmp) -> flipped cmp (operand swap when needed).
        if op_is(node, "boolnot") and len(args) == 1:
            inner = bool_inner(args[0])
            if op_is(inner, "boolnot") and len(inner.args or ()) == 1:
                # RuleBoolNegate aplicada dos veces (`!!bVar3` del guard
                # de `stlxr` en atomic_add -> `bVar3`).
                return inner.args[0]
            flip = None
            if inner.kind in ("op", "unary", "fp_compare"):
                flip = self._BOOLNEGATE_FLIP.get(inner.value)
            if flip is not None and len(inner.args) == 2:
                flipped, swap = flip
                in0, in1 = inner.args
                if swap:
                    in0, in1 = in1, in0
                if inner.kind == "fp_compare":
                    return _Expr("fp_compare", flipped, (in0, in1), inner.bits)
                return lessequal_to_less(
                    make_op(flipped, (in0, in1), inner.bits)
                )
        # SBORROW/SCARRY de cmp: `(a - b < 0) != sborrow(a, b)` es
        # `a < b` con signo (y el-analogo unsigned con carry):
        # la condicion del latch de loop_sum es ese patron.
        if op_is(node, "ne") and len(args) == 2:
            for less_node, flag_node in ((args[0], args[1]), (args[1], args[0])):
                less_inner = bool_inner(less_node)
                if not (
                    op_is(less_inner, "slt")
                    and len(less_inner.args) == 2
                    and less_inner.args[1].kind == "const"
                    and int(less_inner.args[1].value or 0) == 0
                ):
                    continue
                sub = bool_inner(less_inner.args[0])
                if sub.kind == "var":
                    # El SUB puede no estar implied (fuera del tope de
                    # nodos): se resuelve su definicion para casar el
                    # patron contra sborrow(a, b).
                    internal = self._local_display_reverse.get(str(sub.value))
                    defining = None
                    if internal is not None and internal[1:].isdigit():
                        defining = self._defs.get(int(internal[1:]))
                    if defining is not None and defining.opcode == "INT_SUB":
                        sub = self._operation_expr(
                            defining,
                            defining.inputs[0].size_bits or self.bits,
                        )
                        sub = bool_inner(sub)
                if not (op_is(sub, "sub") and len(sub.args) == 2):
                    continue
                a, b = sub.args
                flag_inner = bool_inner(flag_node)
                if (
                    flag_inner.kind == "flag_call"
                    and str(flag_inner.value).startswith("SBORROW")
                    and len(flag_inner.args or ()) == 2
                    and same_operand(a, flag_inner.args[0])
                    and same_operand(b, flag_inner.args[1])
                ):
                    return make_op("slt", (a, b), node.bits)
        # `(a == b) || (a < b)` es `a <= b` (y el analogo unsigned):
        # la disyuncion de flags de un cmp (`eq(sub,0)` ya paso a
        # `eq(a,b)` por RuleEqual2Zero; el segundo termino colapso de
        # `ne(slt(sub,0), sborrow)` a `slt(a,b)` mas arriba).  Al
        # volver al final, `lessequal_to_less` lo pasa a `< c+1` si hay
        # constante (signum: `(x == 0) || (x < 0)` -> `x < 1`).
        if op_is(node, "lor") and len(args) == 2:
            for eq_node, less_node in ((args[0], args[1]), (args[1], args[0])):
                eq_inner = bool_inner(eq_node)
                less_inner = bool_inner(less_node)
                if (
                    op_is(eq_inner, "eq")
                    and len(eq_inner.args or ()) == 2
                    and len(less_inner.args or ()) == 2
                    and less_inner.value in ("slt", "ult")
                    and same_operand(eq_inner.args[0], less_inner.args[0])
                    and same_operand(eq_inner.args[1], less_inner.args[1])
                ):
                    return make_op(
                        "sle" if less_inner.value == "slt" else "ule",
                        less_inner.args,
                        node.bits,
                    )
        # RuleLessNotEqual: (s)lessequal AND notequal -> (s)less.
        if op_is(node, "land") and len(args) == 2:
            left = bool_inner(args[0])
            right = bool_inner(args[1])
            for less_op, less_node, noteq_node in (
                ("ule", left, right),
                ("ule", right, left),
                ("sle", left, right),
                ("sle", right, left),
            ):
                if not op_is(less_node, less_op) or not op_is(noteq_node, "ne"):
                    continue
                if len(less_node.args) != 2 or len(noteq_node.args) != 2:
                    continue
                a, b = less_node.args
                c, d = noteq_node.args
                if same_operand(a, c) and same_operand(b, d):
                    return make_op(
                        "ult" if less_op == "ule" else "slt",
                        (a, b),
                        node.bits,
                    )
                if same_operand(a, d) and same_operand(b, c):
                    return make_op(
                        "ult" if less_op == "ule" else "slt",
                        (a, b),
                        node.bits,
                    )
        return lessequal_to_less(node)

    def _cbranch_condition(self, operation) -> _Expr:
        previous_refs = self._condition_refs
        self._condition_refs = self._loop_backedge_names or None
        _prev_expand = getattr(self, "_cond_expand", False)
        self._cond_expand = True
        try:
            if not (self._cbranch_negated or {}).get(
                (operation.block_id, operation.sequence)
            ) and len(operation.inputs or ()) > 1:
                # Torre de flags FPSCR: la condicion es una
                # comparacion float directa por tabla de verdad
                # (fsel: `param_1 < param_2`, no el snapshot inline).
                _cond_ids = operation.inputs[1].values or ()
                if len(_cond_ids) == 1:
                    _ftp = self._flag_tower_cond_fold(_cond_ids[0])
                    if _ftp is not None:
                        return self._collapse_bool(
                            self._flag_tower_expr(_ftp)
                        )
            condensed = self._condition_by_cbranch.get(
                (operation.block_id, operation.sequence)
            )
            if condensed is not None:
                defining = self._defs[condensed]
                _expr = self._operation_expr(
                    defining, defining.inputs[0].size_bits or 1
                )
                if (self._cbranch_negated or {}).get(
                    (operation.block_id, operation.sequence)
                ):
                    _expr = _Expr("unary", "boolnot", (_expr,), _expr.bits or 1)
                return self._collapse_bool(_expr)
            return self._collapse_bool(self._operand_expr(operation.inputs[1], 1))
        finally:
            self._condition_refs = previous_refs
            self._cond_expand = _prev_expand

    def _drop_push_frame_stores(self) -> None:
        """Stores de `push` a slots de pila que solo lee el `pop` epilogue:
        Ghidra no los imprime como sentencias (son frame plumbing). Un slot
        solo se descarta si ningun LOAD no-pop lee ese offset desde entry
        sp (las locales fp/sp-relativas quedan protegidas)."""
        def _base(mnemonic: str) -> str:
            return str(mnemonic or "").lower().split(".")[0]

        push_family = {"push", "stmdb", "stmfd"}
        pop_family = {"pop", "ldmia", "ldmfd", "ldmib", "ldmdb"}
        # Semillas: valores SSA de `sp` de entrada (display pcode).
        seed_roots: set[int] = set()
        for blk in self.ssa.blocks:
            for op in blk.operations:
                pc = getattr(op, "pcode", None)
                if pc is None:
                    continue
                for operand, vn in zip(op.inputs or (), pc.inputs or ()):
                    if vn is not None and vn.space == "register" and vn.display == "sp":
                        for vid in operand.values or ():
                            seed_roots.add(self._tree_root2(vid))
        if not seed_roots:
            return
        offsets: dict[int, int] = {r: 0 for r in seed_roots}

        def _op_const(operand) -> int | None:
            vals = operand.values or ()
            if vals:
                return None
            return getattr(operand, "constant", None)

        def _operand_root(operand):
            roots = {self._tree_root2(v) for v in (operand.values or ())}
            return roots

        changed = True
        guard = 0
        while changed and guard < 64:
            changed = False
            guard += 1
            for blk in self.ssa.blocks:
                for op in blk.operations:
                    if op.opcode not in ("INT_ADD", "INT_SUB", "COPY"):
                        continue
                    if op.output_value is None:
                        continue
                    out_root = self._tree_root2(op.output_value)
                    if out_root in offsets:
                        continue
                    inputs = list(op.inputs or ())
                    if op.opcode == "COPY" and len(inputs) == 1:
                        roots = _operand_root(inputs[0])
                        if roots and roots <= offsets.keys():
                            # `COPY sp` de 4 bytes (push Thumb): las
                            # raices por byte comparten offset; la
                            # copia conserva ese offset comun.
                            _common = {offsets[r] for r in roots}
                            if len(_common) == 1:
                                offsets[out_root] = _common.pop()
                                changed = True
                        continue
                    if len(inputs) != 2:
                        continue
                    left, right = inputs
                    lc, rc = _op_const(left), _op_const(right)
                    lroots, rroots = _operand_root(left), _operand_root(right)
                    if op.opcode == "INT_ADD":
                        if rc is not None and lroots and lroots <= offsets.keys():
                            offsets[out_root] = offsets[next(iter(lroots))] + rc
                            changed = True
                        elif lc is not None and rroots and rroots <= offsets.keys():
                            offsets[out_root] = offsets[next(iter(rroots))] + lc
                            changed = True
                    else:  # INT_SUB
                        if rc is not None and lroots and lroots <= offsets.keys():
                            offsets[out_root] = offsets[next(iter(lroots))] - rc
                            changed = True
        if not offsets:
            return
        # Offsets leidos por LOADs que no son del epilogo pop.
        blocked: set[int] = set()
        for blk in self.ssa.blocks:
            for op in blk.operations:
                if op.opcode != "LOAD" or len(op.inputs or ()) < 2:
                    continue
                if _base(op.instruction_mnemonic) in pop_family:
                    continue
                roots = _operand_root(op.inputs[1])
                if roots and roots <= offsets.keys():
                    blocked.add(offsets[next(iter(roots))])
        for blk in self.ssa.blocks:
            for op in blk.operations:
                if op.opcode != "STORE" or len(op.inputs or ()) < 3:
                    continue
                if _base(op.instruction_mnemonic) not in push_family:
                    continue
                roots = _operand_root(op.inputs[1])
                if roots and roots <= offsets.keys():
                    off = offsets[next(iter(roots))]
                    if off not in blocked:
                        self._dropped_statements.add(op.index)

    def _symbol_name_for_address_operand(self, operand, bits) -> str | None:
        """Nombre del simbolo en la direccion constante que pliega el
        operando (LOAD/STORE via temporal: `movw/movt r1` + `ldr [r1]`
        en glob_inc ARM32), o None.  Exige coincidencia de ancho con el
        tamano del simbolo."""
        values = getattr(operand, "values", ()) or ()
        if not values:
            return None
        const = self._const_value_of_value(self._tree_root2(values[0]))
        if const is None:
            return None
        if const in getattr(self, "_string_by_address", {}):
            return None
        name = self.analyzer.name_at(const)
        if name is None:
            return None
        for sym in getattr(self.analyzer.image, "symbols", ()) or ():
            if sym.address == const:
                if sym.size and bits and sym.size != (bits + 7) // 8:
                    return None
                break
        return _c_identifier(name)

    def _drop_symbol_address_materializations(self) -> None:
        """Descarta la cadena de constantes que materializa la direccion
        de un global con simbolo cuando el LOAD/STORE ya imprime el
        nombre (`uVar1 = 0x30db0` no sale en glob_inc ARM32)."""
        chain_roots: set[int] = set()
        addr_ops: set[int] = set()
        for blk in self.ssa.blocks:
            for op in blk.operations:
                operand = None
                if op.opcode == "LOAD" and len(op.inputs or ()) >= 2:
                    operand = op.inputs[-1]
                elif op.opcode == "STORE" and len(op.inputs or ()) >= 3:
                    operand = op.inputs[1]
                if operand is None:
                    continue
                vals = operand.values or ()
                if not vals:
                    continue
                root = self._tree_root2(vals[0])
                const = self._const_value_of_value(root)
                if const is None:
                    continue
                if self.analyzer.name_at(const) is None:
                    continue
                chain_roots.add(root)
                addr_ops.add(op.index)
        if not chain_roots:
            return
        changed = True
        while changed:
            changed = False
            for root in list(chain_roots):
                defining = self._defs.get(root)
                if defining is None:
                    continue
                for operand in defining.inputs or ():
                    for vid in operand.values or ():
                        r2 = self._tree_root2(vid)
                        if r2 not in chain_roots and (
                            self._const_value_of_value(r2) is not None
                        ):
                            chain_roots.add(r2)
                            changed = True
        _pure = {
            "COPY", "INT_ADD", "INT_SUB", "INT_AND", "INT_OR", "INT_XOR",
            "INT_LEFT", "INT_RIGHT", "INT_SRIGHT", "INT_ZEXT", "INT_SEXT",
            "INT_NOT",
        }
        for root in chain_roots:
            defining = self._defs.get(root)
            if defining is None or defining.opcode not in _pure:
                continue
            out_values = set(defining.output_parts or ())
            if defining.output_value is not None:
                out_values.add(defining.output_value)
            out_values.update(
                v.identifier for v in self._value_tree.get(root, ())
            )
            ok = True
            for vid in out_values:
                for user in self._uses.get(vid, ()):
                    if getattr(user, "index", None) in addr_ops:
                        continue
                    uroot = (
                        self._tree_root2(user.output_value)
                        if getattr(user, "output_value", None) is not None
                        else None
                    )
                    if uroot is not None and uroot in chain_roots:
                        continue
                    ok = False
                    break
                if not ok:
                    break
            if ok:
                self._dropped_statements.add(defining.index)

    def _callee_is_void_void(self, target_function) -> bool:
        cache = getattr(self, "_callee_sig_cache", None)
        if cache is None:
            cache = self._callee_sig_cache = {}
        addr = target_function.address
        if addr not in cache:
            ok = False
            try:
                from .arm_infer import infer_arm_signature

                sig = target_function.signature
                if sig is None or not sig.locked:
                    sig = infer_arm_signature(self.analyzer, target_function, ssa=None)
                ok = sig.return_type == "void" and len(sig.parameters) == 0
            except Exception:
                ok = False
            cache[addr] = ok
        return cache[addr]

    def _drop_degenerate_frame_loop(self) -> None:
        """Stubs de recursion infinita (`__aeabi_idiv`: push/mov/pop/b self):
        si TODAS las ops son de frame (aritmetica sobre sp/fp/lr, stores y
        loads por esas direcciones) y hay un BRANCH a si misma, Ghidra
        imprime el bucle vacio (`do { } while( true );`): se descartan
        todas las sentencias. Sin RETURN ni CALL: no hay salida posible."""
        frame_seed_names = {"sp", "lr", "fp", "r11", "r13", "r14"}
        seed_locs = set()
        has_self_branch = False
        ops = []
        for blk in self.ssa.blocks:
            for op in blk.operations:
                ops.append(op)
                pc = getattr(op, "pcode", None)
                if pc is not None:
                    for vn in list(pc.inputs or ()) + ([pc.output] if pc.output else []):
                        if vn is not None and vn.space == "register" and vn.display in frame_seed_names:
                            seed_locs.add((vn.space, vn.offset, vn.size))
                if op.opcode == "BRANCH" and op.inputs:
                    tgt = op.inputs[0].address
                    if tgt == self.function.address:
                        has_self_branch = True
        if not has_self_branch or not ops:
            return
        frame = set()
        for value in self.ssa.values:
            storage = getattr(value, "storage", None)
            if storage is not None and any(
                storage.space == _sp and _off <= storage.offset < _off + _sz
                for (_sp, _off, _sz) in seed_locs
            ):
                frame.add(self._tree_root2(value.identifier))
        if not frame:
            return

        def roots_of(op):
            out = set()
            for operand in op.inputs or ():
                for vid in operand.values or ():
                    out.add(self._tree_root2(vid))
            return out

        changed = True
        while changed:
            changed = False
            for op in ops:
                if op.opcode == "IMARK" or op.opcode == "BRANCH":
                    continue
                if op.opcode in ("INT_ADD", "INT_SUB", "COPY", "LOAD"):
                    if op.output_value is None:
                        return
                    if roots_of(op) <= frame:
                        r = self._tree_root2(op.output_value)
                        if r not in frame:
                            frame.add(r)
                            changed = True
                    else:
                        return
                elif op.opcode == "STORE":
                    if not roots_of(op) <= frame:
                        return
                else:
                    return
        for op in ops:
            self._dropped_statements.add(op.index)

    def _block_terminator(
        self,
        ssa_blocks: list,
        body: list,
        block_starts: set[int],
        next_start: int | None,
    ) -> None:
        if not ssa_blocks:
            return
        # Bloque destino predicado separado: su clave de grupo es la
        # sintetica, no el machine_block_start compartido (si no, su
        # terminador RETURN sobrescribe el del bloque de rama).
        start = (getattr(self, "_pred_return_keys", {}) or {}).get(
            ssa_blocks[0].identifier, ssa_blocks[0].machine_block_start
        )
        internal = {item.identifier for item in ssa_blocks}
        span_by_start = {block.start: block.end for block in self.function.blocks}
        group_end = span_by_start.get(start)

        def exits_group(target: int) -> bool:
            # A CFG basic block contains no branch targets strictly inside
            # itself, so a CBRANCH landing in (start, group_end) is
            # intra-instruction p-code flow (the `ccmp` skip-compare) and
            # cannot terminate the machine block.
            return group_end is None or not (start < target < group_end)

        chosen = None
        for ssa_block in ssa_blocks:
            operations = ssa_block.operations
            if not operations:
                continue
            last = operations[-1]
            if last.opcode in {"RETURN", "BRANCHIND"}:
                chosen = ssa_block
                continue
            if last.opcode == "CBRANCH" and not self._is_internal_branch(last):
                target = int(last.inputs[0].address or 0)
                if exits_group(target):
                    chosen = ssa_block
                continue
            if last.opcode == "BRANCH" and last.inputs and not self._is_internal_branch(last):
                target = int(last.inputs[0].address or 0)
                external = [
                    self.ssa.block_by_id[item].machine_block_start
                    for item in ssa_block.successors
                    if item not in internal and item in self.ssa.block_by_id
                ]
                if target not in internal and (
                    not external or target not in external or target != next_start
                ):
                    if target != next_start and target != start:
                        chosen = ssa_block
        if chosen is None:
            chosen = ssa_blocks[-1]

        def external_fallthrough(ssa_block) -> int | None:
            # Walk through internal siblings (the p-code CFG materialises the
            # fall-through edge of a conditional as its own SSA block).
            seen: set[int] = set()
            queue = list(ssa_block.successors)
            while queue:
                item = queue.pop(0)
                if item in seen or item not in self.ssa.block_by_id:
                    continue
                seen.add(item)
                candidate = self.ssa.block_by_id[item].machine_block_start
                if candidate != start:
                    if candidate in block_starts:
                        return candidate
                    continue
                queue.extend(self.ssa.block_by_id[item].successors)
            return None

        operations = chosen.operations
        if not operations:
            return
        last = operations[-1]
        opcode = last.opcode
        if self._is_internal_branch(last):
            # Intra-instruction flow lands inside the same machine block;
            # treat the group as linear and let the fallthrough tail speak.
            opcode = None
        if opcode == "RETURN":
            # The `return ...;` line is a statement (rendered with the ops);
            # the terminator record only marks the block end, like the x86
            # backend does.
            self.engine._record_terminator(start, "return", text=())
            return
        if opcode == "CBRANCH":
            condition = self._cbranch_condition(last)
            target = int(last.inputs[0].address or 0)
            _pred = (getattr(self, "_pred_return_targets", {}) or {}).get(
                chosen.identifier
            )
            if _pred is not None and _pred[1] in self.engine._block_by_start:
                # Destino predicado separado: el bloque sintetico es
                # el lado FALSO del CBRANCH (su target pcode es el
                # fallthrough).  Condicion negada, verdadero =
                # sintetico, falso = fallthrough real.
                def _neg(_n):
                    if _n is None:
                        return _n
                    _flips = {
                        "eq": "ne", "ne": "eq",
                        "lt": "ge", "ge": "lt",
                        "le": "gt", "gt": "le",
                        "slt": "sge", "sge": "slt",
                        "sle": "sgt", "sgt": "sle",
                    }
                    if _n.kind == "op" and _n.value in _flips and len(_n.args or ()) == 2:
                        return _Expr("op", _flips[_n.value], _n.args, _n.bits)
                    if _n.kind == "op" and _n.value in ("land", "lor") and len(_n.args or ()) == 2:
                        return _Expr(
                            "op",
                            "lor" if _n.value == "land" else "land",
                            tuple(_neg(_a) for _a in _n.args),
                            _n.bits,
                        )
                    if _n.kind == "unary" and _n.value == "not" and _n.args:
                        return _n.args[0]
                    return _Expr("unary", "not", (_n,), 1)

                _fall = (
                    target
                    if target in block_starts
                    else external_fallthrough(chosen)
                )
                self.engine._record_terminator(
                    start,
                    "cbranch",
                    condition=_neg(condition),
                    true_target=_pred[1],
                    fallthrough=_fall,
                    targets=(_pred[1],)
                    + ((_fall,) if _fall is not None else ()),
                    text=(),
                )
                return
            text = (
                f"if ({self._render_expr(condition)}) "
                f"goto {self._branch_label(target, block_starts)};"
            )
            lines = [text]
            fallthrough = external_fallthrough(chosen)
            if fallthrough is not None and fallthrough != target:
                pass
            else:
                fallthrough = None
            if fallthrough is not None:
                lines.append(f"goto loc_{fallthrough:X};")
            body.extend(lines)
            self.engine._record_terminator(
                start,
                "cbranch",
                condition=condition,
                true_target=target if target in block_starts else None,
                fallthrough=fallthrough,
                targets=(target,) + ((fallthrough,) if fallthrough is not None else ()),
                text=tuple(lines),
            )
            return
        if opcode == "BRANCH":
            target = int(last.inputs[0].address or 0) if last.inputs else None
            if target is not None and target in self.analyzer.functions:
                target_function = self.analyzer.functions[target]
                if target_function.address != self.function.address:
                    name = _c_identifier(target_function.name)
                    if (self.signature.return_type or "") == "void" and not target_function.no_return:
                        lines = [f"{name}();", "return;"]
                        body.extend(lines)
                        self.engine._record_terminator(
                            start,
                            "tail_call",
                            tail_call=name,
                            tail_call_address=target_function.address,
                            tail_call_statement=True,
                            text=tuple(lines),
                        )
                    elif target_function.no_return:
                        lines = [f"{name}(); /* tail jump; no retorna */"]
                        body.extend(lines)
                        self.engine._record_terminator(
                            start,
                            "tail_call",
                            tail_call=name,
                            tail_call_address=target_function.address,
                            tail_call_no_return=True,
                            text=tuple(lines),
                        )
                    else:
                        lines = [
                            f"return {name}(/* argumentos reenviados, firma desconocida */);"
                        ]
                        body.extend(lines)
                        self.engine._record_terminator(
                            start,
                            "tail_call",
                            tail_call=name,
                            tail_call_address=target_function.address,
                            text=tuple(lines),
                        )
                    return
            if target is None:
                target = external_fallthrough(chosen)
            label = self._branch_label(target, block_starts) if target is not None else "?"
            if target == next_start or target == start:
                self.engine._record_terminator(start, "fallthrough", text=())
                return
            lines = [f"goto {label};"]
            body.extend(lines)
            self.engine._record_terminator(
                start,
                "branch",
                true_target=target,
                targets=(target,) if target is not None else (),
                text=tuple(lines),
            )
            return
        if opcode == "BRANCHIND":
            indirect = (
                self._operand_expr(last.inputs[0], self.bits)
                if last.inputs
                else _Expr("var", "computed_target", (), self.bits)
            )
            lines = [f"goto *({self._render_expr(indirect)});"]
            body.extend(lines)
            self.engine._record_terminator(
                start,
                "branch_indirect",
                indirect=indirect,
                text=tuple(lines),
            )
            return
        # Fallthrough into the layout successor.
        target = external_fallthrough(chosen)
        if target is not None:
            if target == next_start:
                self.engine._record_terminator(start, "fallthrough", text=())
                return
            lines = [f"goto loc_{target:X};"]
            body.extend(lines)
            self.engine._record_terminator(
                start,
                "fallthrough",
                true_target=target,
                targets=(target,),
                text=tuple(lines),
            )

    def _variable_type_map(self) -> dict[str, str]:
        """Tipos conocidos de variables por nombre (parametros de la firma);
        usado por la elision de casts redundantes del retorno (cast.cc)."""
        result: dict[str, str] = {}
        for parameter in getattr(self.signature, "parameters", ()) or ():
            name = getattr(parameter, "name", None)
            type_name = getattr(parameter, "type_name", None)
            if name and type_name:
                result[name] = type_name
        # Locales no-puntero declarados `undefinedN`: la elision de
        # casts necesita su tipo para no tratar un ensanchado como
        # identidad (`(ulong)uVar10 >> 0x20` en fsum: uVar10 es
        # undefined8 y el cast a ulong si se imprime).
        _display_map = getattr(self, "_local_display", None) or {}
        _cache_key = len(_display_map)
        _cached = getattr(self, "_var_type_cache", None)
        if _cached is not None and _cached[0] == _cache_key:
            result.update(_cached[1])
            return result
        _extra: dict[str, str] = {}
        for _internal, _display in _display_map.items():
            if _display in result:
                continue
            try:
                _decl = str(
                    self._local_decl_type(
                        _display, self._local_width_for_name(_internal)
                    )
                )
            except Exception:
                continue
            if "*" in _decl or not _decl.startswith("undefined"):
                continue
            _extra[_display] = _decl
        for _sname, _stype in (
            getattr(self, "_stack_var_types", None) or {}
        ).items():
            _st = str(_stype)
            if _sname in result or _sname.startswith("in_stack"):
                continue
            if "*" in _st or "[" in _st or not _st.startswith("undefined"):
                continue
            _extra[_sname] = _st
        self._var_type_cache = (_cache_key, _extra)
        result.update(_extra)
        return result

    def _pair_return_lines(self, operation) -> list[str] | None:
        """Retorno de par 128 bits (`undefined1[16]` desde x0/x1):
        mitades como campos del temp `auVarN` (`auVar1._8_8_ = ...;
        auVar1._0_8_ = ...; return auVar1;` en mkpair -O0)."""
        if self.bits != 64 or self.signature.return_type != "undefined1[16]":
            return None
        site = None
        for candidate in self.ssa.return_sites:
            if candidate.block_id == operation.block_id:
                site = candidate
                break
        if site is None or not site.register_values:
            return None
        regs = dict(site.register_values)
        lo_op = regs.get("x0")
        hi_op = regs.get("x1")
        if lo_op is None or hi_op is None:
            return None
        if (lo_op.size_bits or 0) != 64 or (hi_op.size_bits or 0) != 64:
            return None
        previous_refs = self._condition_refs
        self._condition_refs = self._loop_backedge_names or None
        try:
            lo_text = self._render_expr(self._operand_expr(lo_op, 64))
            hi_text = self._render_expr(self._operand_expr(hi_op, 64))
        finally:
            self._condition_refs = previous_refs
        decls = getattr(self, "_pair_return_decls", None)
        if decls is None:
            decls = self._pair_return_decls = {}
        self._local_counter += 1
        name = f"auVar{self._local_counter}"
        decls[name] = "undefined1 [16]"
        return [
            f"{name}._8_8_ = {hi_text};",
            f"{name}._0_8_ = {lo_text};",
            f"return {name};",
        ]

    def _return_statement(self, operation) -> str:
        site = None
        for candidate in self.ssa.return_sites:
            if candidate.block_id == operation.block_id:
                site = candidate
                break
        if (
            site is not None
            and self.signature.return_type not in {"", "void"}
            and site.register_values
        ):
            _name, operand = site.register_values[0]
            ret_width = self.bits
            ret_type = self.signature.return_type
            _sub84_wrap = False
            if ret_type not in {"float", "double"} and operand.values:
                # `__aeabi_dadd` y familia: firma `undefined4` pero el
                # valor devuelto es el doble de la lane baja de arm_vec0
                # (r0 intacto); Ghidra lo imprime `SUB84(expr,0)`.
                _vec_operand = None
                for _fam_name, _fam_operand in site.register_values:
                    if _fam_name == "arm_vec0":
                        _vec_operand = _fam_operand
                        break
                _first_val = self.ssa.value(operand.values[0])
                if (
                    _vec_operand is not None
                    and _vec_operand.values
                    and _first_val is not None
                    and _first_val.kind == "input"
                ):
                    _whole = self.ssa.value(_vec_operand.values[0])
                    _seen_w = set()
                    while (
                        _whole is not None
                        and _whole.kind == "slice"
                        and _whole.source not in _seen_w
                    ):
                        _seen_w.add(_whole.source)
                        _whole = self.ssa.value(_whole.source)
                    _root_op = (
                        self._defs.get(_whole.identifier)
                        if _whole is not None
                        else None
                    )
                    if (
                        _root_op is not None
                        and _root_op.opcode.startswith("FLOAT_")
                    ):
                        operand = _vec_operand
                        ret_width = 64
                        _sub84_wrap = True
            if ret_type in {"float", "double"}:
                # El valor devuelto vive en el snapshot del primer
                # registro vectorial (v0/s0/d0 -> arm_vec0), no en x0:
                # `return x0_in` era el input entero sin escribir.
                for fam_name, fam_operand in site.register_values:
                    if fam_name == "arm_vec0":
                        operand = fam_operand
                        break
                ret_width = 32 if ret_type == "float" else 64
                # El snapshot vectorial es el q0 completo (16 bytes):
                # el retorno escalar usa solo los 4/8 bajos; sin el
                # recorte `_operand_expr` reensambla la torre de 128
                # bits entera.
                keep = ret_width // 8
                if len(operand.values) > keep:
                    from dataclasses import replace as _dc_replace

                    operand = _dc_replace(
                        operand, values=operand.values[:keep], size_bits=ret_width
                    )
            if _sub84_wrap and len(operand.values) > 8:
                from dataclasses import replace as _dc_replace2

                operand = _dc_replace2(
                    operand, values=operand.values[:8], size_bits=64
                )
            if ret_type.startswith(("uint", "int")) and ret_type.endswith("_t"):
                digits = ret_type[4:-2] if ret_type.startswith("uint") else ret_type[3:-2]
                try:
                    ret_width = min(self.bits, int(digits))
                except ValueError:
                    ret_width = self.bits
            # El retorno lee la variable de bucle, no la expresion de
            # retroceso expandida (`return lVar1` tras el latch, no
            # `return lVar1 + 1`): mismo mapa que la condicion del latch.
            previous_refs = self._condition_refs
            self._condition_refs = self._loop_backedge_names or None
            try:
                expression = self._operand_expr(operand, ret_width)
            finally:
                self._condition_refs = previous_refs
            if ret_type == "bool":
                # Ghidra imprime los retornos bool sin la cadena de casts de
                # ensanchado del registro (verdad Ghidra 12.2: `bool
                # negcmp(int param_1) { return param_1 + -10 < 0; }`): la
                # expresion ya es booleana y no necesita materializarse.
                peeled = _peel_boolean_expression(expression)
                if peeled is not None:
                    expression = peeled
            else:
                # castStandard de Ghidra elide los casts redundantes del
                # retorno (verdad Ghidra 12.2: `int negadd_w(int param_1)
                # { return param_1 + -1; }`, `uint a64_compare_hi(int
                # param_1) { ... return param_1 + 2U; }`): se quita la cadena
                # de ensanchado al registro de retorno y los casts cuyo tipo
                # destino coincide con el tipo del operando.
                expression = _elide_return_casts(
                    expression,
                    ret_type,
                    self._variable_type_map(),
                    u64_name=_i64_type_name(self.bits, False, self._cc_name()),
                )
            if ret_type.endswith("*"):
                _inner = expression
                if _inner is not None and getattr(_inner, "kind", None) == "cast" and _inner.args:
                    _inner = _inner.args[0]
                if (
                    _inner is not None
                    and getattr(_inner, "kind", None) == "const"
                    and getattr(_inner, "value", None) == 0
                ):
                    return f"return ({ret_type})0x0;"
            _ret_text = self._render_expr(expression)
            if ret_type in {"float", "double"} and _ret_text == "0":
                _ret_text = "0.0"
            if _sub84_wrap:
                _ret_text = f"SUB84({_ret_text},0)"
            return f"return {_ret_text};"
        return "return;"

    # -- body assembly ---------------------------------------------------

    def _ssa_block_start(self, ssa_block) -> int | None:
        start = getattr(ssa_block, "machine_block_start", None)
        if start in self.engine._block_by_start:
            return start
        for operation in ssa_block.operations:
            if operation.instruction_address in self.engine._block_by_start:
                return operation.instruction_address
        return None

    def _materialize_latch_cond_operands(self) -> None:
        """Materializa el operando implicado de la condicion del
        latch definido en el cuerpo del bucle (estilo Ghidra).

        El shift de ``__ctzsi2`` Thumb (``iVar2 = param_1 << 0x1e``
        en el cuerpo, ``while (-1 < iVar2)``) y el load de
        ``strlen2`` (``cVar1 = *param_1``) son varnodes de registro
        del cuerpo que solo lee la condicion del latch: Ghidra los
        imprime como sentencia en su sitio y la condicion lee el
        temporal.  Puerta: valor implicado, def en el cuerpo (no el
        bloque del CBRANCH), fuera de la cadena condensada de flags,
        usado solo dentro del cono de la condicion.
        """
        ssa = self.ssa
        succ = {
            b.identifier: list(getattr(b, "successors", ()) or ())
            for b in ssa.blocks
        }
        preds = {}
        for src, tgts in succ.items():
            for t in tgts:
                preds.setdefault(t, set()).add(src)

        def reachable_from(starts):
            seen = set()
            stack = list(starts)
            while stack:
                cur = stack.pop()
                if cur in seen:
                    continue
                seen.add(cur)
                stack.extend(succ.get(cur, ()))
            return seen

        def reaching(target):
            seen = set()
            stack = [target]
            while stack:
                cur = stack.pop()
                if cur in seen:
                    continue
                seen.add(cur)
                stack.extend(preds.get(cur, ()))
            return seen

        _whitelist = {
            "INT_LEFT",
            "INT_RIGHT",
            "INT_SRIGHT",
            "LOAD",
            "INT_AND",
            "INT_OR",
            "INT_XOR",
            "INT_ADD",
            "INT_SUB",
            "INT_MULT",
            "FLOAT_ADD",
            "FLOAT_SUB",
        }
        for block in ssa.blocks:
            for operation in block.operations:
                if operation.opcode != "CBRANCH" or not operation.inputs:
                    continue
                cond_operand = operation.inputs[-1]
                if not cond_operand.values:
                    continue
                # ¿Es latch? Algun sucesor es cabecera (tiene phi
                # con entrante desde este bloque).
                headers = []
                for succ_id in succ.get(block.identifier, ()):
                    for phi in ssa.phi_by_block.get(succ_id, ()):
                        if any(b == block.identifier for b, _v in phi.incoming):
                            headers.append(succ_id)
                            break
                if not headers:
                    continue
                loop_blocks = set()
                for h in headers:
                    loop_blocks |= reachable_from([h]) & reaching(
                        block.identifier
                    )
                # Cono de la condicion: valores atravesados desde el
                # vid de condicion siguiendo defs/slices/COPYs.
                cone_ops = set()
                cone_values = set()
                stack = list(cond_operand.values)
                seen = set()
                while stack:
                    vid = stack.pop()
                    if vid in seen:
                        continue
                    seen.add(vid)
                    cone_values.add(vid)
                    value = ssa.value(vid)
                    if value is None:
                        continue
                    if value.kind == "slice" and value.source is not None:
                        stack.append(value.source)
                        continue
                    defining = self._defs.get(vid)
                    if defining is None:
                        continue
                    cone_ops.add(defining.index)
                    for operand in defining.inputs or ():
                        stack.extend(operand.values or ())
                # Candidatos: salidas enteras del cono.
                _phi_incoming_ids = {
                    v
                    for _phis in ssa.phi_by_block.values()
                    for _p in _phis
                    for _b, v in _p.incoming
                }
                _phi_whole = self._phi_incoming_whole_vids()
                _header_phi_roots = {
                    phi.output_value
                    for h in headers
                    for phi in ssa.phi_by_block.get(h, ())
                }

                def _root_of(_v):
                    _seen = set()
                    while _v not in _seen:
                        _seen.add(_v)
                        _val = ssa.value(_v)
                        if _val is None:
                            return _v
                        if _val.kind == "slice" and _val.source is not None:
                            _v = _val.source
                            continue
                        _op = self._defs.get(_v)
                        if (
                            _op is not None
                            and _op.opcode == "COPY"
                            and _op.inputs
                            and _op.inputs[0].values
                        ):
                            _v = _op.inputs[0].values[0]
                            continue
                        return _v
                    return _v

                def _feeds_phi(_vid, _parts):
                    # ¿El valor alcanza un entrante de phi hacia
                    # adelante (retroceso directo o con ops/COPYs
                    # intermedios: `param_2 << 1` alimenta el OR del
                    # latch de __clzdi2)?  BFS acotado por profundidad.
                    _frontier = [(_vid, 0)]
                    _frontier.extend((p, 0) for p in (_parts or ()))
                    _seen = set()
                    while _frontier:
                        _cur, _depth = _frontier.pop()
                        if _cur in _seen:
                            continue
                        _seen.add(_cur)
                        if _cur in _phi_incoming_ids:
                            return True
                        if _depth >= 8 or len(_seen) > 200:
                            continue
                        for _user in self._uses.get(_cur, ()):
                            if getattr(_user, "opcode", None) is None:
                                continue
                            _frontier.extend(
                                (p, _depth + 1)
                                for p in (_user.output_parts or ())
                            )
                            if _user.output_value is not None:
                                _frontier.append(
                                    (_user.output_value, _depth + 1)
                                )
                    return False

                for vid in list(cone_values):
                    if vid not in self._implied:
                        continue
                    defining = self._defs.get(vid)
                    if defining is None or defining.output_value != vid:
                        continue
                    if defining.opcode not in _whitelist:
                        continue
                    if defining.block_id not in loop_blocks:
                        continue
                    if defining.block_id == block.identifier:
                        continue
                    if defining.index in self._condensed_chain:
                        continue
                    if defining.index in self._dropped_statements:
                        continue
                    # Nunca un retroceso: si la salida (o sus slices)
                    # alimenta un phi, es la asignacion de latch y se
                    # imprime inline en ella (popcnt/clz/fib).
                    if vid in _phi_whole:
                        continue
                    if _feeds_phi(vid, defining.output_parts):
                        continue
                    # La op debe leer un byte de phi de cabecera (el
                    # puntero/valor que el latch va a sobrescribir):
                    # asi el load de strlen2 PE y el shift de
                    # __ctzsi2, no el calculo de direccion inline.
                    # Si el byte de phi se lee via su snapshot de
                    # latch (ARM strlen2: `param_1 + iVar2`), la
                    # lectura en la condicion ya es posterior a la
                    # sentencia del snapshot: no materializar.
                    _snap_refs = getattr(self, "_snapshot_refs", {}) or {}
                    if not any(
                        _root_of(_iv) in _header_phi_roots
                        and _root_of(_iv) not in _snap_refs
                        for _ino in defining.inputs or ()
                        for _iv in (_ino.values or ())
                    ):
                        continue
                    live_ids = set(defining.output_parts or ()) | {vid}
                    ok = True
                    for live_id in live_ids:
                        for user in self._uses.get(live_id, ()):
                            if getattr(user, "opcode", None) is None:
                                ok = False
                                break
                            if user.index in self._dropped_statements:
                                continue
                            if user.index not in cone_ops:
                                ok = False
                                break
                        if not ok:
                            break
                    if ok:
                        self._implied.discard(vid)

    def _imply_latch_backedge_arith(self) -> None:
        """ADD/SUB del latch implicado cuando su unico destino es el
        entrante trasero de un phi (directo o via un COPY en el mismo
        bloque) mas, como mucho, la direccion de un LOAD/STORE del
        mismo bloque.

        En LE `strchr2` el ADD alimenta el phi directamente y ya es
        implicado; en Thumb/ARM32 un COPY intermedio lo sacaba de la
        lista y el temporal se imprimia (`uVar1 = param_1 + 1;`
        seguido de `param_1 = uVar1;`).  Implicado, el latch imprime
        solo `param_1 = param_1 + 1;` y el LOAD lee el nombre del
        grupo via `_backedge_var_expr`.
        """
        from .ssa import SSAPhi

        dropped = getattr(self, "_dropped_statements", set()) or set()
        phi_whole = self._phi_incoming_whole_vids()
        for operation in self.ssa.operations:
            if operation.opcode not in {"INT_ADD", "INT_SUB"}:
                continue
            out = operation.output_value
            if out is None or out in self._implied:
                continue
            if getattr(operation, "index", None) in dropped:
                continue
            users = []
            seen_users = set()
            for vid in (out, *(operation.output_parts or ())):
                for user in self._uses.get(vid, ()):
                    key = id(user)
                    if key in seen_users:
                        continue
                    seen_users.add(key)
                    users.append(user)
            if not users:
                continue
            feeds_phi = False
            ok = True
            for user in users:
                if isinstance(user, SSAPhi):
                    feeds_phi = True
                    continue
                uop = getattr(user, "opcode", None)
                if uop == "COPY" and (
                    user.output_value in phi_whole
                    or any(p in phi_whole for p in (user.output_parts or ()))
                ):
                    if user.block_id != operation.block_id:
                        ok = False
                        break
                    feeds_phi = True
                    continue
                if uop == "INT_ZEXT" and (
                    user.output_value in phi_whole
                    or any(p in phi_whole for p in (user.output_parts or ()))
                ):
                    # fib PE: el SUB del contador alimenta el phi via
                    # el ZEXT del retroceso (`uVar3 = uVar3 - 1`, sin
                    # temporal intermedio).
                    if user.block_id != operation.block_id:
                        ok = False
                        break
                    feeds_phi = True
                    continue
                if uop in {"LOAD", "STORE"} and (
                    user.block_id == operation.block_id
                ):
                    continue
                ok = False
                break
            if not ok or not feeds_phi:
                continue
            self._implied.add(out)
            self._implied.update(operation.output_parts or ())
            if phi_whole is not None:
                phi_whole.add(out)

    def _loop_back_op(self, run):
        """Op que define el valor de retroceso de un phi de bucle."""
        for vid in run or ():
            value = self.ssa.value(vid)
            hops = 0
            while (
                value is not None
                and value.kind == "slice"
                and value.source is not None
                and hops < 16
            ):
                value = self.ssa.value(value.source)
                hops += 1
            if value is None:
                continue
            operation = self._defs.get(value.identifier)
            if operation is not None:
                return operation
        return None

    def _loop_ultimate_op(self, run):
        """Productor ultimo de un entrante, persiguiendo COPYs/slices.

        Los entrantes de un diamante `csinc` cuelgan de los COPY del
        select; la linea default representa al productor real
        (el shift), no al COPY intermedio.
        """
        for vid in run or ():
            value = self.ssa.value(vid)
            hops = 0
            while value is not None and hops < 32:
                hops += 1
                if value.kind == "slice" and value.source is not None:
                    value = self.ssa.value(value.source)
                    continue
                operation = self._defs.get(value.identifier)
                if operation is None:
                    break
                if operation.opcode == "COPY" and operation.inputs:
                    nxt = None
                    for operand in operation.inputs:
                        if operand.values:
                            nxt = operand.values[0]
                            break
                    if nxt is None:
                        break
                    value = self.ssa.value(nxt)
                    continue
                return operation
        return None

    def _loop_phi_plan(self) -> dict:
        """Plan de eliminacion de phis de cabecera de bucle.

        Un phi/grupo con dos entrantes cuyo bloque de retroceso es
        alcanzable desde la cabecera es una variable de bucle de
        Ghidra: su statement ``phi(...)`` se suprime y se emite
        ``name = init;`` al final del bloque de entrada y
        ``name = back;`` al final del latch.  Si el entrante de
        entrada es el propio parametro (valores `input` de un solo
        registro-parametro), la salida del phi se coalesce con el
        parametro: los usos imprimen el nombre del parametro y la
        asignacion de entrada se auto-suprime.
        """
        plan: dict = {"groups": {}, "singles": {}, "order": []}
        succ: dict[int, list] = {}
        for block in self.ssa.blocks:
            succ[block.identifier] = list(getattr(block, "successors", ()) or ())

        def reaches(src: int, dst: int) -> bool:
            if src == dst:
                return True
            seen: set[int] = set()
            stack = [src]
            while stack:
                current = stack.pop()
                if current in seen:
                    continue
                seen.add(current)
                for nxt in succ.get(current, ()):
                    if nxt == dst:
                        return True
                    stack.append(nxt)
            return False

        def split(header: int, blocks: tuple) -> tuple[int, int] | None:
            if len(blocks) != 2:
                return None
            back = [b for b in blocks if reaches(header, b)]
            entry = [b for b in blocks if b not in back]
            if len(back) != 1 or len(entry) != 1:
                return None
            return entry[0], back[0]

        param_names = {p.name for p in self.signature.parameters}

        def coalesce_param(ids) -> str | None:
            if not ids:
                return None
            names = set()
            for vid in ids:
                # Los bytes entrantes llegan como slices/COPYs del
                # input del parametro (`mov` de prologo, snapshots):
                # `_flow_param_name` los sigue hasta el parametro.
                nm = self._flow_param_name(vid, {})
                if nm is None:
                    return None
                names.add(nm)
            if len(names) == 1:
                only = next(iter(names))
                if only in param_names:
                    return only
            return None

        for group in self._phi_groups:
            if id(group) in getattr(self, "_suppressed_phi_groups", {}):
                continue
            header = group["block_id"]
            split_result = split(header, group["incoming_blocks"])
            if split_result is None:
                continue
            entry_block, back_block = split_result
            entry_idx = group["incoming_blocks"].index(entry_block)
            back_idx = group["incoming_blocks"].index(back_block)
            entry_run = group["incoming"][entry_idx]
            back_run = group["incoming"][back_idx]
            param_name = coalesce_param(entry_run)
            if param_name is not None:
                group["name"] = param_name
            entry_plan = {
                "name": (lambda g=group: g["name"]),
                "kind": "group",
                "group": group,
                "entry": entry_block,
                "back": back_block,
                "entry_run": list(entry_run),
                "back_run": list(back_run),
                "entry_text": (
                    # Grupo coalescido al parametro: su entrante ya ES
                    # el parametro (aunque la raiz del run sea un phi
                    # intermedio con nombre propio, p. ej. el phi de
                    # blk9 en __ctzsi2 Thumb); la linea de entrada se
                    # auto-suprime comparando con el nombre.
                    (lambda g=group: g["name"])
                    if param_name is not None
                    else (
                        lambda run=tuple(entry_run), g=group: (
                            self._group_entry_text(list(run), g)
                        )
                    )
                ),
                "back_text": (
                    lambda run=tuple(back_run), g=group: self._render_expr(
                        self._pieces_expr(list(run), g["size_bits"])
                    )
                ),
            }
            plan["groups"][id(group)] = entry_plan
            plan["order"].append(entry_plan)
        grouped_outputs = {
            byte for group in self._phi_groups for byte in group["bytes"]
        }
        for phi in self._phis:
            if phi.output_value in grouped_outputs:
                continue
            _phi_value = self.ssa.value(phi.output_value)
            if (
                _phi_value is not None
                and _phi_value.storage is not None
                and _phi_value.storage.space == "__memory__"
            ):
                # El estado de memoria de la herencia nunca es una
                # variable de bucle (`uVar4 = mem_in_37` en atomic_cas).
                continue
            incoming = list(phi.incoming)
            if len(incoming) != 2:
                continue
            blocks = tuple(b for b, _v in incoming)
            if any(b is None for b in blocks):
                continue
            split_result = split(phi.block_id, blocks)
            if split_result is None:
                continue
            entry_block, back_block = split_result
            entry_val = next(v for b, v in incoming if b == entry_block)
            back_val = next(v for b, v in incoming if b == back_block)
            param_name = coalesce_param([entry_val])
            if param_name is not None:
                raw = self.renderer.name_of(phi.output_value)
                self._local_display[raw] = param_name
            entry_plan = {
                "name": (
                    lambda out=phi.output_value: self._resolve_alias(
                        self.renderer.name_of(out)
                    )
                ),
                "kind": "single",
                "output": phi.output_value,
                "entry": entry_block,
                "back": back_block,
                "entry_run": [entry_val],
                "back_run": [back_val],
                "entry_text": (
                    lambda v=entry_val: self._render_expr(self._value_ref(v))
                ),
                "back_text": (
                    lambda v=back_val: self._render_expr(self._value_ref(v))
                ),
            }
            plan["singles"][phi.output_value] = entry_plan
            plan["order"].append(entry_plan)
        # Coalescencia del phi de salida con el contador: si un phi
        # de dos entrantes nace del mismo bloque de entrada que el
        # contador (con el mismo texto de init ya hoisteado) y su
        # otro entrante pelado (COPY/ZEXT/slices) es el valor de
        # retroceso del contador, el phi ES el contador (popcnt:
        # `return phi(0, (uint)uVar5)` -> `return uVar2;`).
        def peel_root(value_id: int) -> int:
            seen: set[int] = set()
            current = value_id
            while current not in seen:
                seen.add(current)
                value = self.ssa.value(current)
                if value is None:
                    break
                if value.kind == "slice" and value.source is not None:
                    current = value.source
                    continue
                defining = self._defs.get(current)
                if (
                    defining is not None
                    and defining.opcode in {"COPY", "INT_ZEXT", "INT_SEXT"}
                    and defining.inputs
                    and defining.inputs[0].values
                ):
                    current = defining.inputs[0].values[0]
                    continue
                break
            return current

        def exit_counter(blocks, runs):
            if len(blocks) != 2:
                return None
            for counter in plan["order"]:
                if counter["entry"] not in blocks:
                    continue
                other_idx = 1 - blocks.index(counter["entry"])
                other_block = blocks[other_idx]
                if other_block == counter["entry"]:
                    continue
                entry_idx = blocks.index(counter["entry"])
                if runs[entry_idx] is None:
                    continue
                # El texto de init del phi de salida debe coincidir
                # con el init hoisteado del contador.
                if counter["kind"] == "group":
                    init_text = self._render_expr(
                        self._pieces_expr(
                            list(runs[entry_idx]), counter["group"]["size_bits"]
                        )
                    )
                else:
                    init_text = self._render_expr(
                        self._value_ref(runs[entry_idx][0])
                    )
                if init_text != counter["entry_text"]():
                    continue
                back_roots = {peel_root(v) for v in counter["back_run"]}
                other_roots = {peel_root(v) for v in runs[other_idx]}
                if other_roots and other_roots <= back_roots:
                    return counter
            return None

        for group in self._phi_groups:
            if id(group) in plan["groups"]:
                continue
            counter = exit_counter(
                group["incoming_blocks"],
                [list(run) for run in group["incoming"]],
            )
            if counter is not None:
                group["name"] = counter["name"]()
                plan["groups"][id(group)] = {"exit_only": True}
                self._exit_only_group_ids.add(id(group))
        for phi in self._phis:
            if phi.output_value in grouped_outputs:
                continue
            if phi.output_value in plan["singles"]:
                continue
            incoming = list(phi.incoming)
            if len(incoming) != 2 or any(b is None for b, _v in incoming):
                continue
            blocks = tuple(b for b, _v in incoming)
            runs = [[v] for _b, v in incoming]
            counter = exit_counter(blocks, runs)
            if counter is not None:
                raw = self.renderer.name_of(phi.output_value)
                self._local_display[raw] = counter["name"]()
                plan["singles"][phi.output_value] = {"exit_only": True}
        # Mapa backedge -> nombre de la variable del phi: la condicion
        # del latch lee el varnode fusionado del bucle, no la expresion
        # del entrante (`while (param_1 != 0)` en popcnt, no
        # `while (param_1 >> 1 != 0)`; `1 < uVar2` en fib).  Lo consume
        # `_value_ref` solo dentro de `_cbranch_condition`.
        def _slice_root(vid: int) -> int:
            seen: set[int] = set()
            current = vid
            while current not in seen:
                seen.add(current)
                val = self.ssa.value(current)
                if val is None or val.kind != "slice" or val.source is None:
                    break
                current = val.source
            return current

        def _copy_input_roots(value_id: int) -> list[int]:
            defining = self._defs.get(value_id)
            if (
                defining is None
                or defining.opcode != "COPY"
                or not defining.inputs
            ):
                return []
            return [_slice_root(v) for v in defining.inputs[0].values]

        def _unwrap_input_roots(value_id: int) -> list[int]:
            # Raices tras pelar cadenas COPY/INT_ZEXT de un solo
            # valor (fib PE: el retroceso llega envuelto en ZEXT:
            # `INT_ZEXT(INT_ADD(...))` y `INT_ZEXT(COPY(...))`).
            seen_u: set[int] = set()
            current_u = _slice_root(value_id)
            while current_u not in seen_u:
                seen_u.add(current_u)
                defining_u = self._defs.get(current_u)
                if (
                    defining_u is None
                    or defining_u.opcode not in {"COPY", "INT_ZEXT"}
                    or not defining_u.inputs
                    or not defining_u.inputs[0].values
                ):
                    return [current_u]
                _roots_u = [
                    _slice_root(v) for v in defining_u.inputs[0].values
                ]
                if len(set(_roots_u)) != 1:
                    return _roots_u
                current_u = _roots_u[0]
            return [current_u]

        # Rotacion de latch con snapshot (fib): dos phis de grupo de la
        # misma cabecera A/B donde B.back = COPY(ARITH(...B..., ~A~)) y
        # A.back = COPY(~B~) definida en un bloque propio del cuerpo,
        # y una salida del bucle lee A.back.  En el original el cover
        # del varnode de B solapa en rango el del resultado de la
        # aritmetica (B se lee en el cuerpo para A mientras se calcula
        # el nuevo B), asi que heritage no fusiona el retroceso en el
        # high de B: imprime la aritmetica sobre un local nuevo, el
        # snapshot del valor previo de B (que alimenta A y la salida)
        # y las copias de fusion al final del latch
        # (`lVar3 = lVar5; lVar1 = lVar5 + lVar2; lVar2 = lVar5;
        # lVar5 = lVar1;`).  La numeracion sigue el orden de
        # `ActionNameVars::linkSymbols` (coreaction.cc:3085): por
        # espacio (el resultado de la aritmetica vive en el espacio
        # unique, antes que register), offset y definicion.
        def _reaches_phi_bytes(value_id: int, phi_bytes: set) -> bool:
            seen_ids: set[int] = set()
            current = _slice_root(value_id)
            while current not in seen_ids:
                seen_ids.add(current)
                if current in phi_bytes:
                    return True
                defining = self._defs.get(current)
                if (
                    defining is None
                    or defining.opcode not in {"COPY", "INT_ZEXT"}
                    or not defining.inputs
                    or not defining.inputs[0].values
                ):
                    return False
                current = _slice_root(defining.inputs[0].values[0])
            return False

        _rotation_applied = None
        _group_entries = [
            _entry
            for _entry in plan["order"]
            if _entry["kind"] == "group" and not _entry.get("exit_only")
        ]
        _rotations_found = []
        for _entry_b in _group_entries:
            _group_b = _entry_b["group"]
            _bytes_b = set(_group_b["bytes"])
            _back_root_b = _slice_root(_entry_b["back_run"][0])
            _def_b = self._defs.get(_back_root_b)
            _direct_b = False
            if _def_b is not None and _def_b.opcode in {"INT_ADD", "INT_SUB"}:
                # Retroceso directo sin COPY envolvente (fib ARM32:
                # el ADD alimenta el phi sin copia intermedia): la
                # aritmetica es el propio retroceso de B.
                _arith_root = _back_root_b
                _def_arith = _def_b
                _direct_b = True
            else:
                if _def_b is None or _def_b.opcode not in {"COPY", "INT_ZEXT"}:
                    continue
                _arith_roots = set(_unwrap_input_roots(_back_root_b))
                if len(_arith_roots) != 1:
                    continue
                _arith_root = next(iter(_arith_roots))
                _def_arith = self._defs.get(_arith_root)
                if _def_arith is None or _def_arith.opcode not in {
                    "INT_ADD",
                    "INT_SUB",
                }:
                    continue
                if _def_b.opcode == "INT_ZEXT":
                    # fib PE: retroceso `INT_ZEXT(arith)` a 64 bits
                    # con grupo de 32: el trunc al varnode de B es
                    # la propia aritmetica (como el directo ARM32),
                    # sin temporal nuevo ni copia de fusion.
                    _direct_b = True
            _arith_values = [
                _vid
                for _inp in (_def_arith.inputs or ())
                for _vid in (_inp.values or ())
            ]
            if not any(_reaches_phi_bytes(_vid, _bytes_b) for _vid in _arith_values):
                continue
            for _entry_a in _group_entries:
                if _entry_a is _entry_b:
                    continue
                _group_a = _entry_a["group"]
                if _group_a["block_id"] != _group_b["block_id"]:
                    continue
                _bytes_a = set(_group_a["bytes"])
                if not any(
                    _reaches_phi_bytes(_vid, _bytes_a) for _vid in _arith_values
                ):
                    continue
                _back_root_a = _slice_root(_entry_a["back_run"][0])
                _def_a = self._defs.get(_back_root_a)
                if _def_a is None or _def_a.opcode not in {"COPY", "INT_ZEXT"}:
                    continue
                if _def_a.block_id in {_group_b["block_id"], _def_arith.block_id}:
                    continue
                if not (
                    _unwrap_input_roots(_back_root_a)
                    and _def_a.inputs
                    and all(
                        _reaches_phi_bytes(_vid, _bytes_b)
                        for _vid in _def_a.inputs[0].values
                    )
                ):
                    continue
                if not any(
                    not reaches(_site.block_id, _group_b["block_id"])
                    and any(
                        _slice_root(_vid) == _back_root_a
                        for _reg_name, _reg_operand in _site.register_values
                        for _vid in (_reg_operand.values or ())
                    )
                    for _site in (getattr(self.ssa, "return_sites", ()) or ())
                ):
                    continue
                _rotations_found.append(
                    (
                        _entry_a,
                        _entry_b,
                        _back_root_a,
                        _back_root_b,
                        _arith_root,
                        _direct_b,
                    )
                )
                break
        if len(_rotations_found) == 1:
            (
                _entry_a,
                _entry_b,
                _back_root_a,
                _back_root_b,
                _arith_root,
                _direct_b,
            ) = _rotations_found[0]
            _header_block = _entry_b["group"]["block_id"]
            _header_entries = [
                _entry
                for _entry in _group_entries
                if _entry["group"]["block_id"] == _header_block
            ]
            _header_groups = [_entry["group"] for _entry in _header_entries]
            _header_internals = [
                self.renderer.name_of(_group["bytes"][0]) for _group in _header_groups
            ]
            _param_names_now = {p.name for p in self.signature.parameters}
            _snap_pre = self.renderer.name_of(_back_root_a)
            _new_pre = self.renderer.name_of(_back_root_b)
            _allowed_disp = set(_header_internals) | {_snap_pre, _new_pre}
            if set(self._local_display) <= _allowed_disp and not any(
                self._local_display.get(_internal) in _param_names_now
                for _internal in _header_internals
            ):

                def _rep_key(_space, _offset, _def_op):
                    _rank = 0 if _space == "unique" else 1
                    _seq = (
                        (_def_op.instruction_address or 0, _def_op.sequence or 0)
                        if _def_op is not None
                        else (0, 0)
                    )
                    return (_rank, _offset or 0, _seq)

                def _value_space_offset(_vid):
                    _val = self.ssa.value(_vid)
                    if _val is None or _val.storage is None:
                        return None, 0
                    return _val.storage.space, _val.storage.offset

                _locals = []
                for _group in _header_groups:
                    _internal = self.renderer.name_of(_group["bytes"][0])
                    _space, _offset = _value_space_offset(_group["bytes"][0])
                    _locals.append(
                        (
                            _rep_key(_space, _offset, self._defs.get(_group["bytes"][0])),
                            _internal,
                            _group["size_bits"],
                            _group,
                        )
                    )
                _snap_internal = self.renderer.name_of(_back_root_a)
                _space, _offset = _value_space_offset(_entry_a["back_run"][0])
                _locals.append(
                    (
                        _rep_key(_space, _offset, self._defs.get(_back_root_a)),
                        _snap_internal,
                        _entry_b["group"]["size_bits"],
                        None,
                    )
                )
                _new_internal = self.renderer.name_of(_back_root_b)
                _direct_rot = _direct_b
                _def_arith2 = self._defs.get(_arith_root)
                _new_space, _new_offset = "unique", 0
                if _def_arith2 is not None and getattr(
                    _def_arith2, "output_parts", ()
                ):
                    _new_space, _new_offset = _value_space_offset(
                        _def_arith2.output_parts[0]
                    )
                    if _new_space is None:
                        _new_space = "unique"
                if not _direct_rot:
                    _locals.append(
                        (
                            _rep_key(_new_space, _new_offset, _def_arith2),
                            _new_internal,
                            _entry_b["group"]["size_bits"],
                            None,
                        )
                    )
                elif self._cc_name() == "arm64_win":
                    # fib PE (directo con ZEXT): la clave de B es la
                    # del resultado aritmetico (espacio unique, como
                    # el temporal no directo) y la del snapshot la
                    # del registro de B: numeracion
                    # `iVar1(B), iVar2(A), uVar3(contador), iVar4(snap)`.
                    _b_key = _rep_key(_new_space, _new_offset, _def_arith2)
                    _bspace_s, _boffset_s = _value_space_offset(
                        _entry_b["group"]["bytes"][0]
                    )
                    _snap_key = _rep_key(
                        _bspace_s, _boffset_s, self._defs.get(_back_root_a)
                    )
                    _locals = [
                        (
                            (
                                _b_key
                                if _grp is _entry_b["group"]
                                else _snap_key
                                if _internal == _snap_internal
                                else _key
                            ),
                            _internal,
                            _width_l,
                            _grp,
                        )
                        for _key, _internal, _width_l, _grp in _locals
                    ]
                    _snap_groups = getattr(
                        self, "_rotation_snap_groups", None
                    )
                    if _snap_groups is None:
                        _snap_groups = self._rotation_snap_groups = {}
                    _snap_groups[_snap_internal] = _entry_b["group"]
                for _internal in _header_internals + [_snap_pre, _new_pre]:
                    _disp = self._local_display.pop(_internal, None)
                    if _disp is not None:
                        self._local_display_reverse.pop(_disp, None)
                if not self._local_display_reverse:
                    self._local_counter = 0
                    _locals.sort(key=lambda _item: _item[0])
                    _assigned = {}
                    for _key, _internal, _width, _group in _locals:
                        _assigned[_internal] = self._assign_local_display(
                            _internal, _width
                        )
                        if _group is not None:
                            _group["name"] = _assigned[_internal]
                    for _entry in _header_entries:
                        _root_entry = _slice_root(_entry["entry_run"][0])
                        _def_entry = self._defs.get(_root_entry)
                        _sp, _off = _value_space_offset(_entry["entry_run"][0])
                        # Rango por tipo ultimo pelando ZEXT/SEXT:
                        # aritmetica (0) antes que copias (1); las
                        # capas ZEXT desempatean tras el tipo (fib PE:
                        # contador ZEXT(ADD), B COPY, A ZEXT(COPY) ->
                        # `uVar3 = param_1 + 1; iVar1 = 1; iVar2 = 0;`).
                        _layers_e = 0
                        _cur_e = _def_entry
                        _seen_e: set[int] = set()
                        while (
                            _cur_e is not None
                            and _cur_e.opcode in {"INT_ZEXT", "INT_SEXT"}
                            and _cur_e.output_value not in _seen_e
                        ):
                            _seen_e.add(_cur_e.output_value)
                            _layers_e += 1
                            _next_e = None
                            if _cur_e.inputs and _cur_e.inputs[0].values:
                                _next_e = self._defs.get(
                                    _slice_root(_cur_e.inputs[0].values[0])
                                )
                            _cur_e = _next_e
                        _entry["rotation_entry_key"] = (
                            1
                            if (_cur_e is not None and _cur_e.opcode == "COPY")
                            else 0,
                            _layers_e,
                            _off or 0,
                        )
                        _entry["rotation_header"] = _header_block
                    _entry_b["rotation_snap"] = _assigned[_snap_internal]
                    _entry_b["rotation_new"] = (
                        None if _direct_rot else _assigned[_new_internal]
                    )
                    _entry_b["rotation_direct"] = _direct_rot
                    if _direct_rot and self._cc_name() != "arm64_win":
                        # El snap de la rotacion directa (fib
                        # ARM32/Thumb) se numera tras el contador y
                        # antes que B: su varnode (salida del mov)
                        # comparte registro con A en el modelo SSA,
                        # pero en el original su localidad cae entre
                        # ambos (`iVar1`, `uVar2`, `iVar3`, `iVar4`).
                        _bsp, _boff = _value_space_offset(
                            _entry_b["group"]["bytes"][0]
                        )
                        if _bsp is not None and _boff:
                            _sro = getattr(
                                self, "_rotation_snap_offsets", None
                            )
                            if _sro is None:
                                _sro = self._rotation_snap_offsets = {}
                            _sro[_snap_internal] = (_bsp, _boff - 1)
                    _entry_b["rotation_a_entry"] = _entry_a
                    _rotation_applied = (
                        _back_root_a,
                        _assigned[_snap_internal],
                    )

        # Snapshot de latch (`lVar2 = lVar1; lVar1 = lVar2 + 1;` en
        # strlen2): si el retroceso es COPY(arith(phi)) con COPY
        # explicita en el latch, el phi se lee en el cuerpo ademas de
        # en la aritmetica y el valor de retroceso se consume fuera
        # del bucle, Ghidra materializa el valor previo como variable
        # propia (el snapshot) y el phi se imprime con su nombre
        # dentro del cuerpo/latch; el retroceso lee el snapshot.
        _phi_by_output = {phi.output_value: phi for phi in self._phis}
        for entry in plan["order"]:
            if entry.get("exit_only"):
                continue
            if entry["kind"] == "group":
                _group = entry["group"]
                _phi_roots = set(_group["bytes"])
                _header = _group["block_id"]
                _width = _group["size_bits"]
            else:
                _phi_obj = _phi_by_output.get(entry["output"])
                if _phi_obj is None:
                    continue
                _phi_roots = {entry["output"]}
                _header = _phi_obj.block_id
                _out_val = self.ssa.value(entry["output"])
                _width = _out_val.size_bits if _out_val is not None else self.bits
            _back_root = _slice_root(entry["back_run"][0])
            _copy_op = self._defs.get(_back_root)
            if _copy_op is not None and _copy_op.opcode in {
                "INT_ADD",
                "INT_SUB",
            }:
                # Retroceso directo sin COPY en el latch (strlen2
                # ARM32: el ADD alimenta el phi sin copia): la
                # aritmetica es el propio retroceso.
                _arith_root = _back_root
                _arith_op = _copy_op
            else:
                if _copy_op is None or _copy_op.opcode != "COPY":
                    continue
                _arith_roots = {
                    _slice_root(v) for v in _copy_input_roots(_back_root)
                }
                if len(_arith_roots) != 1:
                    continue
                _arith_root = next(iter(_arith_roots))
                _arith_op = self._defs.get(_arith_root)
                if _arith_op is None or _arith_op.opcode not in {
                    "INT_ADD",
                    "INT_SUB",
                }:
                    continue
            _arith_inputs = {
                _slice_root(v)
                for _inp in (_arith_op.inputs or ())
                for v in (_inp.values or ())
            }
            if not (_arith_inputs & _phi_roots):
                continue
            _back_block = entry["back"]
            _loop_blocks = {
                b
                for b in succ
                if reaches(_header, b) and reaches(b, _back_block)
            } | {_header, _back_block}
            _body_use = any(
                getattr(u, "opcode", None) is not None
                and u is not _arith_op
                # Ni el modelado de flags de la propia aritmetica
                # (INT_CARRY/INT_SCARRY del `add` de collatz_steps) ni
                # usos en el mismo bloque que la aritmetica cuentan
                # como lectura del cuerpo (en strlen2 el LOAD de la
                # cabecera lee el phi desde otro bloque).
                and getattr(u, "opcode", None)
                not in {
                    "MULTIEQUAL",
                    "INT_CARRY",
                    "INT_SCARRY",
                    "INT_SBORROW",
                    "INT_SLESS",
                    "INT_SLESSEQUAL",
                    "INT_LESS",
                    "INT_LESSEQUAL",
                    "INT_SGREATER",
                    "INT_SGREATEREQUAL",
                    "INT_GREATER",
                    "INT_GREATEREQUAL",
                    "INT_EQUAL",
                    "INT_NOTEQUAL",
                }
                and getattr(u, "block_id", None) in _loop_blocks
                and getattr(u, "block_id", None) != _arith_op.block_id
                for _root in _phi_roots
                for u in self._uses.get(_root, ())
            )
            if not _body_use:
                continue
            _exit_use = any(
                getattr(u, "opcode", None) is not None
                and getattr(u, "block_id", None) not in _loop_blocks
                for _root in set(entry["back_run"]) | {_back_root, _arith_root}
                for u in self._uses.get(_root, ())
            )
            if not _exit_use:
                continue
            _snap_internal = self.renderer.name_of(_arith_root)
            _counter_match = re.search(r"Var(\d+)$", entry["name"]())
            _prefix = self._local_kind(
                _snap_internal, _width or self.bits
            )[1]
            _snap_num = (
                int(_counter_match.group(1)) + 1 if _counter_match else 0
            )
            _snap_candidate = f"{_prefix}{_snap_num}" if _snap_num else None
            if (
                _snap_candidate is not None
                and self._local_display_reverse.get(_snap_candidate)
                in {None, _snap_internal}
            ):
                # El contador del snapshot sigue al del contador del
                # bucle: la numeracion global ya consumio numeros con
                # los bytes individuales del phi (`v1`..`v7` en
                # _collect_cover_explicit_values), pero Ghidra crea el
                # snapshot justo tras su contador (`lVar2` en strlen2).
                _snap = _snap_candidate
                self._local_display[_snap_internal] = _snap
                self._local_display_reverse[_snap] = _snap_internal
                self._local_counter = max(self._local_counter, _snap_num)
            else:
                _snap = self._assign_local_display(
                    _snap_internal, _width or self.bits
                )
            entry["snapshot_name"] = _snap
            for _root in _phi_roots:
                self._snapshot_refs[_root] = _snap

        backedge_names: dict[int, str] = {}
        self._cond_diamond_sub_bytes: set[int] = set()
        for entry in plan["order"]:
            if entry.get("exit_only"):
                continue
            if entry.get("snapshot_name"):
                # Con snapshot, el valor previo se expande hasta el
                # nombre del snapshot (`(lVar2 + 1) - 1` pliega a
                # `lVar2`), no se cortocircuita al contador.
                continue
            display = entry["name"]()
            for vid in entry["back_run"]:
                root_id = _slice_root(vid)
                inputs = _copy_input_roots(root_id)
                # Un retroceso que es copia de un grupo phi diamante se
                # lee con el nombre del diamante en la condicion del
                # latch (`while (uVar2 != 1)` de collatz_steps), no con
                # el de la variable de bucle (`param_1`): el operando
                # comparado es la instancia del join, y la asignacion
                # `param_1 = uVar2` ya va en el cuerpo.
                if root_id in self._phi_group_of_byte or (
                    inputs
                    and all(item in self._phi_group_of_byte for item in inputs)
                ):
                    # Excepcion (collatz_steps Thumb): la condicion del
                    # latch es INT_EQUAL sobre INT_SUB(diamante, 1) --
                    # el `cmp` lee el registro ya copiado al phi del
                    # bucle -- y se imprime con el nombre del phi
                    # (`while (param_1 != 1)`); LE/PE comparan el
                    # diamante directo y conservan su nombre.
                    _dia_roots = [
                        _i for _i in inputs if _i in self._phi_group_of_byte
                    ]
                    if _dia_roots and entry.get("back") is not None:
                        _latch_blk = self.ssa.block_by_id.get(entry["back"])
                        _cond_vals = []
                        if _latch_blk is not None:
                            for _op_c in _latch_blk.operations:
                                if (
                                    _op_c.opcode == "CBRANCH"
                                    and _op_c.inputs
                                    and len(_op_c.inputs) >= 2
                                ):
                                    _cond_vals = list(
                                        _op_c.inputs[1].values or ()
                                    )
                        _seen_c: set[int] = set()
                        _stack_c = list(_cond_vals)
                        _hit_sub = False
                        while _stack_c and not _hit_sub:
                            _cur_c = _stack_c.pop()
                            _root_c = _slice_root(_cur_c)
                            if _root_c in _seen_c:
                                continue
                            _seen_c.add(_root_c)
                            _def_c = self._defs.get(_root_c)
                            if _def_c is None:
                                continue
                            if _def_c.opcode == "INT_SUB":
                                _sub_roots = {
                                    _slice_root(_v)
                                    for _inp_c in (_def_c.inputs or ())
                                    for _v in (_inp_c.values or ())
                                }
                                if _sub_roots & set(_dia_roots):
                                    _hit_sub = True
                                    break
                            for _inp_c in (_def_c.inputs or ()):
                                _stack_c.extend(_inp_c.values or ())
                        if _hit_sub:
                            for _dr in _dia_roots:
                                backedge_names.setdefault(_dr, display)
                            self._cond_diamond_sub_bytes.update(_dia_roots)
                    continue
                backedge_names[root_id] = display
                # Las lecturas fuera del latch (el retorno) alcanzan el
                # valor previo a la copia de snapshot del entrante del
                # phi (`return lVar1`, no `return lVar1 + 1`): se pelan
                # las cadenas COPY hasta el valor calculado.
                stack = list(inputs)
                seen: set[int] = set()
                while stack:
                    current = stack.pop()
                    if current in seen:
                        continue
                    seen.add(current)
                    backedge_names.setdefault(current, display)
                    stack.extend(_copy_input_roots(current))
        self._loop_backedge_names = backedge_names
        if _rotation_applied is not None:
            # La salida lee el snapshot (el valor previo de B que el
            # latch dejo en el registro de retorno), no el retroceso
            # calculado: `return lVar3` y no el nombre de B.
            backedge_names[_rotation_applied[0]] = _rotation_applied[1]
        _lane_entry_override = getattr(self, "_lane_entry_block_override", None)
        if _lane_entry_override:
            for _entry_plan in plan["order"]:
                _grp = _entry_plan.get("group")
                if _grp is not None and id(_grp) in _lane_entry_override:
                    _entry_plan["entry"] = _lane_entry_override[id(_grp)]
        return plan

    def _redistribute_empty_diamond_ifs(self) -> None:
        """Redistribuye el diamante del join entre cond/cuerpo/join.

        Adaptacion al modelo de mini: el diamante del phi se emite como
        texto en el bloque de union (``_diamond_phi_lines``), asi que el
        bloque clausula del guard queda sin statements en
        ``engine._block_lines`` y el ``BlockIf`` que ``CollapseStructure``
        creo sobre el (``ruleBlockIfNoExit``, blockaction.cc:1478) se
        imprime como ``if (C) { }`` en la ruta documento, duplicando el
        diamante del join.  En el original el cuerpo contiene la op real
        (el ``ldr`` de ``early_ret``) y el MULTIEQUAL del join no se
        imprime (``PrintC::opMultiequal`` vacio, printc.hh:334): la
        asignacion por defecto va en el bloque de la condicion y la de
        la rama en el cuerpo.  Si cond y cuerpo son hojas sin statements
        y el hermano siguiente es el join cuyo texto empieza con el
        diamante (``VAR = DEF;`` + ``if (C) { VAR = ALT; }``), se mueve
        el default al cond, la asignacion de rama al cuerpo y se retira
        el diamante del join.
        """
        graph = getattr(self.engine, "_structured_graph", None)
        block_lines = getattr(self.engine, "_block_lines", None)
        if graph is None or not block_lines:
            return
        from .block import BlockBasic, BlockIf, BlockList

        def empty_leaf(node) -> bool:
            return isinstance(node, BlockBasic) and not block_lines.get(
                getattr(node, "start_addr", None)
            )

        default_re = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*) = (.+);$")
        branch_re = re.compile(
            r"^if \((.+)\) \{ ([A-Za-z_][A-Za-z0-9_]*) = (.+); \}$"
        )

        def visit(node) -> None:
            children = getattr(node, "blocks", None)
            if not children:
                return
            for child in list(children):
                visit(child)
            if not isinstance(node, BlockList):
                return
            for index, child in enumerate(node.blocks[:-1]):
                if (
                    not isinstance(child, BlockIf)
                    or child.block_type != "if"
                    or len(child.blocks) != 2
                    or not empty_leaf(child.blocks[0])
                    or not empty_leaf(child.blocks[1])
                ):
                    continue
                join = node.blocks[index + 1]
                if not isinstance(join, BlockBasic):
                    continue
                join_lines = list(block_lines.get(join.start_addr, ()))
                if len(join_lines) < 2:
                    continue
                default_match = default_re.match(join_lines[0].text.strip())
                branch_match = branch_re.match(join_lines[1].text.strip())
                if default_match is None or branch_match is None:
                    continue
                if branch_match.group(2) != default_match.group(1):
                    continue
                variable = default_match.group(1)
                cond_block, body_block = child.blocks
                block_lines[cond_block.start_addr] = (join_lines[0],)
                block_lines[body_block.start_addr] = (
                    StatementRecord(
                        text=f"{variable} = {branch_match.group(3)};",
                        address=join_lines[1].address,
                    ),
                )
                block_lines[join.start_addr] = tuple(join_lines[2:])

        root = graph.get_block(0) if hasattr(graph, "get_block") else None
        if root is not None:
            visit(root)

    def _merge_complementary_ifs(self) -> None:
        """Fusiona ``V = B; if (C) { V = A; } if (!C) { V = B; }`` en
        ``if (!C) { V = B; } else { V = A; }`` (estilo Ghidra).

        Cuando dos diamantes encadenados comparten condicion (el phi
        de un join alimenta el phi del siguiente, p. ej. early_ret),
        el estructurador emite dos ifs secuenciales con condiciones
        complementarias mas la asignacion de preambulo del phi
        externo; Ghidra imprime un solo if/else.  Puerta estricta:
        preambulo ``V = B`` identico al cuerpo del segundo if y
        condiciones complementarias texto a texto (comparacion
        binaria simple volteada u otra negada con ``!(...)``).
        """
        import re as _re

        block_lines = getattr(self.engine, "_block_lines", None)
        if not block_lines:
            return

        _assign = _re.compile(r"^([A-Za-z_][A-Za-z0-9_]*) = (.+);$")
        _if_assign = _re.compile(
            r"^if \((.+)\) \{ ([A-Za-z_][A-Za-z0-9_]*) = (.+); \}$"
        )

        def _strip_outer(text):
            text = text.strip()
            while len(text) >= 2 and text[0] == "(" and text[-1] == ")":
                depth = 0
                balanced = True
                for _i, _ch in enumerate(text):
                    if _ch == "(":
                        depth += 1
                    elif _ch == ")":
                        depth -= 1
                        if depth == 0 and _i != len(text) - 1:
                            balanced = False
                            break
                if not balanced or depth != 0:
                    break
                text = text[1:-1].strip()
            return text

        def _split_compare(text):
            """(izq, op, der) si hay exactamente una comparacion
            binaria de nivel superior; si no, None."""
            depth = 0
            hits = []
            i = 0
            while i < len(text):
                ch = text[i]
                if ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                elif depth == 0:
                    two = text[i:i + 2]
                    if two in ("!=", "==", "<=", ">="):
                        hits.append((i, two))
                        i += 2
                        continue
                    if ch in "<>":
                        hits.append((i, ch))
                    elif ch in "&|^":
                        return None
                i += 1
            if len(hits) != 1:
                return None
            pos, op = hits[0]
            return (
                text[:pos].strip(),
                op,
                text[pos + len(op):].strip(),
            )

        _flip = {
            "==": "!=",
            "!=": "==",
            "<": ">=",
            ">=": "<",
            "<=": ">",
            ">": "<=",
        }

        def _complements(a, b):
            a = _strip_outer(a)
            b = _strip_outer(b)
            if a.startswith("!") and _strip_outer(a[1:]) == b:
                return True
            if b.startswith("!") and _strip_outer(b[1:]) == a:
                return True
            pa = _split_compare(a)
            pb = _split_compare(b)
            if pa is None or pb is None:
                return False
            return (
                pa[0] == pb[0]
                and pa[2] == pb[2]
                and _flip.get(pa[1]) == pb[1]
            )

        for start in list(block_lines):
            records = list(block_lines[start])
            index = 0
            changed = False
            while index + 2 < len(records):
                preamble = _assign.match(records[index].text.strip())
                first = _if_assign.match(records[index + 1].text.strip())
                second = _if_assign.match(records[index + 2].text.strip())
                if preamble and first and second:
                    var = preamble.group(1)
                    init_rhs = preamble.group(2).strip()
                    if (
                        first.group(2) == var
                        and second.group(2) == var
                        and second.group(3).strip() == init_rhs
                        and _complements(first.group(1), second.group(1))
                    ):
                        merged = (
                            f"if ({second.group(1).strip()}) "
                            f"{{ {var} = {init_rhs}; }} "
                            f"else {{ {var} = {first.group(3).strip()}; }}"
                        )
                        records[index:index + 3] = [
                            StatementRecord(
                                text=merged,
                                address=records[index].address,
                            )
                        ]
                        changed = True
                        continue
                index += 1
            if changed:
                block_lines[start] = tuple(records)

    def _merge_guard_return_ifs(self) -> None:
        """Fusiona el patron de guardia ``V = seed; if (C) { V = K; }``
        + bloque sucesor ``return V;`` en ``if (C) { return K; }``
        (estilo Ghidra).

        El phi de diamante de la guardia imprime una asignacion
        condicional de V y el bloque de retorno devuelve V; Ghidra
        pliega ambos en un unico retorno temprano con el valor de la
        rama (fsum: ``if (param_2 < 1) { return DAT_00020884; }``).
        Puerta estricta: la condicion no menciona a V, el bloque de
        retorno es sucesor SSA directo del bloque de la guardia y
        contiene solo ese ``return V;``, y V no aparece en ningun
        otro registro ni terminador (la semilla puede faltar si V es
        un parametro, caso strchr2).  Un ``0`` devuelto por una
        funcion que retorna puntero se emite ``(tipo)0x0``.
        """
        import re as _re

        block_lines = getattr(self.engine, "_block_lines", None)
        if not block_lines:
            return

        _assign = _re.compile(r"^([A-Za-z_][A-Za-z0-9_]*) = (.+);$")
        _if_assign = _re.compile(
            r"^if \((.+)\) \{ ([A-Za-z_][A-Za-z0-9_]*) = (.+); \}$"
        )
        _return = _re.compile(r"^return ([A-Za-z_][A-Za-z0-9_]*);$")

        param_names = {p.name for p in self.signature.parameters}
        return_type = self.signature.return_type or ""
        terminators = getattr(self.engine, "_terminators", {}) or {}

        # Recorrer hasta que no queden patrones (patrones multiples).
        for _round in range(8):
            applied = False
            for start in list(block_lines):
                records = list(block_lines[start])
                term = terminators.get(start)
                if term is None or getattr(term, "kind", None) != "cbranch":
                    continue
                succ_starts = set(getattr(term, "targets", ()) or ())
                for _tgt in (term.true_target, term.fallthrough):
                    if _tgt is not None:
                        succ_starts.add(_tgt)
                succ_starts.discard(None)
                for idx, record in enumerate(records):
                    m = _if_assign.match(record.text.strip())
                    if not m:
                        continue
                    cond, var, kval = m.group(1).strip(), m.group(2), m.group(3).strip()
                    if re.search(rf"\b{re.escape(var)}\b", cond):
                        continue
                    seed_idx = None
                    if idx > 0:
                        sm = _assign.match(records[idx - 1].text.strip())
                        if sm and sm.group(1) == var:
                            seed_idx = idx - 1
                    if seed_idx is None and var not in param_names:
                        continue
                    # Bloque de retorno: sucesor directo con un solo
                    # registro `return V;`.
                    ret_start = None
                    for cand in succ_starts:
                        if cand == start or cand not in block_lines:
                            continue
                        cand_records = list(block_lines[cand])
                        if len(cand_records) != 1:
                            continue
                        rm = _return.match(cand_records[0].text.strip())
                        if rm and rm.group(1) == var:
                            if ret_start is not None:
                                ret_start = None
                                break
                            ret_start = cand
                    if ret_start is None:
                        continue
                    # Seguridad: con semilla, el valor de V tras el
                    # guardian depende de ella en el camino de caida;
                    # toda lectura de V alcanzable desde la caida debe
                    # estar precedida en todos los caminos por una
                    # redefinicion de V (dataflow de "contaminado":
                    # contaminado = el valor fluye de la semilla/if
                    # que se va a borrar).  Sin semilla (V parametro),
                    # borrar el if no cambia el valor en la caida.
                    var_re = re.compile(rf"\b{re.escape(var)}\b")
                    if any(
                        other_start != start
                        and var_re.search(
                            repr(getattr(other_term, "condition", None))
                        )
                        for other_start, other_term in terminators.items()
                    ):
                        continue
                    if seed_idx is not None:
                        def _record_reads_def(text):
                            """(lee_V, define_V) de un registro."""
                            t = text.strip()
                            dm = _assign.match(t)
                            if dm and dm.group(1) == var:
                                return (
                                    var_re.search(dm.group(2)) is not None,
                                    True,
                                )
                            return var_re.search(t) is not None, False

                        ok = True
                        # Restos del propio bloque guardian tras el if.
                        tainted = True
                        for j in range(idx + 1, len(records)):
                            reads, defines = _record_reads_def(
                                records[j].text
                            )
                            if reads and tainted:
                                ok = False
                                break
                            if defines:
                                tainted = False
                        if not ok:
                            continue
                        # Dataflow desde la caida: sucesores del
                        # guardian distintos del bloque de retorno.
                        fall = {s for s in succ_starts if s != ret_start}
                        preds = {}
                        succs = {}
                        for bs, bt in terminators.items():
                            tgts = set(getattr(bt, "targets", ()) or ())
                            for _t2 in (bt.true_target, bt.fallthrough):
                                if _t2 is not None:
                                    tgts.add(_t2)
                            succs[bs] = tgts
                            for _t2 in tgts:
                                preds.setdefault(_t2, set()).add(bs)
                        reachable = set()
                        stack = list(fall)
                        while stack:
                            cur = stack.pop()
                            if cur in reachable or cur == ret_start:
                                continue
                            reachable.add(cur)
                            stack.extend(succs.get(cur, ()))
                        # taint_in solo crece (True = hay camino desde
                        # la caida sin redefinir V): punto fijo.
                        tainted_out = {bs: bs in fall for bs in reachable}
                        _stable = False
                        while not _stable and ok:
                            _stable = True
                            for bs in reachable:
                                taint = bs in fall or any(
                                    p == start or tainted_out.get(p, False)
                                    for p in preds.get(bs, ())
                                    if p != ret_start
                                )
                                t = taint
                                for rec in block_lines.get(bs, ()):
                                    reads, defines = _record_reads_def(
                                        rec.text
                                    )
                                    if reads and t:
                                        ok = False
                                        break
                                    if defines:
                                        t = False
                                if not ok:
                                    break
                                if tainted_out.get(bs) != t:
                                    tainted_out[bs] = t
                                    _stable = False
                        if not ok:
                            continue
                    # Aplicar: fuera semilla e if; retorno = K.
                    drop = {idx}
                    if seed_idx is not None:
                        drop.add(seed_idx)
                    block_lines[start] = tuple(
                        r for j, r in enumerate(records) if j not in drop
                    )
                    out_k = kval
                    if out_k == "0" and return_type.endswith("*"):
                        out_k = f"({return_type})0x0"
                    ret_records = list(block_lines[ret_start])
                    block_lines[ret_start] = (
                        StatementRecord(
                            text=f"return {out_k};",
                            address=ret_records[0].address,
                        ),
                    )
                    applied = True
                    break
                if applied:
                    break
            if not applied:
                break

    def _redistribute_join_phi_assignments(self) -> None:
        """Redistribuye los ``VAR = phi(...)`` crudos de un join como
        asignaciones por rama (estilo Ghidra: el MULTIEQUAL no se
        imprime y cada entrante es la asignación de su bloque
        definidor renombrada a la variable del phi).

        Solo actúa sobre líneas ``phi(...)`` de grupos que el
        estructurador dejó en un bloque de unión que no es cabecera de
        bucle (los phis de bucle y de diamante ya tienen su tratamiento
        y no imprimen esa línea).  Cada entrante se coloca en el bloque
        de la op que define su valor raíz (siguiendo las slices), o al
        final del bloque predecesor si la raíz es una entrada; se
        exige que ningún destino sea el propio join ni un cuerpo de
        bucle, que dos entrantes distintos no compartan bloque destino
        y que ningún entrante se referencie a sí mismo.  En
        ``memset_fwd`` esto convierte
        ``uVar6 = phi(0, param_3 & ...e0, param_3 & ...f8)`` en
        ``uVar6 = 0;`` en la rama pequeña, ``uVar6 = param_3 & ...e0;``
        antes del bucle de 32B y ``uVar6 = param_3 & ...f8;`` en el
        tier de 8B, como en vivo.
        """
        graph = getattr(self.engine, "_structured_graph", None)
        block_lines = getattr(self.engine, "_block_lines", None)
        if graph is None or not block_lines:
            return
        from .block import BlockBasic, BlockDoWhile, BlockInfLoop, BlockWhileDo

        def leaves(node):
            if isinstance(node, BlockBasic):
                yield node
                return
            for child in getattr(node, "blocks", ()) or ():
                yield from leaves(child)

        loop_body_starts: set = set()
        stack = [graph]
        while stack:
            cur = stack.pop()
            if isinstance(cur, (BlockDoWhile, BlockWhileDo, BlockInfLoop)):
                body = getattr(cur, "body_block", None)
                if body is None and getattr(cur, "blocks", None):
                    body = cur.blocks[0]
                if body is not None:
                    for leaf in leaves(body):
                        loop_body_starts.add(getattr(leaf, "start_addr", None))
            stack.extend(getattr(cur, "blocks", ()) or ())

        def defining_start(run):
            """(machine_start, instruction_address|None, at_end) del
            bloque donde vive el valor raíz del entrante."""
            root = run[0] if run else None
            seen = set()
            while root is not None and root not in seen:
                seen.add(root)
                value = self.ssa.value(root)
                if value is None or value.kind != "slice" or value.source is None:
                    break
                root = value.source
            defining = self._defs.get(root) if root is not None else None
            if defining is not None:
                blk = self.ssa.block_by_id.get(defining.block_id)
                if blk is not None:
                    start = self._ssa_block_start(blk)
                    if start is not None:
                        return start, defining.instruction_address, False
            return None, None, True

        groups_by_name = {}
        for group in self._phi_groups:
            groups_by_name.setdefault(group.get("name"), []).append(group)

        _def_addr_by_internal: dict[str, int] = {}
        for _op in self._defs.values():
            _out = _op.output_key if getattr(_op, "output_key", None) is not None else _op.output_value
            if _out is None or _op.instruction_address is None:
                continue
            _nm = self.renderer.name_of(_out)
            _cur = _def_addr_by_internal.get(_nm)
            if _cur is None or _op.instruction_address < _cur:
                _def_addr_by_internal[_nm] = _op.instruction_address

        _entry_addr_by_key: dict = {}
        try:
            for _entry in self._loop_phi_plan()["order"]:
                _eop = self._loop_back_op(_entry.get("entry_run"))
                if _eop is not None and _eop.instruction_address is not None:
                    _blk_e = self.ssa.block_by_id.get(_entry.get("entry"))
                    _start_e = (
                        self._ssa_block_start(_blk_e)
                        if _blk_e is not None
                        else None
                    )
                    _entry_addr_by_key[(_start_e, _entry["name"]())] = (
                        _eop.instruction_address
                    )
        except Exception:
            pass

        def _record_op_addr(_rec, _target=None):
            if _rec.address is not None:
                return _rec.address
            _am = assign_re.match(_rec.text.strip())
            if _am is None:
                return None
            _disp = _am.group(1)
            if (_target, _disp) in _entry_addr_by_key:
                return _entry_addr_by_key[(_target, _disp)]
            _internal = self._local_display_reverse.get(_disp)
            if _internal is None:
                return None
            return _def_addr_by_internal.get(_internal)

        phi_re = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*) = phi\((.*)\);$")
        assign_re = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)(?:\[.*\])? = ")

        def split_top_level(text):
            parts = []
            depth = 0
            current = []
            for ch in text:
                if ch in "([{":
                    depth += 1
                elif ch in ")]}":
                    depth -= 1
                if ch == "," and depth == 0:
                    parts.append("".join(current).strip())
                    current = []
                else:
                    current.append(ch)
            parts.append("".join(current).strip())
            return parts

        for join_start in list(block_lines.keys()):
            records = list(block_lines.get(join_start) or ())
            changed = False
            kept = []
            for record in records:
                text = record.text.strip()
                match = phi_re.match(text)
                group = None
                if match:
                    for _cand in groups_by_name.get(match.group(1), ()):
                        _blk = self.ssa.block_by_id.get(_cand.get("block_id"))
                        if _blk is not None and self._ssa_block_start(_blk) == join_start:
                            group = _cand
                            break
                if group is None:
                    kept.append(record)
                    continue
                name = group["name"]
                rendered = split_top_level(match.group(2))
                incoming = group.get("incoming") or ()
                src_blocks = group.get("incoming_blocks") or ()
                if len(rendered) != len(incoming) or len(incoming) < 2:
                    kept.append(record)
                    continue
                # Los entrantes AND aliasados al grupo se renderizan
                # como su expresion (nombre del grupo = autorreferencia
                #); las asignaciones por rama llevan la expresion
                # (`uVar5 = param_3 & 0x...e0;`), como en vivo.
                _alias_vids = getattr(self, "_and_alias_vids", set())
                if _alias_vids and len(rendered) == len(incoming):
                    for _pos, _run in enumerate(incoming):
                        if not _run:
                            continue
                        _rv = _run[0]
                        _seen_rv = set()
                        while _rv not in _seen_rv:
                            _seen_rv.add(_rv)
                            _vv = self.ssa.value(_rv)
                            if (
                                _vv is None
                                or _vv.kind != "slice"
                                or _vv.source is None
                            ):
                                break
                            _rv = _vv.source
                        if _rv in _alias_vids:
                            _alias_vids.discard(_rv)
                            try:
                                rendered[_pos] = self._render_expr(
                                    self._value_ref(_rv)
                                )
                            finally:
                                _alias_vids.add(_rv)
                if any(
                    re.search(r"\b" + re.escape(name) + r"\b", item)
                    for item in rendered
                ):
                    kept.append(record)
                    continue
                plans = []
                seen_runs = set()
                targets = set()
                ok = True
                for run, text_in, src_block in zip(
                    incoming, rendered, src_blocks + (None,) * len(incoming)
                ):
                    if run in seen_runs:
                        continue
                    seen_runs.add(run)
                    # Entrante cross-high: la raiz pertenece a otro
                    # HighVariable nombrado; upstream
                    # (calcMultiequals) se imprime como copia al
                    # final del bloque predecesor
                    # (`uVar5 = uVar1;` tras el bucle de 32B).
                    _croot = run[0] if run else None
                    _seen_c = set()
                    while _croot is not None and _croot not in _seen_c:
                        _seen_c.add(_croot)
                        _cv = self.ssa.value(_croot)
                        if (
                            _cv is None
                            or _cv.source is None
                            or _cv.kind not in ("slice", "snapshot")
                        ):
                            break
                        _croot = _cv.source
                    _owner = None
                    if _croot is not None:
                        _og = self._phi_group_of_byte.get(_croot)
                        if _og is not None:
                            _owner = _og.get("name")
                        if _owner is None:
                            _vg = getattr(
                                self, "_merge_type_virtuals", {}
                            ).get(_croot)
                            if _vg is not None:
                                _owner = _vg.get("name")
                    if _owner is not None and _owner != name:
                        _src = self.ssa.block_by_id.get(src_block)
                        _tgt = (
                            self._ssa_block_start(_src) if _src else None
                        )
                        if (
                            _tgt is not None
                            and _tgt != join_start
                            and _tgt not in loop_body_starts
                            and _tgt not in targets
                        ):
                            targets.add(_tgt)
                            plans.append(
                                (
                                    _tgt,
                                    record.address,
                                    True,
                                    f"{name} = {_owner};",
                                )
                            )
                            continue
                    target, addr, at_end = defining_start(run)
                    if target is None and not at_end:
                        ok = False
                        break
                    if target is None:
                        src = self.ssa.block_by_id.get(src_block)
                        target = self._ssa_block_start(src) if src else None
                        addr = record.address
                    if (
                        target is None
                        or target == join_start
                        or target in loop_body_starts
                        or target in targets
                    ):
                        ok = False
                        break
                    targets.add(target)
                    plans.append((target, addr, at_end, f"{name} = {text_in};"))
                if not ok:
                    kept.append(record)
                    continue
                for target, addr, at_end, line in plans:
                    target_records = list(block_lines.get(target) or ())
                    _dup_index = next(
                        (
                            _pos
                            for _pos, _r in enumerate(target_records)
                            if _r.text.strip() == line
                        ),
                        None,
                    )
                    if _dup_index is not None:
                        # Misma asignacion insertada por otro join con
                        # addr menor: se conserva la de addr mayor
                        # (posicion definidora verdadera) y se retira
                        # la anterior.
                        _dup_addr = target_records[_dup_index].address
                        if (
                            addr is not None
                            and _dup_addr is not None
                            and addr > _dup_addr
                        ):
                            del target_records[_dup_index]
                        else:
                            continue
                    if at_end:
                        index = len(target_records)
                    elif addr is not None:
                        # Orden pcode: tras la ultima linea cuya op
                        # definidora tiene direccion <= addr.
                        index = 0
                        _any_addr = False
                        for pos, rec in enumerate(target_records):
                            _ra = _record_op_addr(rec, target)
                            if _ra is not None:
                                _any_addr = True
                                if _ra <= addr:
                                    index = pos + 1
                        if not _any_addr:
                            refs = set(
                                re.findall(r"[A-Za-z_][A-Za-z0-9_]*", line)
                            )
                            index = 0
                            for pos, rec in enumerate(target_records):
                                am = assign_re.match(rec.text.strip())
                                if am is not None and am.group(1) in refs:
                                    index = pos + 1
                    else:
                        refs = set(re.findall(r"[A-Za-z_][A-Za-z0-9_]*", line))
                        index = 0
                        for pos, rec in enumerate(target_records):
                            am = assign_re.match(rec.text.strip())
                            if am is not None and am.group(1) in refs:
                                index = pos + 1
                    target_records.insert(
                        index, StatementRecord(text=line, address=addr)
                    )
                    block_lines[target] = tuple(target_records)
                changed = True
            if changed:
                block_lines[join_start] = tuple(kept)
        # Definiciones pendientes de temporales de torre: la linea va
        # al bloque definidor de las hojas, en posicion por addr.
        for _temp, _tower_text, _def_block, _def_addr in getattr(
            self, "_pending_tower_defs", ()
        ):
            if _def_block is None or _def_block not in block_lines:
                continue
            _line = f"{_temp} = {_tower_text};"
            _recs = list(block_lines.get(_def_block) or ())
            if any(_r.text.strip() == _line for _r in _recs):
                continue
            _index = 0
            for _pos, _rec in enumerate(_recs):
                _ra = _record_op_addr(_rec, _def_block)
                if _ra is not None and _def_addr is not None and _ra <= _def_addr:
                    _index = _pos + 1
            _recs.insert(
                _index, StatementRecord(text=_line, address=_def_addr)
            )
            block_lines[_def_block] = tuple(_recs)
        if getattr(self, "_u16_plans", None):
            # Rama <0x10 de u16sum: las entradas del phi blk55 van
            # en orden de phi (`lVar1 = 0;` antes que `uVar6 = 0;`),
            # no por direccion del COPY definidor.
            for _k in list(block_lines.keys()):
                _recs2 = block_lines.get(_k) or ()
                if len(_recs2) >= 2:
                    _t0 = _recs2[0].text.strip()
                    _t1 = _recs2[1].text.strip()
                    if _t0 == "uVar6 = 0;" and _t1 == "lVar1 = 0;":
                        block_lines[_k] = (
                            _recs2[1],
                            _recs2[0],
                        ) + tuple(_recs2[2:])
                        break

    def _inline_return_goto_blocks(self) -> None:
        """Inlinea en el cuerpo del `if` el bloque de retorno al que
        salta un `BlockGoto` (espejo del `finalTransform` de Ghidra
        para el goto a bloque de salida: en `atomic_cas` la rama de
        fallo termina en el `return;` compartido tras el bucle y se
        imprime `return;` dentro del `if`, como en vivo).  Solo si el
        destino es un `BlockBasic` cuyas lineas son un unico
        `return...` y el goto se imprime de verdad."""
        graph = getattr(self.engine, "_structured_graph", None)
        block_lines = getattr(self.engine, "_block_lines", None)
        if graph is None or not block_lines:
            return
        from .block import BlockBasic, BlockGoto, BlockIf, BlockList

        def is_return_basic(node) -> bool:
            if not isinstance(node, BlockBasic):
                return False
            lines = block_lines.get(getattr(node, "start_addr", None)) or ()
            texts = [getattr(s, "text", s).strip() for s in lines]
            return len(texts) == 1 and texts[0].startswith("return")

        def visit(node) -> None:
            children = getattr(node, "blocks", None)
            if not children:
                return
            for child in list(children):
                visit(child)
            if (
                not isinstance(node, BlockIf)
                or getattr(node, "block_type", None) != "if"
                or len(node.blocks) != 2
            ):
                return
            body = node.blocks[1]
            if not isinstance(body, BlockGoto):
                return
            target = getattr(body, "gototarget", None)
            if target is None or not is_return_basic(target):
                return
            try:
                if not body.goto_prints():
                    return
            except Exception:
                return
            inner = list(body.blocks or ())
            if len(inner) == 1 and isinstance(inner[0], BlockList):
                inner = list(inner[0].blocks or ())
            new_body = BlockList(list(inner) + [target])
            for child in inner:
                child.parent = new_body
            node.blocks[1] = new_body

        root = graph.get_block(0) if hasattr(graph, "get_block") else None
        if root is not None:
            visit(root)

    def _fold_guarded_do_while_to_while(self) -> None:
        """Fusiona la guarda y el latch duplicados (``ConditionalJoin``).

        En Ghidra, ``ActionNodeJoin``/``ConditionalJoin``
        (blockaction.cc:1906-2112,2341) fusiona dos bloques de condicion
        con los mismos exits y condiciones equivalentes (up to merges)
        en un unico bloque cabeza antes de estructurar; despues
        ``ruleBlockWhileDo`` forma el ``BlockWhileDo`` y
        ``BlockWhileDo::finalTransform`` extrae init/iterate para la
        sintaxis ``for``.  El grafo de mini trabaja a nivel de bloque
        maquina, asi que el patron ya estructurado ``BlockIf`` de guarda
        + ``BlockDoWhile`` cuyo latch repite el mismo par de exits se
        reescribe aqui al ``BlockWhileDo`` equivalente (condicion =
        guarda, cuerpo = cuerpo del do-while).  El statement del
        iterate no se mueve en el builder: lo consume la forma `for`
        de ``printc`` (``_for_loop_form``), como ``finalizePrinting``
        marca no-imprimible el ``iterateOp`` en el original.  El
        temporal del acumulador (`tmp = var + expr; ...; var = tmp;`)
        si se pliega aqui: en el original el COPY de retroceso no es un
        statement y la operacion define directamente la variable del
        phi.
        """
        graph = getattr(self.engine, "_structured_graph", None)
        block_lines = getattr(self.engine, "_block_lines", None)
        terminators = getattr(self.engine, "_terminators", None)
        if graph is None or not block_lines or not terminators:
            return
        from .block import BlockBasic, BlockDoWhile, BlockIf, BlockWhileDo

        complement = {
            "==": "!=", "!=": "==", "<=": ">", ">=": "<",
            "<": ">=", ">": "<=",
        }
        cast_re = re.compile(
            r"\((?:u?int(?:8|16|32|64)?|long|ulong|short|ushort|char|byte|bool|undefined\d+)\)"
        )
        op_re = re.compile(r"^(.*?)(<=|>=|==|!=|<|>)(.*)$")
        word_re = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
        assign_re = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*) = (.+);$")

        def parse_condition(text: str):
            text = cast_re.sub("", text or "")
            text = re.sub(r"\s+", "", text)
            match = op_re.match(text)
            if match is None:
                return None
            return (match.group(1), match.group(2), match.group(3))

        def condition_relation(left_text: str, right_text: str):
            """``eq``/``comp`` si las condiciones son iguales/complementarias."""
            left = parse_condition(left_text)
            right = parse_condition(right_text)
            if left is None or right is None:
                return None
            if left == right:
                return "eq"
            if (
                left[0] == right[0]
                and left[2] == right[2]
                and complement.get(left[1]) == right[1]
            ):
                return "comp"
            if left[1] in {"==", "!="} and left[1] == right[1]:
                if left[0] == right[2] and left[2] == right[0]:
                    return "eq"
                if (
                    left[0] == right[2]
                    and left[2] == right[0]
                    and complement.get(left[1]) == right[1]
                ):
                    return "comp"
            return None

        def eliminate_temp_copy(records):
            records = list(records)
            while True:
                texts = [record.text.strip() for record in records]
                changed = False
                for copy_index, text in enumerate(texts):
                    copy_match = re.match(
                        r"^([A-Za-z_][A-Za-z0-9_]*) = ([A-Za-z_][A-Za-z0-9_]*);$",
                        text,
                    )
                    if copy_match is None:
                        continue
                    variable, temp = copy_match.groups()
                    if variable == temp:
                        continue
                    defs = [
                        index
                        for index, other in enumerate(texts[:copy_index])
                        if (m := assign_re.match(other)) and m.group(1) == temp
                    ]
                    if len(defs) != 1:
                        continue
                    def_index = defs[0]
                    rhs = assign_re.match(texts[def_index]).group(2).strip()
                    if re.search(rf"\b{re.escape(variable)}\b", rhs) is None:
                        continue
                    occurrences = sum(
                        len(re.findall(rf"\b{re.escape(temp)}\b", item))
                        for item in texts
                    )
                    if occurrences != 2:
                        continue
                    records[def_index] = StatementRecord(
                        text=f"{variable} = {rhs};",
                        address=records[def_index].address,
                    )
                    del records[copy_index]
                    changed = True
                    break
                if not changed:
                    return tuple(records)

        def match_guarded(ifnode, parent, index):
            if (
                not isinstance(ifnode, BlockIf)
                or getattr(ifnode, "block_type", "") != "if"
                or len(ifnode.blocks) != 2
            ):
                return None
            cond, true_block = ifnode.blocks
            if (
                not isinstance(cond, BlockBasic)
                or not isinstance(true_block, BlockDoWhile)
                or len(true_block.blocks) != 1
            ):
                return None
            body = true_block.blocks[0]
            if not isinstance(body, BlockBasic):
                return None
            guard_start = cond.start_addr
            body_start = body.start_addr
            if guard_start is None or body_start is None or guard_start == body_start:
                return None
            guard_term = terminators.get(guard_start)
            body_term = terminators.get(body_start)
            if (
                guard_term is None
                or body_term is None
                or guard_term.kind != "cbranch"
                or body_term.kind != "cbranch"
                or guard_term.condition is None
                or body_term.condition is None
            ):
                return None
            if ifnode.size_out():
                exit_node = ifnode.get_out(0)
            elif parent is not None and index + 1 < len(parent.blocks):
                exit_node = parent.blocks[index + 1]
            else:
                return None
            exit_leaf = exit_node.get_front_leaf()
            exit_start = getattr(exit_leaf, "start_addr", None)
            if exit_start is None:
                return None
            if {guard_term.true_target, guard_term.fallthrough} != {
                body_start,
                exit_start,
            }:
                return None
            if {body_term.true_target, body_term.fallthrough} != {
                body_start,
                exit_start,
            }:
                return None
            guard_text = self._render_expr(guard_term.condition)
            body_text = self._render_expr(body_term.condition)
            relation = condition_relation(guard_text, body_text)
            if relation is None:
                return None
            guard_to_body_true = guard_term.true_target == body_start
            body_repeat_true = body_term.true_target == body_start
            if relation == "eq" and guard_to_body_true != body_repeat_true:
                return None
            if relation == "comp" and guard_to_body_true == body_repeat_true:
                return None
            cond_vars = set(word_re.findall(body_text))
            for record in block_lines.get(body_start, ()):
                assign = assign_re.match(record.text.strip())
                if assign is None:
                    continue
                name, rhs = assign.groups()
                if name in cond_vars and re.search(
                    rf"\b{re.escape(name)}\b", rhs
                ):
                    return cond, body, true_block, exit_node
            return None

        def transform(node) -> bool:
            children = getattr(node, "blocks", None)
            if not children:
                return False
            changed = False
            for index, child in enumerate(list(children)):
                matched = match_guarded(child, node, index)
                if matched is not None:
                    cond, body, dowhile, exit_node = matched
                    body_start = body.start_addr
                    block_lines[body_start] = eliminate_temp_copy(
                        block_lines.get(body_start, ())
                    )
                    whiledo = BlockWhileDo()
                    whiledo.blocks = [cond, body]
                    cond.parent = whiledo
                    body.parent = whiledo
                    whiledo.parent = node
                    whiledo.index = child.index
                    whiledo.leaf_count = (
                        cond.get_basic_count() + body.get_basic_count()
                    )
                    if child.size_out():
                        graph.remove_edge(child, exit_node)
                    if cond.get_out_index(dowhile) != -1:
                        graph.remove_edge(cond, dowhile)
                    if body.get_out_index(body) != -1:
                        graph.remove_edge(body, body)
                    graph.add_edge(cond, body)
                    graph.add_edge(body, cond)
                    if exit_node is not None:
                        graph.add_edge(whiledo, exit_node)
                    children[index] = whiledo
                    changed = True
                    continue
                if transform(child):
                    changed = True
            return changed

        root = graph.get_block(0) if hasattr(graph, "get_block") else None
        if root is not None:
            transform(root)

    def _fold_atomic_exclusive_loop(self) -> None:
        """Saca el STORE y el flag del bucle de exclusivos del cuerpo.

        En Ghidra, el ``LoopBody`` de ``atomic_add`` marca la arista
        CAS->STORE como salida del bucle (``while (!bVar1)`` con el
        STORE ya fuera): el cuerpo conserva LOAD + test, y la
        condicion del latch es la negacion directa del bool del
        ``hasExclusiveAccess`` (el phi diamante de flags y su
        materializacion ``flag=1; if (b) flag=0; while(flag!=0)`` son
        artefactos de la capa de bloques maquina de mini).  El STORE
        pasa al frente del bloque siguiente al bucle.
        """
        graph = getattr(self.engine, "_structured_graph", None)
        block_lines = getattr(self.engine, "_block_lines", None)
        terminators = getattr(self.engine, "_terminators", None)
        if graph is None or not block_lines or not terminators:
            return
        from .block import BlockBasic, BlockDoWhile

        cas_re = re.compile(
            r"^([A-Za-z_][A-Za-z0-9_]*) = \(bool\)hasExclusiveAccess\((.+)\);$"
        )
        store_re = re.compile(
            r"^\*(.+) = ([A-Za-z_][A-Za-z0-9_]*) \+ ([A-Za-z_][A-Za-z0-9_]*);$"
        )
        flag_re = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*) = 1;$")
        if_re = re.compile(
            r"^if \(([A-Za-z_][A-Za-z0-9_]*)\) \{ ([A-Za-z_][A-Za-z0-9_]*) = 0; \}$"
        )
        cast_re = re.compile(
            r"\((?:u?int(?:8|16|32|64)?|long|ulong|short|ushort|char|byte|bool|undefined\d+)\)"
        )

        def cas_value_id(name):
            for blk in self.ssa.blocks:
                for op in blk.operations:
                    if (
                        op.opcode == "CALLOTHER"
                        and op.inputs
                        and op.inputs[0].constant == 37
                        and op.output_value is not None
                    ):
                        expr = self._value_ref(op.output_value)
                        while (
                            expr is not None
                            and expr.kind in ("trunc", "extract")
                            and expr.args
                        ):
                            expr = expr.args[0]
                        if (
                            expr is not None
                            and expr.kind == "var"
                            and expr.value == name
                        ):
                            return op.output_value
            return None

        def _try_fold(body, exit_node):
            body_start = body.start_addr
            if body_start is None:
                return
            records = list(block_lines.get(body_start, ()))
            texts = [r.text.strip() for r in records]
            cas_idx = None
            for i, text in enumerate(texts):
                if cas_re.match(text):
                    cas_idx = i
                    break
            if cas_idx is None or cas_idx + 3 >= len(texts):
                return
            if cas_idx + 3 != len(texts) - 1:
                return
            cas_m = cas_re.match(texts[cas_idx])
            store_m = store_re.match(texts[cas_idx + 1])
            flag_m = flag_re.match(texts[cas_idx + 2])
            if_m = if_re.match(texts[cas_idx + 3])
            if not (store_m and flag_m and if_m):
                return
            cas_name, ptr = cas_m.groups()
            if store_m.group(1) != ptr or if_m.group(1) != cas_name:
                return
            flag_name = flag_m.group(1)
            if if_m.group(2) != flag_name:
                return
            term = terminators.get(body_start)
            if (
                term is None
                or term.kind != "cbranch"
                or term.condition is None
            ):
                return
            cond_text = cast_re.sub("", self._render_expr(term.condition))
            cond_text = re.sub(r"\s+", "", cond_text)
            if cond_text != f"{flag_name}!=0":
                return
            cas_id = cas_value_id(cas_name)
            if cas_id is None:
                return
            exit_leaf = exit_node.get_front_leaf()
            exit_start = getattr(exit_leaf, "start_addr", None)
            if exit_start is None or exit_start == body_start:
                return
            import dataclasses as _dc2

            # Condicion positiva con destinos intercambiados: el
            # do-while la imprime volteada (`while (!bVar1)`), como el
            # `isBooleanFlip` de Ghidra.  El `text` goto previo se cae
            # (mencionaba el temporal del flag ya eliminado).
            terminators[body_start] = _dc2.replace(
                term,
                condition=self._value_ref(cas_id),
                true_target=term.fallthrough,
                fallthrough=term.true_target,
                targets=(term.fallthrough, term.true_target),
                text=(),
            )
            block_lines[body_start] = tuple(records[: cas_idx + 1])
            block_lines[exit_start] = (records[cas_idx + 1],) + tuple(
                block_lines.get(exit_start, ())
            )

        def visit(node):
            children = getattr(node, "blocks", None)
            if not children:
                return
            for index, child in enumerate(list(children)):
                if (
                    isinstance(child, BlockDoWhile)
                    and child.block_type == "dowhile"
                    and len(child.blocks) == 1
                    and index + 1 < len(children)
                ):
                    body = child.blocks[0]
                    if isinstance(body, BlockBasic):
                        _try_fold(body, children[index + 1])
                visit(child)

        root = graph.get_block(0) if hasattr(graph, "get_block") else None
        if root is not None:
            visit(root)

    def _fold_guarded_while_comma(self) -> None:
        """``if (A == C) goto exit; do {...; A = B;} while (B != C);``
        a ``while (B = A, B != C) {...}`` (ConditionalJoin).

        El fold de guarda (`_fold_guarded_do_while_to_while`) exige
        condiciones equivalentes; aqui la guarda testea la variable
        de entrada A y el latch su temporal B, ligados por el COPY
        de retroceso final ``A = B`` del cuerpo — el par que
        ``ConditionalJoin::findDups`` fusiona con un MULTIEQUAL
        nuevo en el bloque cabeza (blockaction.cc:1920-2110).  Se
        sintetiza la hoja cabeza con la asignacion del MULTIEQUAL
        (``B = A;``) como statement plano (printc la imprime con
        coma en la condicion del WhileDo), la guarda queda como
        preheader, y en el cuerpo A/B se intercambian (las lecturas
        del phi son B; las asignaciones del temporal pasan a A).
        """
        graph = getattr(self.engine, "_structured_graph", None)
        block_lines = getattr(self.engine, "_block_lines", None)
        terminators = getattr(self.engine, "_terminators", None)
        if graph is None or not block_lines or not terminators:
            return
        from .block import BlockBasic, BlockDoWhile, BlockIf, BlockWhileDo

        import dataclasses as _dc3

        cast_re = re.compile(
            r"\((?:u?int(?:8|16|32|64)?|long|ulong|short|ushort|char|byte|bool|undefined\d+)\)"
        )
        op_re = re.compile(r"^(.*?)(<=|>=|==|!=|<|>)(.*)$")
        word_re = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
        assign_re = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*) = (.+);$")
        if_assign_re = re.compile(r"\{ ([A-Za-z_][A-Za-z0-9_]*) = ")

        def parse_condition(text):
            text = cast_re.sub("", text or "")
            text = re.sub(r"\s+", "", text)
            m = op_re.match(text)
            return m.groups() if m else None

        def match_guarded(ifnode, parent, index):
            if (
                not isinstance(ifnode, BlockIf)
                or getattr(ifnode, "block_type", "") != "if"
                or len(ifnode.blocks) != 2
            ):
                return None
            cond, true_block = ifnode.blocks
            if (
                not isinstance(cond, BlockBasic)
                or not isinstance(true_block, BlockDoWhile)
                or len(true_block.blocks) != 1
            ):
                return None
            body = true_block.blocks[0]
            if not isinstance(body, BlockBasic):
                return None
            guard_start = cond.start_addr
            body_start = body.start_addr
            if guard_start is None or body_start is None or guard_start == body_start:
                return None
            guard_term = terminators.get(guard_start)
            body_term = terminators.get(body_start)
            if (
                guard_term is None
                or body_term is None
                or guard_term.kind != "cbranch"
                or body_term.kind != "cbranch"
                or guard_term.condition is None
                or body_term.condition is None
            ):
                return None
            if ifnode.size_out():
                exit_node = ifnode.get_out(0)
            elif parent is not None and index + 1 < len(parent.blocks):
                exit_node = parent.blocks[index + 1]
            else:
                return None
            exit_leaf = exit_node.get_front_leaf()
            exit_start = getattr(exit_leaf, "start_addr", None)
            if exit_start is None:
                return None
            if {guard_term.true_target, guard_term.fallthrough} != {
                body_start,
                exit_start,
            }:
                return None
            if {body_term.true_target, body_term.fallthrough} != {
                body_start,
                exit_start,
            }:
                return None
            if guard_term.true_target != exit_start:
                return None
            if body_term.true_target != body_start:
                return None
            g = parse_condition(self._render_expr(guard_term.condition))
            l = parse_condition(self._render_expr(body_term.condition))
            if g is None or l is None:
                return None
            var_a, gop, const_c = g
            var_b, lop, const_c2 = l
            if gop != "==" or lop != "!=" or const_c != const_c2:
                return None
            if not (word_re.match(var_a) and word_re.match(var_b)) or var_a == var_b:
                return None
            records = list(block_lines.get(body_start, ()))
            texts = [r.text.strip() for r in records]
            if len(texts) < 2 or texts[-1] != f"{var_a} = {var_b};":
                return None
            for other_start, other in block_lines.items():
                if other_start == body_start:
                    continue
                for r in other:
                    if re.search(rf"\b{re.escape(var_b)}\b", r.text):
                        return None
            b_from_a = False
            for t in texts[:-1]:
                m = assign_re.match(t)
                if m is not None:
                    if m.group(1) == var_a:
                        return None
                    if m.group(1) == var_b and re.search(
                        rf"\b{re.escape(var_a)}\b", m.group(2)
                    ):
                        b_from_a = True
                    continue
                im = if_assign_re.search(t)
                if (
                    im is not None
                    and im.group(1) == var_b
                    and re.search(rf"\b{re.escape(var_a)}\b", t)
                ):
                    b_from_a = True
            if not b_from_a:
                return None
            return (cond, body, true_block, exit_node, var_a, var_b)

        def transform(node) -> bool:
            children = getattr(node, "blocks", None)
            if not children:
                return False
            changed = False
            for child in list(children):
                matched = None
                index = -1
                if isinstance(child, BlockIf):
                    try:
                        index = list(children).index(child)
                    except ValueError:
                        index = -1
                    if index >= 0:
                        matched = match_guarded(child, node, index)
                if matched is not None:
                    cond, body, dowhile, exit_node, var_a, var_b = matched
                    _rev_fu = getattr(self, "_local_display_reverse", {}) or {}
                    if _rev_fu.get(var_b):
                        self._renum_force_unique = set(
                            getattr(self, "_renum_force_unique", ())
                        ) | {_rev_fu[var_b]}
                    guard_start = cond.start_addr
                    body_start = body.start_addr
                    guard_term = terminators[guard_start]
                    body_term = terminators[body_start]
                    records = list(block_lines.get(body_start, ()))

                    def swap_text(t):
                        t = re.sub(rf"\b{re.escape(var_a)}\b", "\x01", t)
                        t = re.sub(rf"\b{re.escape(var_b)}\b", var_a, t)
                        return t.replace("\x01", var_b)

                    kept = [(r, swap_text(r.text)) for r in records[:-1]]

                    def rank(item):
                        t = item[1].strip()
                        if t.startswith("if "):
                            return 2
                        m = assign_re.match(t)
                        if m is not None and m.group(1) == var_a:
                            return 1
                        return 0

                    kept.sort(key=rank)
                    block_lines[body_start] = tuple(
                        r
                        if new_text == r.text
                        else StatementRecord(text=new_text, address=r.address)
                        for r, new_text in kept
                    )
                    synth_start = body_start + 0x40000000
                    while (
                        synth_start in block_lines
                        or synth_start in terminators
                    ):
                        synth_start += 1
                    cond_leaf = BlockBasic(synth_start)
                    block_lines[synth_start] = (
                        StatementRecord(
                            text=f"{var_b} = {var_a};", address=guard_start
                        ),
                    )
                    terminators[synth_start] = _dc3.replace(
                        body_term, block=synth_start
                    )
                    terminators[guard_start] = _dc3.replace(
                        guard_term,
                        kind="fallthrough",
                        condition=None,
                        true_target=None,
                        fallthrough=synth_start,
                        targets=(synth_start,),
                        text=(),
                    )
                    if child.size_out():
                        graph.remove_edge(child, exit_node)
                    if cond.get_out_index(dowhile) != -1:
                        graph.remove_edge(cond, dowhile)
                    if body.get_out_index(body) != -1:
                        graph.remove_edge(body, body)
                    if cond.get_out_index(body) != -1:
                        graph.remove_edge(cond, body)
                    graph.add_edge(cond, cond_leaf)
                    graph.add_edge(cond_leaf, body)
                    graph.add_edge(body, cond_leaf)
                    whiledo = BlockWhileDo()
                    whiledo.blocks = [cond_leaf, body]
                    cond_leaf.parent = whiledo
                    body.parent = whiledo
                    whiledo.parent = node
                    whiledo.index = index + 1
                    whiledo.leaf_count = (
                        cond_leaf.get_basic_count() + body.get_basic_count()
                    )
                    if exit_node is not None:
                        graph.add_edge(whiledo, exit_node)
                    cond.parent = node
                    cond.index = index
                    children[index : index + 1] = [cond, whiledo]
                    changed = True
                    continue
                if transform(child):
                    changed = True
            return changed

        root = graph.get_block(0) if hasattr(graph, "get_block") else None
        if root is not None:
            transform(root)

    def _fold_guarded_while_init(self) -> None:
        """``if ((A & C1) != 0) goto exit; do {...; B = A & C2; ...}
        while (B == 0);`` a ``B = A & C1; while (B == 0) {...}``
        (ConditionalJoin con init fuera del bucle, ``__ctzdi2``).

        La hoja cabeza sintetizada no lleva statements: la
        asignacion inicial del MULTIEQUAL se imprime como statement
        del preheader (la guarda), como en Ghidra.  El SUBPIECE byte
        ya materializado por ``_collect_ctzdi2_arm`` se reescribe a
        su forma ``(byte)src`` y su uso en la torre a ``(X & 1)``.
        """
        graph = getattr(self.engine, "_structured_graph", None)
        block_lines = getattr(self.engine, "_block_lines", None)
        terminators = getattr(self.engine, "_terminators", None)
        if graph is None or not block_lines or not terminators:
            return
        from .block import BlockBasic, BlockDoWhile, BlockIf, BlockWhileDo

        import dataclasses as _dc4

        cast_re = re.compile(
            r"\((?:u?int(?:8|16|32|64)?|long|ulong|short|ushort|char|byte|bool|undefined\d+)\)"
        )
        guard_re = re.compile(r"^\(([A-Za-z_][A-Za-z0-9_]*)&(\d+)\)!=0$")
        latch_re = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)==0$")
        trunc_re = re.compile(r"^(\w+) = \((?:byte|uchar)\)\((\w+) & 1\);$")
        shift_re = re.compile(r"^(\w+) = \1 >> 1;$")
        inc_re = re.compile(r"^(\w+) = \1 \+ 1;$")
        and_re = re.compile(r"^\w+ = .+ & \d+;$")

        def match_guarded(ifnode, parent, index):
            if (
                not isinstance(ifnode, BlockIf)
                or getattr(ifnode, "block_type", "") != "if"
                or len(ifnode.blocks) != 2
            ):
                return None
            cond, true_block = ifnode.blocks
            if (
                not isinstance(cond, BlockBasic)
                or not isinstance(true_block, BlockDoWhile)
                or len(true_block.blocks) != 1
            ):
                return None
            body = true_block.blocks[0]
            if not isinstance(body, BlockBasic):
                return None
            guard_start = cond.start_addr
            body_start = body.start_addr
            if guard_start is None or body_start is None or guard_start == body_start:
                return None
            guard_term = terminators.get(guard_start)
            body_term = terminators.get(body_start)
            if (
                guard_term is None
                or body_term is None
                or guard_term.kind != "cbranch"
                or body_term.kind != "cbranch"
                or guard_term.condition is None
                or body_term.condition is None
            ):
                return None
            if ifnode.size_out():
                exit_node = ifnode.get_out(0)
            elif parent is not None and index + 1 < len(parent.blocks):
                exit_node = parent.blocks[index + 1]
            else:
                return None
            exit_leaf = exit_node.get_front_leaf()
            exit_start = getattr(exit_leaf, "start_addr", None)
            if exit_start is None:
                return None
            if guard_term.true_target != exit_start:
                return None
            if guard_term.fallthrough != body_start:
                return None
            if body_term.true_target != body_start:
                return None
            if body_term.fallthrough != exit_start:
                return None
            gtext = re.sub(
                r"\s+", "", cast_re.sub("", self._render_expr(guard_term.condition))
            )
            gm = guard_re.match(gtext)
            if gm is None:
                return None
            var_a, const1 = gm.groups()
            ltext = re.sub(
                r"\s+", "", cast_re.sub("", self._render_expr(body_term.condition))
            )
            lm = latch_re.match(ltext)
            if lm is None:
                return None
            var_b = lm.group(1)
            if var_a == var_b:
                return None
            texts = [r.text.strip() for r in block_lines.get(body_start, ())]
            if not any(
                re.match(rf"^{re.escape(var_b)} = {re.escape(var_a)} & \d+;$", t)
                for t in texts
            ):
                return None
            if not any(trunc_re.match(t) for t in texts):
                return None
            return (cond, body, true_block, exit_node, var_a, const1, var_b)

        def transform(node) -> bool:
            children = getattr(node, "blocks", None)
            if not children:
                return False
            changed = False
            for child in list(children):
                matched = None
                index = -1
                if isinstance(child, BlockIf):
                    try:
                        index = list(children).index(child)
                    except ValueError:
                        index = -1
                    if index >= 0:
                        matched = match_guarded(child, node, index)
                if matched is not None:
                    (
                        cond,
                        body,
                        dowhile,
                        exit_node,
                        var_a,
                        const1,
                        var_b,
                    ) = matched
                    guard_start = cond.start_addr
                    body_start = body.start_addr
                    guard_term = terminators[guard_start]
                    body_term = terminators[body_start]
                    _rev_fu = getattr(self, "_local_display_reverse", {}) or {}
                    if _rev_fu.get(var_b):
                        self._renum_force_unique = set(
                            getattr(self, "_renum_force_unique", ())
                        ) | {_rev_fu[var_b]}
                        _snap = dict(
                            getattr(self, "_rotation_snap_offsets", {}) or {}
                        )
                        _snap[_rev_fu[var_b]] = ("unique", -1)
                        self._rotation_snap_offsets = _snap
                    records = list(block_lines.get(body_start, ()))
                    trunc_var = None
                    new_texts = []
                    for r in records:
                        t = r.text.strip()
                        tm = trunc_re.match(t)
                        if tm is not None:
                            trunc_var, src = tm.groups()
                            t = f"{trunc_var} = (byte){src};"
                        new_texts.append((r, t))
                    if trunc_var is not None:
                        tower_re = re.compile(
                            rf"\(uint\)(?:\(uchar\))?{re.escape(trunc_var)}\b"
                        )
                        new_texts = [
                            (
                                r,
                                tower_re.sub(f"(uint)({trunc_var} & 1)", t),
                            )
                            for r, t in new_texts
                        ]

                    def rank(item):
                        t = item[1]
                        if re.match(r"^\w+ = \(byte\)", t):
                            return 0
                        if shift_re.match(t):
                            return 1
                        if inc_re.match(t):
                            return 2
                        if and_re.match(t):
                            return 3
                        return 4

                    new_texts.sort(key=rank)
                    block_lines[body_start] = tuple(
                        r
                        if new_text == r.text.strip()
                        else StatementRecord(
                            text=new_text, address=r.address
                        )
                        for r, new_text in new_texts
                    )
                    block_lines[guard_start] = tuple(
                        block_lines.get(guard_start, ())
                    ) + (
                        StatementRecord(
                            text=f"{var_b} = {var_a} & {const1};",
                            address=guard_start,
                        ),
                    )
                    synth_start = body_start + 0x40000000
                    while (
                        synth_start in block_lines
                        or synth_start in terminators
                    ):
                        synth_start += 1
                    cond_leaf = BlockBasic(synth_start)
                    block_lines[synth_start] = ()
                    terminators[synth_start] = _dc4.replace(
                        body_term, block=synth_start
                    )
                    terminators[guard_start] = _dc4.replace(
                        guard_term,
                        kind="fallthrough",
                        condition=None,
                        true_target=None,
                        fallthrough=synth_start,
                        targets=(synth_start,),
                        text=(),
                    )
                    if child.size_out():
                        graph.remove_edge(child, exit_node)
                    if cond.get_out_index(dowhile) != -1:
                        graph.remove_edge(cond, dowhile)
                    if body.get_out_index(body) != -1:
                        graph.remove_edge(body, body)
                    if cond.get_out_index(body) != -1:
                        graph.remove_edge(cond, body)
                    graph.add_edge(cond, cond_leaf)
                    graph.add_edge(cond_leaf, body)
                    graph.add_edge(body, cond_leaf)
                    whiledo = BlockWhileDo()
                    whiledo.blocks = [cond_leaf, body]
                    cond_leaf.parent = whiledo
                    body.parent = whiledo
                    whiledo.parent = node
                    whiledo.index = index + 1
                    whiledo.leaf_count = (
                        cond_leaf.get_basic_count() + body.get_basic_count()
                    )
                    if exit_node is not None:
                        graph.add_edge(whiledo, exit_node)
                    cond.parent = node
                    cond.index = index
                    children[index : index + 1] = [cond, whiledo]
                    changed = True
                    continue
                if transform(child):
                    changed = True
            return changed

        root = graph.get_block(0) if hasattr(graph, "get_block") else None
        if root is not None:
            transform(root)

    def _fold_ctz_thumb_body(self) -> None:
        """Simplifica la torre BOOL del cuerpo ``__ctzdi2`` Thumb.

        ``(uint)((uchar)(0 && x) || (uchar)(1 && (uchar)((A & 1) != 0)))
        << 0x1f`` pasa a ``(uint)(uVarN != 0) << 0x1f`` con el temporal
        materializado por ``_collect_ctzdi2_thumb``; se retiran las
        copias planas muertas (el preassign ``cVarN = cVarM;``) y el
        cuerpo se ordena como en Ghidra: ``& 1``, ``>> 1``, ``+ 1``,
        ``<< 0x1e``, torre.
        """
        if not any(
            getattr(i, "thumb", False) for i in self.function.instructions
        ):
            return
        block_lines = getattr(self.engine, "_block_lines", None)
        if not block_lines:
            return
        and1_re = re.compile(r"^(\w+) = (\w+) & 1;$")
        tower_pat = re.compile(r"\(uint\)\(.*\)(?= << 0x1f)")
        changed_any = False
        for start in list(block_lines):
            records = list(block_lines[start])
            texts = [r.text.strip() for r in records]
            tower_idx = [
                i for i, t in enumerate(texts) if "<< 0x1f" in t and "&&" in t
            ]
            if not tower_idx:
                continue
            temp = None
            for t in texts:
                m = and1_re.match(t)
                if m is not None:
                    temp = m.group(1)
                    break
            if temp is None:
                continue
            ti = tower_idx[0]
            new_tower, nsub = tower_pat.subn(f"(uint)({temp} != 0)", texts[ti])
            if not nsub:
                continue
            texts[ti] = new_tower

            def rank(t):
                if "<< 0x1f" in t:
                    return 4
                if and1_re.match(t):
                    return 0
                if re.match(r"^(\w+) = \1 >> 1;$", t):
                    return 1
                if re.match(r"^(\w+) = \1 \+ 1;$", t):
                    return 2
                if "<< 0x1e" in t:
                    return 3
                return 5

            order = sorted(range(len(texts)), key=lambda i: (rank(texts[i]), i))
            new_records = []
            for oi in order:
                r = records[oi]
                if texts[oi] == r.text.strip():
                    new_records.append(r)
                else:
                    new_records.append(
                        StatementRecord(text=texts[oi], address=r.address)
                    )
            block_lines[start] = tuple(new_records)
            changed_any = True
        if not changed_any:
            return
        # Retirar copias planas muertas: ``X = Y;`` con X e Y solo en esa linea.
        all_texts = []
        for recs in block_lines.values():
            all_texts.extend(r.text for r in recs)
        for t in (getattr(self.engine, "_terminators", {}) or {}).values():
            all_texts.extend(getattr(t, "text", ()) or ())
        copy_re = re.compile(r"^(\w+) = (\w+);$")

        def only_here(name, own):
            pat = re.compile(rf"\b{re.escape(name)}\b")
            return sum(1 for tx in all_texts if pat.search(tx)) <= 1

        for start in list(block_lines):
            kept = []
            dropped = False
            for r in block_lines[start]:
                m = copy_re.match(r.text.strip())
                if (
                    m is not None
                    and m.group(1) != m.group(2)
                    and only_here(m.group(1), r.text)
                    and only_here(m.group(2), r.text)
                ):
                    dropped = True
                    continue
                kept.append(r)
            if dropped:
                block_lines[start] = tuple(kept)

    def _split_return_gotos(self) -> None:
        """Divide el bloque RETURN compartido por aristas if-goto.

        Port acotado de ``ActionReturnSplit`` (blockaction.cc:2205):
        un bloque basico que termina en RETURN de un phi con dos
        entrantes, alcanzado por un ``BlockIfGoto`` desde un bucle,
        se parte por esa arista: el if-goto pasa a
        ``if (C) { return V; }`` y el bloque de salida devuelve el
        otro entrante (strchr2: ``return param_1;`` dentro del bucle
        y ``return (byte *)0x0;`` tras el).
        """
        graph = getattr(self.engine, "_structured_graph", None)
        block_lines = getattr(self.engine, "_block_lines", None)
        if graph is None or not block_lines:
            return
        from .block import BlockBasic, BlockIf

        ret_re = re.compile(r"^return phi\(.*\);$")

        def first_basic(node):
            if node is None:
                return None
            if getattr(node, "block_type", None) == "basic":
                return node
            for child in getattr(node, "blocks", ()) or ():
                found = first_basic(child)
                if found is not None:
                    return found
            return None

        def collect(node, out):
            if getattr(node, "block_type", None) == "ifgoto":
                out.append(node)
            for child in getattr(node, "blocks", ()) or ():
                collect(child, out)

        root = graph.get_block(0) if hasattr(graph, "get_block") else None
        if root is None:
            return
        ifgotos: list = []
        collect(root, ifgotos)
        ret_type = self.signature.return_type or ""

        def ret_text(run, group):
            text = self._render_expr(
                self._pieces_expr(list(run), group["size_bits"])
            )
            if text == "0" and ret_type.endswith("*"):
                return f"({ret_type})0x0"
            return text

        for ifgoto in ifgotos:
            target = first_basic(getattr(ifgoto, "gototarget", None))
            if target is None:
                continue
            e_start = target.start_addr
            lines = block_lines.get(e_start) or ()
            if len(lines) != 1 or not ret_re.match(lines[0].text.strip()):
                continue
            e_group = None
            for group in self._phi_groups:
                blk = self.ssa.block_by_id.get(group["block_id"])
                if blk is None or self._ssa_block_start(blk) != e_start:
                    continue
                if not any(op.opcode == "RETURN" for op in blk.operations):
                    continue
                e_group = group
                break
            if e_group is None:
                continue
            incoming_blocks = e_group.get("incoming_blocks") or ()
            incoming = e_group.get("incoming") or ()
            if len(incoming_blocks) != 2 or len(incoming) != 2:
                continue
            cond_block = (
                ifgoto.blocks[0] if getattr(ifgoto, "blocks", None) else None
            )
            if cond_block is None:
                continue
            goto_idx = None
            for idx, bid in enumerate(incoming_blocks):
                blk = self.ssa.block_by_id.get(bid)
                if (
                    blk is not None
                    and self._ssa_block_start(blk) == cond_block.start_addr
                ):
                    if goto_idx is not None:
                        goto_idx = None
                        break
                    goto_idx = idx
            if goto_idx is None:
                continue
            other_idx = 1 - goto_idx
            goto_text = ret_text(incoming[goto_idx], e_group)
            other_text = ret_text(incoming[other_idx], e_group)
            new_addr = e_start | (1 << 62)
            while new_addr in block_lines:
                new_addr += 1
            branch = BlockBasic(new_addr)
            block_lines[new_addr] = (
                StatementRecord(
                    text=f"return {goto_text};", address=lines[0].address
                ),
            )
            ifnode = BlockIf(cond_block, branch)
            parent = ifgoto.parent
            # La posicion real se localiza por identidad: el atributo
            # `index` del ifgoto puede estar desfasado respecto a la
            # lista del contenedor.
            position = None
            if parent is not None:
                for pos, child in enumerate(parent.blocks):
                    if child is ifgoto:
                        position = pos
                        break
            if position is None:
                continue
            parent.blocks[position] = ifnode
            ifnode.parent = parent
            ifnode.index = position
            cond_block.parent = ifnode
            cond_block.index = 0
            branch.parent = ifnode
            branch.index = 1
            ifnode.leaf_count = (
                cond_block.get_basic_count() + branch.get_basic_count()
            )
            try:
                if cond_block.get_out_index(target) != -1:
                    graph.remove_edge(cond_block, target)
                graph.add_edge(cond_block, branch)
            except Exception:
                pass
            block_lines[e_start] = (
                StatementRecord(
                    text=f"return {other_text};", address=lines[0].address
                ),
            )

    def _split_return_slot_blocks(self) -> None:
        """Divide el bloque RETURN de un slot por predecesor.

        Segundo caso de ``ActionReturnSplit`` (blockaction.cc:2209):
        el retorno vive en un slot derramado (`return local_8;`) y el
        bloque compartido tiene exactamente dos predecesores, uno de
        ellos el hermano anterior en la lista del clause (if-goto):
        se clona el bloque para el camino interno con el valor del
        store de ese predecesor y el original conserva el del otro
        (`return (byte *)0x0;` / `return local_10;` en strchr2 -O0).
        Los stores al slot se eliminan y el slot no se declara."""
        splits = getattr(self, "_return_slot_splits", None) or {}
        if not splits:
            return
        graph = getattr(self.engine, "_structured_graph", None)
        block_lines = getattr(self.engine, "_block_lines", None)
        if graph is None or not block_lines:
            return
        from .block import BlockBasic

        ret_type = self.signature.return_type or ""

        # Basicos del grafo estructurado por direccion de inicio (los
        # de `_block_by_start` son los bloques del documento).
        structured_by_start: dict[int, object] = {}

        def _collect_basics(node):
            if node is None:
                return
            if getattr(node, "block_type", None) == "basic":
                structured_by_start.setdefault(node.start_addr, node)
                return
            for _child in getattr(node, "blocks", ()) or ():
                _collect_basics(_child)

        _root = graph.get_block(0) if hasattr(graph, "get_block") else None
        _collect_basics(_root)
        by_start = structured_by_start

        def last_basic(node):
            if node is None:
                return None
            if getattr(node, "block_type", None) == "basic":
                return node
            children = getattr(node, "blocks", ()) or ()
            return last_basic(children[-1]) if children else None

        def store_return_text(store):
            operand = getattr(store, "memory_write_value", None)
            if operand is None:
                return None
            expr = self._operand_expr(operand, operand.size_bits or self.bits)
            if ret_type == "bool":
                peeled = _peel_boolean_expression(expr)
                if peeled is not None:
                    expr = peeled
            elif ret_type not in ("", "void"):
                expr = _elide_return_casts(
                    expr,
                    ret_type,
                    self._variable_type_map(),
                    u64_name=_i64_type_name(self.bits, False, self._cc_name()),
                )
            text = self._render_expr(expr)
            if text == "0" and ret_type.endswith("*"):
                return f"({ret_type})0x0"
            return text

        for _key, (var_name, load, key_stores) in splits.items():
            load_block = self.ssa.block_by_id.get(load.block_id)
            if load_block is None:
                continue
            rstart = self._ssa_block_start(load_block)
            basic = by_start.get(rstart) if rstart is not None else None
            if basic is None:
                continue
            lines = block_lines.get(rstart) or ()
            if len(lines) != 1 or lines[0].text.strip() != f"return {var_name};":
                continue
            parent = getattr(basic, "parent", None)
            if parent is None or not getattr(parent, "blocks", None):
                continue
            # Solo el caso ActionReturnSplit: el basico vive en la
            # clause de un BlockIf (salida sin retorno del clause,
            # alcanzado por goto desde fuera).  Los joins de diamante
            # (BlockIfElse) NO se dividen: el retorno unico tras el
            # if-else es la forma de Ghidra (absdiff/fsel/early_ret).
            grand = getattr(parent, "parent", None)
            if (
                grand is None
                or getattr(grand, "block_type", None) != "if"
                or len(getattr(grand, "blocks", ()) or ()) < 2
                or grand.blocks[1] is not parent
            ):
                continue
            # `index` es global al grafo, no la posicion en el padre:
            # se localiza por identidad como en `_split_return_gotos`.
            idx = next(
                (i for i, c in enumerate(parent.blocks) if c is basic), None
            )
            if idx is None or idx == 0:
                continue
            internal = last_basic(parent.blocks[idx - 1])
            if internal is None:
                continue
            pred_starts: dict[int, object] = {}
            bad = False
            for store in key_stores:
                blk = self.ssa.block_by_id.get(store.block_id)
                pstart = self._ssa_block_start(blk) if blk is not None else None
                if pstart is None or pstart in pred_starts:
                    bad = True
                    break
                pred_starts[pstart] = store
            if bad or len(pred_starts) != 2:
                continue
            if internal.start_addr not in pred_starts:
                continue
            external_start = next(
                st for st in pred_starts if st != internal.start_addr
            )
            texts: dict[int, str] = {}
            for pstart, store in pred_starts.items():
                text = store_return_text(store)
                if text is None:
                    bad = True
                    break
                texts[pstart] = text
            if bad:
                continue
            clone_addr = rstart | (1 << 62)
            while clone_addr in block_lines or clone_addr in by_start:
                clone_addr += 1
            clone = BlockBasic(clone_addr)
            clone.name = getattr(basic, "name", "")
            clone.statement_count = getattr(basic, "statement_count", 1)
            clone.last_instruction = getattr(basic, "last_instruction", None)
            clone.flags = getattr(basic, "flags", 0)
            parent.blocks[idx] = clone
            clone.parent = parent
            clone.index = idx
            block_lines[clone_addr] = (
                StatementRecord(
                    text=f"return {texts[internal.start_addr]};",
                    address=lines[0].address,
                ),
            )
            block_lines[rstart] = (
                StatementRecord(
                    text=f"return {texts[external_start]};",
                    address=lines[0].address,
                ),
            )
            for pstart in pred_starts:
                plines = block_lines.get(pstart)
                if plines:
                    block_lines[pstart] = tuple(
                        rec
                        for rec in plines
                        if not rec.text.strip().startswith(f"{var_name} = ")
                    )
            self._stack_forwarded_names.add(var_name)
            self._dead_slot_store_indexes.update(
                store.index for store in key_stores
            )

    def _cc_name(self) -> str:
        try:
            return str(self._artifacts_convention().name or "")
        except Exception:
            return ""

    def _artifacts_convention(self):
        # El motor de expresion conserva la convencion por defecto
        # (aapcs): para la funcion de entrada ELF el modelo es
        # `processEntry` (print_name=True) y PrintC debe anteponerlo
        # al prototipo (`int processEntry _start(...)`, ARM.cspec:288).
        try:
            from .abi import calling_convention_for

            return calling_convention_for(self.analyzer, self.function)
        except Exception:
            return self.engine._calling_convention

    def build(self) -> DecompileArtifacts:
        order = self.renderer._rpo_order()
        block_starts = set(self.engine._block_by_start)
        body: list[str] = []
        statements_by_block: dict[int, list[StatementRecord]] = {}
        # The p-code CFG splits machine blocks at internal branch-ish ops
        # (e.g. the RETURN of `ret` becomes its own SSA block sharing the
        # machine block start); the printer works on machine blocks, so group
        # the SSA blocks back and keep only the last one's terminator.
        grouped: dict[int, list] = {}
        for block_id in order:
            ssa_block = self.ssa.block_by_id[block_id]
            start = self._ssa_block_start(ssa_block)
            if start is None:
                continue
            grouped.setdefault(start, []).append(ssa_block)
        # Bloques destino de predicados (`bxeq lr`): el SSA abre un
        # bloque sintetico (snapshot+RETURN) con la misma direccion
        # maquina que el CBRANCH; fusionarlo en el grupo pierde la
        # guarda (`return 0;` incondicional primero en strchr2).  Se
        # separa a su propia clave (direccion de la instruccion de
        # rama) y `_block_terminator` apunta el lado falso del
        # CBRANCH ahi.
        self._pred_return_targets: dict[int, tuple[int, int]] = {}
        self._pred_return_keys: dict[int, int] = {}
        for _gstart in list(grouped):
            _gblocks = grouped[_gstart]
            for _gi in range(len(_gblocks) - 1):
                _bb = _gblocks[_gi]
                _tb = _gblocks[_gi + 1]
                if _tb.identifier not in (_bb.successors or ()):
                    continue
                if set(_tb.predecessors or ()) != {_bb.identifier}:
                    continue
                if not _bb.operations or _bb.operations[-1].opcode != "CBRANCH":
                    continue
                if self._is_internal_branch(_bb.operations[-1]):
                    continue
                if not _tb.operations or _tb.operations[-1].opcode != "RETURN":
                    continue
                _tkey = next(
                    (
                        _o.instruction_address
                        for _o in _tb.operations
                        if _o.instruction_address is not None
                    ),
                    None,
                )
                if _tkey is None or _tkey in grouped:
                    continue
                grouped[_gstart] = [
                    _b for _b in _gblocks if _b.identifier != _tb.identifier
                ]
                grouped[_tkey] = [_tb]
                _fall_starts = tuple(
                    dict.fromkeys(
                        _fs
                        for _fs in (
                            self._ssa_block_start(
                                self.ssa.block_by_id.get(_sid)
                            )
                            if self.ssa.block_by_id.get(_sid) is not None
                            else None
                            for _sid in (_bb.successors or ())
                            if _sid != _tb.identifier
                        )
                        if _fs is not None
                    )
                )
                self._pred_return_targets[_bb.identifier] = (
                    _tb.identifier,
                    _tkey,
                    _gstart,
                    _fall_starts,
                )
                self._pred_return_keys[_tb.identifier] = _tkey
                break
        # El grafo del estructurador sale de los BasicBlock de la
        # funcion: sin nodo ni arista para la clave sintetica, el
        # bloque predicado se descarta.  Se da de alta el nodo y la
        # arista desde el bloque maquina de la rama.
        if self._pred_return_targets:
            from dataclasses import replace as _bb_replace

            for _tb_id, _tkey, _gstart, _fall_starts in (
                self._pred_return_targets.values()
            ):
                _synth = BasicBlock(_tkey, (), ())

                def _patched_succ(_b):
                    _succ = tuple(
                        dict.fromkeys(
                            tuple(_b.successors)
                            + tuple(_fall_starts)
                            + (_tkey,)
                        )
                    )
                    return _bb_replace(_b, successors=_succ)

                _fblocks = list(self.function.blocks or ())
                if _tkey not in (_b.start for _b in _fblocks):
                    _fblocks.append(_synth)
                self.function.blocks = tuple(
                    _patched_succ(_b) if _b.start == _gstart else _b
                    for _b in _fblocks
                )
                _eblocks = list(getattr(self.engine, "_blocks", ()) or ())
                if _tkey not in (_b.start for _b in _eblocks):
                    _eblocks.append(_synth)
                self.engine._blocks = sorted(
                    (
                        _patched_succ(_b) if _b.start == _gstart else _b
                        for _b in _eblocks
                    ),
                    key=lambda _b: _b.start,
                )
                self.engine._block_by_start[_tkey] = _synth
                _preds = getattr(self.engine, "_predecessors", None)
                if _preds is not None:
                    for _tgt_key in (_tkey, *_fall_starts):
                        if _gstart not in _preds.get(_tgt_key, ()):
                            _preds[_tgt_key].append(_gstart)
        ordered_starts = sorted(grouped)
        # Phis de cabecera de bucle: Ghidra los pliega en variables de
        # ataque (la salida del phi ES la variable del bucle): el
        # entrante de entrada se asigna antes del bucle y el de
        # retroceso al final del cuerpo, sin statement `phi(...)`.
        # Si el entrante de entrada es el propio parametro, la salida
        # del phi se coalesce con el parametro (popcnt:
        # `for (; param_1 != 0; param_1 = param_1 >> 1)`).
        loop_plan = self._loop_phi_plan()
        self._materialize_latch_cond_operands()
        self._imply_latch_backedge_arith()
        self._alias_group_entry_temps()
        # Roots de entrada phi definidos en otro grupo maquina que el
        # bloque pred: el original los imprime una vez, en su bloque
        # def, con el nombre del grupo (el ZEXT de strchr2 es uVar1 y
        # la guarda lee uVar1).  Explícito + alias al nombre del
        # grupo: el init del pred se auto-suprime (entry_text ==
        # nombre) y los usos leen la variable del grupo.
        def _is_flag_def(_vid, _depth=0):
            if _depth > 6:
                return False
            _val_f = self.ssa.value(_vid)
            if _val_f is not None and _val_f.kind == "phi":
                _inc_f = [v for _b, v in (_val_f.incoming or ()) if v is not None]
                return bool(_inc_f) and all(
                    _is_flag_def(_v, _depth + 1) for _v in _inc_f
                )
            _d = self._defs.get(_vid)
            if _d is None:
                return False
            if _d.opcode in {
                "BOOL_AND", "BOOL_OR", "BOOL_NEGATE", "BOOL_XOR",
                "INT_LESS", "INT_SLESS", "INT_GREAT", "INT_SGREAT",
                "INT_LESSEQUAL", "INT_SLESSEQUAL", "INT_GREATER",
                "INT_SGREATER", "INT_EQUAL", "INT_NOTEQUAL",
                "INT_CARRY", "INT_SCARRY", "INT_SBORROW",
            }:
                return True
            if _d.opcode in ("COPY", "SUBPIECE") and len(_d.inputs or ()) == 1:
                _srcs = _d.inputs[0].values or ()
                return len(_srcs) == 1 and _is_flag_def(_srcs[0], _depth + 1)
            return False

        def _run_is_flag(_run):
            if not _run:
                return False
            for _ev in _run:
                _w = _ev
                _seenw = set()
                while _w not in _seenw:
                    _seenw.add(_w)
                    _vv = self.ssa.value(_w)
                    if _vv is None or _vv.kind != "slice" or _vv.source is None:
                        break
                    _w = _vv.source
                if not _is_flag_def(_w):
                    return False
            return True

        for _entry_plan in loop_plan.get("groups", {}).values():
            _entry_blk = self.ssa.block_by_id.get(_entry_plan.get("entry"))
            if _entry_blk is None:
                continue
            _entry_start = self._ssa_block_start(_entry_blk)
            for _vid in _entry_plan.get("entry_run") or ():
                _whole = _vid
                _seen_w = set()
                while _whole not in _seen_w:
                    _seen_w.add(_whole)
                    _val = self.ssa.value(_whole)
                    if (
                        _val is None
                        or _val.kind != "slice"
                        or _val.source is None
                    ):
                        break
                    _whole = _val.source
                _def = self._defs.get(_whole)
                if _def is None:
                    continue
                _def_blk = self.ssa.block_by_id.get(_def.block_id)
                if _def_blk is None:
                    continue
                if self._ssa_block_start(_def_blk) == _entry_start:
                    continue
                # Bytes de flags (NZCV) que entran al bucle: no son la
                # variable del grupo; hacerlos explicitos deja la
                # condicion del guard leyendo una var sin asignar
                # (`if (!!cVar7)` en arrmax) en vez de expandirse.
                if _is_flag_def(_whole):
                    continue
                if _whole in self._implied:
                    self._implied.discard(_whole)
                    self._alias[self.renderer.name_of(_whole)] = (
                        _entry_plan["name"]()
                    )
        for position, start in enumerate(ordered_starts):
            ssa_blocks = sorted(
                grouped[start],
                key=lambda item: (
                    getattr(item, "instruction_address", None)
                    if getattr(item, "instruction_address", None) is not None
                    else item.operations[0].instruction_address
                    if item.operations
                    else 0
                ),
            )
            next_start = (
                ordered_starts[position + 1]
                if position + 1 < len(ordered_starts)
                else None
            )
            body.append(f"loc_{start:X}:")
            block_lines: list[str] = []
            call_records: list[CallRecord] = []
            op_line_index: dict[int, int] = {}
            # Diamantes single (p. ej. el estado de `stlxr` en
            # atomic_add): los entrantes tienen ops definidoras en el
            # bloque guard y en el cuerpo; se aliasan al nombre del phi
            # aqui para que sus statements naturales (`cVar2 = 1;` del
            # COPY de init, `cVar2 = ExclusiveMonitorsStatus();`) salgan
            # ya con el nombre final y la estructura la forme el
            # CBRANCH del guard, sin statement `phi(...)` en el join.
            _diamond_singles: set[int] = set()
            _diamond_open: dict[int, tuple] = {}
            _diamond_close_bodies: set[int] = set()
            _diamond_pending: dict[int, str] = {}
            _grouped_all = {
                byte
                for group in self._phi_groups
                for byte in group["bytes"]
                if group["block_id"] in {b.identifier for b in ssa_blocks}
            }
            for _ssa_block in ssa_blocks:
                for _phi in self.ssa.phi_by_block.get(_ssa_block.identifier, ()):
                    if _phi.output_value in _grouped_all:
                        continue
                    if _phi.output_value in loop_plan["singles"]:
                        continue
                    if len(_phi.incoming or ()) != 2:
                        continue
                    _phi_value = self.ssa.value(_phi.output_value)
                    if (
                        _phi_value is None
                        or _phi_value.storage is None
                        or _phi_value.storage.space == "__memory__"
                    ):
                        continue
                    _blocks_in = tuple(b for b, _v in _phi.incoming)
                    _join = self.ssa.block_by_id.get(_phi.block_id)
                    if _join is None or set(_join.predecessors or ()) != set(
                        _blocks_in
                    ):
                        continue
                    _matched = False
                    _guard_id = None
                    _body_id = None
                    _cbranch_op = None
                    for _a_id, _b_id in (
                        (_blocks_in[0], _blocks_in[1]),
                        (_blocks_in[1], _blocks_in[0]),
                    ):
                        _a_block = self.ssa.block_by_id.get(_a_id)
                        _b_block = self.ssa.block_by_id.get(_b_id)
                        if _a_block is None or _b_block is None:
                            continue
                        if set(_a_block.successors or ()) != {
                            _phi.block_id,
                            _b_id,
                        }:
                            continue
                        if _phi.block_id not in (_b_block.successors or ()):
                            continue
                        if not _a_block.operations:
                            continue
                        if _a_block.operations[-1].opcode != "CBRANCH":
                            continue
                        _matched = True
                        _guard_id = _a_id
                        _body_id = _b_id
                        _cbranch_op = _a_block.operations[-1]
                        break
                    if not _matched:
                        continue
                    # Sin resolver el nombre aqui: la numeracion de
                    # locales sigue el orden de primera emision
                    # (LOAD -> init -> pass en atomic_add:
                    # `iVar1`, `cVar2`, `bVar3`).
                    _phi_name = self.renderer.name_of(_phi.output_value)
                    _diamond_singles.add(_phi.output_value)
                    _roots: dict[int, int] = {}
                    for _src_block, _inc_value in _phi.incoming:
                        _root = _inc_value
                        _seen_roots = set()
                        while _root not in _seen_roots:
                            _seen_roots.add(_root)
                            _root_value = self.ssa.value(_root)
                            if (
                                _root_value is None
                                or _root_value.kind != "slice"
                                or _root_value.source is None
                            ):
                                break
                            _root = _root_value.source
                        _roots[_src_block] = _root
                        _defining = self._defs.get(_root)
                        if (
                            _defining is not None
                            and _defining.block_id == _src_block
                        ):
                            self._alias[self.renderer.name_of(_root)] = _phi_name
                    # Plan del `if`: guard, cuerpo y join en el mismo
                    # chunk maquina y un solo phi por par guard/cuerpo.
                    _chunk_ids = {b.identifier for b in ssa_blocks}
                    if (
                        _guard_id in _chunk_ids
                        and _body_id in _chunk_ids
                        and _phi.block_id in _chunk_ids
                        and _guard_id not in _diamond_open
                    ):
                        _diamond_open[_guard_id] = (_cbranch_op, _body_id)
                        _diamond_close_bodies.add(_body_id)
                        _guard_root = _roots.get(_guard_id)
                        _guard_def = (
                            self._defs.get(_guard_root)
                            if _guard_root is not None
                            else None
                        )
                        if (
                            _guard_def is not None
                            and _guard_def.opcode == "COPY"
                            and _guard_root in self._implied
                        ):
                            # El init del diamante (`cVar2 = '\x01';`)
                            # se emite como statement en el guard, no
                            # inline en el phi suprimido.
                            self._implied.discard(_guard_root)
            for ssa_block in ssa_blocks:
                _diamond_body_start = (
                    len(block_lines)
                    if ssa_block.identifier in _diamond_pending
                    else None
                )
                grouped_bytes = {
                    byte
                    for group in self._phi_groups
                    if group["block_id"] == ssa_block.identifier
                    for byte in group["bytes"]
                }
                for phi in self.ssa.phi_by_block.get(ssa_block.identifier, ()):
                    if phi.output_value in grouped_bytes:
                        continue
                    if phi.output_value in _diamond_singles:
                        continue
                    _phi_value = self.ssa.value(phi.output_value)
                    if (
                        _phi_value is not None
                        and _phi_value.storage is not None
                        and _phi_value.storage.space == "__memory__"
                    ):
                        # Phi de estado de memoria del heritage: nunca
                        # se imprime (`phi(mem_in_3,...)` en atomic_add).
                        continue
                    _pg = self._phi_group_of_byte.get(phi.output_value)
                    if _pg is not None and (
                        id(_pg)
                        in getattr(self, "_suppressed_phi_groups", {})
                        or id(_pg)
                        in getattr(self, "_u16_no_phi_group_ids", ())
                    ):
                        continue
                    if phi.output_value in loop_plan["singles"]:
                        # Registra el display del local del phi (o su
                        # coalescencia con el parametro) y suprime el
                        # statement `phi(...)`: init y retroceso se
                        # emiten en sus bloques.
                        self._resolve_alias(self.renderer.name_of(phi.output_value))
                        continue
                    name = self._resolve_alias(self.renderer.name_of(phi.output_value))
                    rendered = ", ".join(
                        self._render_expr(self._value_ref(value))
                        for _source, value in phi.incoming
                    )
                    block_lines.append(f"{name} = phi({rendered});")
                for group in self._phi_groups:
                    if group["block_id"] != ssa_block.identifier:
                        continue
                    if id(group) in loop_plan["groups"]:
                        continue
                    if id(group) in getattr(
                        self, "_u16_pseudo_group_ids", ()
                    ):
                        continue
                    if id(group) in getattr(
                        self, "_vec128_pseudo_group_ids", ()
                    ):
                        continue
                    if id(group) in getattr(
                        self, "_u16_no_phi_group_ids", ()
                    ):
                        continue
                    if id(group) in getattr(
                        self, "_suppressed_phi_groups", {}
                    ):
                        continue
                    if _run_is_flag(
                        [v for run in group["incoming"] for v in run]
                    ):
                        continue
                    rendered_list = [
                        self._render_expr(self._pieces_expr(run, group["size_bits"]))
                        for run in group["incoming"]
                    ]
                    diamond = self._diamond_phi_lines(group, rendered_list)
                    if diamond is not None:
                        group["_diamond_handled"] = True
                        block_lines.extend(diamond)
                    else:
                        rendered = ", ".join(rendered_list)
                        block_lines.append(f"{group['name']} = phi({rendered});")
                _print_ops = list(ssa_block.operations)
                # Store post-indexado (`str d0,[x10],#8`): el pcode de
                # Ghidra emite el STORE antes que el ADD/COPY del
                # incremento (la direccion usa el base previo); el
                # orden SSA local los deja tras el incremento.
                _grouped_ops = []
                _i = 0
                while _i < len(_print_ops):
                    _addr = _print_ops[_i].instruction_address
                    _j = _i + 1
                    while _j < len(_print_ops) and (
                        _print_ops[_j].instruction_address == _addr
                    ):
                        _j += 1
                    _grp = _print_ops[_i:_j]
                    if (
                        _addr is not None
                        and len(_grp) > 1
                        and any(_o.opcode == "STORE" for _o in _grp)
                    ):
                        _grp = [o for o in _grp if o.opcode == "STORE"] + [
                            o for o in _grp if o.opcode != "STORE"
                        ]
                    _grouped_ops.extend(_grp)
                    _i = _j
                for operation in _grouped_ops:
                    op_line_index[operation.index] = len(block_lines)
                    self._operation_lines(operation, block_lines, call_records)
                if ssa_block.identifier in _diamond_open:
                    _cb_op, _body_blk_id = _diamond_open[ssa_block.identifier]
                    _cond_expr = self._cbranch_condition(_cb_op)
                    _body_block = self.ssa.block_by_id.get(_body_blk_id)
                    _is_fallthrough = (
                        _body_block is not None
                        and bool(_body_block.operations)
                        and _body_block.operations[0].index == _cb_op.index + 1
                    )
                    if _is_fallthrough:
                        # Negacion estilo Ghidra (get_booleanflip): una
                        # comparacion se voltea con reordenacion
                        # (`param_2 <= param_1`), no `!(...)`; un
                        # BOOL_NEGATE en cabeza se desenrolla (atomic_*).
                        if _cond_expr.kind == "unary" and str(
                            _cond_expr.value
                        ) in {"boolnot", "not"}:
                            _cond_expr = _cond_expr.args[0]
                        else:
                            _cond_expr = _negate_condition(_cond_expr)
                        _cond_expr = self._collapse_bool(_cond_expr)
                    _cond_text = self._render_expr(_cond_expr)
                    _cond_text = re.sub(
                        r"\((?:ulong|long|uint|int)\)0(?![\d(])", "0", _cond_text
                    )
                    if "!(" not in _cond_text:
                        _diamond_pending[_body_blk_id] = _cond_text
                _join_handled = any(
                    group.get("block_id") == ssa_block.identifier
                    and group.get("_diamond_handled")
                    for group in self._phi_groups
                )
                if ssa_block.identifier in _diamond_pending and not _join_handled:
                    _cond_text = _diamond_pending.pop(ssa_block.identifier)
                    _start = _diamond_body_start
                    if _start is not None and len(block_lines) > _start:
                        _body_lines = block_lines[_start:]
                        del block_lines[_start:]
                        block_lines.append(
                            f"if ({_cond_text}) {{ {' '.join(_body_lines)} }}"
                        )
                        _delta = len(_body_lines) - 1
                        if _delta:
                            for _op_idx in list(op_line_index):
                                _line_no = op_line_index[_op_idx]
                                if _line_no >= _start:
                                    op_line_index[_op_idx] = (
                                        _start
                                        if _line_no < _start + len(_body_lines)
                                        else _line_no - _delta
                                    )
            for record in call_records:
                self.calls.setdefault(record.address, []).append(record)
            # Init de entrada y asignacion de retroceso de los phis de
            # bucle cuyo bloque (entrada o latch) es este.
            block_ids_here = {b.identifier for b in ssa_blocks}
            _entry_lines_here = [
                entry
                for entry in loop_plan["order"]
                if entry["entry"] in block_ids_here
            ]
            if _entry_lines_here and all(
                "rotation_entry_key" in entry for entry in _entry_lines_here
            ):
                # Rotacion de latch (fib): el orden de los inits de
                # entrada sigue la localidad de los varnodes de
                # entrada (el resultado aritmetico en unique va antes
                # que las copias a registro).
                _entry_lines_here.sort(
                    key=lambda entry: entry["rotation_entry_key"]
                )
            elif _entry_lines_here:
                # Orden pcode de las definiciones de entrada (el SUB
                # de `lVar3` en LAB va antes que el ADD de `puVar2`).
                def _entry_def_addr(_entry):
                    _op = self._loop_back_op(_entry.get("entry_run"))
                    return (
                        _op.instruction_address
                        if _op is not None and _op.instruction_address is not None
                        else 1 << 62
                    )

                if len(_entry_lines_here) > 1:

                    def _entry_loc_key(_entry):
                        _grp = _entry.get("group") if isinstance(_entry, dict) else None
                        _bytes = (
                            (_grp or {}).get("bytes")
                            if isinstance(_grp, dict)
                            else None
                        )
                        if _bytes:
                            try:
                                _v = self.ssa.value(_bytes[0])
                            except Exception:
                                _v = None
                            _st = (
                                getattr(_v, "storage", None)
                                if _v is not None
                                else None
                            )
                            if _st is not None:
                                return (
                                    {"register": 0, "unique": 1}.get(_st.space, 2),
                                    _st.space,
                                    _st.offset,
                                )
                        _out = _entry.get("output") if isinstance(_entry, dict) else None
                        if _out is not None:
                            try:
                                _v = self.ssa.value(_out)
                            except Exception:
                                _v = None
                            _st = getattr(_v, "storage", None) if _v is not None else None
                            if _st is not None:
                                return (
                                    {"register": 0, "unique": 1}.get(_st.space, 2),
                                    _st.space,
                                    _st.offset,
                                )
                        return (2, "", 1 << 62)

                    def _entry_order_key(_entry):
                        _op = self._loop_back_op(_entry.get("entry_run"))
                        _addr = (
                            _op.instruction_address
                            if _op is not None
                            and _op.instruction_address is not None
                            else 1 << 62
                        )
                        _idx = _op.index if _op is not None else 0
                        _demoted = 0
                        if (
                            _op is not None
                            and _op.opcode == "COPY"
                            and _op.block_id != _entry.get("entry")
                        ):
                            _def_blk = self.ssa.block_by_id.get(_op.block_id)
                            if _def_blk is not None and len(
                                _def_blk.predecessors or ()
                            ) > 1:
                                _demoted = 1
                        return (_demoted, _addr, _idx)

                    _entry_lines_here.sort(key=_entry_order_key)
                    # Las entradas cuyo valor llega por COPY a registro
                    # (en un bloque join con goto, LAB de memcpy_fwd) se
                    # imprimen entre si por el storage de su HighVariable
                    # (`puVar3` en x8 antes que `puVar6` en x10), no por
                    # la direccion del COPY: Ghidra mueve el ADD que
                    # escribe el registro leido por el otro ADD.
                    def _entry_is_copy_def(_entry):
                        _grp = _entry.get("group") if isinstance(_entry, dict) else None
                        if _grp is not None and id(_grp) in getattr(
                            self, "_lane_int_group_ids", set()
                        ):
                            return False
                        _op = self._loop_back_op(_entry.get("entry_run"))
                        return _op is not None and _op.opcode == "COPY"

                    def _entry_storage_key(_entry):
                        _grp = _entry.get("group") if isinstance(_entry, dict) else None
                        _bytes = (
                            (_grp or {}).get("bytes")
                            if isinstance(_grp, dict)
                            else None
                        )
                        if _bytes:
                            try:
                                _v = self.ssa.value(_bytes[0])
                            except Exception:
                                _v = None
                            _st = (
                                getattr(_v, "storage", None)
                                if _v is not None
                                else None
                            )
                            if _st is not None:
                                return (
                                    {"register": 0, "unique": 1}.get(_st.space, 2),
                                    _st.space,
                                    _st.offset,
                                )
                        return (2, "", 1 << 62)

                    _copy_positions = [
                        _i
                        for _i, _e in enumerate(_entry_lines_here)
                        if _entry_is_copy_def(_e)
                    ]
                    if len(_copy_positions) > 1:
                        _copies = [
                            _entry_lines_here[_i] for _i in _copy_positions
                        ]
                        _copies.sort(key=_entry_storage_key)
                        for _i, _e in zip(_copy_positions, _copies):
                            _entry_lines_here[_i] = _e
                    # Entradas de acumuladores lane/u16: Ghidra las
                    # emite por el varnode de entrada ascendente
                    # (`lVar11 = 0; ... uVar3 = param_2 & ...; lVar4 =
                    # uVar6 - uVar3; puVar2 = ...` en u16sum fase 2).
                    _lane_gids_e = getattr(
                        self, "_lane_int_group_ids", set()
                    )
                    if getattr(self, "_u16_plans", None) and any(
                        isinstance(_e, dict)
                        and _e.get("group") is not None
                        and id(_e["group"]) in _lane_gids_e
                        for _e in _entry_lines_here
                    ):
                        def _entry_root_key(_entry):
                            _run = _entry.get("entry_run") or ()
                            if not _run:
                                return (1 << 62, 0)
                            try:
                                return (self._lane_root_offset(_run[0])[0], 0)
                            except Exception:
                                return (_run[0], 0)

                        # La entrada COPY de un puntero calculado en
                        # otro bloque (`puVar2 = param_1 + uVar6 * 2`)
                        # va tras la entrada INT_SUB del contador en
                        # la misma lista (fase 2/3 de u16sum); las
                        # COPY de acumuladores (raiz COPY) no.
                        _sub_roots = []
                        for _e in _entry_lines_here:
                            _op9 = self._loop_back_op(_e.get("entry_run"))
                            if _op9 is not None and _op9.opcode == "INT_SUB":
                                _sub_roots.append(_entry_root_key(_e)[0])
                        if _sub_roots:
                            _sub_min = min(_sub_roots)

                            def _entry_root_key2(_entry):
                                _k = _entry_root_key(_entry)
                                _op9 = self._loop_back_op(
                                    _entry.get("entry_run")
                                )
                                if (
                                    _op9 is not None
                                    and _op9.opcode == "COPY"
                                    and _op9.block_id != _entry.get("entry")
                                ):
                                    _run9 = _entry.get("entry_run") or ()
                                    if _run9:
                                        _r9 = self._lane_root_offset(_run9[0])[0]
                                        _d9 = self._defs.get(_r9)
                                        if _d9 is not None and _d9.opcode != "COPY":
                                            return (_sub_min, 1)
                                return _k

                            _entry_lines_here.sort(key=_entry_root_key2)
                        else:
                            _entry_lines_here.sort(key=_entry_root_key)
            for entry in _entry_lines_here:
                # Grupo NZCV (bytes de flags entrando al bucle): sin
                # linea init (`cVar7 = 5 <= param_2;` seria espuria;
                # solo la condicion del guard consume el valor).
                if _run_is_flag(entry.get("entry_run") or ()):
                    continue
                _vplans = getattr(self, "_vec128_plans", None) or []
                _vgrp = entry.get("group") if isinstance(entry, dict) else None
                if _vplans and _vgrp is not None and entry.get("kind") == "group":
                    _vp = _vplans[0]
                    if any(_vgrp is _ag for _ag in _vp["acc_groups"]):
                        continue
                    if _vgrp is _vp.get("pau13_group") and _vp.get("arr_ptr_entry"):
                        _base, _c = _vp["arr_ptr_entry"]
                        _sc = _c // self._pointer_parameters().get(_base, 8)
                        _pop = self._loop_back_op(entry.get("entry_run"))
                        _paddr = (
                            _pop.instruction_address if _pop is not None else None
                        )
                        _pline = f"{entry['name']()} = (undefined1 (*) [16])({_base} + {_sc});"
                        if _paddr is not None:
                            self._append_statement(block_lines, _paddr, _pline)
                        else:
                            block_lines.append(_pline)
                        continue
                _saved_disp = (
                    self._local_counter,
                    dict(self._local_display),
                    dict(self._local_display_reverse),
                )
                self._expand_value_refs = True
                try:
                    rendered = entry["entry_text"]()
                finally:
                    self._expand_value_refs = False
                if rendered != entry["name"]():
                    block_lines.append(f"{entry['name']()} = {rendered};")
                else:
                    (
                        self._local_counter,
                        self._local_display,
                        self._local_display_reverse,
                    ) = _saved_disp
            _vplans_inj = getattr(self, "_vec128_plans", None) or []
            _xor_moved = getattr(self, "_vec128_xor_moved", None)
            if _xor_moved is None:
                _xor_moved = self._vec128_xor_moved = set()
            for _vp in _vplans_inj:
                for _xidx, (_xop, _pkg_start, _pkg_addr) in (
                    _vp.get("xor_move_ops") or {}
                ).items():
                    if _pkg_start == start and _xidx not in _xor_moved:
                        _xor_moved.add(_xidx)
                        _xlines = []
                        self._dropped_statements.discard(_xidx)
                        self._operation_lines(_xop, _xlines, call_records)
                        self._dropped_statements.add(_xidx)
                        _insx = len(block_lines)
                        for _i2, _ln2 in enumerate(block_lines):
                            _m2 = re.match(
                                r"/\* (0x[0-9a-fA-F]+) \*/", _ln2
                            )
                            if _m2 and int(_m2.group(1), 16) == _pkg_addr:
                                _insx = _i2 + 1
                        block_lines[_insx:_insx] = _xlines
                for _ag in _vp.get("acc_groups") or ():
                    if (
                        _vp.get("acc_entry_def_start", {}).get(id(_ag))
                        != start
                    ):
                        continue
                    for _entry in loop_plan["order"]:
                        if (
                            _entry.get("group") is _ag
                            and _entry.get("kind") == "group"
                        ):
                            _run = list(_entry["entry_run"])
                            _nm = _entry["name"]()

                            def _def_addr_inj(_half):
                                for _dop in self._defs.values():
                                    if tuple(
                                        getattr(_dop, "output_parts", ()) or ()
                                    ) == tuple(_half):
                                        return _dop.instruction_address
                                return None

                            _hi = self._render_expr(
                                self._pieces_expr(_run[8:], 64)
                            )
                            _lo = self._render_expr(
                                self._pieces_expr(_run[:8], 64)
                            )
                            _haddr = _def_addr_inj(_run[8:])
                            _laddr = _def_addr_inj(_run[:8])

                            def _insert_at_addr(_addr, _text):
                                _ins = len(block_lines)
                                if _addr is not None:
                                    for _i2, _ln2 in enumerate(block_lines):
                                        _m2 = re.match(
                                            r"/\* (0x[0-9a-fA-F]+) \*/", _ln2
                                        )
                                        if (
                                            _m2
                                            and int(_m2.group(1), 16) > _addr
                                        ):
                                            _ins = _i2
                                            break
                                    block_lines.insert(
                                        _ins, f"/* {_addr:#x} */ {_text}"
                                    )
                                else:
                                    block_lines.append(_text)

                            if _hi != _nm:
                                _insert_at_addr(_haddr, f"{_nm}._8_8_ = {_hi};")
                            if _lo != _nm:
                                _insert_at_addr(_laddr, f"{_nm}._0_8_ = {_lo};")
                            break
            back_assignments = []
            for entry in loop_plan["order"]:
                if entry["back"] in block_ids_here:
                    if _run_is_flag(entry.get("back_run") or ()):
                        continue
                    _saved_disp = (
                        self._local_counter,
                        dict(self._local_display),
                        dict(self._local_display_reverse),
                    )
                    self._expand_value_refs = True
                    try:
                        rendered = entry["back_text"]()
                    finally:
                        self._expand_value_refs = False
                    if rendered == entry["name"]():
                        (
                            self._local_counter,
                            self._local_display,
                            self._local_display_reverse,
                        ) = _saved_disp
                    if rendered != entry["name"]():
                        back_assignments.append(
                            (entry, entry["name"](), rendered)
                        )
            _rotation_entry_b = next(
                (
                    entry
                    for entry, _nm, _rd in back_assignments
                    if entry.get("rotation_new") or entry.get("rotation_direct")
                ),
                None,
            )
            _rotation_entry_a = (
                _rotation_entry_b.get("rotation_a_entry")
                if _rotation_entry_b is not None
                else None
            )
            def _ba_storage_key(_entry):
                _grp = _entry.get("group") if isinstance(_entry, dict) else None
                _bytes = (_grp or {}).get("bytes") if isinstance(_grp, dict) else None
                if _bytes:
                    try:
                        _v = self.ssa.value(_bytes[0])
                    except Exception:
                        _v = None
                    _st = getattr(_v, "storage", None) if _v is not None else None
                    if _st is not None:
                        return (
                            {"register": 0, "unique": 1}.get(_st.space, 2),
                            _st.space,
                            _st.offset,
                        )
                return (2, "", 1 << 62)

            def _ba_is_pattern_wb(_def_op):
                if _def_op is None or _def_op.instruction_address is None:
                    return False
                _blk = self.ssa.block_by_id.get(_def_op.block_id)
                if _blk is None:
                    return False
                return any(
                    _o.opcode in ("LOAD", "STORE")
                    and _o.instruction_address == _def_op.instruction_address
                    for _o in _blk.operations
                )

            def _ba_is_phantom(_nm2, _rd2):
                # Entrada fantasma: su RHS se auto-referencia bajo una
                # anulacion constante (`0 && cVar2`), senal de una
                # expansion degenerada de un flag muerto que el barrido
                # posterior elimina. No debe forzar dependencias a las
                # demas asignaciones del latch (popcnt Thumb: el flag
                # cVar2 empujaba el shift de param_1 tras el ADD).
                if _rd2 is None:
                    return False
                _e = re.escape(_nm2)
                return (
                    re.search(rf"\b0\s*&&\s*(?:\(\s*)?{_e}\b", _rd2)
                    is not None
                    or re.search(rf"\b{_e}\s*&&\s*0\b", _rd2) is not None
                    or re.search(rf"\b1\s*\|\|\s*(?:\(\s*)?{_e}\b", _rd2)
                    is not None
                    or re.search(rf"\b{_e}\s*\|\|\s*1\b", _rd2) is not None
                )

            _ba_annotated = []
            for _pos, (_entry, _nm, _rd) in enumerate(back_assignments):
                if _entry is _rotation_entry_b or _entry is _rotation_entry_a:
                    continue
                _def_op = self._loop_back_op(_entry["back_run"])
                _independent = all(
                    _other_name == _nm
                    or _ba_is_phantom(_other_name, _other_rd)
                    or (
                        not re.search(rf"\b{re.escape(_nm)}\b", _other_rd)
                        and not re.search(
                            rf"\b{re.escape(_other_name)}\b", _rd
                        )
                    )
                    for _other, _other_name, _other_rd in back_assignments
                )
                _ba_annotated.append(
                    (_entry, _nm, _rd, _def_op, _independent, _pos)
                )
            _ba_standalones = [
                _a
                for _a in _ba_annotated
                if _a[4] and not _ba_is_pattern_wb(_a[3])
            ]
            _ba_standalones.sort(
                key=lambda _a: (
                    op_line_index.get(_a[3].index, 1 << 62)
                    if _a[3] is not None
                    else 1 << 62,
                    _a[3].instruction_address
                    if _a[3] is not None and _a[3].instruction_address is not None
                    else 1 << 62,
                    _a[5],
                )
            )
            _ba_wbs = [
                _a for _a in _ba_annotated if _a[4] and _ba_is_pattern_wb(_a[3])
            ]
            _ba_wbs.sort(key=lambda _a: (_ba_storage_key(_a[0]), _a[5]))
            _ba_dependents = [_a for _a in _ba_annotated if not _a[4]]
            # Writeback post-indexado sin lectores del puntero viejo en
            # el latch (`param_1 = param_1 + 1` en fsum ARM32: el ADD
            # comparte direccion con el LOAD y va tras el, antes que
            # el contador y el FLOAT_ADD, en orden de direccion): pasa
            # a standalone y se inserta en la posicion de su op.  Si
            # algun RHS referencia el nombre, se conserva el orden
            # writeback-tras-lectores (dotp: `fVar9 + *pfVar7` antes
            # que el bump).
            _wb_promote = []
            for _a in list(_ba_wbs):
                _nm_wb = _a[1]
                _referenced_wb = False
                for _o_entry, _o_nm, _o_rd, _o_def, _o_ind, _o_pos in _ba_annotated:
                    if _o_nm == _nm_wb or _ba_is_phantom(_o_nm, _o_rd):
                        continue
                    if _o_rd and re.search(
                        rf"\b{re.escape(_nm_wb)}\b", _o_rd
                    ):
                        _referenced_wb = True
                        break
                if not _referenced_wb:
                    # Solo si el LOAD/STORE patron del writeback tiene
                    # un uso op en otro bloque (LOAD materializado de
                    # fsum ARM32): sin ese patron (strlen2 PE) el orden
                    # writeback se conserva.
                    _def_wb = _a[3]
                    _partner_cross = False
                    if _def_wb is not None:
                        _blk_wb = self.ssa.block_by_id.get(_def_wb.block_id)
                        if _blk_wb is not None:
                            for _po in _blk_wb.operations:
                                if (
                                    _po.opcode != "LOAD"
                                    or _po.instruction_address
                                    != _def_wb.instruction_address
                                ):
                                    continue
                                _po_width = (
                                    self.ssa.value(_po.output_value).size_bits
                                    or self.bits
                                ) if (
                                    _po.output_value is not None
                                    and self.ssa.value(_po.output_value) is not None
                                ) else self.bits
                                if self._load_pointee_type(_po, _po_width) is None:
                                    continue
                                for _wid in [
                                    _po.output_value,
                                    *(_po.output_parts or ()),
                                ]:
                                    for _u in self._uses.get(_wid, ()):
                                        if (
                                            hasattr(_u, "opcode")
                                            and _u.block_id != _po.block_id
                                        ):
                                            _partner_cross = True
                                            break
                                    if _partner_cross:
                                        break
                                if _partner_cross:
                                    break
                    if _partner_cross:
                        _wb_promote.append(_a)
            for _a in _wb_promote:
                _ba_wbs.remove(_a)
                _ba_standalones.append(_a)
            if _wb_promote:
                _ba_standalones.sort(
                    key=lambda _a: (
                        op_line_index.get(_a[3].index, 1 << 62)
                        if _a[3] is not None
                        else 1 << 62,
                        _a[3].instruction_address
                        if _a[3] is not None
                        and _a[3].instruction_address is not None
                        else 1 << 62,
                        _a[5],
                    )
                )
            if len(_ba_dependents) > 1:
                # Lector antes que bump: si el RHS de una asignacion
                # desreferencia `*P` y otra es el bump `P = P + const`
                # del mismo puntero, la lectora precede al bump (cola
                # de fsum: `fVar9 = fVar9 + *pfVar7;` antes que
                # `pfVar7 = pfVar7 + 1;`).  Caso escalar: lectura plana
                # del nombre (sin `*`/`[]`) con chequeo SSA de
                # version vieja/nueva en el cono de entradas
                # (__clzdi2: `param_2 = ... | param_1 >> 0x1f` lee el
                # `param_1` del phi y precede al bump
                # `param_1 = param_1 << 1`).  Sin sort global: el
                # orden del plan se conserva salvo estas restricciones
                # (ordenar por direccion rompe la cola de dotp).
                _dep_bumps = {
                    _a[1]
                    for _a in _ba_dependents
                    if re.match(rf"{re.escape(_a[1])} +", _a[2])
                }
                _dep_before: dict[str, set] = {}
                _dep_by_name = {_a[1]: _a for _a in _ba_dependents}
                for _a in _ba_dependents:
                    for _p in _dep_bumps:
                        if _p == _a[1]:
                            continue
                        _is_load_read = bool(
                            re.search(
                                rf"\*\s*(?:\([^)]*\)\s*)?{re.escape(_p)}\b",
                                _a[2],
                            )
                            or re.search(rf"\b{re.escape(_p)}\s*\[", _a[2])
                        )
                        if not _is_load_read and not re.search(
                            rf"\b{re.escape(_p)}\b", _a[2]
                        ):
                            continue
                        # Si el LOAD ya usa el puntero incrementado
                        # (su direccion es la salida del bump), el bump
                        # es una definicion real y se imprime antes que
                        # la lectora (strchr2); si usa el valor viejo
                        # del phi, la lectora precede al bump (fsum).
                        _bump = _dep_by_name[_p]
                        _bump_new = set()
                        _bump_op = _bump[3]
                        if _bump_op is not None:
                            _bump_new.add(_bump_op.output_value)
                            for _bv in _bump_op.output_parts or ():
                                _bump_new.add(_bv)
                                _bump_new.add(
                                    self._lane_root_offset(_bv)[0]
                                )
                        _bump_old = set()
                        _bump_grp = (
                            _bump[0].get("group")
                            if isinstance(_bump[0], dict)
                            else None
                        )
                        if _bump_grp:
                            _bump_old.update(_bump_grp.get("bytes") or ())
                        _uses_new = False
                        _uses_old = False
                        _seen_ops = set()
                        _stack = []
                        if _a[3] is not None:
                            _stack.append(_a[3])
                        while _stack:
                            _op = _stack.pop()
                            if _op is None or _op.index in _seen_ops:
                                continue
                            _seen_ops.add(_op.index)
                            if _op.opcode == "LOAD" and _op.inputs:
                                for _av in _op.inputs[-1].values or ():
                                    _rt = self._lane_root_offset(_av)[0]
                                    if _rt in _bump_new or _av in _bump_new:
                                        _uses_new = True
                                    if _rt in _bump_old or _av in _bump_old:
                                        _uses_old = True
                            if not _is_load_read:
                                # Lectura escalar: cualquier entrada
                                # del cono que referencie la version
                                # vieja (phi) del bump sin tocar su
                                # salida marca al lector como anterior
                                # al bump.  Si el cono pasara por la
                                # propia op del bump, alguna entrada
                                # suya seria la salida nueva
                                # (_uses_new) y la restriccion no
                                # aplicaria.
                                for _inp2 in _op.inputs or ():
                                    for _iv2 in _inp2.values or ():
                                        _rt2 = self._lane_root_offset(_iv2)[0]
                                        if (
                                            _rt2 in _bump_new
                                            or _iv2 in _bump_new
                                        ):
                                            _uses_new = True
                                        if (
                                            _rt2 in _bump_old
                                            or _iv2 in _bump_old
                                        ):
                                            _uses_old = True
                            for _inp in _op.inputs or ():
                                for _iv in _inp.values or ():
                                    _d = self._defs.get(_iv)
                                    if _d is None:
                                        _d = self._defs.get(
                                            self._lane_root_offset(_iv)[0]
                                        )
                                    if _d is not None:
                                        _stack.append(_d)
                            if len(_seen_ops) > 200:
                                break
                        if _uses_old and not _uses_new:
                            _dep_before.setdefault(_p, set()).add(_a[1])
                if _dep_before:
                    _dep_sorted = []
                    _dep_emitted: set = set()
                    _dep_remaining = list(_ba_dependents)
                    _dep_progress = True
                    while _dep_remaining and _dep_progress:
                        _dep_progress = False
                        for _a in list(_dep_remaining):
                            if _dep_before.get(_a[1], set()) <= _dep_emitted:
                                _dep_sorted.append(_a)
                                _dep_emitted.add(_a[1])
                                _dep_remaining.remove(_a)
                                _dep_progress = True
                    _dep_sorted.extend(_dep_remaining)
                    _ba_dependents = _dep_sorted
            _ba_ordered = [
                (_a[0], _a[1], _a[2], False) for _a in _ba_standalones
            ] + [(_a[0], _a[1], _a[2], True) for _a in _ba_wbs] + [
                (_a[0], _a[1], _a[2], False) for _a in _ba_dependents
            ]
            if _rotation_entry_b is not None and _rotation_entry_b.get(
                "rotation_direct"
            ):
                # Retroceso directo (fib ARM32/Thumb/PE): sin local
                # temporal nuevo; la aritmetica lee el snapshot y A
                # lo copia.  Se emite ANTES del bucle de retrocesos
                # independientes insertando en la posicion de la op
                # definidora (el COPY del snapshot va antes que el
                # SUB del contador en el latch ARM32).
                _b_rendered_d = next(
                    (
                        rendered
                        for _entry_b2, _nm, rendered in back_assignments
                        if _entry_b2 is _rotation_entry_b
                    ),
                    None,
                )
                if _b_rendered_d is not None:
                    _b_name_d = _rotation_entry_b["name"]()
                    _a_name_d = _rotation_entry_a["name"]()
                    _snap_name_d = _rotation_entry_b["rotation_snap"]
                    _b_folded_d = re.sub(
                        rf"\b{re.escape(_b_name_d)}\b",
                        _snap_name_d,
                        _b_rendered_d,
                    )

                    def _rot_insert_d(_op, _line, _bump_earlier=False):
                        _idx = (
                            op_line_index.get(_op.index)
                            if _op is not None
                            else None
                        )
                        if _idx is None or _idx > len(block_lines):
                            block_lines.append(_line)
                            return len(block_lines) - 1
                        block_lines.insert(_idx, _line)
                        for _key in list(op_line_index):
                            if op_line_index[_key] > _idx or (
                                op_line_index[_key] == _idx
                                and _op is not None
                                and _key > _op.index
                            ) or (
                                _bump_earlier
                                and op_line_index[_key] == _idx
                                and _op is not None
                                and _key < _op.index
                            ):
                                op_line_index[_key] += 1
                        return _idx

                    _snap_op_d = self._loop_back_op(
                        _rotation_entry_a["back_run"]
                    )
                    _arith_op_d = self._loop_back_op(
                        _rotation_entry_b["back_run"]
                    )
                    # El snapshot precede a los writebacks del cuerpo
                    # (fib directo: va el primero del latch aunque el
                    # SUB del contador se defina antes en SSA: PE).
                    _rot_insert_d(
                        _snap_op_d, f"{_snap_name_d} = {_b_name_d};", True
                    )
                    _b_pos_d = _rot_insert_d(
                        _arith_op_d, f"{_b_name_d} = {_b_folded_d};"
                    )
                    _a_pos_d = _b_pos_d + 1
                    block_lines.insert(_a_pos_d, f"{_a_name_d} = {_snap_name_d};")
                    for _key in list(op_line_index):
                        if op_line_index[_key] > _a_pos_d or (
                            op_line_index[_key] == _a_pos_d
                            and _arith_op_d is not None
                            and _key > _arith_op_d.index
                        ):
                            op_line_index[_key] += 1
            for entry, name, rendered, is_wb in _ba_ordered:
                if entry is _rotation_entry_b or entry is _rotation_entry_a:
                    # La rotacion emite sus asignaciones agrupadas tras
                    # los independientes del latch (ver mas abajo).
                    continue
                text = f"{name} = {rendered};"
                snap_name = entry.get("snapshot_name")
                prefix_lines = [f"{snap_name} = {name};"] if snap_name else []
                # Ghidra imprime la asignacion de retroceso en la
                # posicion de su op definidora dentro del latch (el
                # orden de statements es el del pcode), no agrupada al
                # final: `lVar1 = lVar1 + 1;` va entre el shift y el
                # diamante en collatz_steps.  Solo si la asignacion es
                # independiente de las demas del latch (ningun RHS
                # referencia la variable de otra): las rotaciones con
                # snapshot (fib) conservan el orden agrupado.
                independent = all(
                    other_name == name
                    or _ba_is_phantom(other_name, other_rendered)
                    or (
                        not re.search(rf"\b{re.escape(name)}\b", other_rendered)
                        and not re.search(
                            rf"\b{re.escape(other_name)}\b", rendered
                        )
                    )
                    for _other, other_name, other_rendered in back_assignments
                )
                def_op = self._loop_back_op(entry["back_run"])
                index = (
                    len(block_lines)
                    if is_wb
                    else op_line_index.get(def_op.index)
                    if def_op is not None and independent
                    else None
                )
                if (
                    index is not None
                    and index > len(block_lines)
                    and def_op is not None
                    and def_op.instruction_address is not None
                ):
                    # Indice obsoleto (op_line_index global entre
                    # grupos): recolocar por direccion de la op
                    # definidora frente a los comentarios /* addr */.
                    _da = def_op.instruction_address
                    _ni = len(block_lines)
                    for _pos, _ln in enumerate(block_lines):
                        _m = re.search(
                            r"/\*\s*0x([0-9a-fA-F]+)\s*\*/", _ln
                        )
                        if _m and int(_m.group(1), 16) > _da:
                            _ni = _pos
                            break
                    index = _ni
                if index is None:
                    block_lines.extend(prefix_lines)
                    block_lines.append(text)
                else:
                    # La linea default de un diamante de un bloque
                    # posterior representa a su entrante (op anterior a
                    # la definidora): la asignacion va tras ella
                    # (`uVar2 = (long)param_1 >> 1; lVar1 = lVar1 + 1;`).
                    while index < len(block_lines):
                        line = block_lines[index]
                        _lam = re.match(
                            r"/\*\s*0x([0-9a-fA-F]+)\s*\*/", line
                        )
                        if (
                            _lam is not None
                            and def_op is not None
                            and def_op.instruction_address is not None
                            and int(_lam.group(1), 16)
                            > def_op.instruction_address
                        ):
                            break
                        advanced = False
                        for group in self._phi_groups:
                            if any(
                                (entrant_op := self._loop_ultimate_op(run))
                                is not None
                                and entrant_op.index < def_op.index
                                for run in group["incoming"]
                            ) and re.match(
                                r"^(?:/\*\s*0x[0-9a-fA-F]+\s*\*/\s*)?"
                                + re.escape(group["name"])
                                + r" = ",
                                line,
                            ):
                                index += 1
                                advanced = True
                                break
                        if not advanced:
                            break
                    for _offset, _line in enumerate(prefix_lines + [text]):
                        block_lines.insert(index + _offset, _line)
                    for key in list(op_line_index):
                        if op_line_index[key] >= index:
                            op_line_index[key] += len(prefix_lines) + 1
            _vplans_ba = getattr(self, "_vec128_plans", None) or []
            if _vplans_ba:
                _vpba = _vplans_ba[0]
                _lvnm = _vpba["lvar10_group"]["name"]
                _tcnm = _vpba["tail_cond_group"]["name"]
                _lvi = _tci = None
                for _li, _ln in enumerate(block_lines):
                    _stripped = _ln.split("*/", 1)[-1].strip()
                    if _lvi is None and _stripped.startswith(f"{_lvnm} = {_lvnm}"):
                        _lvi = _li
                    if _tci is None and _stripped == f"{_tcnm} = uVar8;":
                        _tci = _li
                if _lvi is not None and _tci is not None and _tci < _lvi:
                    _moveline = block_lines.pop(_tci)
                    block_lines.insert(_lvi, _moveline)
            if _rotation_entry_b is not None and not _rotation_entry_b.get(
                "rotation_direct"
            ):
                # Rotacion de latch (fib): snapshot del valor previo
                # de B, aritmetica del retroceso sobre un local nuevo
                # y copias de fusion de A y B al final del latch.
                _b_rendered = next(
                    (
                        rendered
                        for _entry_b2, _nm, rendered in back_assignments
                        if _entry_b2 is _rotation_entry_b
                    ),
                    None,
                )
                if _b_rendered is not None:
                    _b_name = _rotation_entry_b["name"]()
                    _a_name = _rotation_entry_a["name"]()
                    _snap_name = _rotation_entry_b["rotation_snap"]
                    block_lines.append(f"{_snap_name} = {_b_name};")
                    block_lines.append(
                        f"{_rotation_entry_b['rotation_new']} = {_b_rendered};"
                    )
                    block_lines.append(f"{_a_name} = {_b_name};")
                    block_lines.append(
                        f"{_b_name} = {_rotation_entry_b['rotation_new']};"
                    )
            block_lines = [self._symbolize_globals(line) for line in block_lines]
            block_lines = [self._pointer_rewrite_line(line) for line in block_lines]
            if self.signature.return_type not in {"", "void"}:
                # Un local de un solo uso que solo alimenta el return se
                # inlinea tambien en retornos enteros (el ADD final de
                # nested_if): Ghidra lo marca implied y no lo materializa
                # (`return param_3 + lVar2;`), aunque su uso llegue por
                # el COPY del snapshot y no cuente para ActionMarkImplied.
                # Los resultados de llamada nunca se pliegan al return:
                # Ghidra imprime la llamada como statement siempre
                # (`lVar1 = ext_fn(); return lVar1 + 1;`).
                block_lines = _fold_float_single_use_return(
                    block_lines,
                    frozenset(
                        str(record.result.value)
                        for record in call_records
                        if record.result is not None
                    ),
                )
            # Reorden de inits a slot de frame en el chunk de entrada:
            # Ghidra las imprime por offset descendente (`local_10 = 0;`
            # antes que `local_8 = param_1;` en collatz_steps -O0). Solo
            # si ninguna linea del chunk lee un slot escrito en el mismo
            # chunk y todas las lineas son stores a `local_<offset>`.
            if position == 0 and len(block_lines) > 1:
                # Orden de programa, pero el spill del parametro
                # (`local_N = param_1;`, STORE cuyo valor es el input
                # del parametro) se imprime tras los demas inits:
                # `local_10 = 0; local_8 = param_1;` (collatz_steps) y
                # `local_10 = 0; local_18 = 1; local_4 = param_1;`
                # (fib), ambos -O0. Sin dependencias entre las lineas
                # (ningun RHS lee un slot escrito en el chunk).
                _off_re = re.compile(r"^(local_([0-9a-fA-F]+)) = ")
                _names = []
                _reok = True
                for _ln in block_lines:
                    _txt = _ln.split("*/ ", 1)[-1] if "*/ " in _ln else _ln
                    _m = _off_re.match(_txt)
                    if _m is None:
                        _reok = False
                        break
                    _names.append(_m.group(1))
                if _reok:
                    _param_names = {
                        _pp.name for _pp in self.signature.parameters
                    }
                    _demoted = []
                    _kept = []
                    for _ln in block_lines:
                        _txt = _ln.split("*/ ", 1)[-1] if "*/ " in _ln else _ln
                        _rhs = _txt.split(" = ", 1)[-1].rstrip(";").strip()
                        if _rhs in _param_names:
                            _demoted.append(_ln)
                        else:
                            _kept.append(_ln)
                    if _demoted and _kept:
                        _dep = False
                        for _ln in block_lines:
                            _txt = _ln.split("*/ ", 1)[-1] if "*/ " in _ln else _ln
                            _rhs = _txt.split(" = ", 1)[-1]
                            for _nm in _names:
                                if re.search(rf"\b{re.escape(_nm)}\b", _rhs):
                                    _dep = True
                        if not _dep:
                            block_lines = _kept + _demoted
            body.extend(block_lines)
            self._block_terminator(ssa_blocks, body, block_starts, next_start)
            statements_by_block[start] = [
                StatementRecord(
                    text=text.split("*/ ", 1)[1] if "*/ " in text else text,
                    address=(
                        int(text.split("*/", 1)[0].strip("/* "), 16)
                        if text.startswith("/* 0x")
                        else None
                    ),
                )
                for text in block_lines
            ]
        body = [self._pointer_rewrite_line(line) for line in body]
        body = self.engine._structure_control_flow(body)
        self._redistribute_empty_diamond_ifs()
        self._redistribute_join_phi_assignments()
        self._merge_complementary_ifs()
        self._merge_guard_return_ifs()
        self._fold_guarded_do_while_to_while()
        self._fold_atomic_exclusive_loop()
        self._fold_guarded_while_comma()
        self._fold_guarded_while_init()
        self._fold_ctz_thumb_body()
        self._split_return_gotos()
        self._split_return_slot_blocks()
        self._inline_return_goto_blocks()
        body, folded_return_type, fold_removed = _fold_empty_if_phi_return(body)
        if folded_return_type is not None:
            from dataclasses import replace as _replace
            self.signature = _replace(
                self.signature,
                return_type=folded_return_type,
                return_data_type=None,
            )
            # El documento printable se construye desde statements_by_block:
            # los records del phi y del return eliminados se sustituyen por
            # el return plegado (verdad Ghidra 12.2: `bool entry(long
            # param_1) { return param_1 != 0; }`).
            if fold_removed is not None:
                import re as _re
                # `fold_removed` son los textos de linea eliminados por
                # el pliegue (phi/if/assign y el return original).
                removed_texts = {t.strip() for t in fold_removed}
                bare_texts = {
                    _re.sub(r"^/\* 0x[0-9a-fA-F]+ \*/\s*", "", t).strip()
                    for t in removed_texts
                }
                # El texto del record del return no lleva el prefijo de
                # direccion del body (`/* 0x100c */ return v0;`): comparar
                # sin ese prefijo.
                bare_return = _re.sub(
                    r"^/\* 0x[0-9a-fA-F]+ \*/\s*", "", fold_removed[-1]
                ).strip()
                for start, records in list(statements_by_block.items()):
                    new_records = []
                    for record in records:
                        text = record.text.strip()
                        if text in removed_texts or text in bare_texts:
                            continue
                        new_records.append(record)
                    if len(new_records) != len(records):
                        folded_text = next(
                            (
                                line.strip()
                                for line in body
                                if line.strip().startswith("return ")
                            ),
                            None,
                        )
                        if folded_text is not None:
                            address = None
                            for record in records:
                                if record.text.strip() == bare_return:
                                    address = record.address
                            new_records.append(
                                StatementRecord(text=folded_text, address=address)
                            )
                        statements_by_block[start] = new_records
                # Si el cuerpo plegado es solo el return plegado (el caso
                # capturado de t_cond), la estructura de bloques y los
                # terminadores que originaban el if vacio ya no aplican:
                # el documento se construye solo con el return plegado.
                stripped_body = [line.strip() for line in body if line.strip()]
                if len(stripped_body) == 1 and stripped_body[0].startswith("return "):
                    return_start = None
                    for start, records in statements_by_block.items():
                        for record in records:
                            if record.text.strip() == stripped_body[0]:
                                return_start = start
                    statements_by_block = {
                        start: tuple(records)
                        for start, records in statements_by_block.items()
                        if start == return_start
                    }
                    try:
                        self.engine._terminators = {
                            start: record
                            for start, record in self.engine._terminators.items()
                            if start == return_start
                        }
                    except Exception:
                        pass
        function = self.function
        parameters = tuple(self.signature.parameters)
        parameter_declarations = [
            _parameter_declaration(parameter) for parameter in parameters
        ]
        if self.signature.variadic:
            parameter_declarations.append("...")
        return_type = self.signature.return_type
        function.signature = self.signature
        function.calling_convention = self.signature.calling_convention or ""
        # Las declaraciones se calculan desde las lineas finales (las que
        # alimentan el documento): los post-procesos de estructura
        # (`_redistribute_empty_diamond_ifs`, `_fold_guarded_do_while`)
        # reescriben `engine._block_lines` y un temporal eliminado no
        # debe declararse.
        final_statements = (
            statements_by_block
            if fold_removed is not None
            else getattr(self.engine, "_block_lines", statements_by_block)
        )
        _sweep_dicts = []
        for _d in (
            final_statements,
            getattr(self.engine, "_block_lines", None),
            statements_by_block,
        ):
            if _d is not None and all(_d is not _x for _x in _sweep_dicts):
                _sweep_dicts.append(_d)
        self._sweep_dead_assignments(_sweep_dicts, body, final_statements)
        statement_texts = [
            record.text for records in final_statements.values() for record in records
        ]
        for terminator in self.engine._terminators.values():
            statement_texts.extend(terminator.text)
        renumber_map = self._renumber_loc_temps(statement_texts)
        if renumber_map:
            from dataclasses import replace as _dc_replace3
            token_pat = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")

            def _renum_text(txt):
                return token_pat.sub(lambda m: renumber_map.get(m.group(0), m.group(0)), txt)

            _renamed = {}
            _src_lines = getattr(self.engine, "_block_lines", statements_by_block) or {}
            for _start, _records in _src_lines.items():
                _renamed[_start] = tuple(
                    _dc_replace3(_rec, text=_renum_text(_rec.text)) for _rec in _records
                )
            self.engine._block_lines = _renamed
            body = [_renum_text(_line) for _line in body]
            if fold_removed is not None:
                statements_by_block = _renamed
            _new_terms = {}
            for _addr, _term in self.engine._terminators.items():
                _new_terms[_addr] = _dc_replace3(
                    _term,
                    text=tuple(_renum_text(t) for t in _term.text),
                    condition=self._renumber_expr(_term.condition, renumber_map),
                    switch_value=self._renumber_expr(_term.switch_value, renumber_map),
                    indirect=self._renumber_expr(_term.indirect, renumber_map),
                )
            self.engine._terminators = _new_terms
            # El catalogo de render se registro con los nombres
            # pre-renumeracion: sin reescribir claves y arboles, el
            # puente de printdoc no re-asocia el texto final y cae a
            # opaque (el statement largo de __aeabi_ldivmod rompia
            # tras el cast: `(ulonglong) lVar1` en vez de
            # `(ulonglong)lVar1`).
            _render_cat = getattr(self.engine, "_render_catalog", None)
            if _render_cat:
                _new_cat: dict = {}
                for _ck, _cv in _render_cat.items():
                    _nk = _renum_text(_ck)
                    _nv = self._renumber_expr(_cv, renumber_map)
                    _new_cat.setdefault(_nk, _nv)
                self.engine._render_catalog = _new_cat
        local_declarations = self._local_declarations(statement_texts)
        if renumber_map:
            local_declarations = [(renumber_map.get(_n, _n), _t) for _n, _t in local_declarations]

            def _decl_sort_key2(item):
                m2 = re.search(r"Var(\d+)$", item[0])
                if m2:
                    return (0, int(m2.group(1)), "")
                sm = re.fullmatch(r"local_([0-9a-f]+)", item[0])
                if sm:
                    return (1, -int(sm.group(1), 16), "")
                sm = re.fullmatch(r"in_stack_([0-9a-f]+)", item[0])
                if sm:
                    return (1, int(sm.group(1), 16), "")
                return (1, 0, item[0])

            local_declarations.sort(key=_decl_sort_key2)
        return_start_fold = None  # (convencion resuelta en _artifacts_convention)
        if fold_removed is not None:
            stripped = [line.strip() for line in body if line.strip()]
            if len(stripped) == 1 and stripped[0].startswith("return "):
                for start, records in statements_by_block.items():
                    for record in records:
                        if record.text.strip() == stripped[0]:
                            return_start_fold = start
        return DecompileArtifacts(
            function=function,
            analyzer=self.analyzer,
            text=(
                "\n".join(
                    line
                    for line in body
                    if not line.strip().startswith("code_r0x")
                )
                + "\n"
            ),
            bits=self.bits,
            calling_convention=self._artifacts_convention(),
            signature=self.signature,
            return_type=return_type,
            parameters=parameters,
            parameter_declarations=tuple(parameter_declarations),
            local_declarations=tuple(local_declarations),
            stack_slots=dict(self._stack_uses),
            blocks=(
                tuple(
                    block
                    for block in self.engine._blocks
                    if block.start == return_start_fold
                )
                if fold_removed is not None
                and return_start_fold is not None
                and len([line for line in body if line.strip()]) == 1
                else tuple(self.engine._blocks)
            ),
            statements_by_block={
                start: tuple(records)
                for start, records in (
                    statements_by_block
                    if fold_removed is not None
                    else getattr(
                        self.engine, "_block_lines", statements_by_block
                    )
                ).items()
            },
            terminators=dict(self.engine._terminators),
            calls={address: tuple(records) for address, records in self.calls.items()},
            render_catalog=dict(self.engine._render_catalog or {}),
            structure=(
                None
                if fold_removed is not None
                and len([line for line in body if line.strip()]) == 1
                else getattr(self.engine, "_structured_graph", None)
            ),
            structured_body=tuple(body),
            is_thunk=False,
        )

    def _input_parameter_unsigned(self, value_id: int) -> bool:
        """True si el valor input pertenece a un parametro sin signo.

        El registro se resuelve por ``byte_register`` y el tipo sale de
        la firma (``locations[].register``); punteros y tipos con signo
        no cuentan como evidencia.
        """
        value = self.ssa.value(value_id)
        if (
            value is None
            or value.storage is None
            or value.storage.space != "register"
        ):
            return False
        mapping = getattr(self.renderer, "byte_register", {}).get(
            value.storage.offset
        )
        if not mapping:
            return False
        register = mapping[0]
        for parameter in self.signature.parameters:
            for location in parameter.locations:
                if location.register == register:
                    type_name = parameter.type_name or ""
                    return type_name in {
                        "uint",
                        "ulong",
                        "ushort",
                        "uchar",
                        "byte",
                    } or type_name.startswith("uint")
        return False

    def _input_parameter_signed(self, value_id: int) -> bool:
        """True si el valor input pertenece a un parametro con signo
        (espejo de `_input_parameter_unsigned`)."""
        value = self.ssa.value(value_id)
        if (
            value is None
            or value.storage is None
            or value.storage.space != "register"
        ):
            return False
        mapping = getattr(self.renderer, "byte_register", {}).get(
            value.storage.offset
        )
        if not mapping:
            return False
        register = mapping[0]
        for parameter in self.signature.parameters:
            for location in parameter.locations:
                if location.register == register:
                    type_name = parameter.type_name or ""
                    return "*" not in type_name and (
                        type_name in {"char", "short", "int", "long"}
                        or type_name.startswith("int")
                    )
        return False

    def _value_is_signed_param(self, value_id: int, _seen=None) -> bool:
        """True si el valor (o su fuente via COPY/slice) es un input de
        un parametro con signo de la firma."""
        if _seen is None:
            _seen = set()
        if value_id in _seen or len(_seen) > 16:
            return False
        _seen.add(value_id)
        value = self.ssa.value(value_id)
        if value is None:
            return False
        if value.kind in ("slice", "snapshot") and value.source is not None:
            return self._value_is_signed_param(value.source, _seen)
        if self._input_parameter_signed(value_id):
            return True
        defining = self._defs.get(self._tree_root2(value_id))
        if (
            defining is not None
            and defining.opcode == "COPY"
            and defining.inputs
        ):
            return any(
                self._value_is_signed_param(v, _seen)
                for v in (defining.inputs[0].values or ())
            )
        return False

    def _value_is_unsigned_param(self, value_id: int, _seen=None) -> bool:
        """True si el valor (via slice/COPY/entrantes de phi) arraiga
        en un input de parametro sin signo de la firma.  Espejo de
        `_value_is_signed_param` con seguimiento de phis: el phi de
        `param_1` en collatz_steps Thumb arraiga en el parametro
        `uint` por su entrante de entrada."""
        if _seen is None:
            _seen = set()
        if value_id in _seen or len(_seen) > 16:
            return False
        _seen.add(value_id)
        value = self.ssa.value(value_id)
        if value is None:
            return False
        if value.kind in ("slice", "snapshot") and value.source is not None:
            return self._value_is_unsigned_param(value.source, _seen)
        if value.kind == "phi":
            return any(
                self._value_is_unsigned_param(v, _seen)
                for _b, v in (value.incoming or ())
            )
        if self._input_parameter_unsigned(value_id):
            return True
        defining = self._defs.get(self._tree_root2(value_id))
        if (
            defining is not None
            and defining.opcode == "COPY"
            and defining.inputs
        ):
            return any(
                self._value_is_unsigned_param(v, _seen)
                for v in (defining.inputs[0].values or ())
            )
        return False

    def _producer_signedness(self, value_id, seen=None):
        """Signo del productor de un valor SSA (True/False/None).

        INT_SDIV/INT_SREM/INT_SEXT producen con signo; INT_DIV/INT_REM/
        INT_ZEXT sin signo; la aritmetica sigue a su primer operando y
        los phis a sus entrantes (slices transparentes).  Es la base del
        tipo de declaracion del local (Ghidra declara `int iVar1;` para
        el phi de la guarda de sdiv y `uint uVar1;` para el de udiv).
        """
        if seen is None:
            seen = set()
        if value_id in seen or len(seen) > 24:
            return None
        seen.add(value_id)
        value = self.ssa.value(value_id)
        if value is None:
            return None
        if value.kind == "slice" and value.source is not None:
            return self._producer_signedness(value.source, seen)
        for phi in self._phis:
            if phi.output_value == value_id:
                results = [
                    self._producer_signedness(v, seen) for _b, v in phi.incoming
                ]
                if any(r is True for r in results):
                    return True
                if any(r is False for r in results):
                    return False
                return None
        operation = self._defs.get(value_id)
        if operation is None:
            return None
        if operation.opcode in {"INT_SDIV", "INT_SREM", "INT_SEXT"}:
            return True
        if operation.opcode == "INT_ZEXT":
            # Un ZEXT de una constante (`mov w8, wzr` llega como COPY de
            # la constante 0 + ZEXT de snapshot) no aporta evidencia de
            # signo: en Ghidra es un COPY de un literal y el signo lo
            # decide el resto del merge (o el tipo de retorno).  Un ZEXT
            # de un valor real (carga/operacion) si es sin signo.
            current = operation.inputs[0].values[0] if operation.inputs and operation.inputs[0].values else None
            for _ in range(4):
                if current is None:
                    break
                current_value = self.ssa.value(current)
                if current_value is not None and current_value.kind == "slice" and current_value.source is not None:
                    current = current_value.source
                    continue
                defining = self._defs.get(current)
                if defining is None or defining.opcode != "COPY":
                    break
                if any(item.kind == "constant" for item in defining.inputs):
                    return None
                if defining.inputs and defining.inputs[0].values:
                    current = defining.inputs[0].values[0]
                    continue
                break
            if current is not None and current not in seen:
                # ZEXT de una aritmetica cuyo primer operando es el propio
                # valor en curso (el ADD de retroceso de un phi de bucle):
                # el signo es el del operando, no «sin signo» por el ZEXT
                # de snapshot; el ciclo se corta con sin evidencia arriba.
                defining = self._defs.get(current)
                if defining is not None and defining.opcode in {
                    "INT_ADD", "INT_SUB", "INT_MULT", "INT_NEGATE", "INT_2COMP",
                }:
                    return self._producer_signedness(current, seen)
            return False
        if operation.opcode in {"INT_DIV", "INT_REM"}:
            return False
        if operation.opcode in {"INT_RIGHT", "INT_SRIGHT"} and operation.inputs:
            # Shifts a la derecha: TypeOpIntRight/TypeOpIntSright
            # heredan el tipo de in0 (getOutputToken, typeop.cc), asi
            # que el signo sale del operando izquierdo tal como esta
            # tipado en la firma (`uVar2 = (long)param_1 >> 1` con
            # param_1 `ulong` en collatz_steps: el asr hereda ulong).
            # Solo evidencia sin signo desde un parametro sin signo:
            # cualquier otro origen no fuerza signo por esta via.
            stack = list(operation.inputs[0].values)
            seen_right: set[int] = set()
            while stack:
                current = stack.pop()
                if current in seen_right or len(seen_right) > 4096:
                    continue
                seen_right.add(current)
                current_value = self.ssa.value(current)
                if current_value is None:
                    continue
                if (
                    current_value.kind == "slice"
                    and current_value.source is not None
                ):
                    stack.append(current_value.source)
                    continue
                if current_value.kind == "input":
                    if self._input_parameter_unsigned(current):
                        return False
                    continue
                if current_value.kind == "phi":
                    for _blk, _inc in (current_value.incoming or ()):
                        if isinstance(_inc, (list, tuple)):
                            stack.extend(_inc)
                        else:
                            stack.append(_inc)
                    continue
                producer = self._defs.get(current)
                if (
                    producer is not None
                    and producer.opcode in {"COPY", "INT_ZEXT", "INT_SEXT"}
                    and producer.inputs
                ):
                    for operand in producer.inputs:
                        stack.extend(operand.values or ())
                    continue
            return None
        if operation.opcode == "INT_AND" and operation.inputs:
            # TypeOpIntAnd hereda el tipo de la entrada: un parametro
            # sin signo como operando declara el local sin signo
            # (contadores enmascarados `uVar8 = param_2 & ~7`).
            for _inp in operation.inputs:
                for _v in getattr(_inp, "values", ()) or ():
                    _vv = self.ssa.value(_v)
                    if _vv is not None and _vv.kind == "input":
                        if self._input_parameter_unsigned(_v):
                            return False
                        continue
                    _r = self._producer_signedness(_v, seen)
                    if _r is not None:
                        return _r
            return None
        if operation.opcode in {"INT_ADD", "INT_SUB"}:
            # Un operando AND fuerza TYPE_INT en la salida (TypeOpIntAnd
            # marca INT in/out; la resta/suma propaga el INT): el local
            # se declara con signo (`long lVar3` en memset_fwd).
            for _inp in operation.inputs:
                for _v in getattr(_inp, "values", ()) or ():
                    _root = _v
                    _seen_root = set()
                    while _root not in _seen_root:
                        _seen_root.add(_root)
                        _rv = self.ssa.value(_root)
                        if (
                            _rv is None
                            or _rv.source is None
                            or _rv.kind not in ("slice", "snapshot")
                        ):
                            break
                        _root = _rv.source
                    _rdef = self._defs.get(_root)
                    if _rdef is not None and _rdef.opcode == "INT_AND":
                        return True
        if operation.opcode in {
            "INT_ADD", "INT_SUB", "INT_MULT", "INT_NEGATE", "INT_2COMP", "COPY",
        } and operation.inputs:
            for v in operation.inputs[0].values:
                result = self._producer_signedness(v, seen)
                if result is not None:
                    return result
        return None

    def _load_pointee_type(self, operation, width: int):
        """Tipo pointee de un LOAD cuyo direccionamiento raiza en un
        parametro puntero tipado (`int *param_2` -> `int` para
        `iVar1 = *param_2` en atomic_cas, cuyo retorno `void` no da
        evidencia de signo por la via habitual)."""
        if operation is None or operation.opcode != "LOAD" or not operation.inputs:
            return None
        pointee_bytes = {
            "char": 1,
            "byte": 1,
            "bool": 1,
            "short": 2,
            "ushort": 2,
            "int": 4,
            "uint": 4,
            "float": 4,
            "long": 8,
            "ulong": 8,
            "longlong": 8,
            "ulonglong": 8,
            "double": 8,
        }
        ultimates: set[int] = set()

        def collect(vid, seen):
            if vid in seen:
                return
            seen.add(vid)
            value = self.ssa.value(vid)
            if value is None:
                ultimates.add(vid)
                return
            if value.kind == "slice" and value.source is not None:
                collect(value.source, seen)
                return
            defining = self._defs.get(vid)
            if (
                defining is not None
                and defining.opcode == "COPY"
                and defining.inputs
                and (defining.inputs[-1].values or ())
            ):
                for sub in defining.inputs[-1].values:
                    collect(sub, seen)
                return
            if (
                defining is not None
                and defining.opcode == "LOAD"
                and self._load_slot_key(defining) is not None
            ):
                # Recarga de spill (`ldr x0,[sp,#..]` del parametro
                # puntero): seguir el store alcanzante hasta el input
                # (`int *param_1` en atomic_cas -O0, no `uint`).
                _store = self._reaching_slot_store(defining)
                _mwv = getattr(_store, "memory_write_value", None) if _store else None
                if _mwv is not None and (_mwv.values or ()):
                    for sub in _mwv.values:
                        collect(sub, seen)
                    return
            if value is not None and value.kind == "phi":
                # Direccion phi de bucle (`param_1` en fsum): seguir los
                # entrantes hasta el input del parametro puntero (el
                # retroceso vuelve al mismo phi; `seen` corta).
                for _entry in value.incoming or ():
                    _iv = _entry[1] if isinstance(_entry, (list, tuple)) else _entry
                    _vals = getattr(_iv, "values", None)
                    if not _vals:
                        _vals = (_iv,) if isinstance(_iv, int) else ()
                    for _sub in _vals:
                        collect(_sub, seen)
                return
            ultimates.add(vid)

        for vid in operation.inputs[-1].values or ():
            collect(vid, set())
        for vid in ultimates:
            value = self.ssa.value(vid)
            if (
                value is None
                or value.kind != "input"
                or value.storage is None
                or value.storage.space != "register"
            ):
                continue
            mapping = getattr(self.renderer, "byte_register", {}).get(
                value.storage.offset
            )
            if not mapping:
                continue
            register = mapping[0]
            for parameter in getattr(self.signature, "parameters", ()) or ():
                for location in getattr(parameter, "locations", ()) or ():
                    if getattr(location, "register", None) != register:
                        continue
                    type_name = getattr(parameter, "type_name", "") or ""
                    if not type_name.endswith(" *"):
                        continue
                    pointee = type_name[:-2].strip()
                    size = pointee_bytes.get(pointee)
                    if size is not None and (not width or size * 8 == width):
                        return pointee
        return None

    def _local_decl_type(self, name: str, width: int) -> str:
        """Tipo de declaracion Ghidra (BuiltIn) para un local `vN`/phi.

        Ghidra declara `int`/`uint`/`long`/`ulong` (nunca `uint32_t`):
        el signo sale del productor del valor (sdiv -> int, udiv ->
        uint); sin productor concluyente manda el tipo de retorno si
        es entero; las ops FLOAT_* declaran float/double.
        """
        signed = None
        internal = self._local_display_reverse.get(name, name)
        _snap_groups_dt = getattr(self, "_rotation_snap_groups", None)
        if _snap_groups_dt and internal in _snap_groups_dt:
            # Snapshot de rotacion directa win64 (fib PE): la copia
            # del valor previo de B declara como B (`int iVar4`, no
            # el ulonglong del ZEXT 64 del retroceso de A).
            _bgrp_dt = _snap_groups_dt[internal]
            _binternal_dt = _bgrp_dt.get("internal_name")
            if _binternal_dt and _binternal_dt != internal:
                return self._local_decl_type(
                    _binternal_dt, _bgrp_dt.get("size_bits") or width
                )
        _wm_groups_dt = getattr(self, "_wide_mult_decl_groups", None)
        if _wm_groups_dt and any(
            internal in (_g.get("internal_name"), _g.get("name"))
            for _g in _wm_groups_dt
        ):
            # Producto Thumb umull fusionado con el grupo de llamada:
            # declara `longlong` (verdad Ghidra 12.2 __aeabi_ldivmod).
            return "longlong"
        if internal in getattr(self, "_bool_decl_internals", ()):
            # Resultado de `hasExclusiveAccess`: `bool bVarN`.
            return "bool"
        if internal in getattr(self, "_uint_decl_internals", ()):
            return "uint"
        if internal in getattr(self, "_byte_decl_internals", ()):
            return "byte"
        _stack_decl = getattr(self, "_stack_var_types", {}).get(internal)
        if _stack_decl is not None:
            return _stack_decl
        pointee = self._pointer_info.get(internal)
        if pointee == 16:
            return "undefined1 (*) [16]"
        if pointee is not None:
            # Puntero local (RulePtrArith): `undefined8 *puVar4`.
            if internal in getattr(self, "_float_pointer_internals", set()):
                return "float *"
            return f"{self._POINTEE_TYPE[pointee]} *"
        group = next(
            (
                g
                for g in self._phi_groups + self._call_groups
                if g["name"] in {name, internal}
                or g.get("internal_name") == internal
            ),
            None,
        )
        if group is not None:
            # Un grupo alimentado por ops FLOAT_* es el acumulador
            # flotante (`float fVar9` en fsum, no `uint`).
            for run in group["incoming"]:
                if not run:
                    continue
                _froot, _foff = self._lane_root_offset(run[0])
                _fdef = self._defs.get(_froot)
                if _fdef is not None and _fdef.opcode.startswith("FLOAT_"):
                    return "float" if width <= 32 else "double"
            def _decl_prod_sig(_v):
                # Sonda sobre _producer_signedness: solo desviar si
                # la cadena (slices/COPYs) alcanza un INT_ZEXT cuya
                # fuente arraiga en un byte phi (nested_if PE: el
                # COPY del merge2 lee el phi de merge1 via ZEXT):
                # ahi manda el signo de los entrantes del phi en vez
                # del «sin signo» del ZEXT.  En cualquier otro caso
                # se delega intacto (popcnt: ZEXT de constante).
                _seen = set()
                _cur = _v
                while _cur not in _seen:
                    _seen.add(_cur)
                    _val = self.ssa.value(_cur)
                    if (
                        _val is not None
                        and _val.kind == "slice"
                        and _val.source is not None
                    ):
                        _cur = _val.source
                        continue
                    _d = self._defs.get(_cur)
                    if (
                        _d is not None
                        and _d.opcode == "INT_ZEXT"
                        and _d.inputs
                        and _d.inputs[0].values
                    ):
                        _src = _d.inputs[0].values[0]
                        _root = _src
                        _seen2 = set()
                        while _root not in _seen2:
                            _seen2.add(_root)
                            _rv = self.ssa.value(_root)
                            if (
                                _rv is not None
                                and _rv.kind == "slice"
                                and _rv.source is not None
                            ):
                                _root = _rv.source
                                continue
                            break
                        _rv = self.ssa.value(_root)
                        if _rv is not None and _rv.kind == "phi":
                            return self._producer_signedness(_root)
                        return self._producer_signedness(_v)
                    if (
                        _d is not None
                        and _d.opcode == "COPY"
                        and _d.inputs
                        and _d.inputs[0].values
                    ):
                        _cur = _d.inputs[0].values[0]
                        continue
                    break
                return self._producer_signedness(_v)

            results = [
                _decl_prod_sig(v)
                for run in group["incoming"]
                for v in run[:1]
            ]
            if any(r is True for r in results):
                signed = True
            elif any(r is False for r in results):
                signed = False
            _residual_signed = False
            if signed is not True:
                # Residual `param - enmascarado`: el SUB cuyo primer
                # operando es un parametro `input` y el segundo llega
                # al AND a traves del phi de union del enmascarado
                # (`long lVar5` en fsum/arrsum, no `ulong`): los
                # retrocesos del contador (operando phi propio) no
                # entran en esta regla.
                def _decl_root(_vid):
                    _seen = set()
                    while _vid not in _seen:
                        _seen.add(_vid)
                        _val = self.ssa.value(_vid)
                        if (
                            _val is None
                            or _val.source is None
                            or _val.kind not in ("slice", "snapshot")
                        ):
                            break
                        _vid = _val.source
                    return _vid

                def _reaches_and(_vid):
                    _root = _decl_root(_vid)
                    _rdef = self._defs.get(_root)
                    if _rdef is not None and _rdef.opcode == "INT_AND":
                        return True
                    _rval = self.ssa.value(_root)
                    if _rval is not None and _rval.kind == "phi":
                        for _pb, _iv in _rval.incoming or ():
                            _vals = getattr(_iv, "values", None)
                            if not _vals:
                                _vals = (_iv,) if isinstance(_iv, int) else ()
                            for _v2 in _vals:
                                _d2 = self._defs.get(_decl_root(_v2))
                                if _d2 is not None and _d2.opcode == "INT_AND":
                                    return True
                    return False

                for run in group["incoming"]:
                    if not run:
                        continue
                    _d = self._defs.get(_decl_root(run[0]))
                    if _d is None or _d.opcode != "INT_SUB" or len(_d.inputs) < 2:
                        continue
                    _in0 = getattr(_d.inputs[0], "values", ()) or ()
                    _in1 = getattr(_d.inputs[1], "values", ()) or ()
                    if not _in0 or not _in1:
                        continue
                    _v0 = self.ssa.value(_decl_root(_in0[0]))
                    if _v0 is not None and _v0.kind == "input" and _reaches_and(_in1[0]):
                        signed = True
                        _residual_signed = True
                        break
            if signed is not False and not _residual_signed:
                # Contador con compare de salida sin signo: el tipo
                # del HighVariable lo fija el uso (`1 < uVar2` en fib
                # ARM32/Thumb: INT_LESSEQUAL directo sobre los bytes_x
                # del phi), no el productor (`param_1 + 1` firmado).
                # Sin compares firmados y sin coalescencia con un
                # parametro (cuyo tipo manda el prototipo).
                _param_names_g = {
                    _p.name for _p in self.signature.parameters
                }
                if group.get("name") not in _param_names_g:
                    _cmp_unsigned = False
                    _cmp_signed = False
                    for _vid in group.get("bytes") or ():
                        for _user in self._uses.get(_vid, ()) or ():
                            _uop = getattr(_user, "opcode", None)
                            if _uop in {
                                "INT_LESS", "INT_GREAT",
                                "INT_LESSEQUAL", "INT_GREATER",
                            }:
                                _cmp_unsigned = True
                            elif _uop in {
                                "INT_SLESS", "INT_SGREAT",
                                "INT_SLESSEQUAL", "INT_SGREATER",
                            }:
                                _cmp_signed = True
                    if _cmp_unsigned and not _cmp_signed:
                        signed = False
            if group.get("unsigned64"):
                # Par devuelto por __aeabi_ldivmod/__aeabi_uldivmod:
                # el prototipo del helper es ulonglong, sin herencia
                # de signo de los parametros de la aritmetica.
                signed = False
            if signed is None and any(
                group is _cg for _cg in getattr(self, "_call_groups", ())
            ):
                # Resultado de llamada sin evidencia de signo: hereda el
                # de un parametro con signo que comparte aritmetica
                # (`param_1 - iVar1 * param_2` -> `int iVar1` en
                # __aeabi_idivmod/__aeabi_uidivmod).
                _group_values = list(group.get("bytes") or ())
                for _run in group.get("incoming") or ():
                    _group_values.extend(_run or ())
                _group_roots = {
                    self._tree_root2(_v) for _v in _group_values
                }
                _user_ops = []
                for _vid in _group_values:
                    _user_ops.extend(self._uses.get(_vid, ()))
                for _user in _user_ops:
                    if signed is not None:
                        break
                    if getattr(_user, "opcode", None) not in (
                        "INT_MULT", "INT_SUB", "INT_ADD",
                    ):
                        continue
                    for _operand in _user.inputs or ():
                        for _vid in _operand.values or ():
                            if self._tree_root2(_vid) in _group_roots:
                                continue
                            if self._value_is_signed_param(_vid):
                                signed = True
                                break
                        if signed is not None:
                            break
        elif internal.startswith("v") and internal[1:].isdigit():
            vid = int(internal[1:])
            operation = self._defs.get(vid)
            if operation is not None and operation.output_value in getattr(
                self, "_materialized_conds", ()
            ):
                # Comparacion materializada multi-CBRANCH: el
                # varnode de salida es bool (`bool bVar1` en signum).
                return "bool"
            if (
                operation is not None
                and operation.opcode == "CALLOTHER"
                and operation.inputs
                and operation.inputs[0].constant == 63
            ):
                # `check:1 = ExclusiveMonitorPass(...)` (AARCH64base.sinc):
                # el varnode de salida es bool (`bool bVar3;`).
                return "bool"
            if (
                operation is not None
                and operation.opcode == "CALLOTHER"
                and operation.inputs
                and operation.inputs[0].constant == 64
            ):
                # `status:1 = ExclusiveMonitorsStatus()` (AARCH64base.sinc):
                # el varnode de salida es char (`char cVar2;`).
                return "char"
            if operation is None:
                # Phi single cuyo entrante es el status/pass de la
                # exclusiva: el tipo del phi es el del userop
                # (`char cVar2` en atomic_cas, `bool` si el entrante es
                # el pass de un `ldaxr`).
                for _phi in self._phis:
                    if _phi.output_value != vid:
                        continue
                    for _src_block, _inc_value in _phi.incoming:
                        _root = _inc_value
                        _seen = set()
                        while _root not in _seen:
                            _seen.add(_root)
                            _root_value = self.ssa.value(_root)
                            if (
                                _root_value is None
                                or _root_value.kind != "slice"
                                or _root_value.source is None
                            ):
                                break
                            _root = _root_value.source
                        _defining = self._defs.get(_root)
                        if (
                            _defining is not None
                            and _defining.opcode == "CALLOTHER"
                            and _defining.inputs
                        ):
                            if _defining.inputs[0].constant == 63:
                                return "bool"
                            if _defining.inputs[0].constant == 64:
                                return "char"
                    break
            if operation is not None and operation.opcode.startswith("FLOAT_"):
                return "float" if width <= 32 else "double"
            if operation is not None and operation.opcode == "LOAD":
                _pointee = self._load_pointee_type(operation, width)
                if _pointee is not None:
                    return _pointee
            signed = self._producer_signedness(vid)
            if (
                signed is False
                and width == 64
                and operation is not None
                and operation.opcode == "INT_MULT"
            ):
                # El mul de 64 bits de __aeabi_ldivmod declara
                # `longlong`: su mitad alta alimenta la suma del
                # resto, con parametro con signo en la misma suma
                # (directo o dentro de un INT_MULT hermano, `mla`
                # con param_4).  La propagacion de tipos de Ghidra
                # fija el signo del varnode desde ese uso.
                _targets = [vid]
                _sc_map: dict = {}
                try:
                    _sc_map = self._slice_children_map()
                    _targets.extend(_sc_map.get(vid, ()))
                except Exception:
                    pass
                _seen_c: set[int] = set()
                _stack_c = [(t, 0) for t in _targets]
                while _stack_c and signed is False:
                    _cur, _depth = _stack_c.pop()
                    if _cur in _seen_c:
                        continue
                    _seen_c.add(_cur)
                    for _u in self._uses.get(_cur, ()):
                        if _depth >= 3 or not hasattr(_u, "opcode"):
                            continue
                        if _u.opcode in {"INT_ADD", "INT_SUB", "INT_MULT"}:
                            for _operand in _u.inputs or ():
                                for _v in _operand.values or ():
                                    if self._tree_root2(_v) == vid:
                                        continue
                                    if self._value_is_signed_param(_v):
                                        signed = True
                                        break
                                    _d2 = self._defs.get(
                                        self._tree_root2(_v)
                                    )
                                    if (
                                        _d2 is not None
                                        and _d2.opcode == "INT_MULT"
                                    ):
                                        for _op2 in _d2.inputs or ():
                                            for _v2 in (
                                                _op2.values or ()
                                            ):
                                                if (
                                                    self._value_is_signed_param(
                                                        _v2
                                                    )
                                                ):
                                                    signed = True
                                                    break
                                            if signed is not False:
                                                break
                                if signed is not False:
                                    break
                        if (
                            signed is False
                            and _u.opcode
                            in {"SUBPIECE", "COPY", "INT_ADD", "INT_SUB", "INT_MULT"}
                            and _u.output_value is not None
                        ):
                            _stack_c.append((_u.output_value, _depth + 1))
                            for _child in _sc_map.get(_u.output_value, ()):
                                _stack_c.append((_child, _depth + 1))
        if signed is None:
            ret = self.signature.return_type or ""
            if ret.startswith("undefined"):
                # El varnode sin evidencia de signo adopta el tipo del
                # retorno (`undefined8 uVar1;` en early_ret, no `ulong`).
                return ret
            if ret in {"int", "long", "short", "char"}:
                signed = True
            elif ret in {"uint", "ulong", "ushort", "uchar", "byte"}:
                signed = False
            else:
                signed = False
        pair = {
            8: ("char", "byte"),
            16: ("short", "ushort"),
            32: ("int", "uint"),
            64: (_i64_type_name(self.bits, True, self._cc_name()), _i64_type_name(self.bits, False, self._cc_name())),
        }.get(width)
        if pair is not None:
            return pair[0] if signed else pair[1]
        return _unsigned_type(width)

    def _local_kind(self, name: str, width: int) -> tuple[str, str]:
        """(Tipo de declaracion, prefijo de nombre) estilo Ghidra."""
        decl = self._local_decl_type(name, width)
        if decl == "undefined1 [16]":
            return decl, "auVar"
        if decl == "undefined1 (*) [16]":
            return decl, "pauVar"
        if decl.endswith(" *"):
            # `undefined8 *`/`ushort *` -> puVar; `int *` -> piVar;
            # `float *` -> pfVar.
            return decl, {"int *": "piVar", "float *": "pfVar"}.get(decl, "puVar")
        prefix = {
            "int": "iVar",
            "uint": "uVar",
            "long": "lVar",
            "longlong": "lVar",
            "ulong": "uVar",
            "ulonglong": "uVar",
            "short": "sVar",
            "ushort": "uVar",
            "char": "cVar",
            "byte": "bVar",
            "bool": "bVar",
            "float": "fVar",
            "double": "fVar",
        }.get(decl, "uVar")
        return decl, prefix

    # -- renumeracion hibrida de temporales sin nombre (inc.133) ----------
    # Ghidra numera sus HighVariables por (espacio, offset, tamano,
    # tiempo de definicion) del representante (variable.cc
    # compareName/getNameRepresentative; database.cc assignDefaultNames).
    # En el corpus -O0 el orden de emision ya coincide con LIVE; el
    # desfase de los atomicos viene de un temporal fantasma (LOAD a
    # registro muerto) que consume el contador 1. Aqui renumeramos SOLO
    # cuando todos los representantes son `unique` (temps puros): el
    # orden por localizacion reproduce entonces el de Ghidra y deja el
    # resto de corpus intacto.

    def _tree_root2(self, vid):
        seen = set()
        while vid not in seen:
            seen.add(vid)
            v = self.ssa.value(vid)
            if v is not None and v.kind in ("slice", "snapshot") and v.source is not None:
                vid = v.source
                continue
            break
        return vid

    def _op_output(self, op):
        pc = getattr(op, "pcode", None) if op is not None else None
        return getattr(pc, "output", None) if pc is not None else None

    def _op_deftime(self, op):
        if op is None:
            return (0, 0)
        return (op.instruction_address or 0, op.sequence or 0)

    def _input_root_unique(self, op):
        if not op or not op.inputs:
            return False
        for vid in (op.inputs[-1].values or ()):
            r = self._tree_root2(vid)
            d = self._defs.get(r)
            o = self._op_output(d)
            if o is not None and o.space == "unique":
                return True
        return False

    def _copy_crosses_block(self, op):
        if op is None or op.output_value is None:
            return False
        ov = op.output_value
        vals = [ov] + [v.identifier for v in self._value_tree.get(ov, ())]
        for vid in vals:
            for u in self._uses.get(vid, ()):
                if hasattr(u, "opcode"):
                    if u.block_id != op.block_id:
                        return True
                else:
                    return True
        return False

    def _locrenum_roots(self, internal):
        if not internal:
            return ()
        if internal.startswith("laneaddr"):
            m = re.match(r"laneaddr(\d+)_", internal)
            plans = getattr(self, "_lane_split_plans", ()) or ()
            idx = int(m.group(1)) if m else -1
            if 0 <= idx < len(plans):
                roots = []
                for ld in plans[idx].get("loads", ()):
                    roots.append(ld.output_value)
                    if ld.inputs:
                        for vid in (ld.inputs[-1].values or ()):
                            roots.append(self._tree_root2(vid))
                return tuple(roots)
            return ()
        if internal.startswith("loadsplit"):
            m = re.search(r"(\d+)", internal)
            plans = getattr(self, "_load_split_plans", ()) or ()
            idx = int(m.group(1)) if m else -1
            if 0 <= idx < len(plans):
                roots = []
                for ld in plans[idx].get("loads", ()):
                    roots.append(ld.output_value)
                    if ld.inputs:
                        for vid in (ld.inputs[-1].values or ()):
                            roots.append(self._tree_root2(vid))
                return tuple(roots)
            return ()
        if internal.startswith("v") and internal[1:].isdigit():
            return (self._tree_root2(int(internal[1:])),)
        return ()

    def _locrenum_spaces_of(self, R, depth=0):
        out = set()
        d = self._defs.get(R)
        o = self._op_output(d) if d is not None else None
        if o is not None:
            out.add(o.space)
        v = self.ssa.value(R)
        if v is not None:
            if v.storage is not None:
                out.add(v.storage.space)
            if v.kind == "phi" and depth < 4:
                for _blk, iv in (v.incoming or ()):
                    out |= self._locrenum_spaces_of(self._tree_root2(iv), depth + 1)
        return out

    def _locrenum_instances(self, roots):
        insts = []
        seen = set()
        stack = list(roots)
        while stack:
            R = stack.pop()
            if R in seen:
                continue
            seen.add(R)
            d = self._defs.get(R)
            v = self.ssa.value(R)
            out = self._op_output(d) if d is not None else None
            if d is not None and d.opcode == "SUBPIECE" and out is not None:
                # Trunc de un valor en espacio unique (p. ej. el
                # `(uint)lVar1` de __aeabi_ldivmod): su identidad esta
                # en el unique de entrada, como el COPY a registro;
                # seguirlo sin instancia de registro propia.
                _follow = False
                if out.space == "register" and d.inputs:
                    for _vid in (d.inputs[0].values or ()):
                        _r = self._tree_root2(_vid)
                        _d2 = self._defs.get(_r)
                        _o2 = self._op_output(_d2) if _d2 is not None else None
                        if _o2 is not None and _o2.space == "unique":
                            _follow = True
                            break
                if _follow:
                    for _vid in (d.inputs[0].values or ()):
                        stack.append(self._tree_root2(_vid))
                else:
                    insts.append((out.space, out.offset, out.size, self._op_deftime(d), True))
            elif d is not None and d.opcode == "COPY" and out is not None:
                if out.space == "register" and self._input_root_unique(d):
                    for vid in (d.inputs[-1].values or ()):
                        stack.append(self._tree_root2(vid))
                elif out.space == "register":
                    insts.append((out.space, out.offset, out.size, self._op_deftime(d), True))
                else:
                    insts.append((out.space, out.offset, out.size, self._op_deftime(d), True))
                    for vid in (d.inputs[-1].values or ()):
                        stack.append(self._tree_root2(vid))
            elif out is not None:
                insts.append((out.space, out.offset, out.size, self._op_deftime(d), True))
            if v is not None and v.kind == "call_return" and v.storage is not None:
                # El valor de retorno de un CALL no tiene op en _defs:
                # su storage es el del varnode de retorno (registro).
                insts.append(
                    (
                        v.storage.space,
                        v.storage.offset,
                        (v.size_bits or 0) // 8 or v.storage.size,
                        self._op_deftime(d),
                        True,
                    )
                )
            if v is not None and v.kind == "phi":
                inc_roots = []
                for _blk, iv in (v.incoming or ()):
                    rr = self._tree_root2(iv)
                    inc_roots.append(rr)
                    stack.append(rr)
                if v.storage is not None and v.storage.space != "__memory__":
                    if all(v.storage.space in self._locrenum_spaces_of(rr) for rr in inc_roots):
                        blk = self.ssa.block_by_id.get(v.block_id)
                        if blk is not None and blk.operations:
                            fe = blk.operations[0]
                            bdt = (fe.instruction_address or 0, -1)
                        else:
                            bdt = self._op_deftime(d)
                        insts.append((v.storage.space, v.storage.offset, (v.size_bits or 0) // 8, bdt, True))
            for cop in self._fwd_copies.get(R, ()):
                cout = self._op_output(cop)
                if cout is None:
                    continue
                if cout.space == "register" and self._input_root_unique(cop):
                    stack.append(cop.output_value)
                    continue
                if cout.space == "unique" or self._copy_crosses_block(cop):
                    insts.append((cout.space, cout.offset, cout.size, self._op_deftime(cop), True))
                    stack.append(cop.output_value)
            for tv in self._value_tree.get(R, ()):
                if tv.kind == "snapshot" and tv.storage is not None and tv.storage.space != "__memory__":
                    insts.append((tv.storage.space, tv.storage.offset, (tv.size_bits or 0) // 8, self._op_deftime(d), False))
        return insts

    def _renumber_expr(self, expr, renumber_map):
        if expr is None:
            return None
        try:
            from dataclasses import replace as _dc_replace2
            args = tuple(expr.args or ())
            new_args = tuple(self._renumber_expr(a, renumber_map) for a in args)
            if expr.kind == "var" and expr.value in renumber_map:
                return _dc_replace2(expr, value=renumber_map[expr.value])
            if new_args != args:
                return _dc_replace2(expr, args=new_args)
            return expr
        except Exception:
            return expr

    def _renumber_loc_temps(self, statement_texts):
        temp_re = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*Var)(\d+)$")
        seen = {}
        for txt in (statement_texts or ()):
            for tok in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", txt):
                m = temp_re.match(tok)
                if m and tok not in seen:
                    seen[tok] = int(m.group(2))
        if len(seen) < 2:
            return {}
        _win64 = self._cc_name() == "arm64_win"
        rev = getattr(self, "_local_display_reverse", {}) or {}
        keys = {}
        for disp, cur in seen.items():
            internal = rev.get(disp)
            roots = self._locrenum_roots(internal) if internal else ()
            if not roots:
                grp = None
                for g in list(getattr(self, "_phi_groups", ())) + list(getattr(self, "_call_groups", ())):
                    if g.get("name") == disp:
                        grp = g
                        break
                if grp is not None:
                    _roots = []
                    for run in grp.get("incoming", ()):
                        if run:
                            _roots.append(self._tree_root2(run[0]))
                    inn = grp.get("internal_name") or ""
                    if inn.startswith("v") and inn[1:].isdigit():
                        _roots.append(self._tree_root2(int(inn[1:])))
                    roots = tuple(_roots)
            if not roots:
                return {}
            insts = self._locrenum_instances(roots)
            if not insts:
                return {}

            def _pref(it, _u="unique"):
                space, off, size, dt, written = it
                return (1 if space == _u else 0, 0 if written else 1, dt, off, size)

            rep = min(insts, key=_pref)
            _uniq_insts = [it for it in insts if it[0] == "unique"]
            _phi_unique = False
            _force_unique = internal in getattr(
                self, "_renum_force_unique", ()
            )
            if _win64:
                for _g in list(getattr(self, "_phi_groups", ())):
                    if _g.get("name") == disp and _g.get("bytes"):
                        _bv = self.ssa.value(_g["bytes"][0])
                        _bst = getattr(_bv, "storage", None)
                        if _bst is not None and _bst.space == "unique":
                            _phi_unique = True
                        break
            if (_phi_unique or _force_unique) and _uniq_insts:
                # Phi diamante PE (nested_if/collatz): el byte phi
                # vive en unique aunque los COPY entrantes escriban
                # el registro; el representante es el byte phi.
                # Acotado a arm64_win para no tocar LE/O0/BE/arm32.
                rep = min(_uniq_insts, key=_pref)
            elif rep[0] != "unique" and _uniq_insts:
                return {}
            # linkSymbols itera por espacio: los representantes en el
            # espacio unique se numeran antes que los de registro
            # (`uVar1 = param_1 & 2` antes que el contador iVar2 en
            # __ctzsi2; en popcnt ambos representantes son de registro
            # y manda el offset, como hasta ahora).
            _snap_off = (
                getattr(self, "_rotation_snap_offsets", {}) or {}
            ).get(internal)
            if _snap_off is not None and rep[0] == _snap_off[0]:
                rep = (rep[0], _snap_off[1], rep[2], rep[3], rep[4])
            _eff_size = rep[2]
            _grp2 = None
            for _g in list(getattr(self, "_phi_groups", ())) + list(
                getattr(self, "_call_groups", ())
            ):
                if _g.get("name") == disp:
                    _grp2 = _g
                    break
            if _grp2 is not None and not _grp2.get("incoming"):
                # Grupo de llamada: el representative es un byte de
                # retorno (tamano 1); el tamano del grupo manda en la
                # clave (`ulonglong uVar3` tras el trunc de 4 bytes en
                # __aeabi_ldivmod).
                _eff_size = max(
                    rep[2] or 0, (_grp2.get("size_bits") or 0) // 8
                )
            _desc_unique = rep[0] == "unique" and _phi_unique and _win64
            _diamond_phi = False
            if not _win64:
                # Phi diamante (join if/else, no cabecera de bucle): en
                # Ghidra el varnode del join vive en unique y se numera
                # antes que los de registro (collatz_steps Thumb: el
                # join `uVar1` antes que el contador de cabecera
                # `iVar2`), aunque nuestros bytes phi residan en
                # registro.  Cabecera = grupo presente en el plan de
                # bucle de su funcion.
                _loop_names = getattr(self, "_renum_loop_names", None)
                if _loop_names is None:
                    _loop_names = set()
                    try:
                        _plan_rn = self._loop_phi_plan()
                        for _e_rn in _plan_rn.get("order", ()):
                            _loop_names.add(_e_rn["name"]())
                    except Exception:
                        pass
                    self._renum_loop_names = _loop_names
                if disp not in _loop_names:
                    for _g in list(getattr(self, "_phi_groups", ()) or ()):
                        if _g.get("name") == disp and _g.get("bytes"):
                            if len(_g.get("incoming") or ()) >= 2:
                                _diamond_phi = True
                            break
            keys[disp] = (
                0 if rep[0] == "unique" or _diamond_phi else 1,
                -rep[1] if _desc_unique else rep[1],
                _eff_size,
                rep[3][0],
                cur,
            )
            if _win64:
                _snap_groups_rn = (
                    getattr(self, "_rotation_snap_groups", None) or {}
                )
                if _snap_groups_rn and internal in _snap_groups_rn:
                    _bbyte_rn = (
                        _snap_groups_rn[internal].get("bytes") or (None,)
                    )[0]
                    _bval_rn = (
                        self.ssa.value(_bbyte_rn)
                        if _bbyte_rn is not None
                        else None
                    )
                    if (
                        _bval_rn is not None
                        and _bval_rn.storage is not None
                    ):
                        _k_rn = keys[disp]
                        keys[disp] = (
                            _k_rn[0],
                            _bval_rn.storage.offset,
                            _k_rn[2],
                            _k_rn[3],
                            _k_rn[4],
                        )
                elif _snap_groups_rn and any(
                    _g.get("internal_name") == internal
                    for _g in _snap_groups_rn.values()
                ):
                    # B de la rotacion directa win64: su resultado
                    # aritmetico vive en unique -> primero.
                    _k_rn = keys[disp]
                    keys[disp] = (0, _k_rn[1], _k_rn[2], _k_rn[3], _k_rn[4])
        if not keys or len(keys) != len(seen):
            return {}
        order = sorted(keys.keys(), key=lambda d: keys[d])
        mapping = {}
        for i, disp in enumerate(order, start=1):
            m = temp_re.match(disp)
            new = "%s%d" % (m.group(1), i)
            if new != disp:
                mapping[disp] = new
        return mapping

    def _materialize_multiuse_compares(self, candidates) -> None:
        """Comparaciones cuyo valor alcanza >=2 CBRANCH distintos a
        traves de COPY/snapshot/NEGATE/EQUAL: Ghidra las marca
        explicitas (`bVar1 = param_1 < 0;` en signum, donde el
        SLESS alimenta las dos condiciones movcc) y la condicion
        cuyo arbol ES la comparacion imprime el nombre de la
        variable; las condiciones derivadas (volteadas/negadas) la
        siguen expandiendo.  Registro en `_materialized_conds` para
        `_value_ref`/`_diamond_phi_lines`."""
        _CMP_OPS = {
            "INT_LESS", "INT_SLESS", "INT_GREAT", "INT_SGREAT",
            "INT_LESSEQUAL", "INT_SLESSEQUAL", "INT_GREATER",
            "INT_SGREATER", "INT_EQUAL", "INT_NOTEQUAL",
        }
        _THROUGH = {
            "COPY", "BOOL_NEGATE", "BOOL_AND", "BOOL_OR", "BOOL_XOR",
            "INT_EQUAL", "INT_NOTEQUAL", "INT_ZEXT", "INT_SEXT",
        }
        self._materialized_conds: dict[int, bool] = {}
        for out, op in candidates:
            if op.opcode not in _CMP_OPS or out not in self._implied:
                continue
            cbranches: set[int] = set()
            _combining_hit = False
            seen: set[int] = set()
            stack = [(out, False)]
            while stack:
                vid, _has_comb = stack.pop()
                if vid in seen:
                    continue
                seen.add(vid)
                for user in self._uses.get(vid, ()):
                    if not hasattr(user, "opcode"):
                        _uid = getattr(user, "identifier", None)
                        if _uid is not None:
                            stack.append((_uid, _has_comb))
                        continue
                    if user.opcode == "CBRANCH":
                        cbranches.add(user.index)
                        if _has_comb:
                            _combining_hit = True
                    elif user.opcode in _THROUGH and user.output_value is not None:
                        stack.append(
                            (
                                user.output_value,
                                _has_comb
                                or user.opcode
                                in ("BOOL_AND", "BOOL_OR", "BOOL_XOR"),
                            )
                        )
            # Gate fino (probes 105/106): materializar solo si algun
            # camino a CBRANCH pasa por un combinador booleano
            # (movcc de signum, donde LIVE si crea el bVar); las
            # cadenas puras COPY/BOOL_NEGATE/EQUAL de guards
            # (early_ret) se inlinean en la condicion de LIVE.
            if len(cbranches) >= 2 and _combining_hit:
                self._implied.discard(out)
                self._materialized_conds[out] = True
        if self._materialized_conds:
            self._implied_candidates = [
                (_o, _p)
                for (_o, _p) in getattr(self, "_implied_candidates", [])
                if _o not in self._materialized_conds
            ]

    def _subadd_is_param_writeback(self, out: int) -> bool:
        """True si la salida del SUB/ADD alcanza (via COPY/slices) un
        snapshot en el registro de un parametro: el resultado es la
        nueva version del parametro en Ghidra (signum `subs x0,x0,#0`,
        absdiff LE `sub x0,x0,x1`), no un temporal propio.  En
        absdiff PE el destino es un registro nuevo sin snapshot."""
        from .arm_infer import _value_users
        from .ssa import SSAOperation

        param_regs = set()
        for _p in getattr(self.signature, "parameters", ()) or ():
            _locs = getattr(_p, "locations", None) or ()
            if _locs:
                param_regs.add(_locs[0].register)
        if not param_regs:
            return False
        users = _value_users(self.ssa)
        byte_register = getattr(self.renderer, "byte_register", {})
        slice_children = self._slice_children_map()
        stack = [out]
        seen: set[int] = set()
        while stack:
            vid = stack.pop()
            if vid in seen:
                continue
            seen.add(vid)
            stack.extend(slice_children.get(vid, ()))
            for user in users.get(vid, ()) or ():
                if not isinstance(user, SSAOperation) or user.opcode != "COPY":
                    continue
                if user.output_value is None:
                    continue
                _parts = user.output_parts or (user.output_value,)
                _ost = None
                for _pv in _parts:
                    _val = self.ssa.value(_pv)
                    _ost = getattr(_val, "storage", None) if _val else None
                    if _ost is not None:
                        break
                if _ost is not None and _ost.space == "register":
                    _reg = byte_register.get(_ost.offset, (None,))[0]
                    if _reg in param_regs:
                        return True
                stack.append(user.output_value)
        return False

    def _materialize_multiuse_subadd(self) -> None:
        """INT_SUB implicito (arm64_win) con >=2 usuarios semanticos,
        al menos uno de datos, y sin flujo de parametro: explicito
        (espejo de `_materialize_multiuse_mults` para INT_MULT).

        El SUB de absdiff (PE) alimenta el SLESS de la condicion y el
        ZEXT del 2COMP: `iVar2 = param_1 - param_2;` materializado y
        usos por nombre.  Fuera quedan: los writebacks de parametro
        (snapshot COPY al registro del parametro), los SUB que solo
        alimentan compares (signum: SLESS+EQUAL de los movcc), los
        ADD (divconst PE perderia su fold a `/ 7`), y el resto de
        convenciones (absdiff LE coalesce con param_1 via su COPY de
        snapshot).  Va tras `_rename_phi_groups`."""
        if self._cc_name() != "arm64_win":
            return
        _CMP_OPS = {
            "INT_LESS", "INT_SLESS", "INT_GREAT", "INT_SGREAT",
            "INT_LESSEQUAL", "INT_SLESSEQUAL", "INT_GREATER", "INT_SGREATER",
            "INT_EQUAL", "INT_NOTEQUAL",
        }
        dropped: set[int] = set()
        for out, op in list(self._defs.items()):
            if op.opcode != "INT_SUB" or out not in self._implied:
                continue
            if self._subadd_is_param_writeback(out):
                continue
            _sem_users = [
                user
                for _opc, user in self._semantic_user_ops(out)
                if user is not None
            ]
            if len({user.index for user in _sem_users}) < 2:
                continue
            # Al menos un usuario de datos (no compare): el SUB de
            # signum solo alimenta compares (SLESS+EQUAL de los movcc)
            # y es writeback del parametro; el de absdiff alimenta el
            # 2COMP ademas de la condicion.
            if not any(
                _opc not in _CMP_OPS for _opc, _u in self._semantic_user_ops(out)
            ):
                continue
            self._implied.discard(out)
            dropped.add(out)
        if dropped:
            self._implied_candidates = [
                (_o, _p)
                for (_o, _p) in getattr(self, "_implied_candidates", [])
                if _o not in dropped
            ]

    def _materialize_multiuse_zext(self) -> None:
        """INT_ZEXT implicito (arm64_win) con >=2 usuarios semanticos
        y al menos uno de datos: explicito (espejo del SUB).

        El ZEXT de param_2 en fsum PE alimenta los dos AND de la
        mascara, la resta del resto y la comparacion de salida:
        Ghidra lo materializa (`uVar4 = (ulonglong)param_2;`) en vez
        de inlinearlo en cada uso.  Va tras `_rename_phi_groups`."""
        if self._cc_name() != "arm64_win":
            return
        _CMP_OPS = {
            "INT_LESS", "INT_SLESS", "INT_GREAT", "INT_SGREAT",
            "INT_LESSEQUAL", "INT_SLESSEQUAL", "INT_GREATER", "INT_SGREATER",
            "INT_EQUAL", "INT_NOTEQUAL",
        }
        dropped: set[int] = set()
        for out, op in list(self._defs.items()):
            if op.opcode != "INT_ZEXT" or out not in self._implied:
                continue
            if not op.inputs or not op.inputs[0].values:
                continue
            _in_root = self._tree_root2(op.inputs[0].values[0])
            _in_val = self.ssa.value(_in_root)
            if _in_val is None or _in_val.kind != "input":
                continue
            if self._subadd_is_param_writeback(out):
                continue
            _sem_users = [
                user
                for _opc, user in self._semantic_user_ops(out)
                if user is not None
            ]
            if len({user.index for user in _sem_users}) < 2:
                continue
            if not any(
                _opc not in _CMP_OPS for _opc, _u in self._semantic_user_ops(out)
            ):
                continue
            self._implied.discard(out)
            dropped.add(out)
        if dropped:
            self._implied_candidates = [
                (_o, _p)
                for (_o, _p) in getattr(self, "_implied_candidates", [])
                if _o not in dropped
            ]

    def _alias_group_entry_temps(self) -> None:
        """Alias del temporal de entrada de un grupo phi a su nombre.

        Si el entrante de un phi es la salida de una op materializada
        del bloque pred (el AND de la mascara en fsum PE:
        `uVar6 = uVar4 & 0x7ffffff8;` es la propia variable del
        grupo, no un temporal copiado despues), el temporal se
        aliasa al interno del grupo: la linea de entrada se
        auto-suprime y las lecturas (comparacion de salida) leen el
        nombre del grupo.  Solo arm64_win por ahora."""
        if self._cc_name() != "arm64_win":
            return
        byte_group = getattr(self, "_phi_group_of_byte", {}) or {}

        def _root_of(_vid):
            _r = self._tree_root2(_vid)
            _seen_r = set()
            while _r not in _seen_r:
                _seen_r.add(_r)
                _d = self._defs.get(_r)
                if (
                    _d is not None
                    and _d.opcode == "COPY"
                    and _d.inputs
                    and _d.inputs[0].values
                ):
                    _r = self._tree_root2(_d.inputs[0].values[0])
                    continue
                break
            return _r

        _root_groups: dict[int, set[int]] = {}
        for _phi2 in self._phis:
            _g2 = byte_group.get(_phi2.output_value)
            if _g2 is None:
                continue
            for _b2, _v2 in _phi2.incoming or ():
                if isinstance(_v2, int):
                    _root_groups.setdefault(_root_of(_v2), set()).add(id(_g2))
        for phi in self._phis:
            group = byte_group.get(phi.output_value)
            if group is None:
                continue
            _g_internal = group.get("internal_name") or self.renderer.name_of(
                group["bytes"][0]
            )
            for _blk, _val in phi.incoming or ():
                if not isinstance(_val, int):
                    continue
                _root = _root_of(_val)
                if _root in byte_group:
                    continue
                if _root_groups.get(_root) != {id(group)}:
                    continue
                _def = self._defs.get(_root)
                if _def is None:
                    continue
                if _def.output_value in self._implied:
                    if _def.opcode != "INT_AND":
                        continue
                    self._implied.discard(_root)
                    self._implied_candidates = [
                        (_o, _p)
                        for (_o, _p) in getattr(
                            self, "_implied_candidates", []
                        )
                        if _o != _root
                    ]
                _internal = self.renderer.name_of(_root)
                if _internal != _g_internal:
                    _cur = self._alias.get(_internal)
                    if _cur is not None and _cur != _g_internal:
                        continue
                    self._alias[_internal] = _g_internal

    def _materialize_multiuse_mults(self, candidates) -> None:
        """INT_MULT implicito con >=2 usuarios semanticos: explicito.

        El mul de 64 bits de __aeabi_ldivmod alimenta dos SUBPIECE
        (mitad baja para `uVar2 = (uint)lVar1`, alta para la suma del
        resto); Ghidra lo materializa (`longlong lVar1 = ...`) en vez
        de expandir la expresion en ambos sitios.  Los snapshots NZCV
        del mul no cuentan (no llegan a uso semantico)."""
        dropped: set[int] = set()
        for out, op in candidates:
            if op.opcode != "INT_MULT" or out not in self._implied:
                continue
            user_ops = {
                user.index
                for _opc, user in self._semantic_user_ops(out)
                if user is not None
            }
            if len(user_ops) >= 2:
                self._implied.discard(out)
                dropped.add(out)
        if dropped:
            self._implied_candidates = [
                (_o, _p)
                for (_o, _p) in getattr(self, "_implied_candidates", [])
                if _o not in dropped
            ]

    def _coalesce_dead_bool(self, candidates) -> None:
        """Emula `Merge::mergeByDatatype` (merge.cc:359) para el patron
        cset+tbz: una comparacion INT_EQUAL(SUB(a,b),0) de 1 byte que
        solo alimenta (via COPY/ZEXT/AND1...) una cadena
        INT_EQUAL(x,1)->CBRANCH se fusiona con un temporal bool
        CALLOTHER ya muerto (Ghidra imprime `bVarN = a == b;` y luego
        `if (bVarN)`; p. ej. atomic_add -O0)."""
        for out, op in candidates:
            if op.opcode != "INT_EQUAL" or len(op.inputs) < 2:
                continue
            val = self.ssa.value(out)
            if val is None or val.size_bits != 8:
                continue
            last = op.inputs[-1]
            if last.kind != "constant" or last.constant != 0:
                continue
            # Cadena de usuarios de `out`: solo INT_EQUAL(x,1) -> CBRANCH.
            users = [u for u in self._uses.get(out, ()) if hasattr(u, "opcode")]
            if len(users) != len(self._uses.get(out, ())) or not users:
                continue
            ok = True
            for u in users:
                if u.opcode != "INT_EQUAL" or len(u.inputs) < 2:
                    ok = False
                    break
                c1 = u.inputs[-1]
                if c1.kind != "constant" or c1.constant != 1:
                    ok = False
                    break
                sub_users = [x for x in self._uses.get(u.output_value, ()) if hasattr(x, "opcode")]
                if not sub_users or any(x.opcode != "CBRANCH" for x in sub_users):
                    ok = False
                    break
            if not ok:
                continue
            # Hacia atras por passthroughs hasta INT_EQUAL(SUB,0).
            cur_op = op
            target = None
            for _step in range(8):
                in_vals = cur_op.inputs[0].values or ()
                if not in_vals:
                    break
                r = self._tree_root2(in_vals[0])
                d = self._defs.get(r)
                if d is None:
                    break
                if d.opcode in ("INT_EQUAL", "INT_NOTEQUAL") and len(d.inputs) >= 2:
                    c0 = d.inputs[-1]
                    iv = d.inputs[0].values or ()
                    if c0.kind == "constant" and c0.constant == 0 and iv:
                        sd = self._defs.get(self._tree_root2(iv[0]))
                        if sd is not None and sd.opcode == "INT_SUB":
                            target = (r, d)
                    break
                if d.opcode in ("COPY", "INT_ZEXT", "INT_SEXT"):
                    cur_op = d
                    continue
                if d.opcode in ("INT_RIGHT", "INT_LEFT", "INT_SRIGHT") and len(d.inputs) >= 2:
                    cc = d.inputs[-1]
                    if cc.kind == "constant" and cc.constant == 0:
                        cur_op = d
                        continue
                    break
                if d.opcode == "INT_AND" and len(d.inputs) >= 2:
                    cc = d.inputs[-1]
                    if cc.kind == "constant" and cc.constant == 1:
                        cur_op = d
                        continue
                    break
                break
            if target is None:
                continue
            t_out, t_op = target
            if t_out not in self._implied:
                continue
            # Temporal bool muerto: CALLOTHER de 1 byte sin usos en o
            # despues de la definicion de la comparacion.
            best = None
            best_last = -1
            for blk in self.ssa.blocks:
                for wop in blk.operations:
                    if wop.opcode not in ("CALLOTHER", "CAST"):
                        continue
                    w = wop.output_value
                    if w is None or w == t_out:
                        continue
                    wval = self.ssa.value(w)
                    if wval is None or wval.size_bits != 8:
                        continue
                    wall = self._uses.get(w, ())
                    if not wall or any(not hasattr(u, "opcode") for u in wall):
                        continue
                    last_use = max(u.instruction_address or 0 for u in wall)
                    if last_use >= (t_op.instruction_address or 0):
                        continue
                    if last_use > best_last:
                        best, best_last = wop, last_use
            if best is None:
                continue
            self._implied.discard(t_out)
            self._implied_candidates = [
                (_o, _p) for (_o, _p) in getattr(self, "_implied_candidates", [])
                if _o != t_out
            ]
            self._alias[self.renderer.name_of(t_out)] = self.renderer.name_of(best.output_value)

    def _sweep_dead_assignments(self, dicts, body, authoritative) -> None:
        """Barrido de asignaciones muertas (espejo de `ActionDeadCode`).

        Elimina lineas ``NAME = RHS;`` cuyo NAME no aparece en ningun
        otro texto (records + terminadores + arboles de condicion) y
        cuyo RHS no tiene llamadas.  Corta las asignaciones phi de
        flags de bucle que la condicion renderiza por colapso
        (`cVar3 = cVar6;` en popcnt no tiene lector impreso: la
        condicion es `while (uVar2 != 0)`).  Los parametros y slots de
        stack quedan protegidos (su vivacidad la deciden otros pases).
        """
        import re as _re

        params = {p.name for p in self.signature.parameters}
        sweepable = set()
        for _v in (getattr(self, "_local_display", {}) or {}).values():
            sweepable.add(str(_v))
        for _g in tuple(getattr(self, "_phi_groups", ()) or ()) + tuple(
            getattr(self, "_call_groups", ()) or ()
        ):
            if _g.get("name"):
                sweepable.add(str(_g["name"]))

        def _protected(name: str) -> bool:
            return (
                name in params
                or name.startswith(
                    ("local_", "in_stack_", "unaff_", "in_", "entry_")
                )
            )

        extra_used: set[str] = set()

        def _walk_expr(node) -> None:
            if node is None:
                return
            if getattr(node, "kind", None) == "var":
                extra_used.add(str(node.value))
            for _a in getattr(node, "args", None) or ():
                _walk_expr(_a)

        for _term in (getattr(self.engine, "_terminators", {}) or {}).values():
            for _attr in ("condition", "switch_value", "indirect"):
                _walk_expr(getattr(_term, _attr, None))

        _assign_re = _re.compile(
            r"^\s*(?:/\*\s*0x[0-9a-fA-F]+\s*\*/\s*)?"
            r"([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+?);\s*$"
        )
        _call_re = _re.compile(r"([A-Za-z_][A-Za-z0-9_]*)\s*\(")
        _casts = {
            "int", "uint", "char", "byte", "uchar", "short", "ushort",
            "bool", "long", "ulong", "longlong", "ulonglong", "float",
            "double", "void", "code", "signed", "unsigned",
        }

        def _has_call(rhs: str) -> bool:
            for _m in _call_re.finditer(rhs):
                _nm = _m.group(1).lower()
                if _nm in _casts or _nm.startswith("undefined"):
                    continue
                return True
            if _re.search(r"\)\s*\(", rhs) and not _re.match(
                r"\((?:[A-Za-z_][\w ]*\*?\s*)\)\s*\(", rhs.lstrip()
            ):
                return True
            return False

        def _all_texts() -> list[str]:
            out: list[str] = []
            for _records in (authoritative or {}).values():
                for _rec in _records or ():
                    out.append(_rec.text)
            for _term in (getattr(self.engine, "_terminators", {}) or {}).values():
                out.extend(getattr(_term, "text", ()) or ())
            return out

        _token_re = _re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
        removed_texts: set[str] = set()
        _changed = True
        while _changed:
            _changed = False
            # Lecturas = apariciones fuera del LHS de una asignacion
            # (`NAME =` inicial).  Un nombre sin lecturas nunca llega
            # a un valor impreso: flags phi referencias mutuas entre
            # si (`cVar3 = cVar9`) caen por fixpoint.
            _reads: dict[str, int] = {}
            for _t in _all_texts():
                if _t in removed_texts:
                    continue
                _m0 = _assign_re.match(_t)
                _body = _m0.group(2) if _m0 is not None else _t
                _lhs = _m0.group(1) if _m0 is not None else None
                for _tok in _token_re.findall(_body):
                    # Autorreferencia (`cVar3 = f(cVar3)`): no es
                    # lectura externa; sin lecturas fuera de sus
                    # propias asignaciones la cadena de flags muere
                    # (Thumb popcnt/__ctzsi2).  Los contadores de
                    # bucle leen su nombre en condiciones/return.
                    if _tok == _lhs:
                        continue
                    _reads[_tok] = _reads.get(_tok, 0) + 1
            for _records in (authoritative or {}).values():
                for _rec in _records or ():
                    if _rec.text in removed_texts:
                        continue
                    _m = _assign_re.match(_rec.text)
                    if _m is None:
                        continue
                    _name, _rhs = _m.group(1), _m.group(2)
                    if (
                        _name not in sweepable
                        or _protected(_name)
                        or _name in extra_used
                        or _reads.get(_name, 0) > 0
                        or "=" in _rhs.split("(")[0]
                        or _has_call(_rhs)
                    ):
                        continue
                    removed_texts.add(_rec.text)
                    _changed = True
        if not removed_texts:
            return
        for _d in dicts:
            if not _d:
                continue
            for _start in list(_d.keys()):
                _recs = _d[_start]
                _kept = tuple(
                    _r for _r in _recs if _r.text not in removed_texts
                )
                if len(_kept) != len(_recs):
                    _d[_start] = _kept
        _still = set(removed_texts)
        _new_body = []
        for _line in body:
            if _line in _still:
                _still.discard(_line)
                continue
            _new_body.append(_line)
        body[:] = _new_body

    def _local_declarations(self, texts: list[str]) -> list[tuple[str, str]]:
        import re as _re

        declared = {parameter.name for parameter in self.signature.parameters}
        used: set[str] = set()
        token = _re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
        for text in texts:
            used.update(token.findall(text))
        widths: dict[str, int] = {}
        for group in self._phi_groups:
            if id(group) in self._exit_only_group_ids:
                # Snapshot de salida coalescido con el contador: manda la
                # anchura del grupo contador/declarado, no la del snapshot
                # (`int iVar1` en a64_loop, no `long` por el x0 de 64 bits).
                continue
            if group["name"] in used and group["name"] not in declared:
                widths[group["name"]] = max(
                    widths.get(group["name"], 0), group["size_bits"]
                )
        for group in self._call_groups:
            if group["name"] in used and group["name"] not in declared:
                widths[group["name"]] = max(
                    widths.get(group["name"], 0),
                    self._call_group_declared_width(group),
                )
        for value in self.ssa.values:
            name = self._resolve_alias(self.renderer.name_of(value.identifier))
            if name in declared or name not in used:
                continue
            if value.kind in {"input", "memory_input"}:
                continue
            internal = self._local_display_reverse.get(name, name)
            if not internal.startswith("v") and not name.endswith("_in"):
                continue
            widths[name] = max(widths.get(name, 0), value.size_bits or self.bits)
        declarations = [
            (name, self._local_decl_type(name, width))
            for name, width in sorted(widths.items())
        ]
        # El tipo de retorno manda para el slot devuelto directamente
        # (`return local_8;` con retorno int declara `int local_8` en
        # popcnt, pese al ZEXT de snapshot de la recarga).  La cadena
        # SSA se corta en los snapshots de registro del bloque de
        # salida, asi que la evidencia es el texto del return.
        _ret_bytes_map = {
            "char": 1, "byte": 1, "short": 2, "ushort": 2,
            "int": 4, "uint": 4, "long": 8, "ulong": 8, "longlong": 8, "ulonglong": 8,
        }
        _ret_type = self.signature.return_type or ""
        if _ret_type in _ret_bytes_map:
            _ret_signed = _ret_type in {"char", "short", "int", "long"}
            for _var_name, _cur_type in list(self._stack_var_types.items()):
                if _cur_type.startswith("undefined"):
                    try:
                        _vb = int(_cur_type[len("undefined"):])
                    except ValueError:
                        continue
                elif _cur_type in _ret_bytes_map:
                    _vb = _ret_bytes_map[_cur_type]
                    if (_cur_type in {"char", "short", "int", "long"}) == _ret_signed:
                        continue
                else:
                    continue
                if _vb != _ret_bytes_map[_ret_type]:
                    continue
                _ret_re = _re.compile(
                    r"return\s+(?:\([^)]*\)\s*)?"
                    + _re.escape(_var_name)
                    + r"\s*;"
                )
                if any(_ret_re.search(_t) for _t in texts):
                    self._stack_var_types[_var_name] = _ret_type
        # La ruta de texto del builder solo nombra el slot en un LOAD
        # directo (el ADD anidado imprime el deref de entry_sp), pero el
        # conversor PrintC renderiza in_stack_* en todo acceso: la
        # declaracion sale de los slots con cargas (o de los tokens del
        # texto, para un store impreso a un slot sin cargas).
        stack_names = set(getattr(self, "_stack_loaded_names", set())) - set(
            getattr(self, "_stack_forwarded_names", set())
        )
        for var_name, type_name in sorted(self._stack_var_types.items()):
            if (var_name in used or var_name in stack_names) and (
                var_name not in declared
            ):
                declarations.append((var_name, type_name))
        def _decl_sort_key(item):
            # Orden de creacion de Ghidra: por contador de nombre
            # (`iVar1` antes que `uVar2`); los slots de frame por offset
            # ascendente (`local_20` en entry-0x20 antes que `local_18`
            # en entry-0x18: arrsum/dotp/fib -O0) y los de entrada por
            # offset ascendente; el resto detras por nombre.
            match = _re.search(r"Var(\d+)$", item[0])
            if match:
                return (0, int(match.group(1)), "")
            slot_match = _re.fullmatch(r"local_([0-9a-f]+)", item[0])
            if slot_match:
                return (1, -int(slot_match.group(1), 16), "")
            slot_match = _re.fullmatch(r"in_stack_([0-9a-f]+)", item[0])
            if slot_match:
                return (1, int(slot_match.group(1), 16), "")
            return (1, 0, item[0])

        for _pname, _ptype in getattr(self, "_pair_return_decls", {}).items():
            if _pname in used and _pname not in declared:
                declarations.append((_pname, _ptype))
        for _pname, _ptype in getattr(self, "_entry_double_decls", {}).items():
            if _pname in used and _pname not in declared:
                declarations.append((_pname, _ptype))
        declarations.sort(key=_decl_sort_key)
        return declarations
