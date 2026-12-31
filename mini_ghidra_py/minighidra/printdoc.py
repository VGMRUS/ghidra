"""Structural bridge between MiniGhidraPy's AST backend and Ghidra's printers.

Ghidra's ``PrintC`` walks ``Funcdata``: a symbol table, a ``TypeFactory``, the
collapsed ``FlowBlock`` structure and the p-code operations of every basic
block.  MiniGhidraPy's decompiler backend keeps its own expression AST
(``_Expr``) and renders text itself, so this module builds the equivalent
document from what the backend already recovers:

* :class:`PrintType`/:class:`PrintSymbol`/:class:`PrintScope` resolve every
  identifier and data-type through the analyzer's :class:`~minighidra.typesys.TypeDatabase`
  and the recovered :class:`~minighidra.model.FunctionSignature` (parameters
  keep their ABI locations, locals keep their inferred width, globals resolve
  through ``Analyzer.name_at``).
* :class:`PrintExpr` is the normalized AST node the printer pushes on its RPN
  stack.  Expressions the backend renders as composite C text (x87, MMX, SSE
  lane arithmetic, ...) are carried through as *opaque* nodes holding that text,
  so nothing is lost when the printer cannot decompose them.
* :class:`PrintStatement`/:class:`PrintTerminator` give the printer statements
  and branches per basic block, associated with the instruction address (the
  role ``PcodeOp::getTime``/``getAddr`` play in Ghidra's markup).
* :class:`PrintableFunction` ties it together with the collapsed control-flow
  structure produced by :mod:`minighidra.block` and :mod:`minighidra.collapse`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import IntEnum
from typing import Any, Optional

from .emit import SyntaxHighlight
from .model import BasicBlock, Function, FunctionParameter, FunctionSignature
from .printlanguage import Comment, CommentType
from .typesys import CType, StorageLocation, TypeDatabase, TypeKind


class DisplayFormat(IntEnum):
    """``Symbol`` display formats used by ``push_integer``."""

    none = 0
    force_hex = 1
    force_dec = 2
    force_oct = 3
    force_bin = 4
    force_char = 5


class SymbolCategory(IntEnum):
    """``Symbol::symbol_category``."""

    no_category = -1
    function_parameter = 0
    equate = 1


# Ghidra's type_metatype names, used by the printer's type rules.
METATYPE_VOID = "void"
METATYPE_UNKNOWN = "unknown"
METATYPE_INT = "int"
METATYPE_UINT = "uint"
METATYPE_BOOL = "bool"
METATYPE_FLOAT = "float"
METATYPE_PTR = "ptr"
METATYPE_ARRAY = "array"
METATYPE_STRUCT = "struct"
METATYPE_UNION = "union"
METATYPE_ENUM = "enum"
METATYPE_CODE = "code"


@dataclass(frozen=True, slots=True)
class PrintAddress:
    """An address in a named space (``Address``/``AddrSpace`` in Ghidra)."""

    space: str
    offset: int
    size: int = 0

    @property
    def name(self) -> str:
        return self.space

    @property
    def shortcut(self) -> str:
        """``AddrSpace::getShortcut`` for the spaces MiniGhidraPy models."""
        return {
            "ram": "r",
            "register": "%",
            "stack": "s",
            "const": "#",
            "unique": "u",
        }.get(self.space, "x")

    @property
    def address_size(self) -> int:
        return 8 if self.offset > 0xFFFFFFFF else 4

    def print_raw(self) -> str:
        """``AddrSpace::printRaw``: '0x' plus zero padded offset."""
        size = self.address_size
        if size > 4:
            if (self.offset >> 32) == 0:
                size = 4
            elif (self.offset >> 48) == 0:
                size = 6
        return f"0x{self.offset:0{2 * size}x}"

    def __str__(self) -> str:  # pragma: no cover - debugging helper
        return f"{self.space}:{self.print_raw()}"


@dataclass(frozen=True)
class PrintScope:
    """A symbol scope (``Scope`` in Ghidra)."""

    name: str
    is_global: bool = False
    parent: Optional["PrintScope"] = None
    display_name: str = ""

    def __post_init__(self) -> None:
        if not self.display_name:
            object.__setattr__(self, "display_name", self.name)


@dataclass(frozen=True)
class PrintField:
    """A component of a structured data-type (``TypeField``)."""

    name: str
    ctype: "PrintType"
    offset: int
    size: int
    ident: int


@dataclass(frozen=True)
class PrintType:
    """A resolved data-type with Ghidra's printing semantics."""

    ctype: Optional[CType]
    name: str
    metatype: str
    size: int
    signed: bool = False
    char_print: bool = False
    enum: bool = False
    display_format: int = DisplayFormat.none.value
    unsized_id: int = 0
    pointer_to: Optional["PrintType"] = None
    base: Optional["PrintType"] = None
    count: int = 0
    fields: tuple[PrintField, ...] = ()
    parameters: tuple["PrintType", ...] = ()
    variadic: bool = False
    core: bool = False

    @property
    def display_name(self) -> str:
        return self.name

    @property
    def needs_resolution(self) -> bool:
        return self.metatype == METATYPE_UNION

    def is_pointer_to_array(self) -> bool:
        return (
            self.metatype == METATYPE_PTR
            and self.pointer_to is not None
            and self.pointer_to.metatype == METATYPE_ARRAY
        )


@dataclass
class PrintSymbol:
    """A resolved symbol (``Symbol`` in Ghidra)."""

    name: str
    ctype: PrintType
    scope: PrintScope
    category: int = SymbolCategory.no_category.value
    symbol_id: int = 0
    address: Optional[PrintAddress] = None
    locations: tuple[StorageLocation, ...] = ()
    display_format: int = DisplayFormat.none.value
    name_locked: bool = False
    volatile: bool = False
    implicit: bool = False
    this_pointer: bool = False
    merge_problems: bool = False

    @property
    def display_name(self) -> str:
        return self.name

    @property
    def size(self) -> int:
        return self.ctype.size


@dataclass
class PrintOp:
    """Markup reference for a statement/operator (``PcodeOp`` role)."""

    op_time: int
    address: Optional[PrintAddress] = None
    kind: str = ""

    @property
    def addr(self) -> Optional[PrintAddress]:
        return self.address


@dataclass
class PrintExpr:
    """Normalized AST node consumed by :class:`~minighidra.printc.PrintC`."""

    kind: str
    args: tuple["PrintExpr", ...] = ()
    bits: int = 0
    ctype: Optional[PrintType] = None
    symbol: Optional[PrintSymbol] = None
    symbol_offset: int = -1
    int_value: int = 0
    float_value: Optional[float] = None
    name: str = ""
    text: Optional[str] = None
    address: Optional[PrintAddress] = None
    op: Optional[PrintOp] = None
    create_index: int = 0
    slot: int = -1
    display_format: int = DisplayFormat.none.value
    signed: bool = False
    unsigned_print: bool = False

    @property
    def size(self) -> int:
        return max(1, self.bits // 8)


@dataclass
class PrintCall:
    """A recovered call site."""

    op: PrintOp
    target_name: str
    target_address: Optional[int]
    arguments: tuple[PrintExpr, ...]
    result: Optional[PrintExpr]
    result_symbol: Optional[PrintSymbol]
    no_return: bool
    indirect: bool
    target_expr: Optional[PrintExpr] = None
    prototype: Optional["PrintPrototype"] = None


@dataclass
class PrintStatement:
    """One statement inside a basic block."""

    kind: str
    op: PrintOp
    text: str = ""
    out_symbol: Optional[PrintSymbol] = None
    out_name: str = ""
    expression: Optional[PrintExpr] = None
    values: tuple[PrintExpr, ...] = ()
    call: Optional[PrintCall] = None
    comment: str = ""
    decl_type: Optional[PrintType] = None
    decl_name: str = ""
    label: str = ""
    body_text: str = ""


@dataclass
class PrintTerminator:
    """How a basic block transfers control."""

    kind: str
    op: PrintOp
    condition: Optional[PrintExpr] = None
    true_target: Optional[int] = None
    fallthrough: Optional[int] = None
    targets: tuple[int, ...] = ()
    switch_value: Optional[PrintExpr] = None
    switch_cases: tuple[tuple[int, int], ...] = ()
    indirect: Optional[PrintExpr] = None
    tail_call: Optional[str] = None
    tail_call_address: Optional[int] = None
    tail_call_no_return: bool = False
    tail_call_statement: bool = False
    return_value: Optional[PrintExpr] = None
    text: tuple[str, ...] = ()


@dataclass(frozen=True)
class PrintParameter:
    """A formal parameter with its resolved type and ABI locations."""

    symbol: PrintSymbol
    ctype: PrintType
    locations: tuple[StorageLocation, ...] = ()
    implicit: bool = False
    this_pointer: bool = False


@dataclass(frozen=True)
class PrintPrototype:
    """``FuncProto`` equivalent."""

    output_type: PrintType
    parameters: tuple[PrintParameter, ...]
    variadic: bool = False
    model_name: str = ""
    print_model_in_decl: bool = False
    model_unknown: bool = False
    hidden_return: Optional[PrintParameter] = None

    def num_params(self) -> int:
        return len(self.parameters)

    def is_dotdotdot(self) -> bool:
        return self.variadic


@dataclass
class PrintableFunction:
    """``Funcdata`` equivalent: everything needed to emit one function."""

    function: Function
    name: str
    address: PrintAddress
    prototype: PrintPrototype
    scope: PrintScope
    symbols: dict[str, PrintSymbol]
    local_symbols: tuple[PrintSymbol, ...]
    statements_by_block: dict[int, tuple[PrintStatement, ...]]
    terminators: dict[int, PrintTerminator]
    structure: Any
    blocks: tuple[BasicBlock, ...]
    comments: dict[int, tuple[Comment, ...]]
    labels: dict[int, str]
    header_comments: tuple[Comment, ...]
    artifacts: Any
    resolver: "TypeResolver"
    symbol_table: "SymbolTable"
    is_thunk: bool = False
    text: str = ""

    @property
    def display_name(self) -> str:
        return self.name

    def entry_address(self) -> PrintAddress:
        return self.address


class TypeResolver:
    """Resolve C types (and synthetic widths) into :class:`PrintType`."""

    def __init__(self, database: TypeDatabase, bits: int) -> None:
        self.database = database
        self.bits = bits
        self._cache: dict[Any, PrintType] = {}
        self._ids: dict[str, int] = {}
        self._next_id = 1
        self.void = self.from_spec("void")

    def _type_id(self, name: str) -> int:
        if not name:
            return 0
        if name not in self._ids:
            self._ids[name] = self._next_id
            self._next_id += 1
        return self._ids[name]

    @staticmethod
    def metatype_of(ctype: CType) -> str:
        base = ctype.unwrapped() if ctype is not None else None
        kind = base.kind if base is not None else TypeKind.UNKNOWN
        if kind == TypeKind.VOID:
            return METATYPE_VOID
        if kind == TypeKind.UNKNOWN:
            return METATYPE_UNKNOWN
        if kind == TypeKind.INTEGER:
            return METATYPE_INT if base.signed else METATYPE_UINT
        if kind == TypeKind.BOOL:
            return METATYPE_BOOL
        if kind == TypeKind.FLOAT:
            return METATYPE_FLOAT
        if kind == TypeKind.POINTER:
            return METATYPE_PTR
        if kind == TypeKind.ARRAY:
            return METATYPE_ARRAY
        if kind == TypeKind.STRUCT:
            return METATYPE_STRUCT
        if kind == TypeKind.UNION:
            return METATYPE_UNION
        if kind == TypeKind.ENUM:
            return METATYPE_ENUM
        if kind == TypeKind.FUNCTION:
            return METATYPE_CODE
        return METATYPE_UNKNOWN

    def from_spec(self, spec: Any) -> PrintType:
        """Resolve a type name/:class:`CType` into a :class:`PrintType`."""
        if isinstance(spec, PrintType):
            return spec
        key = spec if isinstance(spec, str) else id(spec)
        cached = self._cache.get(key)
        if cached is not None:
            return cached
        try:
            ctype = self.database.resolve(spec)
        except (KeyError, ValueError, TypeError):
            ctype = self.database.get(f"uint{self.bits}_t")
        result = self._build(ctype)
        self._cache[key] = result
        return result

    def _build(self, ctype: CType) -> PrintType:
        metatype = self.metatype_of(ctype)
        base = ctype.unwrapped()
        size = int(ctype.size or base.size or 0)
        signed = bool(base.signed) if base.signed is not None else False
        char_print = base.kind == TypeKind.INTEGER and size == 1 and ctype.name in {
            "char",
            "signed char",
            "unsigned char",
        }
        pointer_to = None
        base_type = None
        count = 0
        fields: tuple[PrintField, ...] = ()
        parameters: tuple[PrintType, ...] = ()
        variadic = bool(ctype.variadic)
        if ctype.kind == TypeKind.POINTER and ctype.target is not None:
            pointer_to = self.from_spec(ctype.target)
        elif ctype.kind == TypeKind.ARRAY and ctype.target is not None:
            base_type = self.from_spec(ctype.target)
            count = int(ctype.count or 0)
        elif ctype.kind == TypeKind.FUNCTION:
            base_type = (
                self.from_spec(ctype.target)
                if ctype.target is not None
                else self.void
            )
            parameters = tuple(self.from_spec(item) for item in ctype.parameters)
        elif ctype.kind in {TypeKind.STRUCT, TypeKind.UNION}:
            fields = tuple(
                PrintField(
                    name=item.name,
                    ctype=self.from_spec(item.type),
                    offset=int(item.offset),
                    size=int(item.type.size or 0),
                    ident=index,
                )
                for index, item in enumerate(ctype.fields)
            )
        return PrintType(
            ctype=ctype,
            name=ctype.name,
            metatype=metatype,
            size=size,
            signed=signed,
            char_print=char_print,
            enum=ctype.kind == TypeKind.ENUM,
            unsized_id=self._type_id(ctype.name),
            pointer_to=pointer_to,
            base=base_type,
            count=count,
            fields=fields,
            parameters=parameters,
            variadic=variadic,
            core=ctype.name in _CORE_TYPE_NAMES,
        )

    def integer(self, bits: int, signed: bool = False) -> PrintType:
        width = bits if bits in (8, 16, 32, 64, 128) else _round_width(bits)
        if width > 64:
            name = "__int128_t" if signed else "__uint128_t"
        else:
            name = f"{'int' if signed else 'uint'}{width}_t"
            # En ARM/AArch64 Ghidra deletrea los enteros con los nombres
            # BuiltIn (`long`/`ulong`, nunca `int64_t`: el corpus vivo
            # no contiene ningun `int64_t`/`uint64_t`/`int32_t`).  El
            # cast materializado por signedness en un compare imprime
            # el nombre del resolver, asi que aqui se elige el deletreo
            # BuiltIn cuando la base de datos es ARM y el nombre
            # resuelve (`ushort` puede no existir en la DB: fallback).
            arch = str(getattr(self.database, "architecture", "") or "")
            if arch.startswith(("arm", "aarch64")):
                _name64 = (
                    ("longlong" if signed else "ulonglong")
                    if self.bits == 32 or self.database.format == "PE"
                    else ("long" if signed else "ulong")
                )
                builtin = (
                    {8: "char", 16: "short", 32: "int", 64: _name64}
                    if signed
                    else {8: "byte", 16: "ushort", 32: "uint", 64: _name64}
                ).get(width)
                if builtin:
                    try:
                        self.database.resolve(builtin)
                        name = builtin
                    except (KeyError, ValueError, TypeError):
                        pass
        try:
            return self.from_spec(name)
        except (KeyError, ValueError):  # pragma: no cover - defensive
            return self.from_spec(f"uint{self.bits}_t")

    def floating(self, bits: int) -> PrintType:
        name = "float" if bits <= 32 else ("double" if bits <= 64 else "long double")
        return self.from_spec(name)

    def pointer(self, target: PrintType) -> PrintType:
        key = ("pointer", id(target))
        cached = self._cache.get(key)
        if cached is not None:
            return cached
        spec = f"{target.name} *"
        try:
            # The database may not name composite targets (pointer to array,
            # pointer to function); build the pointer type directly then.
            ctype = self.database.resolve(spec)
        except (KeyError, ValueError, TypeError):
            ctype = CType(
                name=spec,
                kind=TypeKind.POINTER,
                size=self.bits // 8,
                alignment=self.bits // 8,
                signed=False,
                target=target.ctype,
            )
        result = self._build(ctype)
        self._cache[key] = result
        return result


_CORE_TYPE_NAMES = frozenset(
    {
        "void",
        "bool",
        "char",
        "signed char",
        "unsigned char",
        "short",
        "unsigned short",
        "int",
        "unsigned int",
        "long",
        "unsigned long",
        "long long",
        "unsigned long long",
        "float",
        "double",
        "long double",
        "int8_t",
        "int16_t",
        "int32_t",
        "int64_t",
        "uint8_t",
        "uint16_t",
        "uint32_t",
        "uint64_t",
        "__int128_t",
        "__uint128_t",
    }
)


def _round_width(bits: int) -> int:
    for width in (8, 16, 32, 64, 128):
        if bits <= width:
            return width
    return 128


class SymbolTable:
    """Resolve identifier names to symbols with types and highlighting."""

    def __init__(
        self,
        analyzer: Any,
        resolver: TypeResolver,
        bits: int,
        function: Function,
    ) -> None:
        self.analyzer = analyzer
        self.resolver = resolver
        self.bits = bits
        self.function = function
        self.global_scope = PrintScope(name="global", is_global=True)
        self.local_scope = PrintScope(
            name=function.name or f"FUN_{function.address:08x}",
            is_global=False,
            parent=self.global_scope,
        )
        self.symbols: dict[str, PrintSymbol] = {}
        self._next_id = 1
        self._global_names = set(getattr(analyzer, "_name_by_address", {}).values())

    def _register(self, symbol: PrintSymbol) -> PrintSymbol:
        symbol.symbol_id = self._next_id
        self._next_id += 1
        self.symbols[symbol.name] = symbol
        return symbol

    def declare_parameter(
        self,
        parameter: FunctionParameter,
        ctype: PrintType,
        *,
        implicit: bool = False,
        this_pointer: bool = False,
    ) -> PrintSymbol:
        name = _c_identifier(parameter.name)
        symbol = self._register(
            PrintSymbol(
                name=name,
                ctype=ctype,
                scope=self.local_scope,
                category=SymbolCategory.function_parameter.value,
                locations=tuple(parameter.locations),
                implicit=implicit or parameter.implicit,
                this_pointer=this_pointer,
                display_format=ctype.display_format,
            )
        )
        return symbol

    def declare_local(self, name: str, type_spec: Any) -> PrintSymbol:
        existing = self.symbols.get(name)
        if existing is not None:
            return existing
        return self._register(
            PrintSymbol(
                name=name,
                ctype=self.resolver.from_spec(type_spec),
                scope=self.local_scope,
            )
        )

    def lookup(self, name: str, bits: int = 0) -> Optional[PrintSymbol]:
        symbol = self.symbols.get(name)
        if symbol is not None:
            return symbol
        if name in self._global_names:
            ctype = self.resolver.integer(bits or self.bits)
            return self._register(
                PrintSymbol(
                    name=name,
                    ctype=ctype,
                    scope=self.global_scope,
                )
            )
        return None

    def anonymous(self, name: str, bits: int = 0) -> PrintSymbol:
        """Create (and cache) an undeclared local symbol."""
        existing = self.symbols.get(name)
        if existing is not None:
            return existing
        return self._register(
            PrintSymbol(
                name=name,
                ctype=self.resolver.integer(bits or self.bits),
                scope=self.local_scope,
            )
        )

    def global_at(self, address: int) -> Optional[PrintSymbol]:
        name = self.analyzer.name_at(address) if self.analyzer is not None else None
        if not name:
            return None
        identifier = _c_identifier(name)
        existing = self.symbols.get(identifier)
        if existing is not None:
            return existing
        return self._register(
            PrintSymbol(
                name=identifier,
                ctype=self.resolver.integer(self.bits),
                scope=self.global_scope,
            )
        )


def get_symbol_highlight(symbol: PrintSymbol) -> SyntaxHighlight:
    """``PrintC::getSymbolHighlight``."""
    if symbol.volatile:
        return SyntaxHighlight.special_color
    if symbol.scope.is_global:
        return SyntaxHighlight.global_color
    if symbol.category == SymbolCategory.function_parameter.value:
        return SyntaxHighlight.param_color
    if symbol.category == SymbolCategory.equate.value:
        return SyntaxHighlight.const_color
    return SyntaxHighlight.var_color


def _c_identifier(value: Optional[str]) -> str:
    if not value:
        return "unknown"
    identifier = re.sub(r"[^A-Za-z0-9_]", "_", value)
    if not identifier or identifier[0].isdigit():
        identifier = "sym_" + identifier
    return identifier


# ---------------------------------------------------------------------------
# Expression conversion
# ---------------------------------------------------------------------------

_BINARY_OPS = {
    "add": "add",
    "sub": "sub",
    "mul": "mul",
    "imul": "mul",
    "udiv": "udiv",
    "sdiv": "sdiv",
    "urem": "urem",
    "srem": "srem",
    "and": "and",
    "or": "or",
    "xor": "xor",
    "shl": "shl",
    "lshr": "lshr",
    "ashr": "ashr",
    "eq": "eq",
    "ne": "ne",
    "ult": "ult",
    "ule": "ule",
    "ugt": "ugt",
    "uge": "uge",
    "slt": "slt",
    "sle": "sle",
    "sgt": "sgt",
    "sge": "sge",
    "land": "land",
    "lor": "lor",
}

_IMPLIED_EXTENSION_OPS = frozenset(
    {"add", "sub", "mul", "udiv", "and", "or", "xor", "eq", "ne",
     "ult", "ule", "slt", "sle"}
)


def _extension_implied_by_other(
    extension: "PrintExpr", other: "PrintExpr", promote_bits: int = 64
) -> bool:
    """Espejo de la condicion del otro operando en
    ``CastStrategyC::isExtensionCastImplied``: constante de tamano menor o
    igual que el de promocion (`promoteSize` = tamano de puntero: 8 en
    LP64, 4 en 32 bits) o variable explicita con el mismo metatipo que
    la extension.  Una constante de 8 bytes en ARM32 NO es implicada
    (`(longlong)(int)param_1 * -0x6db6db6d`, divconst)."""
    if other.kind == "const":
        size = other.ctype.size if other.ctype is not None else 0
        bits = size * 8 if size else other.bits
        return 0 < bits <= promote_bits
    if other.kind != "var":
        return False
    ext_meta = getattr(extension.ctype, "metatype", None)
    other_meta = getattr(getattr(other, "ctype", None), "metatype", None)
    return ext_meta is not None and ext_meta == other_meta


_COMPARISON_OP_NAMES = frozenset(
    {"eq", "ne", "ult", "ule", "ugt", "uge", "slt", "sle", "sgt", "sge"}
)

_SIGNED_COMPARISONS = frozenset({"slt", "sle", "sgt", "sge"})
_UNSIGNED_COMPARISONS = frozenset({"ult", "ule", "ugt", "uge"})

# ---------------------------------------------------------------------------
# Floating point (x87 / scalar SSE) forms produced by the AST backend
# ---------------------------------------------------------------------------
# Ghidra prints CPUI_FLOAT_* with the very same tokens as the integer ops
# (printc.hh: opFloatAdd -> binary_plus, opFloatEqual -> equal, ...), so the
# converter maps the backend's float operators onto dedicated names that the
# printer resolves to those tokens without adding integer casts.
_FP_BINARY_OPS = {"add": "fadd", "sub": "fsub", "mul": "fmul", "div": "fdiv"}

_FP_COMPARISONS = {
    "eq": "feq",
    "ne": "fne",
    "lt": "flt",
    "le": "fle",
    "gt": "fgt",
    "ge": "fge",
}

# FP_ABS/FP_SQRT/FP_CEIL/... are printed by Ghidra with opFunc (function syntax
# whose name is the operator name).  The AST backend renders them with the libm
# long double function that matches the x87 instruction, which is kept here.
_FP_UNARY_FUNCTIONS = {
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

# Two-operand x87 instructions (FPATAN, FPREM, FPREM1) and the ones the backend
# expands into an expression (FYL2X, FSCALE).
_FP_BINARY_FUNCTIONS = {"fpatan": "atan2l", "fprem": "fmodl", "fprem1": "remainderl"}

# x86 floating point jump codes: how the parity (unordered) test combines with
# the comparison.  "or" is ``unordered || (a op b)``, "and" is
# ``!unordered && (a op b)`` -- the exact forms the backend renders.
_FP_CONDITION_FORMS = {
    "jp": ("unordered", None),
    "jpe": ("unordered", None),
    "jnp": ("ordered", None),
    "jpo": ("ordered", None),
    "je": ("or", "feq"),
    "jz": ("or", "feq"),
    "jne": ("and", "fne"),
    "jnz": ("and", "fne"),
    "jb": ("or", "flt"),
    "jc": ("or", "flt"),
    "jnae": ("or", "flt"),
    "jbe": ("or", "fle"),
    "jna": ("or", "fle"),
    "ja": ("and", "fgt"),
    "jnbe": ("and", "fgt"),
    "jae": ("and", "fge"),
    "jnb": ("and", "fge"),
    "jnc": ("and", "fge"),
}


def _byte_tower_shape(node):
    """(hi, lo, total_bits, lo_bits) si `node` es un concat en torre
    pura de bytes (hi de 8 bits, lo recursivamente torre u hoja de
    8 bits), espejo de `_render_concat_tower` de la capa ARM."""
    if getattr(node, "kind", None) != "concat":
        return None
    _args = getattr(node, "args", ()) or ()
    if len(_args) != 2:
        return None
    hi, lo = _args
    if (getattr(hi, "bits", 0) or 0) != 8:
        return None
    lo_bits = int(getattr(node, "value", 0) or 0)
    if (getattr(lo, "bits", 0) or 0) != lo_bits:
        return None
    total = 8 + lo_bits
    if getattr(node, "bits", None) and int(node.bits) != total:
        return None
    if lo_bits != 8 and _byte_tower_shape(lo) is None:
        return None
    return (hi, lo, total, lo_bits)


class ExpressionConverter:
    """Convert backend ``_Expr`` nodes into normalized :class:`PrintExpr`."""

    def __init__(
        self,
        resolver: TypeResolver,
        symbols: SymbolTable,
        bits: int,
        catalog: dict[str, Any],
        undefined_loads: bool = False,
        stack_slots: Any = None,
        big_endian: bool = False,
    ) -> None:
        self.resolver = resolver
        self.symbols = symbols
        self.bits = bits
        self.catalog = catalog
        self.stack_slots = stack_slots
        # ARM (PrintC): un LOAD sin tipo de dato conocido se imprime con
        # cast ``undefinedN`` (Ghidra: ``*(undefined8 *)(param_1 + 8)``),
        # no ``uint64_t``; y ``base_puntero + off`` multiplo del elemento
        # pasa a PTRADD (``param_1[1]``, opPtradd de printc.cc).
        self.undefined_loads = undefined_loads
        self.big_endian = bool(big_endian)
        self._reverse: dict[int, str] = {}
        self._by_value: dict[Any, str] = {}
        for rendered, expr in catalog.items():
            self._reverse.setdefault(id(expr), rendered)
            try:
                # Two distinct but equal nodes render to the same text and the
                # catalog keeps only the first; index by value as well so the
                # second one does not degrade to "unknown_expr_<kind>".
                self._by_value.setdefault(expr, rendered)
            except TypeError:  # pragma: no cover - unhashable node payload
                pass
        self._memo: dict[int, PrintExpr] = {}
        self._next_index = 1

    def _synth(
        self,
        kind: str,
        *,
        op: Optional[PrintOp],
        args: tuple[PrintExpr, ...] = (),
        ctype: Optional[PrintType] = None,
        name: str = "",
        bits: int = 0,
        int_value: int = 0,
        float_value: Optional[float] = None,
    ) -> PrintExpr:
        """Build a normalized node that has no single backend ``_Expr``.

        Floating point and SIMD forms are expanded into several tokens (a cast
        around a rounding function, a comparison guarded by ``isnan``, ...); each
        synthesized node still gets its own ``create_index`` so markup keeps
        referring to distinct objects, exactly as the C++ engine refers to
        distinct ``Varnode``/``PcodeOp`` pointers.
        """
        index = self._next_index
        self._next_index += 1
        return PrintExpr(
            kind=kind,
            args=tuple(args),
            bits=bits,
            ctype=ctype,
            name=name,
            int_value=int_value,
            float_value=float_value,
            op=op,
            create_index=index,
        )

    def _func(
        self,
        name: str,
        args: tuple[PrintExpr, ...],
        ctype: Optional[PrintType],
        op: Optional[PrintOp],
        bits: int = 0,
    ) -> PrintExpr:
        """A functional expression (``PrintC::opFunc`` syntax)."""
        return self._synth("func", op=op, args=args, ctype=ctype, name=name, bits=bits)

    def _fp_condition(
        self,
        form: tuple[str, Optional[str]],
        converted: tuple[PrintExpr, ...],
        op: Optional[PrintOp],
    ) -> PrintExpr:
        """Build the parity-aware boolean test of an x87 comparison.

        ``fp_condition`` renders the x86 jump codes as ``(isnan(a) || isnan(b))``
        combined with the comparison; the same shape is rebuilt here from real
        nodes so the printer marks up ``isnan``, ``||``, ``&&`` and the
        comparison operator separately (``CPUI_FLOAT_*`` + ``BOOL_OR``/``BOOL_AND``
        in Ghidra).
        """
        policy, comparison = form
        left, right = converted
        boolean = self.resolver.integer(1, False)
        unordered = self._synth(
            "op",
            op=op,
            args=(
                self._func("isnan", (left,), boolean, op, bits=1),
                self._func("isnan", (right,), boolean, op, bits=1),
            ),
            name="lor",
            ctype=boolean,
            bits=1,
        )
        if policy == "unordered":
            return unordered
        if policy == "ordered":
            return self._synth(
                "unary", op=op, args=(unordered,), name="boolnot", ctype=boolean, bits=1
            )
        if comparison is None:  # pragma: no cover - defensive
            return unordered
        test = self._synth(
            "op", op=op, args=(left, right), name=comparison, ctype=boolean, bits=1
        )
        if policy == "or":
            return self._synth(
                "op", op=op, args=(unordered, test), name="lor", ctype=boolean, bits=1
            )
        ordered = self._synth(
            "unary", op=op, args=(unordered,), name="boolnot", ctype=boolean, bits=1
        )
        return self._synth(
            "op", op=op, args=(ordered, test), name="land", ctype=boolean, bits=1
        )

    def opaque_text(self, expr: Any) -> str:
        text = self._reverse.get(id(expr))
        if text is None:
            try:
                text = self._by_value.get(expr)
            except TypeError:  # pragma: no cover - unhashable node payload
                text = None
        if text is not None:
            return text
        return f"unknown_expr_{getattr(expr, 'kind', 'node')}"

    def _subscript_address(
        self, pointer: Optional[PrintExpr], bits: int, op: Optional[PrintOp]
    ) -> tuple[Optional[PrintExpr], bool]:
        """``base + off`` sobre un parametro puntero tipado -> PTRADD.

        Espejo de ``PrintC::opPtradd``/``checkArrayDeref`` en printc.cc:
        con el valor del load en juego, Ghidra imprime el subindice
        ``base[off/elem]`` en vez del deref con cast. Solo cuando el
        ancho del load es el tamano del elemento y el desplazamiento es
        multiplo suyo (verdad Ghidra 12.2 ARM: `long *param_1` con
        `ldp` -> `*param_1 + param_1[1]`; con el parametro tipado `long`
        sin puntero -> `*(undefined8 *)(param_1 + 8)`).

        Tabla completa sobre el pointee (opPtradd/opPtrsub, printc.cc
        :899/:948; verdad 12.2 `int *param_1` en loadfields):

        * load == elemento y offset multiplo: PTRADD absorbido como
          subindice sin cast (`param_1[2]`);
        * load < elemento y offset multiplo: PTRADD absorbido con cast
          de valor sobre el subindice (`(short)param_1[4]`; devuelve
          ``narrow=True`` para envolver el load en un trunc);
        * load > elemento y offset multiplo: direccion escalada como
          suma (`*(long *)(param_1 + 2)`);
        * offset no multiplo: direccion en bytes con la base casteada
          a long (`*(byte *)((long)param_1 + 0x12)`).

        Las tres formas nuevas solo aplican a pointee con nombre real
        (no `undefinedN *`, cuyo escalado ya cubre la ruta del builder).
        """
        if (
            pointer is None
            or pointer.kind != "op"
            or pointer.name != "add"
            or len(pointer.args) != 2
        ):
            return pointer, False
        first, second = pointer.args
        base = const_node = None
        base_first = True
        if first.kind == "var" and second.kind == "const":
            base, const_node = first, second
        elif second.kind == "var" and first.kind == "const":
            base, const_node = second, first
            base_first = False
        else:
            return pointer, False
        base_ct = getattr(base, "ctype", None)
        if base_ct is None or base_ct.metatype != METATYPE_PTR:
            return pointer, False
        target = base_ct.pointer_to
        elem = int(getattr(target, "size", 0) or 0) if target is not None else 0
        offset = int(getattr(const_node, "int_value", 0) or 0)
        if elem <= 0 or offset <= 0:
            return pointer, False
        named = not str(getattr(target, "name", "") or "").startswith("undefined")
        ptr_op = pointer.op if pointer.op is not None else op

        def rebuild(base_node: PrintExpr, const_value: int) -> PrintExpr:
            index = self._synth(
                "const",
                op=op,
                ctype=getattr(const_node, "ctype", None),
                bits=getattr(const_node, "bits", 0),
                int_value=const_value,
            )
            args = (base_node, index) if base_first else (index, base_node)
            return self._synth(
                "op",
                op=ptr_op,
                name="add",
                args=args,
                ctype=pointer.ctype,
                bits=pointer.bits,
            )

        if offset % elem == 0:
            index_value = offset // elem
            if bits == elem * 8:
                index = self._synth(
                    "const",
                    op=op,
                    ctype=getattr(const_node, "ctype", None),
                    bits=getattr(const_node, "bits", 0),
                    int_value=index_value,
                )
                return (
                    self._synth(
                        "ptradd",
                        op=ptr_op,
                        args=(base, index),
                        ctype=base_ct,
                        bits=pointer.bits,
                    ),
                    False,
                )
            if not named:
                return pointer, False
            if bits > elem * 8:
                return rebuild(base, index_value), False
            if getattr(self, "big_endian", False):
                # BE: el load estrecho no se absorbe como subindice
                # (`*(short *)(param_1 + 4)`, loadfields BE; en LE sale
                # `(short)param_1[4]`).
                return rebuild(base, index_value), False
            # Load mas estrecho que el elemento: subindice con cast de
            # valor (el caller envuelve el load en un trunc).
            index = self._synth(
                "const",
                op=op,
                ctype=getattr(const_node, "ctype", None),
                bits=getattr(const_node, "bits", 0),
                int_value=index_value,
            )
            return (
                self._synth(
                    "ptradd",
                    op=ptr_op,
                    args=(base, index),
                    ctype=base_ct,
                    bits=pointer.bits,
                ),
                True,
            )
        if not named:
            return pointer, False
        # Desplazamiento no multiplo del elemento: la direccion va en
        # bytes con la base casteada a long (opPtrsub sin forma util).
        long_base = self._synth(
            "trunc",
            op=ptr_op,
            args=(base,),
            ctype=self.resolver.from_spec(
                "int"
                if self.bits == 32
                else (
                    "longlong"
                    if getattr(self.resolver.database, "format", "") == "PE"
                    else "long"
                )
            ),
            bits=self.bits,
        )
        return rebuild(long_base, offset), False

    def _stack_slot_use(
        self, pointer: Optional[PrintExpr], bits: int
    ) -> Optional[str]:
        """Texto ``in_stack_*``/``local_*``/``unaff_*`` si la direccion
        deriva de ``entry_sp`` por una cadena add/sub de constantes.

        Espejo conversor de ``ArmArtifactsBuilder._stack_use_for_expr``
        (el builder ya reescribe su texto, pero el camino PrintC
        re-renderiza desde el arbol y perderia la regla). La clave es
        el offset neto desde la entrada (negativo = frame local).
        """
        if not self.stack_slots or pointer is None:
            return None
        offset = self._expr_stack_net(pointer)
        if offset is None:
            return None
        return self.stack_slots.get((offset, (bits or 0) // 8))

    @staticmethod
    def _expr_stack_net(expression: Optional[PrintExpr]) -> Optional[int]:
        if expression is None:
            return None
        if expression.kind == "var" and expression.name == "entry_sp":
            return 0
        if (
            expression.kind == "op"
            and expression.name in {"add", "sub"}
            and len(expression.args) == 2
        ):
            first, second = expression.args

            def signed_const(node: PrintExpr) -> int:
                value = int(node.int_value or 0)
                # Las constantes del catalogo pueden venir sin signar.
                return value - (1 << 64) if value >= (1 << 63) else value

            if second.kind == "const":
                base = ExpressionConverter._expr_stack_net(first)
                if base is None:
                    return None
                const = signed_const(second)
                return base + const if expression.name == "add" else base - const
            if expression.name == "add" and first.kind == "const":
                base = ExpressionConverter._expr_stack_net(second)
                if base is None:
                    return None
                return base + signed_const(first)
        return None

    def _mark_nested_load_pointer(self, pointer: Optional[PrintExpr]) -> None:
        """Un LOAD cuyo resultado es la direccion de otro LOAD se imprime
        con cast ``long`` (verdad Ghidra 12.2 ARM, a64_deref_chain:
        ``*(undefined8 *)(*(long *)(param_1 + 8) + 0x10)``)."""
        if pointer is None:
            return
        long_type = self.resolver.from_spec("long")
        if pointer.kind == "load":
            pointer.ctype = long_type
        elif pointer.kind == "op":
            for arg in pointer.args:
                if arg.kind == "load":
                    arg.ctype = long_type

    def convert(
        self, expr: Any, op: Optional[PrintOp] = None, _parent: Any = None
    ) -> Optional[PrintExpr]:
        if expr is None:
            return None
        key = id(expr)
        cached = self._memo.get(key)
        if cached is not None:
            return cached
        result = self._convert(expr, op, _parent)
        self._memo[key] = result
        return result

    def _convert(self, expr: Any, op: Optional[PrintOp], _parent: Any = None) -> PrintExpr:
        kind = str(getattr(expr, "kind", ""))
        value = getattr(expr, "value", None)
        args = tuple(getattr(expr, "args", ()) or ())
        bits = int(getattr(expr, "bits", 0) or 0)
        index = self._next_index
        self._next_index += 1
        common = {
            "bits": bits,
            "op": op,
            "create_index": index,
        }

        if kind == "const":
            int_value = int(value or 0)
            # Una constante negativa ya trae signo (plegado de SEXT):
            # push_integer la imprime con magnitud y base natural
            # sobre la magnitud (`-0x6db6db6d` en divconst).
            signed = int_value < 0
            return PrintExpr(
                kind="const",
                int_value=int_value,
                # Negativa con bits de byte (const de flag en la
                # condicion, bits=8): el tipo char la imprimiria como
                # literal `'\x-1'`; en Ghidra el varnode de la
                # comparacion es entero ancho (`-1 < iVar2`).
                ctype=self.resolver.integer(
                    max(bits or self.bits, 32) if signed else (bits or self.bits),
                    signed,
                ),
                signed=signed,
                **common,
            )
        if kind == "const_unsigned":
            # Constante marcada por markExplicitUnsigned (cast.cc:25-110):
            # pushConstant la imprime con el sufijo U (verdad Ghidra 12.2:
            # `return param_1 + 2U < 0x62;` en a64_compare_hi).
            int_value = int(value or 0)
            return PrintExpr(
                kind="const",
                int_value=int_value,
                ctype=self.resolver.integer(bits or self.bits, False),
                signed=False,
                unsigned_print=True,
                **common,
            )
        if kind == "fp_const":
            number = float(value or 0.0)
            return PrintExpr(
                kind="fp_const",
                float_value=number,
                ctype=self.resolver.floating(bits or 80),
                **common,
            )
        if kind == "raw":
            return PrintExpr(
                kind="opaque",
                text=str(value),
                ctype=(
                    self.resolver.from_spec("undefined8")
                    if bits == 64
                    else self.resolver.integer(bits or self.bits, False)
                ),
                **common,
            )
        if kind == "var":
            name = _c_identifier(str(value))
            symbol = self.symbols.lookup(name, bits) or self.symbols.anonymous(
                name, bits
            )
            return PrintExpr(
                kind="var",
                symbol=symbol,
                ctype=symbol.ctype,
                name=name,
                **common,
            )
        if kind == "op":
            operator = str(value)
            converted = tuple(
                self.convert(arg, op, _parent=operator) for arg in args
            )
            signed = operator in _SIGNED_COMPARISONS or operator in {"sdiv", "srem", "ashr"}
            # arithmeticOutputStandard de Ghidra: el tipo del resultado sigue
            # al de los operandos (con las constantes promovidas), sin que el
            # tamano del registro de la arquitectura contamine el ancho (verdad
            # Ghidra 12.2: `bool negcmp(int param_1) { return param_1 + -10 <
            # 0; }`, donde `param_1 + -10` es int y no uint64_t).
            operand_signed = any(
                getattr(arg, "signed", False)
                or getattr(getattr(arg, "ctype", None), "signed", False)
                for arg in converted
                if getattr(arg, "kind", "") != "const"
            )
            # markExplicitUnsigned (cast.cc): una constante marcada con U
            # convierte la operacion en unsigned, y arithmeticOutputStandard
            # propaga ese tipo al resultado (verdad Ghidra 12.2: `uint
            # a64_compare_hi(int param_1) { if (param_1 + 2U < 0x62) {
            # return param_1 + 2U; } return 0; }` -- la suma `param_1 + 2U`
            # es uint32_t, sin ningun cast).
            operand_unsigned_print = any(
                getattr(arg, "unsigned_print", False) for arg in converted
            )
            if operand_unsigned_print:
                operand_signed = False
            signed = signed or operand_signed
            # Lectura de un parametro con cover `undefinedN` mas ancha que
            # el op (ActionInputPrototype, coreaction.cc:5073): el slot
            # estrecho castea al ancho del op (`(uint)param_1 & 0xff` en
            # bitmask, castStandard) y el shift derecho sale a ancho de
            # cover porque TypeOpIntRight::getOutputToken hereda el tipo
            # de in0 (`((ulong)param_1 >> 8)`; el consumidor estrecha con
            # `(uint)`).  Solo aplica a tipos `undefinedN`: un parametro
            # tipado (`ulong`) ya llega con el trunc del builder.
            if len(converted) == 2 and bits:
                _pe64 = (
                    getattr(self.resolver.database, "format", "") == "PE"
                )
                _cover_unsigned = {
                    1: "uchar",
                    2: "ushort",
                    4: "uint",
                    8: "ulonglong" if _pe64 else "ulong",
                }
                _cover_signed = {
                    1: "char",
                    2: "short",
                    4: "int",
                    8: "longlong" if _pe64 else "long",
                }

                def _cover_cast(arg, target_bits, signed_cast):
                    cast_name = (
                        _cover_signed if signed_cast else _cover_unsigned
                    ).get(target_bits // 8)
                    if cast_name is None:
                        return arg
                    self._next_index += 1
                    return PrintExpr(
                        kind="cast",
                        args=(arg,),
                        bits=target_bits,
                        ctype=self.resolver.from_spec(cast_name),
                        op=op,
                        create_index=self._next_index,
                    )

                _adjusted = list(converted)
                if operator in {"lshr", "ashr", ">>"}:
                    _in0_type = getattr(_adjusted[0], "ctype", None)
                    if (
                        _in0_type is not None
                        and str(getattr(_in0_type, "name", "")).startswith(
                            "undefined"
                        )
                        and _in0_type.size * 8 > bits
                    ):
                        _adjusted[0] = _cover_cast(
                            _adjusted[0], _in0_type.size * 8, operator == "ashr"
                        )
                for _pos, _arg in enumerate(_adjusted):
                    _arg_type = getattr(_arg, "ctype", None)
                    if _arg_type is None or _arg_type.size * 8 <= bits:
                        continue
                    if _arg.kind == "var" and str(
                        getattr(_arg_type, "name", "")
                    ).startswith("undefined"):
                        _adjusted[_pos] = _cover_cast(_arg, bits, signed)
                    elif (
                        _arg.kind == "op"
                        and _arg.name in {"lshr", "ashr", ">>"}
                        and str(getattr(_arg_type, "name", ""))
                        in {
                            "uint64_t",
                            "int64_t",
                            "ulong",
                            "long",
                            "ulonglong",
                            "longlong",
                        }
                    ):
                        _adjusted[_pos] = _cover_cast(_arg, bits, signed)
                converted = tuple(_adjusted)
            widths = []
            for arg in converted:
                arg_type = getattr(arg, "ctype", None)
                if arg_type is not None and getattr(arg_type, "size", None):
                    widths.append(arg_type.size * 8)
                elif getattr(arg, "bits", 0):
                    widths.append(arg.bits)
            width = max(widths + [bits, 8])
            ctype = self.resolver.integer(1 if _is_boolean_op(operator) else width, signed)
            if operator in {"sdiv", "srem"} and len(converted) == 2:
                # INT_SDIV/INT_SREM sobre operando sin signo del mismo
                # ancho: el tipo de entrada del op es con signo y se
                # imprime el cast (`local_8 = (long)local_8 / 2;` en
                # collatz_steps -O0, con local_8 ulong).
                _adjusted = []
                for _arg in converted:
                    _at = getattr(_arg, "ctype", None)
                    if (
                        _arg.kind not in ("const", "const_unsigned")
                        and _at is not None
                        and getattr(_at, "size", None)
                        and _at.size * 8 == width
                        and not getattr(_at, "signed", False)
                        and getattr(_at, "metatype", None)
                        in (METATYPE_UINT, METATYPE_INT, METATYPE_UNKNOWN)
                    ):
                        _adjusted.append(
                            self._synth(
                                "cast",
                                op=op,
                                args=(_arg,),
                                ctype=ctype,
                                bits=width,
                            )
                        )
                    else:
                        _adjusted.append(_arg)
                converted = tuple(_adjusted)
            # CastStrategyC::isExtensionCastImplied (cast.cc): una extension
            # cuyo resultado alimenta un op binario aritmetico/de comparacion
            # junto a una constante (<= promoteSize) o una variable explicita
            # del mismo metatipo se imprime SIN cast (promocion entera C;
            # verdad Ghidra 12.2: `ldrb w0,[x0]; add w0,w0,#1` ->
            # `return *param_1 + 1;`, `ldrb`+cmp -> `*param_1 != '\0'`).
            # Aqui el hijo de la extension debe ser un LOAD (el unico caso
            # con verdad viva en esta ronda).
            if operator in _IMPLIED_EXTENSION_OPS and len(converted) == 2:
                unwrapped = []
                for position, arg in enumerate(converted):
                    other = converted[1 - position]
                    # Cadena zext/sext/trunc sobre un LOAD (p.ej.
                    # `ldrsb`: LOAD -> SEXT -> ZEXT): si el eslabon
                    # exterior cumple isExtensionCastImplied, Ghidra
                    # imprime el load pelado (promocion entera).
                    base = arg
                    while base.kind in {"zext", "sext", "trunc"} and base.args:
                        base = base.args[0]
                    if (
                        base.kind in {"load", "var"}
                        and base is not arg
                        and arg.ctype is not None
                        and base.ctype is not None
                        and arg.ctype.size > base.ctype.size
                        and _extension_implied_by_other(
                            arg, other, self.bits or 64
                        )
                    ):
                        unwrapped.append(base)
                    else:
                        unwrapped.append(arg)
                converted = tuple(unwrapped)
            # Constante comparada con un load `char`: Ghidra le da el tipo
            # del otro operando y la imprime como literal de caracter
            # (verdad Ghidra 12.2: `*param_1 == '\0'`, `*param_1 == '\x05'`
            # para `char *param_1`; con `short *` queda `== 0`).
            if operator in _COMPARISON_OP_NAMES and len(converted) == 2:
                for position, arg in enumerate(converted):
                    other = converted[1 - position]
                    if (
                        arg.kind in {"load", "var"}
                        and arg.ctype is not None
                        and arg.ctype.size == 1
                        and arg.ctype.name in {"char", "signed char"}
                        and other.kind == "const"
                    ):
                        other.ctype = self.resolver.from_spec("char")
            # Orden canonico de operandos de Ghidra para las operaciones
            # conmutativas (TypeOpBinary::orderInputs): la constante va
            # tras el operando no constante (`local_8 * 3` en
            # collatz_steps -O0, `param_2 * 2` en arrsum). Los compares
            # no se reordenan (su orden es semantico).
            if (
                operator
                in {
                    "add", "mul", "and", "or", "xor", "eq", "ne",
                    "band", "bor", "bxor", "mult",
                }
                and len(converted) == 2
            ):
                _c0 = converted[0].kind in {"const", "const_unsigned"}
                _c1 = converted[1].kind in {"const", "const_unsigned"}
                if _c0 and not _c1:
                    converted = (converted[1], converted[0])
            return PrintExpr(
                kind="op",
                args=converted,
                name=_BINARY_OPS.get(operator, operator),
                ctype=ctype,
                signed=signed,
                **common,
            )
        if kind == "unary":
            operator = str(value)
            operand = self.convert(args[0], op) if args else None
            return PrintExpr(
                kind="unary",
                args=(operand,) if operand is not None else (),
                name=operator,
                ctype=operand.ctype if operand is not None else None,
                **common,
            )
        if kind in {"zext", "sext", "trunc"}:
            operand = self.convert(args[0], op) if args else None
            if (
                kind == "zext"
                and operand is not None
                and operand.kind == "load"
                and operand.bits == 8
                and getattr(getattr(operand, "ctype", None), "name", "") == "char"
                # Bajo una igualdad el zext es el ensanchado implicado de
                # `cbnz` tras un `ldrb`: Ghidra conserva `char`
                # (`*(char *)(...) != '\0'` en strlen2), no `byte`.
                and _parent not in {"eq", "ne"}
            ):
                # `ldrb` con consumidor sin signo (ZEXT): el tipo
                # propagado al load es `byte`, no `char` (verdad 12.2:
                # `*(byte *)((long)param_1 + 0x12)` en loadfields; un
                # SEXT conserva `char`).
                operand.ctype = self.resolver.from_spec("byte")
            signed = kind == "sext"
            # Un trunc al propio ancho del operando es identidad y no se
            # imprime (castStandard, cast.cc; verdad Ghidra 12.2: `if
            # (param_1 + 2U < 0x62)` sin ningun cast sobre param_1, que ya
            # es un varnode int de 32 bits).
            if kind == "trunc" and operand is not None:
                operand_type = getattr(operand, "ctype", None)
                operand_bits = (
                    operand_type.size * 8
                    if operand_type is not None and getattr(operand_type, "size", None)
                    else 0
                )
                # Un load absorbido como subindice por puntero tipado
                # conserva su cast de valor aunque el trunc sea de
                # identidad (`(short)param_1[4]`; el load absorbido no
                # imprime cast propio).
                subscript_load = (
                    operand.kind == "load"
                    and bool(operand.args)
                    and operand.args[0].kind == "ptradd"
                )
                if operand_bits and operand_bits == bits and not subscript_load:
                    return operand
            ext_bits = bits or self.bits
            ext_ctype = self.resolver.integer(ext_bits, signed)
            if self.undefined_loads and kind in {"zext", "sext"}:
                # ARM imprime los casts deextension con los nombres de
                # Ghidra (`(long)`, `(int)`, `(ulong)`), no int64_t
                # (verdad Ghidra 12.2: `return (long)*param_1;` para
                # `ldrsb x0,[x0]; ret`; `(int)param_1` para `sxth`).
                _pe_llp64 = (
                    getattr(self.resolver.database, "format", "") == "PE"
                )
                _name64 = (
                    ("longlong" if signed else "ulonglong")
                    if self.bits == 32 or _pe_llp64
                    else ("long" if signed else "ulong")
                )
                arm_name = {
                    (32, True): "int", (32, False): "uint",
                    (64, True): _name64, (64, False): _name64,
                }.get((ext_bits, signed))
                if arm_name is not None:
                    ext_ctype = self.resolver.from_spec(arm_name)
            if (
                kind == "trunc"
                and operand is not None
                and operand.kind == "load"
                and getattr(getattr(operand, "ctype", None), "name", "")
                in {"char", "short", "int", "long"}
            ):
                # Trunc del builder sobre un load estrecho absorbido
                # como subindice por puntero tipado: el cast de valor
                # es el tipo firmado del load (`(short)param_1[4]`),
                # no el entero generico (`(int16_t)`); el load
                # absorbido ya no imprime cast propio (verdad 12.2
                # sobre loadfields, opPtrsub con print_load_value).
                ext_ctype = operand.ctype
            if (
                kind == "trunc"
                and operand is not None
                and operand.kind == "sext"
                and operand.args
                and 0 < ext_bits < (operand.bits or 0)
                and (operand.args[0].bits or 0) <= ext_bits
            ):
                # trunc(sext(x)) con el trunc mas estrecho que el
                # sext: efecto neto = extender con signo hasta el
                # ancho del trunc.  El sext intermedio a 64 bits es
                # artefacto del ancho de registro AArch64; Ghidra
                # imprime el cast unico (`(int)(short)param_1[2]`
                # en loadfields PE), no `(uint)(longlong)(short)`.
                import copy as _copy

                collapsed = _copy.copy(operand)
                collapsed.bits = ext_bits
                _signed_ctype = self.resolver.integer(ext_bits, True)
                if self.undefined_loads:
                    _pe_llp64 = (
                        getattr(self.resolver.database, "format", "") == "PE"
                    )
                    _name64 = (
                        "longlong"
                        if self.bits == 32 or _pe_llp64
                        else "long"
                    )
                    _arm_name = {(32, True): "int", (64, True): _name64}.get(
                        (ext_bits, True)
                    )
                    if _arm_name is not None:
                        _signed_ctype = self.resolver.from_spec(_arm_name)
                collapsed.ctype = _signed_ctype
                collapsed.op = op
                return collapsed
            if (
                kind == "zext"
                and operand is not None
                and operand.kind == "zext"
                and operand.args
            ):
                # castStandard: zext(zext(x)) colapsa al cast exterior
                # (`(ulong)*(ushort *)...` en u16sum -O0, sin la torre
                # `(ulong)(uint)(uint)` de los snapshots intermedios).
                import copy as _copy

                collapsed = _copy.copy(operand)
                collapsed.bits = ext_bits
                collapsed.ctype = ext_ctype
                collapsed.op = op
                return collapsed
            return PrintExpr(
                kind=kind,
                args=(operand,) if operand is not None else (),
                ctype=ext_ctype,
                signed=signed,
                **common,
            )
        if kind == "cast":
            # Nodo cast explicito del backend (p. ej. el cast de signo
            # de TypeOpIntSright::getInputCast: `(long)param_1 >> 1`):
            # el tipo destino viaja en `value`.  Sin esta rama el nodo
            # caia a opaco como `unknown_expr_cast`.
            operand = self.convert(args[0], op) if args else None
            _cast_name = str(value)
            if bits == 64 and self.bits == 32:
                # El backend ARM nombra el cast de 64 bits `long`/`ulong`
                # (nomenclatura 64-bit); en 32 bits Ghidra deletrea
                # `longlong`/`ulonglong` (divconst ARM32).
                _cast_name = {"long": "longlong", "ulong": "ulonglong"}.get(
                    _cast_name, _cast_name
                )
            node = PrintExpr(
                kind="cast",
                args=(operand,) if operand is not None else (),
                ctype=self.resolver.from_spec(_cast_name),
                **common,
            )
            if args and (getattr(args[0], "bits", 0) or 0) not in (
                8,
                16,
                32,
                64,
                128,
            ):
                # Cast explicito sobre un subarbol de ancho no
                # estandar (p. ej. el AND de 48 bits de las formas
                # CONCAT24 de u16sum): el backend lo materializa
                # siempre, no pasa por castStandard.
                node.force_cast = True
            return node
        if kind == "load":
            pointer = self.convert(args[0], op) if args else None
            load_bits = bits or self.bits
            narrow_cast = False
            ctype = self.resolver.integer(load_bits, False)
            if self.undefined_loads:
                # Memoria sin tipo conocido: cast ``undefinedN`` (verdad
                # Ghidra 12.2 ARM; espejo de _untyped_load_cast en
                # arm_print, que el camino PrintC no ve al re-renderizar
                # desde el arbol).
                if load_bits in (8, 16, 32, 64):
                    ctype = self.resolver.from_spec(
                        f"undefined{load_bits // 8}"
                    )
                if (
                    pointer is not None
                    and pointer.kind == "var"
                    and pointer.ctype is not None
                    and pointer.ctype.pointer_to is not None
                    and pointer.ctype.pointer_to.size == load_bits // 8
                ):
                    # Puntero ya tipado por infer_arm_signature: el load
                    # usa el tipo del pointee declarado (Ghidra 12.2:
                    # `*param_1` sin cast para `char *param_1`), no el
                    # genérico `undefinedN`.
                    ctype = pointer.ctype.pointer_to
                elif (
                    pointer is not None
                    and pointer.kind == "ptradd"
                    and pointer.args
                    and pointer.args[0].kind == "var"
                    and pointer.args[0].ctype is not None
                    and pointer.args[0].ctype.pointer_to is not None
                    and pointer.args[0].ctype.pointer_to.size == load_bits // 8
                ):
                    # Subindice absorbido (`param_1[i]`): el valor del
                    # load es el pointee declarado, sin cast de
                    # unificacion en comparaciones (`local_18 <
                    # param_1[i]`, no `(long)param_1[i]`; arrmax -O0).
                    ctype = pointer.args[0].ctype.pointer_to
                elif value == "float":
                    # Carga que solo alimenta FLOAT_*: Ghidra tipa el
                    # varnode del load como flotante (`*(float *)...`
                    # en fsum -O0).
                    ctype = self.resolver.floating(load_bits)
                elif value == "signed":
                    # El builder marco el load cuyo valor alimenta
                    # aritmetica generica: Ghidra propaga el signo al
                    # cast (`*(int *)(param_1 + 0x10)`, verdad 12.2).
                    signed_name = {
                        8: "char", 16: "short", 32: "int", 64: "long",
                    }.get(load_bits)
                    if signed_name is not None:
                        ctype = self.resolver.from_spec(signed_name)
                elif value == "unsigned":
                    # Espejo del anterior: `ldrh` + zext alimenta un
                    # ADD y Ghidra tipa el load sin signo
                    # (`(ulong)*(ushort *)...`, u16sum -O0).
                    unsigned_name = {
                        8: "byte", 16: "ushort", 32: "uint", 64: "ulong",
                    }.get(load_bits)
                    if unsigned_name is not None:
                        ctype = self.resolver.from_spec(unsigned_name)
                stack_text = self._stack_slot_use(pointer, load_bits)
                if stack_text is not None:
                    return PrintExpr(
                        kind="opaque",
                        text=stack_text,
                        ctype=ctype,
                        **common,
                    )
                self._mark_nested_load_pointer(pointer)
                pointer, narrow_cast = self._subscript_address(
                    pointer, load_bits, op
                )
            load_node = PrintExpr(
                kind="load",
                args=(pointer,) if pointer is not None else (),
                ctype=ctype,
                **common,
            )
            if narrow_cast:
                # Load mas estrecho que el elemento del puntero con
                # offset multiplo: Ghidra absorbe el deref como
                # subindice y aplica el tipo del load como cast de
                # valor (`(short)param_1[4]`, opPtrsub con
                # print_load_value; verdad 12.2 sobre loadfields).
                wrapper = self._synth(
                    "trunc",
                    op=op,
                    args=(load_node,),
                    ctype=ctype,
                    bits=load_bits,
                )
                wrapper.signed = bool(getattr(ctype, "signed", False))
                return wrapper
            return load_node
        if kind in {"ptradd", "ptrsub"}:
            # CPUI_PTRADD / CPUI_PTRSUB address expressions; the printer turns
            # them into ``base[index]`` / ``base + off`` (see PrintC::opPtradd).
            converted = tuple(self.convert(arg, op) for arg in args)
            return PrintExpr(kind=kind, args=converted, **common)
        if kind in {"typed_load", "aggregate_load"}:
            pointer = self.convert(args[0], op) if args else None
            ctype = value if isinstance(value, CType) else None
            return PrintExpr(
                kind="load_typed",
                args=(pointer,) if pointer is not None else (),
                ctype=self.resolver.from_spec(ctype) if ctype is not None else None,
                **common,
            )
        if kind == "select":
            converted = tuple(self.convert(arg, op) for arg in args)
            return PrintExpr(
                kind="select",
                args=converted,
                ctype=converted[1].ctype if len(converted) > 1 else None,
                **common,
            )
        if kind == "address":
            address_kind = value[0] if isinstance(value, tuple) else "ram"
            raw = value[1] if isinstance(value, tuple) else value
            if address_kind == "stack":
                name = _c_identifier(str(raw))
                symbol = self.symbols.lookup(name) or self.symbols.anonymous(name)
                return PrintExpr(
                    kind="address_of",
                    args=(
                        PrintExpr(
                            kind="var",
                            symbol=symbol,
                            ctype=symbol.ctype,
                            name=name,
                            bits=bits,
                            op=op,
                            create_index=index,
                        ),
                    ),
                    ctype=self.resolver.pointer(symbol.ctype),
                    **common,
                )
            address = int(raw or 0)
            symbol = self.symbols.global_at(address)
            string_text = _string_at(self.symbols.analyzer, address)
            if string_text is not None:
                return PrintExpr(
                    kind="string",
                    name=string_text,
                    address=PrintAddress("ram", address),
                    ctype=self.resolver.pointer(self.resolver.from_spec("char")),
                    **common,
                )
            if symbol is not None:
                return PrintExpr(
                    kind="address_of",
                    args=(
                        PrintExpr(
                            kind="var",
                            symbol=symbol,
                            ctype=symbol.ctype,
                            name=symbol.name,
                            bits=self.bits,
                            op=op,
                            create_index=index,
                        ),
                    ),
                    address=PrintAddress("ram", address),
                    ctype=self.resolver.pointer(symbol.ctype),
                    **common,
                )
            target = self.symbols.analyzer.functions.get(address) if self.symbols.analyzer else None
            if target is not None:
                return PrintExpr(
                    kind="function_address",
                    name=_c_identifier(target.name),
                    address=PrintAddress("ram", address),
                    ctype=self.resolver.pointer(self.resolver.from_spec("void")),
                    **common,
                )
            return PrintExpr(
                kind="const",
                int_value=address,
                address=PrintAddress("ram", address),
                ctype=self.resolver.integer(self.bits, False),
                **common,
            )
        if kind == "stack_pointer":
            delta = int(value or 0)
            base_name = "in_rsp" if self.bits == 64 else "in_esp"
            base = self.symbols.lookup(base_name) or self.symbols.anonymous(
                base_name, self.bits
            )
            base_node = PrintExpr(
                kind="var",
                symbol=base,
                ctype=base.ctype,
                name=base_name,
                bits=self.bits,
                op=op,
                create_index=index,
            )
            if delta == 0:
                return base_node
            return PrintExpr(
                kind="op",
                args=(
                    base_node,
                    PrintExpr(
                        kind="const",
                        int_value=abs(delta),
                        bits=self.bits,
                        ctype=self.resolver.integer(self.bits, False),
                        op=op,
                        create_index=index,
                    ),
                ),
                name="add" if delta > 0 else "sub",
                ctype=self.resolver.integer(self.bits, False),
                **common,
            )
        if kind == "extract":
            converted = tuple(self.convert(arg, op) for arg in args)
            return PrintExpr(
                kind="extract",
                args=converted,
                ctype=self.resolver.integer(bits or self.bits, False),
                **common,
            )
        if kind == "segment_address":
            converted = tuple(self.convert(arg, op) for arg in args)
            return PrintExpr(
                kind="segment",
                args=converted,
                name=str(value),
                ctype=self.resolver.integer(bits or self.bits, False),
                **common,
            )
        if kind == "phi":
            converted = tuple(self.convert(arg, op) for arg in args)
            return PrintExpr(
                kind="phi",
                args=converted,
                ctype=converted[0].ctype if converted else None,
                **common,
            )
        if kind in {"fp_load", "fp_int_load"}:
            width = value[0] if isinstance(value, tuple) else (bits or 64)
            width = int(width or 64)
            pointer = self.convert(args[0], op) if args else None
            arguments = (pointer,) if pointer is not None else ()
            if kind == "fp_int_load":
                # *(int32_t *)(ptr) widened to the x87 register width.
                loaded = self._synth(
                    "load_typed",
                    op=op,
                    args=arguments,
                    ctype=self.resolver.integer(width, True),
                    bits=width,
                )
                return self._synth(
                    "cast",
                    op=op,
                    args=(loaded,),
                    ctype=self.resolver.floating(80),
                    bits=80,
                )
            return self._synth(
                "load_typed",
                op=op,
                args=arguments,
                ctype=self.resolver.floating(width),
                bits=width,
            )
        if kind == "fp_cast":
            # CPUI_FLOAT_FLOAT2FLOAT: PrintC prints a plain C cast.
            operand = self.convert(args[0], op) if args else None
            width = int(value or bits or 64)
            return self._synth(
                "cast",
                op=op,
                args=(operand,) if operand is not None else (),
                ctype=self.resolver.floating(width),
                bits=bits or width,
            )
        if kind == "fp_from_int":
            # CPUI_FLOAT_INT2FLOAT: PrintC::opFloatInt2Float casts to the output
            # float type and absorbs the integer widening.
            operand = self.convert(args[0], op) if args else None
            width = bits or 80
            return self._synth(
                "cast",
                op=op,
                args=(operand,) if operand is not None else (),
                ctype=self.resolver.floating(width),
                bits=width,
            )
        if kind == "fp_to_int":
            # CPUI_FLOAT_TRUNC: a cast around the rounding function that the x87
            # instruction actually performs (nearbyintl or truncl).
            width, truncate = value if isinstance(value, tuple) else (bits, False)
            width = int(width or 32)
            operand = self.convert(args[0], op) if args else None
            rounded = self._func(
                "truncl" if truncate else "nearbyintl",
                (operand,) if operand is not None else (),
                self.resolver.floating(80),
                op,
                bits=80,
            )
            return self._synth(
                "cast",
                op=op,
                args=(rounded,),
                ctype=self.resolver.integer(width, True),
                bits=width,
            )
        if kind == "fp_nan":
            # CPUI_FLOAT_NAN: functional syntax, as PrintC::opFunc does.
            operand = self.convert(args[0], op) if args else None
            return self._func(
                "isnan",
                (operand,) if operand is not None else (),
                self.resolver.integer(1, False),
                op,
                bits=1,
            )
        if kind == "fp_unary":
            operand = self.convert(args[0], op) if args else None
            arguments = (operand,) if operand is not None else ()
            width = bits or 80
            ctype = self.resolver.floating(width)
            operation = str(value)
            if operation == "neg":
                # CPUI_FLOAT_NEG -> unary_minus.
                return self._synth(
                    "unary", op=op, args=arguments, name="neg", ctype=ctype, bits=width
                )
            if operation == "exp2m1":
                call = self._func("exp2l", arguments, ctype, op, bits=width)
                one = self._synth(
                    "fp_const",
                    op=op,
                    float_value=1.0,
                    ctype=self.resolver.floating(80),
                    bits=80,
                )
                return self._synth(
                    "op", op=op, args=(call, one), name="fsub", ctype=ctype, bits=width
                )
            return self._func(
                _FP_UNARY_FUNCTIONS.get(operation, operation), arguments, ctype, op,
                bits=width,
            )
        if kind == "fp_op":
            # CPUI_FLOAT_ADD/SUB/MULT/DIV share the integer operator tokens.
            converted = tuple(self.convert(arg, op) for arg in args)
            width = bits or 64
            return self._synth(
                "op",
                op=op,
                args=converted,
                name=_FP_BINARY_OPS.get(str(value), str(value)),
                ctype=self.resolver.floating(width),
                bits=width,
            )
        if kind == "fp_compare":
            converted = tuple(self.convert(arg, op) for arg in args)
            comparison = _FP_COMPARISONS.get(str(value))
            if comparison is not None and len(converted) == 2:
                return self._synth(
                    "op",
                    op=op,
                    args=converted,
                    name=comparison,
                    ctype=self.resolver.integer(1, False),
                    bits=1,
                )
        if kind == "flag_call":
            # Los ops de flag de Ghidra se imprimen como llamadas con el
            # tamano del operando en bytes (CARRY8/SCARRY8/SBORROW8).
            converted = tuple(self.convert(arg, op) for arg in args)
            return self._func(
                str(value),
                converted,
                self.resolver.integer(1, False) if self.resolver else None,
                op,
                bits=1,
            )
        if kind == "fp_func":
            converted = tuple(self.convert(arg, op) for arg in args)
            width = bits or 80
            ctype = self.resolver.floating(width)
            operation = str(value)
            if len(converted) == 2:
                left, right = converted
                if operation in {"fyl2x", "fyl2xp1", "fscale"}:
                    if operation == "fscale":
                        inner = self._func(
                            "exp2l",
                            (self._func("truncl", (right,), ctype, op, bits=width),),
                            ctype,
                            op,
                            bits=width,
                        )
                    else:
                        inner = self._func("log2l", (right,), ctype, op, bits=width)
                    return self._synth(
                        "op", op=op, args=(left, inner), name="fmul", ctype=ctype,
                        bits=width,
                    )
                name = _FP_BINARY_FUNCTIONS.get(operation)
                if name is not None:
                    return self._func(name, (left, right), ctype, op, bits=width)
        if kind == "fp_condition":
            converted = tuple(self.convert(arg, op) for arg in args)
            form = _FP_CONDITION_FORMS.get(str(value))
            if form is not None and len(converted) == 2:
                return self._fp_condition(form, converted, op)
        if kind == "concat":
            # Torre pura de bytes (dup NEON): TypeOpPiece se imprime como
            # llamada anidada `CONCAT{hi}{lo}(...)` (typeop.cc), con los
            # breaks de postsurround de upstream, no como or-tree.
            _tower = _byte_tower_shape(expr)
            if _tower is not None:
                _hi_node, _lo_node, _total, _lo_bits = _tower
                return self._func(
                    f"CONCAT1{_lo_bits // 8}",
                    (
                        self.convert(_hi_node, op),
                        self.convert(_lo_node, op),
                    ),
                    self.resolver.integer(_total, False),
                    op,
                    bits=_total,
                )
            if self.undefined_loads and len(args) == 2:
                # Concat de 48 bits (mitad `ushort` sobre pieza de
                # 4 bytes) de los acumuladores `ushll` de ARM:
                # TypeOpPiece la imprime como llamada CONCAT24
                # (verdad Ghidra 12.2 en u16sum), no como or-tree.
                _hi48, _lo48 = args
                if (
                    (getattr(_hi48, "bits", 0) or 0) == 16
                    and int(getattr(expr, "value", 0) or 0) == 32
                    and (getattr(_lo48, "bits", 0) or 0) == 32
                    and (getattr(expr, "bits", 0) or 0) == 48
                ):
                    return self._func(
                        "CONCAT24",
                        (
                            self.convert(_hi48, op),
                            self.convert(_lo48, op),
                        ),
                        self.resolver.from_spec("undefined6"),
                        op,
                        bits=48,
                    )
                # PIECE general de dos piezas: TypeOpPiece imprime
                # CONCAT{hi}{lo} (`CONCAT44(param_1 + 1,param_1)` en
                # mkpair PE, fold OR->PIECE de la capa ARM), no el
                # or-tree de shifts.
                _lo_bits_c = int(getattr(expr, "value", 0) or 0)
                _hi_bits_c = getattr(_hi48, "bits", 0) or 0
                _tot_bits_c = getattr(expr, "bits", 0) or 0
                if (
                    _lo_bits_c
                    and _hi_bits_c
                    and _tot_bits_c == _lo_bits_c + _hi_bits_c
                    and _lo_bits_c % 8 == 0
                    and _hi_bits_c % 8 == 0
                ):
                    return self._func(
                        f"CONCAT{_hi_bits_c // 8}{_lo_bits_c // 8}",
                        (
                            self.convert(_hi48, op),
                            self.convert(_lo48, op),
                        ),
                        self.resolver.integer(_tot_bits_c, False),
                        op,
                        bits=_tot_bits_c,
                    )
            # CPUI_PIECE: the backend widens the high part and ors the low part
            # in; both operands become real tokens instead of one opaque blob.
            converted = tuple(self.convert(arg, op) for arg in args)
            if len(converted) == 2:
                high, low = converted
                low_bits = int(value or 0) or (low.bits if low is not None else 0)
                total = bits or (low_bits + (high.bits if high is not None else 0))
                high_cast = self._synth(
                    "cast", op=op, args=(high,),
                    ctype=self.resolver.integer(total, False), bits=total,
                )
                # Los casts del árbol llevan la semántica de extensión/órden
                # de bits: se materializan siempre (no pasan por castStandard).
                high_cast.force_cast = True
                shift = self._synth(
                    "const", op=op, int_value=low_bits,
                    ctype=self.resolver.integer(self.bits, False), bits=self.bits,
                )
                shifted = self._synth(
                    "op", op=op, args=(high_cast, shift), name="shl",
                    ctype=self.resolver.integer(total, False), bits=total,
                )
                low_cast = self._synth(
                    "cast", op=op, args=(low,),
                    ctype=self.resolver.integer(low_bits, False), bits=low_bits,
                )
                low_cast.force_cast = True
                return self._synth(
                    "op", op=op, args=(shifted, low_cast), name="or",
                    ctype=self.resolver.integer(total, False), bits=total,
                )
        # Everything else (wide MMX/SSE lane expansions, bit punning through
        # unions, aggregates, ...) keeps the backend's own C rendering as an
        # opaque token, which the printer splits into highlighted tokens.
        return PrintExpr(
            kind="opaque",
            text=self.opaque_text(expr),
            ctype=self.resolver.integer(bits or self.bits, False),
            **common,
        )


def _is_boolean_op(operator: str) -> bool:
    return operator in {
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
    }


def _string_at(analyzer: Any, address: int) -> Optional[str]:
    strings = getattr(analyzer, "strings", ()) or ()
    for entry in strings:
        if entry.address == address:
            return entry.text
    return None


# ---------------------------------------------------------------------------
# Statement conversion
# ---------------------------------------------------------------------------

_LABEL_RE = re.compile(r"^(?P<label>[A-Za-z_][A-Za-z0-9_]*):$")
_COMMENT_RE = re.compile(r"^/\*(?P<text>.*)\*/$")
_RETURN_RE = re.compile(r"^return(?: (?P<value>.+?))?;$")
_IF_GOTO_RE = re.compile(
    r"^if \((?P<cond>.+)\) goto (?P<label>[A-Za-z_][A-Za-z0-9_]*);$"
)
_GOTO_RE = re.compile(r"^goto (?P<label>.+);$")
_PHI_RE = re.compile(r"^(?P<dst>[A-Za-z_][A-Za-z0-9_]*) = phi\((?P<args>.*)\);$")
# Bloque `if` de una linea ya compuesto (`if (cond) { x = ...; }`, el
# default+if de los phis de diamante del builder ARM): es un statement
# compuesto y nunca lleva `;` terminador (Ghidra no imprime `};`).
_IF_BLOCK_RE = re.compile(r"^if \(.*\) \{ .*; \}$")
_DECL_RE = re.compile(
    r"^(?P<type>[A-Za-z_][A-Za-z0-9_]*(?:\s*\*)*(?:\s+[A-Za-z_][A-Za-z0-9_]*)?)\s+"
    r"(?P<name>[A-Za-z_][A-Za-z0-9_]*) = (?P<rhs>.+);$"
)
_ASSIGN_RE = re.compile(
    r"^(?P<dst>[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*"
    r"|->[A-Za-z_][A-Za-z0-9_]*|\[[^\]]*\])*) = (?P<rhs>.+);$"
)
_DEREF_ASSIGN_RE = re.compile(r"^(?P<lhs>\*.+) = (?P<rhs>.+);$")


def split_arguments(text: str) -> list[str]:
    """Split a comma separated argument list, honouring nesting."""
    parts: list[str] = []
    depth = 0
    current: list[str] = []
    for char in text:
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
        if char == "," and depth == 0:
            parts.append("".join(current).strip())
            current = []
            continue
        current.append(char)
    tail = "".join(current).strip()
    if tail:
        parts.append(tail)
    return parts


class DocumentBuilder:
    """Build a :class:`PrintableFunction` from backend artifacts."""

    def __init__(self, artifacts: Any) -> None:
        self.artifacts = artifacts
        self.analyzer = artifacts.analyzer
        self.bits = int(artifacts.bits)
        database = getattr(self.analyzer, "type_database", None) or TypeDatabase(
            self.bits, getattr(getattr(self.analyzer, "image", None), "format", "")
        )
        self.resolver = TypeResolver(database, self.bits)
        self.symbols = SymbolTable(
            self.analyzer, self.resolver, self.bits, artifacts.function
        )
        _arch = getattr(
            getattr(self.analyzer, "image", None), "architecture", ""
        )
        self.converter = ExpressionConverter(
            self.resolver,
            self.symbols,
            self.bits,
            artifacts.render_catalog,
            undefined_loads=_arch
            in {
                "arm",
                "arm_be",
                "arm_thumb",
                "arm_thumb_be",
                "aarch64",
                "aarch64_be",
            },
            stack_slots=getattr(artifacts, "stack_slots", None),
            big_endian=str(_arch).endswith("_be"),
        )
        self._op_time = 0
        self._statements: dict[int, list[PrintStatement]] = {}
        self._terminators: dict[int, PrintTerminator] = {}
        self._pending_calls: dict[int, list[Any]] = {
            address: list(records) for address, records in artifacts.calls.items()
        }

    # -- helpers ---------------------------------------------------------
    def _next_op(self, address: Optional[int], kind: str = "") -> PrintOp:
        self._op_time += 1
        return PrintOp(
            op_time=self._op_time,
            address=PrintAddress("ram", address) if address is not None else None,
            kind=kind,
        )

    def _expr(self, node: Any, op: PrintOp) -> Optional[PrintExpr]:
        converted = self.converter.convert(node, op)
        if converted is not None:
            converted.op = op
        return converted

    def _expr_from_text(self, text: str, op: PrintOp) -> PrintExpr:
        node = self.artifacts.render_catalog.get(text)
        if node is not None:
            converted = self.converter.convert(node, op)
            if converted is not None:
                converted.op = op
                return converted
        return PrintExpr(
            kind="opaque",
            text=text,
            op=op,
            ctype=self.resolver.integer(self.bits, False),
        )

    # -- prototype -------------------------------------------------------
    def build_prototype(self) -> PrintPrototype:
        signature: Optional[FunctionSignature] = self.artifacts.signature
        parameters: list[PrintParameter] = []
        if signature is not None:
            for parameter in signature.parameters:
                ctype = self.resolver.from_spec(
                    parameter.data_type
                    if parameter.data_type is not None
                    else parameter.type_name
                )
                symbol = self.symbols.declare_parameter(parameter, ctype)
                parameters.append(
                    PrintParameter(
                        symbol=symbol,
                        ctype=ctype,
                        locations=tuple(parameter.locations),
                        implicit=bool(parameter.implicit),
                    )
                )
            return_type: Any = (
                signature.return_data_type
                if signature.return_data_type is not None
                else signature.return_type
            )
            output = self.resolver.from_spec(return_type)
            variadic = bool(signature.variadic)
            model_name = signature.calling_convention or ""
            hidden: Optional[PrintParameter] = None
            if signature.hidden_return_location is not None:
                pointer = self.resolver.pointer(output)
                hidden_symbol = self.symbols.declare_parameter(
                    FunctionParameter("__hidden_return", f"{output.name} *"),
                    pointer,
                    implicit=True,
                )
                hidden = PrintParameter(
                    symbol=hidden_symbol,
                    ctype=pointer,
                    locations=(signature.hidden_return_location,),
                    implicit=True,
                )
        else:
            output = self.resolver.from_spec(self.artifacts.return_type or "void")
            variadic = False
            model_name = ""
            hidden = None
            for declaration in self.artifacts.parameters:
                ctype = self.resolver.from_spec(
                    declaration.data_type
                    if declaration.data_type is not None
                    else declaration.type_name
                )
                symbol = self.symbols.declare_parameter(declaration, ctype)
                parameters.append(
                    PrintParameter(
                        symbol=symbol,
                        ctype=ctype,
                        locations=tuple(declaration.locations),
                        implicit=bool(declaration.implicit),
                    )
                )
        convention = self.artifacts.calling_convention
        print_model = bool(getattr(convention, "print_name", False))
        return PrintPrototype(
            output_type=output,
            parameters=tuple(parameters),
            variadic=variadic,
            model_name=getattr(convention, "name", model_name) or model_name,
            print_model_in_decl=print_model,
            model_unknown=False,
            hidden_return=hidden,
        )

    def build_locals(self) -> tuple[PrintSymbol, ...]:
        locals_: list[PrintSymbol] = []
        for name, type_name in self.artifacts.local_declarations:
            locals_.append(self.symbols.declare_local(name, type_name))
        return tuple(locals_)

    # -- statements ------------------------------------------------------
    def build_statements(self) -> None:
        for start, records in self.artifacts.statements_by_block.items():
            converted: list[PrintStatement] = []
            for record in records:
                converted.append(self._statement(record))
            self._statements[start] = converted

    def _statement(self, record: Any) -> PrintStatement:
        text = record.text
        address = record.address
        op = self._next_op(address, "statement")

        label = _LABEL_RE.match(text)
        if label is not None:
            return PrintStatement(
                kind="label", op=op, text=text, label=label.group("label")
            )
        comment = _COMMENT_RE.match(text)
        if comment is not None and "=" not in text:
            return PrintStatement(
                kind="comment", op=op, text=text, comment=comment.group("text").strip()
            )

        call = self._match_call(text, address)
        if call is not None:
            return call

        returned = _RETURN_RE.match(text)
        if returned is not None:
            value = returned.group("value")
            expression = (
                self._expr_from_text(value, op) if value is not None else None
            )
            return PrintStatement(
                kind="return", op=op, text=text, expression=expression
            )

        if_goto = _IF_GOTO_RE.match(text)
        if if_goto is not None:
            return PrintStatement(
                kind="if_goto",
                op=op,
                text=text,
                expression=self._expr_from_text(if_goto.group("cond"), op),
                label=if_goto.group("label"),
            )

        goto = _GOTO_RE.match(text)
        if goto is not None:
            return PrintStatement(
                kind="goto", op=op, text=text, label=goto.group("label").strip()
            )

        phi = _PHI_RE.match(text)
        if phi is not None:
            name = phi.group("dst")
            symbol = self.symbols.lookup(name) or self.symbols.anonymous(name)
            values = tuple(
                self._expr_from_text(part, op)
                for part in split_arguments(phi.group("args"))
            )
            return PrintStatement(
                kind="phi",
                op=op,
                text=text,
                out_symbol=symbol,
                out_name=name,
                values=values,
            )

        declaration = _DECL_RE.match(text)
        if declaration is not None:
            type_name = declaration.group("type").strip()
            name = declaration.group("name")
            ctype = self.resolver.from_spec(type_name)
            self.symbols.declare_local(name, ctype.name)
            return PrintStatement(
                kind="decl",
                op=op,
                text=text,
                decl_type=ctype,
                decl_name=name,
                expression=self._expr_from_text(declaration.group("rhs"), op),
            )

        assignment = _ASSIGN_RE.match(text)
        if assignment is not None:
            name = assignment.group("dst")
            symbol = self.symbols.lookup(name) or self.symbols.anonymous(name)
            return PrintStatement(
                kind="assign",
                op=op,
                text=text,
                out_symbol=symbol,
                out_name=name,
                expression=self._expr_from_text(assignment.group("rhs"), op),
            )

        deref_assign = _DEREF_ASSIGN_RE.match(text)
        if deref_assign is not None:
            # Store por deref con RHS torre CONCAT: misma ruta assign
            # que `puVar4[-2] = ...` (la torre va como llamada real,
            # no como texto raw ininterrumpible).
            rhs_expr = self._expr_from_text(deref_assign.group("rhs"), op)
            if rhs_expr.kind == "func" and str(rhs_expr.name or "").startswith(
                "CONCAT"
            ):
                name = deref_assign.group("lhs")
                symbol = self.symbols.lookup(name) or self.symbols.anonymous(name)
                return PrintStatement(
                    kind="assign",
                    op=op,
                    text=text,
                    out_symbol=symbol,
                    out_name=name,
                    expression=rhs_expr,
                )

        if _IF_BLOCK_RE.match(text):
            _ibm = re.match(r"^if \((.*)\) \{ (.*); \}$", text)
            if _ibm is not None:
                return PrintStatement(
                    kind="if_block",
                    op=op,
                    text=text,
                    expression=self._expr_from_text(_ibm.group(1), op),
                    body_text=_ibm.group(2),
                )
            return PrintStatement(kind="if_block", op=op, text=text)

        return PrintStatement(kind="raw", op=op, text=text.rstrip().removesuffix(";"))

    def _match_call(self, text: str, address: Optional[int]) -> Optional[PrintStatement]:
        if address is None:
            return None
        pending = self._pending_calls.get(address)
        if not pending:
            return None
        record = pending[0]
        result_name = (
            str(record.result.value) if record.result is not None else None
        )
        assigned = result_name is not None and text.startswith(f"{result_name} = ")
        bare = text.startswith(f"{record.target_text}(")
        if not (assigned or bare):
            return None
        pending.pop(0)
        op = self._next_op(address, "call")
        arguments = tuple(
            converted
            for converted in (
                self.converter.convert(argument, op) for argument in record.arguments
            )
            if converted is not None
        )
        result_symbol = None
        result_expr = None
        if assigned and result_name is not None:
            result_symbol = self.symbols.lookup(result_name) or self.symbols.anonymous(
                result_name, self.bits
            )
            result_expr = PrintExpr(
                kind="var",
                symbol=result_symbol,
                ctype=result_symbol.ctype,
                name=result_name,
                bits=self.bits,
                op=op,
            )
        target_expr = (
            self.converter.convert(record.target_expr, op)
            if record.indirect and record.target_expr is not None
            else None
        )
        call = PrintCall(
            op=op,
            target_name=record.target_text,
            target_address=record.target_address,
            arguments=arguments,
            result=result_expr,
            result_symbol=result_symbol,
            no_return=bool(record.no_return),
            indirect=bool(record.indirect),
            target_expr=target_expr,
        )
        return PrintStatement(kind="call", op=op, text=text, call=call)

    # -- terminators -----------------------------------------------------
    def build_terminators(self) -> None:
        for start, record in self.artifacts.terminators.items():
            op = self._next_op(start, "terminator")
            self._terminators[start] = PrintTerminator(
                kind=record.kind,
                op=op,
                condition=(
                    self._expr(record.condition, op)
                    if record.condition is not None
                    else None
                ),
                true_target=record.true_target,
                fallthrough=record.fallthrough,
                targets=tuple(record.targets),
                switch_value=(
                    self._expr(record.switch_value, op)
                    if record.switch_value is not None
                    else None
                ),
                switch_cases=tuple(record.switch_cases),
                indirect=(
                    self._expr(record.indirect, op)
                    if record.indirect is not None
                    else None
                ),
                tail_call=record.tail_call,
                tail_call_address=record.tail_call_address,
                tail_call_no_return=record.tail_call_no_return,
                tail_call_statement=getattr(record, "tail_call_statement", False),
                text=tuple(record.text),
            )

    # -- comments and labels --------------------------------------------
    def build_comments(self) -> tuple[dict[int, tuple[Comment, ...]], dict[int, str]]:
        comments: dict[int, tuple[Comment, ...]] = {}
        state = getattr(self.analyzer, "project_state", None)
        raw_comments = getattr(state, "comments", {}) or {}
        for address in sorted(raw_comments):
            comments[address] = (
                Comment(
                    type=CommentType.user2.value,
                    address=PrintAddress("ram", address),
                    text=str(raw_comments[address]),
                ),
            )
        labels = {
            int(address): str(name)
            for address, name in (getattr(state, "labels", {}) or {}).items()
        }
        return comments, labels

    def header_comments(self) -> tuple[Comment, ...]:
        address = PrintAddress("ram", self.artifacts.function.address)
        notes = [
            "Experimental semantic pseudocode: symbolic propagation, structured branches, and CFG goto fallback.",
            "Types, prototypes, and unsupported instruction effects remain conservative guesses;",
            "this is not a byte-for-byte or feature-complete replacement for Ghidra.",
        ]
        return (
            Comment(
                type=CommentType.warningheader.value,
                address=address,
                text="\n".join(" " + note if index else note for index, note in enumerate(notes)),
            ),
        )

    def _synthesize_slot_loop_phis(self) -> None:
        """Sintetiza el MULTIEQUAL de una variable de bucle derramada.

        En -O0 la variable del bucle vive en un slot de stack: el
        inicializador es un assign en el predecesor de entrada y el
        iterate un assign al final del tail, sin statement phi en la
        cabeza (`local_20 = 0; while (local_20 < param_3) { ...;
        local_20 = local_20 + 1; }` en memcpy_fwd).  Ghidra recupera
        el `for` desde el phi del bucle; aqui se mueve el par
        init/iterate a un phi sintetico en la cabeza para que la ruta
        phi de `_for_loop_form` imprima el inicializador en el header.
        Solo si no hay phi previo para la variable, el iterate es el
        ultimo statement del tail y el predecesor init esta fuera del
        cuerpo (inalcanzable desde los destinos del branch sin pasar
        por la cabeza: descarta do-while).
        """

        def var_names(node, acc):
            if node is None:
                return acc
            if node.kind == "var" and node.name:
                acc.add(node.name)
            if node.kind == "opaque" and node.text:
                acc.update(re.findall(r"[A-Za-z_]\w*", node.text))
            for arg in node.args or ():
                var_names(arg, acc)
            return acc

        blocks = list(self.artifacts.blocks or ())
        succ: dict[int, tuple[int, ...]] = {
            b.start: tuple(b.successors or ()) for b in blocks
        }
        preds: dict[int, list[int]] = {}
        for start, targets in succ.items():
            for target in targets:
                preds.setdefault(target, []).append(start)
        for head, term in list(self._terminators.items()):
            if term.kind not in ("cbranch", "cbranch_indirect"):
                continue
            if term.condition is None:
                continue
            cond_vars = var_names(term.condition, set())
            body_targets = {
                t
                for t in (
                    (term.true_target, term.fallthrough, *(term.targets or ()))
                )
                if t is not None
            }
            # Alcanzable desde el cuerpo sin atravesar la cabeza.
            reachable: set[int] = set()
            stack = [t for t in body_targets if t != head]
            while stack:
                current = stack.pop()
                if current in reachable or current == head:
                    continue
                reachable.add(current)
                stack.extend(succ.get(current, ()))
            for var in sorted(cond_vars):
                head_stmts = self._statements.get(head, [])
                if any(
                    st.kind == "phi" and st.out_name == var for st in head_stmts
                ):
                    continue
                iterates = []
                inits = []
                for pred in preds.get(head, []):
                    if pred == head:
                        continue
                    stmts = self._statements.get(pred, [])
                    for index, stmt in enumerate(stmts):
                        if (
                            stmt.kind != "assign"
                            or stmt.out_name != var
                            or stmt.expression is None
                        ):
                            continue
                        if var in var_names(stmt.expression, set()):
                            if index == len(stmts) - 1:
                                iterates.append((pred, stmt))
                        else:
                            inits.append((pred, stmt))
                if len(iterates) != 1 or len(inits) != 1:
                    continue
                tail_pred, iterate_stmt = iterates[0]
                init_pred, init_stmt = inits[0]
                if tail_pred == init_pred or init_pred in reachable:
                    continue
                if tail_pred not in reachable and body_targets != {head}:
                    continue
                self._statements[tail_pred] = [
                    st
                    for st in self._statements.get(tail_pred, [])
                    if st is not iterate_stmt
                ]
                self._statements[init_pred] = [
                    st
                    for st in self._statements.get(init_pred, [])
                    if st is not init_stmt
                ]
                phi = PrintStatement(
                    kind="phi",
                    op=init_stmt.op,
                    out_symbol=iterate_stmt.out_symbol or init_stmt.out_symbol,
                    out_name=var,
                    values=(init_stmt.expression, iterate_stmt.expression),
                )
                self._statements[head] = [phi, *self._statements.get(head, [])]

    # -- document --------------------------------------------------------
    def build(self) -> PrintableFunction:
        prototype = self.build_prototype()
        locals_ = self.build_locals()
        self.build_statements()
        self.build_terminators()
        self._synthesize_slot_loop_phis()
        comments, labels = self.build_comments()
        function = self.artifacts.function
        return PrintableFunction(
            function=function,
            name=_c_identifier(function.name),
            address=PrintAddress("ram", function.address),
            prototype=prototype,
            scope=self.symbols.local_scope,
            symbols=self.symbols.symbols,
            local_symbols=locals_,
            statements_by_block={
                start: tuple(records) for start, records in self._statements.items()
            },
            terminators=dict(self._terminators),
            structure=self.artifacts.structure,
            blocks=tuple(self.artifacts.blocks),
            comments=comments,
            labels=labels,
            header_comments=self.header_comments(),
            artifacts=self.artifacts,
            resolver=self.resolver,
            symbol_table=self.symbols,
            is_thunk=bool(self.artifacts.is_thunk),
            text=self.artifacts.text,
        )


def build_printable_function(artifacts: Any) -> PrintableFunction:
    """Turn :class:`~minighidra.decompiler.DecompileArtifacts` into a document."""
    return DocumentBuilder(artifacts).build()
