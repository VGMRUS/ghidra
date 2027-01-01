"""Data structures shared by the loader and static analyzer."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from .typesys import CType, StorageLocation


@dataclass(frozen=True, slots=True)
class Section:
    name: str
    start: int
    virtual_size: int
    file_offset: Optional[int]
    data: bytes = field(repr=False)
    executable: bool = False
    readable: bool = True
    writable: bool = False
    _end: int = field(init=False, default=0, compare=False, repr=False)
    _data_end: int = field(init=False, default=0, compare=False, repr=False)

    def __post_init__(self) -> None:
        # Los extremos se consultan millones de veces (section_at/contains):
        # se calculan una sola vez.  El dataclass es congelado, así que se
        # escribe por la vía baja; no afectan a eq/hash (compare=False).
        data_length = len(self.data)
        object.__setattr__(
            self, "_end", self.start + max(self.virtual_size, data_length)
        )
        object.__setattr__(self, "_data_end", self.start + data_length)

    @property
    def end(self) -> int:
        """End of the mapped section, excluding the address at ``end``."""
        return self._end

    @property
    def data_end(self) -> int:
        """End of file-backed bytes in the section."""
        return self._data_end

    def contains(self, address: int, *, file_backed: bool = False) -> bool:
        end = self._data_end if file_backed else self._end
        return self.start <= address < end


@dataclass(frozen=True, slots=True)
class Symbol:
    name: str
    address: int
    kind: str = "symbol"
    size: int = 0
    imported: bool = False
    library: Optional[str] = None


@dataclass(frozen=True, slots=True)
class StringEntry:
    address: int
    text: str
    encoding: str
    section: str


@dataclass(frozen=True, slots=True)
class AddressTable:
    """A conservatively recognized run of absolute code pointers."""

    address: int
    section: str
    entry_size: int
    targets: tuple[int, ...]
    jump_sources: tuple[int, ...] = ()

    @property
    def end(self) -> int:
        return self.address + self.entry_size * len(self.targets)


_TRAP_MNEMONICS = frozenset({"int3", "ud2", "hlt", "udf", "bkpt", "brk"})
_UNCONDITIONAL_JUMPS = frozenset(
    {
        "jmp",
        "ljmp",
        "b",
        "b.w",
        "bx",
        "bxj",
        "br",
        "braa",
        "brab",
        "eret",
        "jr",
        "j",
        "jal",
        "jirl",
        "ldr",
        "tbb",
        "tbh",
        "mov",
        "movs",
        "ldm",
        "ldmia",
        "ldmfd",
        "ldmdb",
    }
)


@dataclass(frozen=True, slots=True)
class Instruction:
    address: int
    size: int
    raw: bytes = field(repr=False)
    mnemonic: str
    op_str: str
    groups: tuple[str, ...] = ()
    branch_target: Optional[int] = None
    memory_references: tuple[int, ...] = ()
    indexed_memory_references: tuple[int, ...] = ()
    scalar_references: tuple[int, ...] = ()
    computed_targets: tuple[int, ...] = ()
    thumb: bool = False
    _next_address: int = field(init=False, default=0, compare=False, repr=False)
    _mnemonic: str = field(init=False, default="", compare=False, repr=False)
    _is_call: bool = field(init=False, default=False, compare=False, repr=False)
    _is_jump: bool = field(init=False, default=False, compare=False, repr=False)
    _is_return: bool = field(init=False, default=False, compare=False, repr=False)
    _is_trap: bool = field(init=False, default=False, compare=False, repr=False)
    _is_conditional_jump: bool = field(
        init=False, default=False, compare=False, repr=False
    )
    _conditional: bool = field(
        init=False, default=False, compare=False, repr=False
    )

    def __post_init__(self) -> None:
        # Clasificación calculada una vez: el mnemónico normalizado y las
        # banderas se consultan por cada instrucción en varios recorridos.
        groups = self.groups
        mnemonic = self.mnemonic.lower()
        is_jump = "jump" in groups
        object.__setattr__(self, "_next_address", self.address + self.size)
        object.__setattr__(self, "_mnemonic", mnemonic)
        object.__setattr__(self, "_is_call", "call" in groups)
        object.__setattr__(self, "_is_jump", is_jump)
        object.__setattr__(self, "_is_return", "ret" in groups)
        object.__setattr__(self, "_is_trap", mnemonic in _TRAP_MNEMONICS)
        object.__setattr__(
            self,
            "_is_conditional_jump",
            is_jump and mnemonic not in _UNCONDITIONAL_JUMPS,
        )

    @property
    def next_address(self) -> int:
        return self._next_address

    @property
    def is_call(self) -> bool:
        return self._is_call

    @property
    def is_jump(self) -> bool:
        return self._is_jump

    @property
    def is_return(self) -> bool:
        return self._is_return

    @property
    def is_trap(self) -> bool:
        return self._is_trap

    @property
    def is_conditional_jump(self) -> bool:
        return self._is_conditional_jump

    @property
    def is_conditional(self) -> bool:
        # Predicado (codigo de condicion ARM != AL, bloque IT incluido):
        # un `bx lr` asi no termina el cuerpo recuperado.
        return self._conditional


@dataclass(frozen=True, slots=True)
class Xref:
    source: int
    target: int
    kind: str


@dataclass(frozen=True, slots=True)
class BasicBlock:
    start: int
    instructions: tuple[Instruction, ...]
    successors: tuple[int, ...] = ()

    @property
    def end(self) -> int:
        if not self.instructions:
            return self.start
        return self.instructions[-1].next_address


@dataclass(frozen=True, slots=True)
class PEUnwindOperation:
    opcode: int
    name: str
    code_offset: int
    op_info: int
    operand: Optional[int] = None
    register: Optional[str] = None


@dataclass(frozen=True, slots=True)
class ARMLandingPad:
    """Exception descriptor of an ``.ARM.extab`` entry (EHT16/EHT32 record).

    ``kind`` is ``"cleanup"``, ``"catch"``, ``"spec"`` or ``"invalid"``;
    ``start``/``end`` are absolute (function start + the raw offset/length
    fields with the flag bits cleared); ``landing_pad`` is the decoded
    PREL31 target when the record carries one; ``typeinfo`` keeps the raw
    words of the catch/specification RTTI list.
    """

    kind: str
    start: int
    end: int
    landing_pad: Optional[int] = None
    is_reference: bool = False
    typeinfo: tuple[int, ...] = ()
    typeinfo_addresses: tuple[Optional[int], ...] = ()


@dataclass(frozen=True, slots=True)
class ARMUnwindInfo:
    """Decoded ARM EHABI unwind data for a function (``.ARM.exidx``)."""

    index_address: int
    compact_opcodes: bytes
    stack_allocation_bytes: int
    saved_registers: tuple[str, ...]
    complete: bool
    landing_pads: tuple[ARMLandingPad, ...] = ()


@dataclass(frozen=True, slots=True)
class PEUnwindInfo:
    unwind_rva: int
    version: int
    flags: int
    prolog_size: int
    frame_register: Optional[str]
    frame_offset: int
    code_slot_count: int
    operations: tuple[PEUnwindOperation, ...] = ()
    stack_allocation_bytes: Optional[int] = None
    saved_registers: tuple[str, ...] = ()
    handler_rva: Optional[int] = None


@dataclass(frozen=True, slots=True)
class PEArmUnwindInfo:
    """Decoded ARMNT ``.xdata`` record (PE ARM32).

    Mirrors libunwind ``UNWIND_INFO_ARM`` and Wine ``ntdll`` ARM support:
    an 18-bit function length in halfword units, version/flags, epilog
    scopes, code words and the shared ARMNT unwind-code byte stream.
    """

    unwind_rva: int
    version: int
    exception_data_present: bool
    epilog_in_header: bool
    function_fragment: bool
    function_length: int  # bytes
    epilog_count: int
    code_words: int
    epilogs: tuple[tuple[int, int, int], ...] = ()  # (halfword offset, condition, code index)
    operations: tuple[PEUnwindOperation, ...] = ()
    stack_allocation_bytes: Optional[int] = None
    saved_registers: tuple[str, ...] = ()
    handler_rva: Optional[int] = None


@dataclass(frozen=True, slots=True)
class PEArm64UnwindInfo:
    """Decoded ARM64 ``.xdata`` record (PE ARM64).

    Same header layout as the ARMNT record (18-bit length in 4-byte
    units), but the epilog descriptors have a 10-bit code index and no
    condition, and the code stream is the ARM64 opcode set (Wine
    ``ntdll`` ARM64 support).
    """

    unwind_rva: int
    version: int
    exception_data_present: bool
    epilog_in_header: bool
    function_fragment: bool
    function_length: int  # bytes
    epilog_count: int
    code_words: int
    epilogs: tuple[tuple[int, int], ...] = ()  # (byte offset, code index)
    operations: tuple[PEUnwindOperation, ...] = ()
    stack_allocation_bytes: Optional[int] = None
    saved_registers: tuple[str, ...] = ()
    handler_rva: Optional[int] = None


@dataclass(frozen=True, slots=True)
class MachOUnwindEntry:
    """Decoded Mach-O compact-unwind entry (``__TEXT,__unwind_info``).

    One record per function range: the raw encoding plus its decoded
    ARM64 fields (frame/frameless/dwarf/pauth modes per Apple's
    ``compact_unwind_encoding.h``).
    """

    address: int
    end_address: Optional[int] = None
    encoding: int = 0
    mode: str = "none"
    stack_size: Optional[int] = None
    saved_registers: tuple[str, ...] = ()
    dwarf_offset: Optional[int] = None
    pauth_lr_offset: Optional[int] = None
    is_function_start: bool = True
    has_lsda: bool = False
    lsda_address: Optional[int] = None


@dataclass(frozen=True, slots=True)
class FunctionParameter:
    """A formal parameter, optionally annotated as an inferred candidate.

    Candidate confidence/evidence refer to presence and ABI location; the C type
    can remain a conservative fallback.
    """

    name: str
    type_name: str
    data_type: CType | None = None
    locations: tuple[StorageLocation, ...] = ()
    implicit: bool = False
    fixed: bool = True
    confidence: float | None = None
    evidence: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class FunctionSignature:
    """Resolved prototype or unlocked candidate.

    Confidence scores are heuristic rankings, not calibrated probabilities.
    """

    return_type: str
    parameters: tuple[FunctionParameter, ...]
    calling_convention: str
    variadic: bool = False
    return_data_type: CType | None = None
    return_locations: tuple[StorageLocation, ...] = ()
    hidden_return: bool = False
    hidden_return_location: StorageLocation | None = None
    varargs_sse_count_register: str | None = None
    source: str = "inferred"
    locked: bool = False
    inference_confidence: float | None = None
    inference_evidence: tuple[str, ...] = ()


@dataclass
class Function:
    address: int
    name: str
    instructions: list[Instruction] = field(default_factory=list)
    blocks: list[BasicBlock] = field(default_factory=list)
    source: str = "heuristic"
    no_return: bool = False
    is_thunk: bool = False
    thunk_target: Optional[int] = None
    thunk_target_name: Optional[str] = None
    stack_purge_size: Optional[int] = None
    pe_unwind_info: Optional[PEUnwindInfo] = None
    arm_unwind_info: Optional[ARMUnwindInfo] = None
    calling_convention: Optional[str] = None
    signature: Optional[FunctionSignature] = None

    @property
    def start(self) -> int:
        return self.address

    @property
    def end(self) -> int:
        if not self.instructions:
            return self.address
        return max(insn.next_address for insn in self.instructions)

    @property
    def size(self) -> int:
        return max(0, self.end - self.address)
