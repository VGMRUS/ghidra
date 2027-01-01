"""Real SLEIGH translation through the pypcode bindings.

The surrounding analyzer and pseudocode renderer are Python. This module
uses pypcode's native SLEIGH runtime with compiled x86 definitions from this
repository's Ghidra checkout and the ARM/AArch64 language definitions bundled
with pypcode. It obtains real, instruction-addressed p-code instead of
pretending the reduced symbolic-expression graph is SLEIGH output.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from threading import RLock
from typing import ClassVar
from xml.etree.ElementTree import Element

import pypcode

from .model import Instruction


@dataclass(frozen=True, slots=True)
class SleighVarnode:
    """A pypcode/Ghidra varnode with its address-space coordinates."""

    space: str
    offset: int
    size: int
    display: str

    @property
    def size_bits(self) -> int:
        return self.size * 8

    @property
    def is_register(self) -> bool:
        return self.space == "register"

    @property
    def is_constant(self) -> bool:
        return self.space == "const"

    @property
    def is_unique(self) -> bool:
        return self.space == "unique"


@dataclass(frozen=True, slots=True)
class SleighPcodeOp:
    """One exact SLEIGH-generated p-code operation."""

    address: int
    sequence: int
    opcode: str
    inputs: tuple[SleighVarnode, ...]
    output: SleighVarnode | None


@dataclass(frozen=True, slots=True)
class SleighInstruction:
    """SLEIGH translation and status for one recovered machine instruction."""

    address: int
    length: int
    mnemonic: str
    assembly: str
    ops: tuple[SleighPcodeOp, ...]
    error: str | None = None

    @property
    def translated(self) -> bool:
        return self.error is None and bool(self.ops)

    @property
    def operation_names(self) -> tuple[str, ...]:
        return tuple(operation.opcode for operation in self.ops)


class SleighTranslator:
    """Translate x86, ARM, and AArch64 instructions into real SLEIGH p-code."""

    _LANGUAGES: ClassVar[dict[tuple[str, int], tuple[str, str, str]]] = {
        ("x86", 32): ("x86:LE:32:default", "x86.sla", "x86.pspec"),
        ("x86", 64): ("x86:LE:64:default", "x86-64.sla", "x86-64.pspec"),
    }
    _BUILTIN_LANGUAGES: ClassVar[dict[tuple[str, int, bool], str]] = {
        ("arm", 32, False): "ARM:LE:32:v8",
        ("arm", 32, True): "ARM:BE:32:v8",
        ("aarch64", 64, False): "AARCH64:LE:64:v8A",
        ("aarch64", 64, True): "AARCH64:BE:64:v8A",
    }

    def __init__(
        self, bits: int, architecture: str = "x86", *, big_endian: bool = False
    ) -> None:
        architecture = architecture.lower()
        thumb_default = architecture in {"arm_thumb", "arm_thumb_be", "thumb"}
        big_endian = big_endian or architecture.endswith("_be")
        architecture = architecture.removesuffix("_be")
        if architecture in {"arm_thumb", "thumb"}:
            architecture = "arm"
        self.bits = bits
        self.architecture = architecture
        self.big_endian = big_endian
        # CALLOTHER ids removed by the Ghidra cspec callotherfixups (NOP):
        # ARM's setISAMode (userop 62 in the ARM sla) updates TMode only.
        self.nop_userops = frozenset({62}) if architecture == "arm" else frozenset()
        self._arm_thumb_context = architecture == "arm"
        self._arm_thumb_default = thumb_default
        if architecture in {"arm", "aarch64"}:
            try:
                self.language_id = self._BUILTIN_LANGUAGES[
                    (architecture, bits, big_endian)
                ]
            except KeyError as exc:
                raise ValueError(
                    f"SLEIGH {architecture} no admite {bits} bits"
                ) from exc
            self._context, _registers = _cached_context(
                self.language_id,
                lambda: pypcode.Context(pypcode.ArchLanguage.from_id(self.language_id)),
            )
            self._be_offset_map: dict[tuple[int, int], int] = {}
            if big_endian:
                # En SLEIGH BE los offsets de registro cuentan desde el
                # byte más significativo (w0 en x0+4, s0 al final de su
                # slot de 32B): verificado contra pypcode AARCH64:BE.
                # El heritage del mini numera desde el LSB (como en LE),
                # así que se traducen los offsets por nombre de registro.
                # Los mapas son funcion pura de los dicts de registros
                # (ya cacheados por _cached_context): se calculan una
                # sola vez por (arquitectura, bits); el calculo de
                # grupos era O(n^2) por instanciacion.
                _le_id = self._BUILTIN_LANGUAGES[(architecture, bits, False)]
                self._be_offset_map, self._be_groups = _cached_be_maps(
                    (architecture, bits), _le_id, _registers
                )
        else:
            try:
                self.language_id, slafile, processorspec = self._LANGUAGES[
                    (architecture, bits)
                ]
            except KeyError as exc:
                raise ValueError(
                    f"SLEIGH {architecture} no admite {bits} bits"
                ) from exc
            specs_dir = Path(__file__).resolve().parent / "data" / "sleigh"
            slafile_path = specs_dir / slafile
            pspec_path = specs_dir / processorspec
            if not slafile_path.is_file() or not pspec_path.is_file():
                raise RuntimeError(
                    f"Faltan definiciones SLEIGH empaquetadas para {architecture}-{bits}: "
                    f"{slafile_path}"
                )
            language_definition = Element(
                "language",
                {
                    "id": self.language_id,
                    "slafile": slafile,
                    "processorspec": processorspec,
                },
            )
            self._context, _registers = _cached_context(
                self.language_id,
                lambda: pypcode.Context(
                    pypcode.ArchLanguage(str(specs_dir), language_definition)
                ),
            )
        if not hasattr(self, "_be_offset_map"):
            self._be_offset_map = {}
        if not hasattr(self, "_be_groups"):
            self._be_groups = []
        # Mapa convertido cacheado por lenguaje (SleighVarnode es inmutable);
        # cada instancia recibe su propia copia superficial del diccionario.
        with _CONTEXT_LOCK:
            converted = _REGISTER_CACHE.get(self.language_id)
            if converted is None:
                converted = {
                    name.lower(): SleighVarnode(
                        "register",
                        self._be_offset_map.get(
                            (int(varnode.offset), int(varnode.size)),
                            int(varnode.offset),
                        ),
                        int(varnode.size),
                        name,
                    )
                    for name, varnode in _registers.items()
                }
                _REGISTER_CACHE[self.language_id] = converted
        self.registers: dict[str, SleighVarnode] = dict(converted)
        # pypcode contexts carry translation state; serialize use in case an
        # Analyzer is shared by concurrent Python callers.
        self._lock = _CONTEXT_LOCK

    def _mirror_be_offset(self, offset: int, size: int) -> int:
        """Refleja un offset BE dentro de su grupo de registro maximal."""
        for base, group_size in self._be_groups:
            if base <= offset and offset + size <= base + group_size:
                return base + (group_size - (offset - base) - size)
        return offset

    def _convert_varnode(self, varnode: pypcode.Varnode) -> SleighVarnode:
        """Copy a native pypcode varnode, normalizing BE register offsets
        to the LE numbering the heritage uses (see ``_be_offset_map``)."""
        offset = int(varnode.offset)
        if str(varnode.space.name) == "register" and (
            self._be_offset_map or self._be_groups
        ):
            offset = self._be_offset_map.get(
                (offset, int(varnode.size)), self._mirror_be_offset(offset, int(varnode.size))
            )
        return SleighVarnode(
            space=str(varnode.space.name),
            offset=offset,
            size=int(varnode.size),
            display=str(varnode),
        )

    def translate_instruction(
        self,
        raw: bytes,
        address: int,
        *,
        mnemonic: str = "",
        op_str: str = "",
        expected_length: int | None = None,
        thumb: bool | None = None,
    ) -> SleighInstruction:
        """Translate one instruction, preserving unsupported cases as evidence."""
        assembly = " ".join(part for part in (mnemonic, op_str) if part).strip()
        if not raw:
            return SleighInstruction(
                address,
                expected_length or 0,
                mnemonic,
                assembly,
                (),
                "empty instruction bytes",
            )
        try:
            with self._lock:
                if self._arm_thumb_context:
                    selected_thumb = self._arm_thumb_default if thumb is None else thumb
                    self._context.setVariableDefault("TMode", int(selected_thumb))
                code = raw
                if self.architecture == "aarch64" and self.big_endian and len(raw) >= 4:
                    # pypcode's AARCH64:BE decoder consumes instruction words
                    # in little-byte order even though data accesses remain BE.
                    # Normalize only the fetched instruction word, not p-code
                    # addresses or the architecture's memory endianness.
                    code = b"".join(
                        raw[index : index + 4][::-1] for index in range(0, len(raw), 4)
                    )
                translation = self._context.translate(
                    code,
                    base_address=address,
                    max_bytes=len(code),
                    max_instructions=1,
                )
                native_operations = translation.ops
                operations = tuple(
                    SleighPcodeOp(
                        address=address,
                        sequence=index,
                        opcode=operation.opcode.name,
                        inputs=tuple(
                            self._convert_varnode(varnode) for varnode in operation.inputs
                        ),
                        output=(
                            self._convert_varnode(operation.output)
                            if operation.output is not None
                            else None
                        ),
                    )
                    for index, operation in enumerate(native_operations)
                )
                imarks = [
                    varnode
                    for operation in native_operations
                    if operation.opcode == pypcode.OpCode.IMARK
                    for varnode in operation.inputs
                    if varnode.space.name == "ram"
                ]
                actual_length = (
                    imarks[0].size if imarks else (expected_length or len(raw))
                )
            if not operations:
                return SleighInstruction(
                    address,
                    actual_length,
                    mnemonic,
                    assembly,
                    (),
                    "SLEIGH returned no p-code operations",
                )
            return SleighInstruction(
                address, actual_length, mnemonic, assembly, operations
            )
        except Exception as exc:  # noqa: BLE001
            # Errors raised by the native SLEIGH bindings vary by decoder path.
            return SleighInstruction(
                address,
                expected_length or len(raw),
                mnemonic,
                assembly,
                (),
                f"{type(exc).__name__}: {exc}",
            )

    def translate_instructions(
        self, instructions: Iterable[Instruction]
    ) -> tuple[SleighInstruction, ...]:
        """Translate recovered instructions independently in address order."""
        return tuple(
            self.translate_instruction(
                instruction.raw,
                instruction.address,
                mnemonic=instruction.mnemonic,
                op_str=instruction.op_str,
                expected_length=instruction.size,
                thumb=instruction.thumb,
            )
            for instruction in sorted(instructions, key=lambda item: item.address)
        )


# Cache de contextos pypcode por lenguaje (perfilado: la construccion de
# pypcode.Context costaba ~57 ms por instancia y dominaba el analisis). El
# unico estado mutable es TMode (ARM), que se fija antes de cada traduccion,
# asi que compartir el contexto es seguro si el bloqueo tambien se comparte.
_CONTEXT_CACHE: dict[str, tuple] = {}
_CONTEXT_LOCK = RLock()
_REGISTER_CACHE: dict[str, dict] = {}


def _cached_context(key: str, factory):
    with _CONTEXT_LOCK:
        entry = _CONTEXT_CACHE.get(key)
        if entry is None:
            context = factory()
            registers = {
                name: varnode
                for name, varnode in getattr(context, "registers", {}).items()
                if varnode.space.name == "register"
            }
            entry = (context, registers)
            _CONTEXT_CACHE[key] = entry
        return entry


_BE_MAP_CACHE: dict[tuple[str, int], tuple[dict, list]] = {}


def _cached_be_maps(key, le_language_id, registers):
    """Mapas BE->LE de offsets/grupos de registro, calculados una vez.

    Funcion pura de los registros BE/LE (cacheados por ``_cached_context``);
    cada instancia recibe copias superficiales.  El calculo de grupos
    (registros maximales LE) era O(n^2) con ``any()`` anidado por cada
    ``SleighTranslator`` creado (varias veces por funcion en BE).
    """
    with _CONTEXT_LOCK:
        hit = _BE_MAP_CACHE.get(key)
        if hit is not None:
            return dict(hit[0]), list(hit[1])
        _, le_registers = _cached_context(
            le_language_id,
            lambda: pypcode.Context(
                pypcode.ArchLanguage.from_id(le_language_id)
            ),
        )
        le_by_name = {
            name.lower(): int(v.offset) for name, v in le_registers.items()
        }
        offset_map: dict[tuple[int, int], int] = {}
        for name, var in registers.items():
            le_off = le_by_name.get(name.lower())
            if le_off is not None:
                offset_map[(int(var.offset), int(var.size))] = le_off
        # Grupos (registros maximales LE) para espejar también las
        # piezas sin nombre (p. ej. los COPY de cerado de lanes
        # vectoriales en offsets BE sin registro asociado): sin esto
        # esas piezas quedan sin normalizar y solapan las lanes
        # s0/s1 ya reflejadas (verificado en faddf BE).
        spans = sorted(
            {(int(v.offset), int(v.size)) for v in le_registers.values()}
        )
        groups = [
            (o, sz)
            for (o, sz) in spans
            if not any(
                o2 <= o and o + sz <= o2 + sz2 and (o2, sz2) != (o, sz)
                for (o2, sz2) in spans
            )
        ]
        _BE_MAP_CACHE[key] = (offset_map, groups)
        return dict(offset_map), list(groups)



