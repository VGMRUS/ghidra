"""Conservative scalar/short-aggregate AAPCS layouts ported from Ghidra Cspecs.

This is an explicit-signature helper, not binary parameter inference. It covers
AAPCS32 core/VFP assignment (including ELF-selected softfp and basic float HFAs)
and AAPCS64 general/SIMD assignment (including basic HFA/HVA aggregates). ARM32
HVA, variadic call-site promotions, and the full Cspec rule engine remain out
of scope.
"""

from __future__ import annotations

from dataclasses import replace

from .abi import CallingConvention
from .model import FunctionParameter, FunctionSignature
from .prototype import PrototypeLayout
from .typesys import CType, StorageLocation, TypeDatabase, TypeKind

ARM_AAPCS = CallingConvention(
    "aapcs",
    ("r0", "r1", "r2", "r3"),
    0,
    ("r0", "r1"),
    ("s0", "d0"),
    (
        "r0",
        "r1",
        "r2",
        "r3",
        "r12",
        "lr",
        *(f"s{i}" for i in range(16)),
        *(f"d{i}" for i in range(16, 32)),
    ),
    (
        "r4",
        "r5",
        "r6",
        "r7",
        "r8",
        "r9",
        "r10",
        "r11",
        "sp",
        *(f"d{i}" for i in range(8, 16)),
    ),
    vector_argument_registers=tuple(f"s{i}" for i in range(16)),
)
ARM_AAPCS_SOFTFP = replace(
    ARM_AAPCS,
    name="aapcs_softfp",
    floating_return_registers=(),
    vector_argument_registers=(),
)
AARCH64_AAPCS = CallingConvention(
    "aapcs64",
    tuple(f"x{i}" for i in range(8)),
    0,
    ("x0", "x1"),
    ("v0", "v1"),
    (
        *(f"x{i}" for i in range(19)),
        "x30",
        *(f"v{i}" for i in range(8)),
        *(f"v{i}" for i in range(16, 32)),
    ),
    (
        *(f"x{i}" for i in range(19, 30)),
        "sp",
        *(f"v{i}" for i in range(8, 16)),
    ),
    vector_argument_registers=tuple(f"v{i}" for i in range(8)),
)


def arm_calling_convention(
    bits: int,
    architecture: str,
    name: str | None = None,
    *,
    floating_abi: str | None = None,
) -> CallingConvention:
    """Return the supported AAPCS profile for an ARM-family language."""
    architecture = architecture.lower()
    normalized = architecture.removesuffix("_be")
    if normalized not in {"arm", "arm_thumb", "aarch64"}:
        raise ValueError(f"Arquitectura ARM no compatible: {architecture}")
    is_aarch64 = normalized == "aarch64"
    expected_bits = 64 if is_aarch64 else 32
    if bits != expected_bits:
        raise ValueError(f"{architecture} requiere {expected_bits} bits")
    if floating_abi is not None:
        normalized_float_abi = str(floating_abi).strip().lower().replace("-", "_")
        if normalized_float_abi in {
            "hard",
            "hard_fp",
            "hardfp",
            "hard_float",
            "hardfloat",
            "vfp",
        }:
            floating_abi = "hard"
        elif normalized_float_abi in {
            "soft",
            "softfp",
            "softfloat",
            "soft_float",
            "soft_float_abi",
        }:
            floating_abi = "soft"
        else:
            raise ValueError(f"ABI de punto flotante ARM no compatible: {floating_abi}")
    selected = (
        AARCH64_AAPCS
        if is_aarch64
        else ARM_AAPCS_SOFTFP if floating_abi == "soft" else ARM_AAPCS
    )
    if name is None or name.strip().lower() in {"", "inferred"}:
        return selected
    normalized_name = name.strip().lower()
    if normalized_name == selected.name:
        return selected
    if is_aarch64 and normalized_name == "__cdecl":
        return selected
    if not is_aarch64:
        if normalized_name in {"__stdcall", "aapcs"}:
            return ARM_AAPCS
        if normalized_name in {
            "__stdcall_softfp",
            "aapcs_softfp",
            "aapcs_soft",
            "soft",
            "softfp",
        }:
            return ARM_AAPCS_SOFTFP
    raise ValueError(f"Convención ARM no compatible: {name}")


class ArmPrototypeResolver:
    """Assign explicit ARM function prototypes to AAPCS register/stack pieces."""

    def __init__(
        self,
        types: TypeDatabase,
        bits: int,
        architecture: str,
        *,
        big_endian: bool = False,
    ) -> None:
        self.types = types
        self.bits = bits
        self.architecture = architecture.lower()
        normalized = self.architecture.removesuffix("_be")
        if normalized not in {"arm", "arm_thumb", "aarch64"}:
            raise ValueError(f"Arquitectura ARM no compatible: {architecture}")
        self.big_endian = big_endian or self.architecture.endswith("_be")
        self.pointer_size = bits // 8
        self.is_aarch64 = normalized == "aarch64"
        if bits != (64 if self.is_aarch64 else 32) or types.bits != bits:
            raise ValueError(
                "El resolvedor AAPCS no coincide con la arquitectura y tipos"
            )

    def resolve(
        self, signature: FunctionSignature, convention: CallingConvention
    ) -> PrototypeLayout:
        allowed_names = (
            {AARCH64_AAPCS.name}
            if self.is_aarch64
            else {ARM_AAPCS.name, ARM_AAPCS_SOFTFP.name}
        )
        if convention.name not in allowed_names:
            allowed = "aapcs64" if self.is_aarch64 else "aapcs o aapcs_softfp"
            raise ValueError(f"El resolvedor ARM requiere la convención {allowed}")
        self.hard_float = self.is_aarch64 or convention.name == ARM_AAPCS.name
        if signature.variadic:
            raise NotImplementedError(
                "Los prototipos ARM variádicos aún no están implementados"
            )
        return_type = self._resolve_type(
            signature.return_data_type, signature.return_type
        )
        parameters = tuple(
            self._resolve_parameter(item) for item in signature.parameters
        )
        return_base = return_type.unwrapped()
        if self.hard_float:
            return_hfa = self._classify_hfa(return_base)
            parameter_hfas = tuple(
                self._classify_hfa(item.data_type.unwrapped()) for item in parameters
            )
            if not self.is_aarch64 and any(
                member.kind == TypeKind.VECTOR
                for item in (return_hfa, *parameter_hfas)
                for member, _ in item
            ):
                raise NotImplementedError(
                    "AAPCS32 HVA/vector aggregate assignment is not implemented"
                )
        else:
            return_hfa = ()
            parameter_hfas = tuple(() for _ in parameters)
        hidden_return = (
            return_base.is_aggregate
            and (
                return_base.size is None
                or return_base.size > (16 if self.is_aarch64 else 4)
            )
            and not (self.hard_float and return_hfa)
        )
        hidden_location = None
        if hidden_return:
            hidden_location = StorageLocation(
                "register",
                self.pointer_size,
                register="x8" if self.is_aarch64 else "r0",
                indirect=True,
                hidden=True,
            )
        located = self._layout_parameters(parameters, hidden_return, parameter_hfas)
        return_locations = self._return_locations(return_base, return_hfa)
        resolved = replace(
            signature,
            return_type=return_type.name,
            return_data_type=return_type,
            parameters=located,
            calling_convention=convention.name,
            return_locations=return_locations,
            hidden_return=hidden_return,
            hidden_return_location=hidden_location,
            varargs_sse_count_register=None,
        )
        return PrototypeLayout(resolved, convention)

    def _classify_hfa(self, ctype: CType) -> tuple[tuple[CType, int], ...]:
        """Classify a small HFA/HVA and retain each member's byte offset."""
        base = ctype.unwrapped()
        if not base.is_aggregate:
            return ()

        def collect(item: CType, offset: int) -> tuple[tuple[CType, int], ...] | None:
            item = item.unwrapped()
            if item.kind in {TypeKind.FLOAT, TypeKind.VECTOR}:
                return ((item, offset),)
            if item.kind == TypeKind.ARRAY and item.target is not None and item.count:
                child_size = item.target.align_size or item.target.size or 0
                if item.count > 4 or child_size <= 0:
                    return None
                members = []
                for index in range(item.count):
                    child = collect(item.target, offset + index * child_size)
                    if child is None or len(members) + len(child) > 4:
                        return None
                    members.extend(child)
                return tuple(members)
            if item.kind == TypeKind.STRUCT and item.fields:
                members = []
                expected_offset = 0
                for field in item.fields:
                    field_type = field.type.unwrapped()
                    expected_field_offset = _align(
                        expected_offset, field_type.alignment or 1
                    )
                    if field.offset != expected_field_offset:
                        return None
                    child = collect(field.type, offset + field.offset)
                    if child is None or len(members) + len(child) > 4:
                        return None
                    members.extend(child)
                    expected_offset = field.offset + (
                        field_type.align_size or field_type.size or 0
                    )
                return tuple(members)
            if item.kind == TypeKind.UNION and item.fields:
                alternatives = [
                    collect(field.type, offset + field.offset) for field in item.fields
                ]
                if not alternatives or any(option is None for option in alternatives):
                    return None
                first = alternatives[0]
                key = lambda leaves: tuple(
                    (leaf.kind, leaf.name, leaf.size, member_offset)
                    for leaf, member_offset in leaves
                )
                if all(key(option) == key(first) for option in alternatives[1:]):
                    return first
            return None

        members = collect(base, 0)
        if not members or len(members) > 4:
            return ()
        primitive_classes = {(item.kind, item.name, item.size) for item, _ in members}
        return members if len(primitive_classes) == 1 else ()

    def _contains_unaligned_member(self, ctype: CType) -> bool:
        base = ctype.unwrapped()
        if base.kind == TypeKind.ARRAY and base.target is not None:
            return self._contains_unaligned_member(base.target)
        if base.kind not in {TypeKind.STRUCT, TypeKind.UNION}:
            return False
        for field in base.fields:
            field_type = field.type.unwrapped()
            field_alignment = field_type.alignment or 1
            if field.offset % field_alignment:
                return True
            if self._contains_unaligned_member(field_type):
                return True
        return False

    def _resolve_type(self, ctype: CType | None, name: str) -> CType:
        if ctype is not None:
            return ctype
        return self.types.resolve(name)

    def _resolve_parameter(self, parameter: FunctionParameter) -> FunctionParameter:
        ctype = self._resolve_type(parameter.data_type, parameter.type_name)
        base = ctype.unwrapped()
        if base.kind == TypeKind.ARRAY and base.target is not None:
            ctype = self.types.pointer(base.target)
        elif base.kind == TypeKind.FUNCTION:
            ctype = self.types.pointer(base)
        if ctype.kind in {TypeKind.UNKNOWN, TypeKind.VOID} or ctype.size is None:
            raise ValueError(
                f"Tipo de parámetro AAPCS incompleto o no válido: {ctype.name}"
            )
        return replace(parameter, type_name=ctype.name, data_type=ctype)

    def _layout_parameters(
        self,
        parameters: tuple[FunctionParameter, ...],
        hidden_return: bool,
        parameter_hfas: tuple[tuple[tuple[CType, int], ...], ...],
    ) -> tuple[FunctionParameter, ...]:
        if self.is_aarch64:
            return self._layout_aarch64(parameters, parameter_hfas)
        return self._layout_arm32(parameters, hidden_return, parameter_hfas)

    def _layout_arm32(
        self,
        parameters: tuple[FunctionParameter, ...],
        hidden_return: bool,
        parameter_hfas: tuple[tuple[tuple[CType, int], ...], ...],
    ) -> tuple[FunctionParameter, ...]:
        core_index = 1 if hidden_return else 0
        float_word_index = 0
        float_spilled = False
        stack_offset = 0
        core_spilled = False
        result = []
        for parameter_index, parameter in enumerate(parameters):
            base = parameter.data_type.unwrapped()
            size = base.size or self.pointer_size
            alignment = max(4, min(8, base.alignment or 4))
            hfa = parameter_hfas[parameter_index]
            if hfa:
                if self._contains_unaligned_member(base):
                    raise NotImplementedError(
                        f"AAPCS32 unaligned HFA layout is not implemented for {base.name}"
                    )
                cursor = float_word_index
                locations = []
                for member, offset in hfa:
                    member_size = member.size or 0
                    words = member_size // 4
                    if words not in {1, 2}:
                        raise NotImplementedError(
                            f"AAPCS32 HFA member width {member_size} is not supported"
                        )
                    if words == 2 and cursor % 2:
                        cursor += 1
                    register = f"s{cursor}" if words == 1 else f"d{cursor // 2}"
                    locations.append(
                        StorageLocation(
                            "register",
                            member_size,
                            register=register,
                            value_offset=offset,
                        )
                    )
                    cursor += words
                if not float_spilled and cursor <= 16:
                    float_word_index = cursor
                    result.append(replace(parameter, locations=tuple(locations)))
                    continue
                float_spilled = True
                stack_offset = _align(stack_offset, max(4, alignment))
                location = StorageLocation("stack", size, stack_offset=stack_offset)
                stack_offset += _align(size, 4)
                result.append(replace(parameter, locations=(location,)))
                continue
            if base.kind == TypeKind.VECTOR:
                raise NotImplementedError(
                    "AAPCS32 vector register assignment is not yet implemented"
                )
            if base.kind == TypeKind.FLOAT and size not in {4, 8}:
                raise NotImplementedError(
                    f"AAPCS32 float width {size} is not supported"
                )
            if base.kind == TypeKind.FLOAT and size in {4, 8} and self.hard_float:
                words = size // 4
                if not float_spilled and float_word_index + words <= 16:
                    if words == 2 and float_word_index % 2:
                        float_word_index += 1
                    if float_word_index + words <= 16:
                        register = (
                            f"s{float_word_index}"
                            if words == 1
                            else f"d{float_word_index // 2}"
                        )
                        location = StorageLocation("register", size, register=register)
                        float_word_index += words
                        result.append(replace(parameter, locations=(location,)))
                        continue
                float_spilled = True
                stack_offset = _align(stack_offset, max(4, alignment))
                location = StorageLocation("stack", size, stack_offset=stack_offset)
                stack_offset += _align(size, 4)
                result.append(replace(parameter, locations=(location,)))
                continue

            if size > 4 and alignment >= 8 and core_index % 2:
                core_index += 1
            pieces = self._place_core_pieces(
                size,
                4,
                ("r0", "r1", "r2", "r3"),
                core_index,
                stack_offset,
                core_spilled,
                alignment,
            )
            core_index, stack_offset, core_spilled = pieces[1:]
            result.append(replace(parameter, locations=pieces[0]))
        return tuple(result)

    def _layout_aarch64(
        self,
        parameters: tuple[FunctionParameter, ...],
        parameter_hfas: tuple[tuple[tuple[CType, int], ...], ...],
    ) -> tuple[FunctionParameter, ...]:
        gp_index = 0
        simd_index = 0
        stack_offset = 0
        gp_spilled = False
        simd_spilled = False
        result = []
        gp_registers = tuple(f"x{i}" for i in range(8))
        for parameter_index, parameter in enumerate(parameters):
            base = parameter.data_type.unwrapped()
            size = base.size or self.pointer_size
            alignment = max(8, min(16, base.alignment or 8))
            if base.is_aggregate and self._contains_unaligned_member(base):
                raise NotImplementedError(
                    f"AAPCS64 unaligned aggregate layout is not implemented for {base.name}"
                )
            hfa = parameter_hfas[parameter_index]
            if hfa:
                if not simd_spilled and simd_index + len(hfa) <= 8:
                    locations = tuple(
                        StorageLocation(
                            "register",
                            member.size or 0,
                            register=f"v{simd_index + component_index}",
                            value_offset=offset,
                        )
                        for component_index, (member, offset) in enumerate(hfa)
                    )
                    simd_index += len(hfa)
                else:
                    simd_spilled = True
                    stack_offset = _align(stack_offset, alignment)
                    locations = (
                        StorageLocation("stack", size, stack_offset=stack_offset),
                    )
                    stack_offset += _align(size, 8)
                result.append(replace(parameter, locations=locations))
                continue
            if base.kind == TypeKind.VECTOR:
                if size > 16:
                    raise NotImplementedError(
                        "AAPCS64 no admite vectores de más de 16 bytes en vN"
                    )
                if not simd_spilled and simd_index < 8:
                    location = StorageLocation(
                        "register", size, register=f"v{simd_index}"
                    )
                    simd_index += 1
                else:
                    simd_spilled = True
                    stack_offset = _align(stack_offset, max(16, alignment))
                    location = StorageLocation("stack", size, stack_offset=stack_offset)
                    stack_offset += _align(size, 8)
                result.append(replace(parameter, locations=(location,)))
                continue
            if base.kind == TypeKind.FLOAT and size not in {4, 8, 16}:
                raise NotImplementedError(
                    f"AAPCS64 float width {size} is not supported"
                )
            if base.kind == TypeKind.FLOAT and size in {4, 8, 16}:
                if not simd_spilled and simd_index < 8:
                    location = StorageLocation(
                        "register", size, register=f"v{simd_index}"
                    )
                    simd_index += 1
                else:
                    simd_spilled = True
                    stack_offset = _align(stack_offset, alignment)
                    location = StorageLocation("stack", size, stack_offset=stack_offset)
                    stack_offset += _align(size, 8)
                result.append(replace(parameter, locations=(location,)))
                continue

            indirect = base.is_aggregate and size > 16
            passed_size = self.pointer_size if indirect else size
            passed_alignment = self.pointer_size if indirect else alignment
            aligned_index = gp_index
            if passed_size > 8 and passed_alignment >= 16 and aligned_index % 2:
                aligned_index += 1
            required_registers = (passed_size + 7) // 8
            if not gp_spilled and aligned_index + required_registers > len(
                gp_registers
            ):
                gp_index = len(gp_registers)
                gp_spilled = True
            pieces = self._place_core_pieces(
                passed_size,
                8,
                gp_registers,
                gp_index,
                stack_offset,
                gp_spilled,
                passed_alignment,
                indirect=indirect,
            )
            gp_index, stack_offset, gp_spilled = pieces[1:]
            result.append(replace(parameter, locations=pieces[0]))
        return tuple(result)

    def _place_core_pieces(
        self,
        size: int,
        word_size: int,
        registers: tuple[str, ...],
        index: int,
        stack_offset: int,
        spilled: bool,
        alignment: int,
        *,
        indirect: bool = False,
    ) -> tuple[tuple[StorageLocation, ...], int, int, bool]:
        if size > word_size and alignment >= word_size * 2 and index % 2:
            index += 1
        pieces: list[StorageLocation] = []
        consumed = 0
        stack_started = False
        stack_alignment = max(word_size, alignment)
        while consumed < size:
            piece_size = min(word_size, size - consumed)
            if not spilled and index < len(registers):
                register = registers[index]
                index += 1
                location = StorageLocation(
                    "register",
                    piece_size,
                    register=register,
                    value_offset=self._value_offset(
                        consumed, piece_size, size, word_size
                    ),
                    indirect=indirect,
                )
            else:
                spilled = True
                if not stack_started:
                    stack_offset = _align(stack_offset, stack_alignment)
                    stack_started = True
                location = StorageLocation(
                    "stack",
                    piece_size,
                    stack_offset=stack_offset,
                    value_offset=self._value_offset(
                        consumed, piece_size, size, word_size
                    ),
                    indirect=indirect,
                )
                stack_offset += _align(piece_size, word_size)
            pieces.append(location)
            consumed += piece_size
        return tuple(pieces), index, stack_offset, spilled

    def _value_offset(
        self, consumed: int, piece_size: int, size: int, word_size: int
    ) -> int:
        if not self.big_endian:
            return consumed
        return size - consumed - piece_size

    def _return_locations(
        self, base: CType, hfa: tuple[tuple[CType, int], ...] = ()
    ) -> tuple[StorageLocation, ...]:
        if base.kind == TypeKind.VOID:
            return ()
        if hfa:
            locations = []
            float_word_index = 0
            for member, offset in hfa:
                member_size = member.size or 0
                if self.is_aarch64:
                    register = f"v{len(locations)}"
                else:
                    words = member_size // 4
                    if words not in {1, 2}:
                        raise NotImplementedError(
                            f"AAPCS32 HFA return width {member_size} is not supported"
                        )
                    if words == 2 and float_word_index % 2:
                        float_word_index += 1
                    register = (
                        f"s{float_word_index}"
                        if words == 1
                        else f"d{float_word_index // 2}"
                    )
                    float_word_index += words
                locations.append(
                    StorageLocation(
                        "register", member_size, register=register, value_offset=offset
                    )
                )
            return tuple(locations)
        size = base.size or self.pointer_size
        if base.kind == TypeKind.VECTOR:
            if not self.is_aarch64 or size > 16:
                raise NotImplementedError(
                    "Este layout de vector ARM no está implementado"
                )
            return (StorageLocation("register", size, register="v0"),)
        if base.kind == TypeKind.FLOAT:
            if not self.is_aarch64 and size not in {4, 8}:
                raise NotImplementedError(
                    f"AAPCS32 float width {size} is not supported"
                )
            if self.is_aarch64 or self.hard_float:
                register = "v0" if self.is_aarch64 else ("s0" if size <= 4 else "d0")
                return (StorageLocation("register", size, register=register),)
        if base.is_aggregate and size > (16 if self.is_aarch64 else 4):
            if self.is_aarch64:
                return ()
            return (
                StorageLocation(
                    "register", self.pointer_size, register="r0", hidden=True
                ),
            )
        word_size = 8 if self.is_aarch64 else 4
        registers = ("x0", "x1") if self.is_aarch64 else ("r0", "r1")
        pieces = []
        consumed = 0
        for register in registers:
            if consumed >= size:
                break
            piece_size = min(word_size, size - consumed)
            pieces.append(
                StorageLocation(
                    "register",
                    piece_size,
                    register=register,
                    value_offset=self._value_offset(
                        consumed, piece_size, size, word_size
                    ),
                )
            )
            consumed += piece_size
        return tuple(pieces)


def _align(value: int, alignment: int) -> int:
    return (value + alignment - 1) & ~(alignment - 1)
