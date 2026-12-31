"""Conservative scalar/short-aggregate AAPCS layouts ported from Ghidra Cspecs.

This is an explicit-signature helper, not binary parameter inference. It covers
AAPCS32 core/VFP assignment (including ELF-selected softfp and basic float HFAs)
and AAPCS64 general/SIMD assignment (including basic HFA/HVA aggregates). ARM32
HVA, variadic call-site promotions, and the full Cspec rule engine remain out
of scope.
"""

from __future__ import annotations

from dataclasses import replace

from .abi import (
    PROCESS_ENTRY_CALLING_CONVENTION_NAME,
    CallingConvention,
    process_entry_calling_convention,
)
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
# ARM_win.cspec (Windows on ARM32, PE/ARMNT): the default __stdcall model
# keeps floats in the VFP bank s0-s15 and integers in r0-r3 as independent
# banks; variadic calls drop the float bank entirely (not modelled here) and
# HFAs of up to four floats join in s-regs.
ARM_WIN32 = CallingConvention(
    "arm_win32",
    ("r0", "r1", "r2", "r3"),
    0,
    ("r0", "r1"),
    ("s0", "s1"),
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
# AARCH64_win.cspec (Windows on ARM64): x0-x7 plus the 32-byte home/shadow
# space; the first stack argument lives at sp+0x20.  HFAs of up to four
# elements join in v-regs (Ghidra's output pentries are loose x0-x7 ints; the
# real ABI returns integers in x0/x1).
ARM64_WIN = replace(
    AARCH64_AAPCS,
    name="arm64_win",
    stack_argument_offset=0x20,
    home_space_start=0,
    home_space_size=0x20,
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
    if is_aarch64 and normalized_name in {
        "arm64_win",
        "win64_arm",
        "aarch64_win",
        "windows_arm64",
        "win_arm64",
    }:
        return ARM64_WIN
    if normalized_name == PROCESS_ENTRY_CALLING_CONVENTION_NAME.lower():
        # El modelo de entrada (ARM.cspec:288): print_name=True para que
        # PrintC anteponga `processEntry` al prototipo.  Sin esto,
        # print_function degradaba al fallback experimental.
        return process_entry_calling_convention(selected)
    if is_aarch64 and normalized_name == "__cdecl":
        return selected
    if not is_aarch64:
        if normalized_name in {"arm_win32", "win32_arm", "win32", "windows_arm", "arm_windows"}:
            return ARM_WIN32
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
            {AARCH64_AAPCS.name, ARM64_WIN.name}
            if self.is_aarch64
            else {
                ARM_AAPCS.name,
                ARM_AAPCS_SOFTFP.name,
                ARM_WIN32.name,
                # ARM.cspec:288 define `<prototype name="processEntry">`; su
                # layout de pila es el del modelo base AAPCS (verdad Ghidra
                # 12.2: `undefined4 processEntry entry(undefined4 *param_1)
                # {return *param_1;}`).
                PROCESS_ENTRY_CALLING_CONVENTION_NAME,
            }
        )
        if convention.name not in allowed_names:
            allowed = (
                "aapcs64"
                if self.is_aarch64
                else "aapcs, aapcs_softfp o arm_win32"
            )
            raise ValueError(f"El resolvedor ARM requiere la convención {allowed}")
        self.hard_float = self.is_aarch64 or bool(
            convention.vector_argument_registers
        )
        self._stack_argument_offset = int(
            convention.stack_argument_offset or 0
        )
        self._win64_variadic = bool(
            signature.variadic and convention.name == ARM64_WIN.name
        )
        if signature.variadic:
            if convention.name == ARM_WIN32.name:
                # ARM_win.cspec: variadic calls drop the float bank entirely;
                # floats and HFAs travel in the integer bank / stack.
                self.hard_float = False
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
        if len(primitive_classes) == 1:
            return members
        # AAPCS32: an aggregate of containerized vectors is homogeneous
        # when all members share the same size, even if the internal
        # formats differ (e.g. an 8-byte vector + a 4-halfword vector).
        if all(item.kind == TypeKind.VECTOR for item, _ in members) and len(
            {item.size for item, _ in members}
        ) == 1:
            return members
        return ()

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
        # Ghidra imprime los tipos undefinedN como parametros de las firmas
        # ARM (verdad Ghidra 12.2: `undefined8 tb_copy(undefined8 param_1)`);
        # solo un UNKNOWN sin tamano conocido sigue siendo incompleto.
        if ctype.kind == TypeKind.VOID or ctype.size is None:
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
            if getattr(self, "_win64_variadic", False):
                return self._layout_aarch64_win_variadic(parameters)
            return self._layout_aarch64(parameters, parameter_hfas)
        return self._layout_arm32(parameters, hidden_return, parameter_hfas)

    def _layout_aarch64_win_variadic(
        self, parameters: tuple[FunctionParameter, ...]
    ) -> tuple[FunctionParameter, ...]:
        """Windows ARM64 variadic layout (LLVM ``CC_AArch64_Win64_VarArg``).

        All arguments, named ones included, are laid out as if on a stack
        whose first 64 bytes are loaded into x0-x7: every eight-byte slot
        fills the next x register and slots past the eighth go to the
        stack (starting at ``stack_argument_offset``).  Floating-point
        values are bit-converted to integers, so they travel in the x
        registers, and a composite is not kept in one register block: when
        only x7 is left its first eight bytes go in x7 and the rest on the
        stack.  Composites larger than 16 bytes travel by reference.
        """
        gp_registers = tuple(f"x{i}" for i in range(8))
        stack_base = getattr(self, "_stack_argument_offset", 0)
        slot = 0
        result = []
        for parameter in parameters:
            base = parameter.data_type.unwrapped()
            size = base.size or self.pointer_size
            indirect = base.is_aggregate and size > 16
            passed_size = self.pointer_size if indirect else size
            locations, _index, _stack, _spilled = self._place_core_pieces(
                passed_size,
                8,
                gp_registers,
                min(slot, 8),
                stack_base + max(slot - 8, 0) * 8,
                slot >= 8,
                8,
                indirect=indirect,
            )
            result.append(replace(parameter, locations=locations))
            slot += (passed_size + 7) // 8
        return tuple(result)

    def _layout_arm32(
        self,
        parameters: tuple[FunctionParameter, ...],
        hidden_return: bool,
        parameter_hfas: tuple[tuple[tuple[CType, int], ...], ...],
    ) -> tuple[FunctionParameter, ...]:
        core_index = 1 if hidden_return else 0
        float_word_index = 0
        float_spilled = False
        stack_offset = getattr(self, "_stack_argument_offset", 0)
        core_spilled = False
        result = []
        for parameter_index, parameter in enumerate(parameters):
            base = parameter.data_type.unwrapped()
            size = base.size or self.pointer_size
            alignment = max(4, min(8, base.alignment or 4))
            hfa = parameter_hfas[parameter_index]
            if base.kind == TypeKind.VECTOR and self.hard_float and not hfa:
                # A lone containerized vector is a single-member HVA.
                hfa = ((base, 0),)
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
                    if words not in {1, 2, 4}:
                        raise NotImplementedError(
                            f"AAPCS32 HVA member width {member_size} is not supported"
                        )
                    stride = 1 if words == 1 else words
                    if cursor % stride:
                        cursor += stride - (cursor % stride)
                    if words == 1:
                        register = f"s{cursor}"
                    elif words == 2:
                        register = f"d{cursor // 2}"
                    else:
                        register = f"q{cursor // 4}"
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
            if base.kind == TypeKind.VECTOR and not self.hard_float:
                # Base standard: a 64-bit vector travels in two core
                # registers, a 128-bit vector in four (falls through).
                pass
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
            if base.kind == TypeKind.UNKNOWN and size == 4:
                # Parametro `undefined4` inferido de una lectura
                # live-in del banco vectorial (el par de conversion
                # de d2f: s0/s1 consumidos por un unico operando de
                # 8 bytes): Ghidra lo liga por storage a ese registro
                # sN, no al siguiente entero libre (r0/r1).  Sin esto
                # el run de entrada se imprime `in_d0` en vez de
                # `CONCAT44(param_2,param_1)`.
                _sreg = None
                for _ev in parameter.evidence or ():
                    if _ev.startswith("ssa-live-in-read:s") and _ev[18:].isdigit():
                        _sreg = int(_ev[18:])
                        break
                if _sreg is not None and _sreg < 16:
                    location = StorageLocation(
                        "register", size, register=f"s{_sreg}"
                    )
                    float_word_index = max(float_word_index, _sreg + 1)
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
        stack_offset = getattr(self, "_stack_argument_offset", 0)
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
                    if words not in {1, 2, 4}:
                        raise NotImplementedError(
                            f"AAPCS32 HVA return width {member_size} is not supported"
                        )
                    stride = 1 if words == 1 else words
                    if float_word_index % stride:
                        float_word_index += stride - (float_word_index % stride)
                    if words == 1:
                        register = f"s{float_word_index}"
                    elif words == 2:
                        register = f"d{float_word_index // 2}"
                    else:
                        register = f"q{float_word_index // 4}"
                    float_word_index += words
                locations.append(
                    StorageLocation(
                        "register", member_size, register=register, value_offset=offset
                    )
                )
            return tuple(locations)
        size = base.size or self.pointer_size
        if base.kind == TypeKind.VECTOR:
            if self.is_aarch64:
                if size > 16:
                    raise NotImplementedError(
                        "AAPCS64 no admite vectores de más de 16 bytes en vN"
                    )
                return (StorageLocation("register", size, register="v0"),)
            if self.hard_float:
                # VFP variant: consecutive VFP registers from d0/q0.
                return self._return_locations(base, ((base, 0),))
            # Base standard: r0-r1 (64-bit) or r0-r3 (128-bit).
            words = min(size // 4, 4)
            return tuple(
                StorageLocation(
                    "register",
                    4,
                    register=f"r{index}",
                    value_offset=self._value_offset(index * 4, 4, size, 4),
                )
                for index in range(words)
            )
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
