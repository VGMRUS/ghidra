"""First-stage ARM32/AArch64 static-analysis backend.

This deliberately provides disassembly, direct control-flow/xrefs, and
conservative function recovery.  The x86-specific prototype and decompiler
passes are not run on ARM until their register/dataflow assumptions have been
ported as well.
"""

from __future__ import annotations

import re
from collections import defaultdict, deque
from dataclasses import replace

from .function_starts import FunctionStartCandidate

from capstone import (
    CS_ARCH_ARM,
    CS_ARCH_ARM64,
    CS_GRP_CALL,
    CS_GRP_JUMP,
    CS_GRP_RET,
    CS_MODE_ARM,
    CS_MODE_BIG_ENDIAN,
    CS_MODE_LITTLE_ENDIAN,
    CS_MODE_THUMB,
    Cs,
)
from capstone.arm import ARM_OP_IMM, ARM_OP_MEM
from capstone.arm64 import ARM64_OP_IMM, ARM64_OP_MEM

from .model import AddressTable, BasicBlock, Function, Instruction, Xref
from .typesys import TypeDatabase

_RETURN_MNEMONICS = {"ret", "eret"}


def initialize_arm_analyzer(analyzer, noreturn_evidence_threshold: int = 3) -> None:
    """Initialize ARM-mode analysis state on an :class:`Analyzer` instance."""
    image = analyzer.image
    if image.architecture in {"arm", "arm_be", "arm_thumb", "arm_thumb_be"}:
        expected_bits = 32
    elif image.architecture in {"aarch64", "aarch64_be"}:
        expected_bits = 64
    else:
        raise ValueError(f"Arquitectura ARM no compatible: {image.architecture}")
    if image.bits != expected_bits:
        raise ValueError(
            f"{image.architecture} requiere {expected_bits} bits, no {image.bits}"
        )
    analyzer.type_database = TypeDatabase(
        image.bits, image.format, architecture=image.architecture
    )
    analyzer._calling_convention_overrides = {}
    analyzer.noreturn_evidence_threshold = noreturn_evidence_threshold
    analyzer._scalar_reference_analysis_enabled = False
    analyzer.instructions = {}
    analyzer.instruction_addresses = []
    analyzer.xrefs = []
    analyzer._xref_keys = set()
    analyzer.xrefs_by_target = defaultdict(list)
    analyzer.xrefs_by_source = defaultdict(list)
    analyzer.function_seeds = {}
    analyzer.functions = {}
    analyzer.function_start_candidates = []
    analyzer.macho_function_start_candidates = []
    analyzer.address_tables = []
    analyzer.strings = []
    analyzer.no_return_addresses = set()
    analyzer.no_return_matches = {}
    analyzer.no_return_evidence = {}
    analyzer.no_return_imports = []
    analyzer._imports_by_address = defaultdict(list)
    analyzer._import_name_by_address = {}
    analyzer._name_by_address = {}
    analyzer._index_names()

    is_arm32 = image.bits == 32
    is_big_endian = image.architecture.endswith("_be")
    analyzer._arm_default_thumb = image.architecture in {"arm_thumb", "arm_thumb_be"}
    endian_mode = CS_MODE_BIG_ENDIAN if is_big_endian else CS_MODE_LITTLE_ENDIAN
    analyzer._arm_big_endian = is_big_endian
    analyzer._arm_thumb_addresses = _thumb_ranges(image)
    analyzer._active_analysis_ranges = _normalize_analysis_ranges(
        image, analyzer.analysis_ranges
    )
    if is_arm32:
        analyzer._md_arm = Cs(CS_ARCH_ARM, endian_mode | CS_MODE_ARM)
        analyzer._md_thumb = Cs(CS_ARCH_ARM, endian_mode | CS_MODE_THUMB)
        analyzer._md = analyzer._md_arm
    else:
        analyzer._md = Cs(CS_ARCH_ARM64, endian_mode)
        analyzer._md_arm = analyzer._md
        analyzer._md_thumb = None
    for disassembler in {analyzer._md, analyzer._md_arm, analyzer._md_thumb}:
        if disassembler is not None:
            disassembler.detail = True
            disassembler.skipdata = True

    _disassemble(analyzer)
    if is_arm32:
        _recover_arm32_jump_tables(analyzer)
        _recover_arm32_pc_literal_branches(analyzer)
    else:
        _recover_aarch64_jump_tables(analyzer)
    _recover_arm_register_branches(analyzer)
    analyzer.instruction_addresses = sorted(analyzer.instructions)
    _find_seeds(analyzer)
    _discover_thumb_switch_helpers(analyzer)
    _discover_aarch64_windows_helpers(analyzer)
    if is_arm32:
        _recover_thumb_switch_callfixups(analyzer)
        analyzer.instruction_addresses = sorted(analyzer.instructions)
    _promote_arm_tail_branch_targets(analyzer)
    _discover_arm_prologues(analyzer)
    _recover_functions(analyzer)
    analyzer.resynced_flow_boundaries = 0
    analyzer.noreturn_catalog = None
    analyzer._catalog_noreturns = set()


def _thumb_ranges(image) -> list[tuple[int, bool | None]]:
    """Return sorted ARM/Thumb/data mapping-symbol and code-pointer hints."""
    hints: list[tuple[int, bool | None]] = []
    if image.bits != 32:
        return hints
    for symbol in image.symbols:
        name = symbol.name
        if name == "$t" or name.startswith("$t."):
            hints.append((symbol.address & ~1, True))
        elif name == "$a" or name.startswith("$a."):
            hints.append((symbol.address & ~1, False))
        elif name == "$d" or name.startswith("$d."):
            hints.append((symbol.address & ~1, None))
        elif symbol.address & 1 and _is_executable_address(image, symbol.address & ~1):
            hints.append((symbol.address & ~1, True))
    if image.entrypoint is not None and image.entrypoint & 1:
        hints.append((image.entrypoint & ~1, True))
    return sorted(
        set(hints), key=lambda item: (item[0], item[1] is None, bool(item[1]))
    )


def _is_executable_address(image, address: int) -> bool:
    return any(
        section.executable and section.contains(address) for section in image.sections
    )


def _normalize_analysis_ranges(image, ranges):
    if ranges is None:
        return None
    intersections = []
    for start, end in ranges:
        current = [
            (max(start, section.start), min(end, section.start + len(section.data)))
            for section in image.executable_sections
            if start < section.start + len(section.data) and section.start < end
        ]
        if not current:
            raise ValueError(
                f"El rango {start:#x}:{end:#x} no intersecta código ejecutable"
            )
        intersections.extend(current)
    merged: list[tuple[int, int]] = []
    for left, right in sorted(intersections):
        if merged and left <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], right))
        else:
            merged.append((left, right))
    return tuple(merged)


def _disassemble(analyzer) -> None:
    for section in analyzer.image.executable_sections:
        section_start = section.start
        section_end = section.start + len(section.data)
        requested = analyzer._active_analysis_ranges
        ranges = (
            [(section_start, section_end)]
            if requested is None
            else [
                (max(section_start, start), min(section_end, end))
                for start, end in requested
                if start < section_end and section_start < end
            ]
        )
        if not ranges:
            continue
        if analyzer.image.bits == 64:
            for start, end in ranges:
                data = section.data[start - section_start : end - section_start]
                _decode_range(analyzer, data, start, start, end, False)
            continue
        # Mapping symbols in ELF specify ARM ($a), Thumb ($t), and data ($d)
        # ranges. Carry the last mode hint into a requested window that begins
        # in the middle of a mapped region.
        mapping = sorted(
            (address, thumb)
            for address, thumb in analyzer._arm_thumb_addresses
            if section_start <= address < section_end
        )
        for range_start, range_end in ranges:
            mode = analyzer._arm_default_thumb
            local_hints = []
            for address, thumb in mapping:
                if address <= range_start:
                    mode = thumb
                elif address < range_end:
                    local_hints.append((address, thumb))
                else:
                    break
            ordered_hints = [(range_start, mode), *local_hints]
            for index, (start, thumb) in enumerate(ordered_hints):
                end = (
                    ordered_hints[index + 1][0]
                    if index + 1 < len(ordered_hints)
                    else range_end
                )
                if thumb is None:  # ELF $d mapping symbols mark literal/data regions.
                    continue
                data = section.data[start - section_start : end - section_start]
                if data:
                    _decode_range(analyzer, data, start, start, end, thumb)


def _recover_arm32_jump_tables(analyzer) -> None:
    """Recover bounded ARM ``ldr pc, [pc, index, lsl #2]`` switch tables."""
    instructions = sorted(analyzer.instructions.values(), key=lambda item: item.address)
    address_tables = []
    data_ranges = []
    for index, instruction in enumerate(instructions):
        if any(start <= instruction.address < end for start, end in data_ranges):
            continue
        mnemonic = instruction.mnemonic.lower()
        relative_thumb_table = mnemonic in {"tbb", "tbh"} and instruction.thumb
        if relative_thumb_table:
            entry_size = 1 if mnemonic == "tbb" else 2
            index_match = re.fullmatch(
                r"\[\s*pc\s*,\s*(r\d+)(?:\s*,\s*lsl\s*#1)?\s*\]",
                instruction.op_str.strip(),
                re.IGNORECASE,
            )
            if index_match is None:
                continue
            index_register = index_match.group(1)
            count = _arm_switch_entry_count(instructions, index, index_register)
            if count is None:
                continue
            # TBB/TBH use the address of the instruction after the 32-bit
            # table branch as the base; each unsigned table value is halfword
            # scaled to a Thumb instruction address.
            table_address = instruction.address + 4
            pc_value = table_address
        elif mnemonic == "ldr" and instruction.is_jump:
            match = re.fullmatch(
                r"pc,\s*\[\s*pc\s*,\s*(r\d+|ip)\s*,\s*lsl\s*#2"
                r"\s*(?:,\s*#(-?(?:0x[0-9a-f]+|\d+)))?\s*\]",
                instruction.op_str.strip(),
                re.IGNORECASE,
            )
            if match is None:
                continue
            index_register, displacement_text = match.groups()
            count = _arm_switch_entry_count(instructions, index, index_register)
            if count is None:
                continue
            displacement = _parse_arm_immediate(displacement_text or "0")
            pc_value = instruction.address + (4 if instruction.thumb else 8)
            if instruction.thumb:
                pc_value &= ~3
            table_address = pc_value + displacement
            entry_size = 4
        else:
            continue
        section = analyzer.image.section_at(table_address, file_backed=True)
        if section is None or not section.executable:
            continue
        try:
            raw_table = analyzer.image.read_memory(table_address, count * entry_size)
        except ValueError:
            continue
        byteorder = "big" if analyzer._arm_big_endian else "little"
        entries = tuple(
            int.from_bytes(raw_table[offset : offset + entry_size], byteorder)
            for offset in range(0, len(raw_table), entry_size)
        )
        targets = (
            tuple(pc_value + (entry << 1) for entry in entries)
            if relative_thumb_table
            else entries
        )
        table_end = table_address + count * entry_size
        if any(
            table_address <= target < table_end
            or target & 1
            or (not relative_thumb_table and target % 4)
            or not _is_executable_address(analyzer.image, target)
            or (
                (
                    analyzer._active_analysis_ranges is None
                    or any(
                        start <= target < end
                        for start, end in analyzer._active_analysis_ranges
                    )
                )
                and target not in analyzer.instructions
            )
            for target in targets
        ):
            continue
        table = AddressTable(
            table_address,
            section.name,
            entry_size,
            targets,
            jump_sources=(instruction.address,),
        )
        address_tables.append(table)
        data_ranges.append((table.address, table.end))
        analyzer.instructions[instruction.address] = replace(
            instruction, computed_targets=targets
        )
        for target in targets:
            _record_arm_xref(analyzer, instruction.address, target, "computed jump")
        for entry_index, target in enumerate(targets):
            _record_arm_xref(
                analyzer,
                table.address + entry_index * 4,
                target,
                "table",
            )

    _finalize_recovered_tables(analyzer, address_tables, data_ranges)


def _finalize_recovered_tables(analyzer, address_tables, data_ranges) -> None:
    if not address_tables:
        return
    analyzer.address_tables.extend(address_tables)
    data_addresses = {
        address
        for start, end in data_ranges
        for address in analyzer.instructions
        if start <= address < end
    }
    for address in data_addresses:
        del analyzer.instructions[address]
    if data_addresses:
        table_xrefs = {
            (table.address + index * table.entry_size, target)
            for table in address_tables
            for index, target in enumerate(table.targets)
        }
        analyzer.xrefs = [
            xref
            for xref in analyzer.xrefs
            if xref.source not in data_addresses
            or (xref.kind == "table" and (xref.source, xref.target) in table_xrefs)
        ]
        analyzer._xref_keys = {
            (xref.source, xref.target, xref.kind) for xref in analyzer.xrefs
        }
        analyzer.xrefs_by_target = defaultdict(list)
        analyzer.xrefs_by_source = defaultdict(list)
        for xref in analyzer.xrefs:
            analyzer.xrefs_by_target[xref.target].append(xref)
            analyzer.xrefs_by_source[xref.source].append(xref)


def _recover_aarch64_jump_tables(analyzer) -> None:
    """Recover bounded AArch64 ``adrp/add/ldr/br`` switch-table forms.

    Supported entries are either absolute 64-bit code pointers loaded by
    ``ldr xT, [xB, xI, lsl #3]`` or signed 32-bit offsets loaded by
    ``ldrsw`` and added to the table base. Only a nearby compare plus a
    conditional bounds branch is accepted as an entry-count bound.
    """
    instructions = sorted(analyzer.instructions.values(), key=lambda item: item.address)
    tables = []
    data_ranges = []
    for branch_index, branch in enumerate(instructions):
        if branch.mnemonic.lower() != "br" or not branch.is_jump:
            continue
        target_register_match = re.fullmatch(r"x\d+", branch.op_str.strip(), re.I)
        if target_register_match is None:
            continue
        target_register = target_register_match.group(0).lower()
        candidates = []
        if branch_index >= 3:
            candidates.append(
                (instructions[branch_index - 3 : branch_index + 1], False)
            )
        if branch_index >= 4:
            candidates.append((instructions[branch_index - 4 : branch_index + 1], True))
        for sequence, relative_entries in candidates:
            if len(sequence) not in {4, 5} or any(
                left.next_address != right.address
                for left, right in zip(sequence, sequence[1:])
            ):
                continue
            if relative_entries:
                adrp, base_add, load, target_add, _branch = sequence
            else:
                adrp, base_add, load, _branch = sequence
                target_add = None
            adrp_match = re.fullmatch(
                r"(x\d+),\s*#(?:0x[0-9a-f]+|\d+)", adrp.op_str, re.I
            )
            base_add_match = re.fullmatch(
                r"(x\d+),\s*(x\d+),\s*#(0x[0-9a-f]+|\d+)",
                base_add.op_str,
                re.I,
            )
            load_match = re.fullmatch(
                r"(x\d+),\s*\[\s*(x\d+)\s*,\s*([wx]\d+)"
                r"(?:\s*,\s*(lsl|uxtw|sxtw)\s*#([0-3]))?\s*\]",
                load.op_str,
                re.I,
            )
            if (
                adrp.mnemonic.lower() != "adrp"
                or base_add.mnemonic.lower() != "add"
                or load.mnemonic.lower() != ("ldrsw" if relative_entries else "ldr")
                or adrp_match is None
                or base_add_match is None
                or load_match is None
                or len(adrp.scalar_references) != 1
            ):
                continue
            base_register = adrp_match.group(1).lower()
            add_destination, add_source, low_text = base_add_match.groups()
            loaded_register, load_base, index_register, extension, shift = (
                load_match.groups()
            )
            entry_size = 4 if relative_entries else 8
            expected_shift = "2" if relative_entries else "3"
            if not (
                add_destination.lower() == base_register
                and add_source.lower() == base_register
                and load_base.lower() == base_register
                and extension is not None
                and shift == expected_shift
                and (
                    (
                        extension.lower() in {"uxtw", "sxtw"}
                        and index_register.lower().startswith("w")
                    )
                    or (
                        extension.lower() == "lsl"
                        and index_register.lower().startswith("x")
                    )
                )
            ):
                continue
            if relative_entries:
                target_add_match = re.fullmatch(
                    r"(x\d+),\s*(x\d+),\s*(x\d+)",
                    target_add.op_str,
                    re.I,
                )
                if (
                    target_add.mnemonic.lower() != "add"
                    or target_add_match is None
                    or target_add_match.group(1).lower() != target_register
                    or target_add_match.group(2).lower() != base_register
                    or target_add_match.group(3).lower() != loaded_register.lower()
                ):
                    continue
            elif loaded_register.lower() != target_register:
                continue
            sequence_start = branch_index - len(sequence) + 1
            count = _aarch64_switch_entry_count(
                instructions, sequence_start, index_register
            )
            if count is None:
                continue
            table_address = adrp.scalar_references[0] + int(low_text, 0)
            section = analyzer.image.section_at(table_address, file_backed=True)
            if section is None:
                continue
            try:
                raw_table = analyzer.image.read_memory(
                    table_address, count * entry_size
                )
            except ValueError:
                continue
            byteorder = "big" if analyzer._arm_big_endian else "little"
            if relative_entries:
                entries = tuple(
                    int.from_bytes(
                        raw_table[offset : offset + entry_size],
                        byteorder,
                        signed=True,
                    )
                    for offset in range(0, len(raw_table), entry_size)
                )
                targets = tuple(table_address + value for value in entries)
            else:
                targets = tuple(
                    int.from_bytes(raw_table[offset : offset + entry_size], byteorder)
                    for offset in range(0, len(raw_table), entry_size)
                )
            table_end = table_address + count * entry_size
            if any(
                table_address <= target < table_end
                or target % 4
                or not _is_executable_address(analyzer.image, target)
                or (
                    (
                        analyzer._active_analysis_ranges is None
                        or any(
                            start <= target < end
                            for start, end in analyzer._active_analysis_ranges
                        )
                    )
                    and target not in analyzer.instructions
                )
                for target in targets
            ):
                continue
            table = AddressTable(
                table_address,
                section.name,
                entry_size,
                targets,
                jump_sources=(branch.address,),
            )
            tables.append(table)
            if section.executable:
                data_ranges.append((table_address, table_end))
            analyzer.instructions[branch.address] = replace(
                branch, computed_targets=targets
            )
            for target in targets:
                _record_arm_xref(analyzer, branch.address, target, "computed jump")
            for entry_index, target in enumerate(targets):
                _record_arm_xref(
                    analyzer,
                    table_address + entry_index * entry_size,
                    target,
                    "table",
                )
            break
    _finalize_recovered_tables(analyzer, tables, data_ranges)


def _aarch64_switch_entry_count(instructions, sequence_start: int, index_register: str):
    index_register = index_register.lower()
    normalized_register = re.sub(r"^[wx]", "", index_register)
    comparison = re.compile(r"(?:w|x)(\d+)\s*,\s*#(0x[0-9a-f]+|\d+)", re.I)
    for cursor in range(sequence_start - 1, max(-1, sequence_start - 25), -1):
        item = instructions[cursor]
        match = comparison.fullmatch(item.op_str.strip())
        if item.mnemonic.lower() == "cmp" and match:
            if match.group(1) != normalized_register:
                continue
            guard_mnemonics = {
                previous.mnemonic.lower()
                for previous in instructions[cursor + 1 : sequence_start]
                if previous.is_conditional_jump
            }
            maximum = int(match.group(2), 0)
            if guard_mnemonics & {"b.hi", "b.gt"}:
                count = maximum + 1
            elif guard_mnemonics & {"b.hs", "b.ge"}:
                count = maximum
            else:
                return None
            return count if 2 <= count <= 512 else None
        if item.is_return or (item.is_jump and not item.is_conditional_jump):
            break
    return None


def _recover_arm32_pc_literal_branches(analyzer) -> None:
    """Resolve ARM/Thumb ``ldr pc, [pc, #imm]`` through one literal pointer."""
    tables = []
    data_ranges = []
    byteorder = "big" if analyzer._arm_big_endian else "little"
    for instruction in tuple(analyzer.instructions.values()):
        if (
            instruction.mnemonic.lower() != "ldr"
            or not instruction.is_jump
            or not re.fullmatch(
                r"pc,\s*\[\s*pc(?:,\s*#-?(?:0x[0-9a-f]+|[0-9]+))?\s*\]",
                instruction.op_str.strip(),
                re.I,
            )
            or len(instruction.memory_references) != 1
        ):
            continue
        literal_address = instruction.memory_references[0]
        try:
            encoded_target = int.from_bytes(
                analyzer.image.read_memory(literal_address, 4), byteorder
            )
        except ValueError:
            continue
        thumb_target = bool(encoded_target & 1)
        target = encoded_target & ~1
        section = analyzer.image.section_at(literal_address, file_backed=True)
        if (
            section is None
            or not _is_executable_address(analyzer.image, target)
            or target == instruction.address
            or (target % 2 if thumb_target else target % 4)
        ):
            continue
        if thumb_target and target not in analyzer.instructions:
            _decode_arm_thumb_pointer_target(analyzer, target)
        table = AddressTable(
            literal_address,
            section.name,
            4,
            (target,),
            jump_sources=(instruction.address,),
        )
        tables.append(table)
        if section.executable:
            data_ranges.append((literal_address, literal_address + 4))
        analyzer.instructions[instruction.address] = replace(
            instruction,
            branch_target=target,
            computed_targets=(target,),
        )
        _record_arm_xref(analyzer, instruction.address, target, "computed jump")
        _record_arm_xref(analyzer, literal_address, target, "table")
    _finalize_recovered_tables(analyzer, tables, data_ranges)


def _recover_arm_register_branches(analyzer) -> None:
    """Resolve a few provably constant register-indirect ARM/AArch64 branches."""
    instructions = sorted(analyzer.instructions.values(), key=lambda item: item.address)
    tables = []
    data_ranges = []
    byteorder = "big" if analyzer._arm_big_endian else "little"
    for index, branch in enumerate(instructions):
        if not branch.is_jump or branch.branch_target is not None:
            continue
        mnemonic = branch.mnemonic.lower()
        if analyzer.image.bits == 32:
            register = None
            if mnemonic == "bx":
                match = re.fullmatch(r"(r\d+|ip)", branch.op_str.strip(), re.I)
                register = match.group(1).lower() if match else None
            elif mnemonic in {"mov", "movs"}:
                match = re.fullmatch(r"pc,\s*(r\d+|ip)", branch.op_str.strip(), re.I)
                register = match.group(1).lower() if match else None
            if register is None or index == 0:
                continue
            load = instructions[index - 1]
            load_match = re.fullmatch(
                r"(r\d+|ip),\s*\[\s*pc\s*,\s*#-?(?:0x[0-9a-f]+|[0-9]+)\s*\]",
                load.op_str.strip(),
                re.I,
            )
            if (
                load.mnemonic.lower() != "ldr"
                or load_match is None
                or load_match.group(1).lower() != register
                or load.next_address != branch.address
                or len(load.memory_references) != 1
            ):
                continue
            literal_address = load.memory_references[0]
            section = analyzer.image.section_at(literal_address, file_backed=True)
            try:
                encoded_target = int.from_bytes(
                    analyzer.image.read_memory(literal_address, 4), byteorder
                )
            except ValueError:
                continue
            thumb_target = bool(encoded_target & 1)
            target = encoded_target & ~1
            if (
                section is None
                or not _is_executable_address(analyzer.image, target)
                or target == branch.address
            ):
                continue
            if thumb_target and target not in analyzer.instructions:
                _decode_arm_thumb_pointer_target(analyzer, target)
            table = AddressTable(
                literal_address,
                section.name,
                4,
                (target,),
                jump_sources=(branch.address,),
            )
            tables.append(table)
            if section.executable:
                data_ranges.append((literal_address, literal_address + 4))
            _record_arm_xref(analyzer, literal_address, target, "table")
        elif mnemonic == "br" and index > 0:
            target_match = re.fullmatch(r"x\d+", branch.op_str.strip(), re.I)
            if target_match is None:
                continue
            register = target_match.group(0).lower()
            previous = instructions[index - 1]
            target = None
            if previous.mnemonic.lower() == "adr":
                adr_match = re.fullmatch(
                    r"(x\d+),\s*#(?:0x[0-9a-f]+|[0-9]+)",
                    previous.op_str,
                    re.I,
                )
                if (
                    adr_match is not None
                    and adr_match.group(1).lower() == register
                    and len(previous.scalar_references) == 1
                ):
                    target = previous.scalar_references[0]
            elif index >= 2 and previous.mnemonic.lower() == "add":
                add_match = re.fullmatch(
                    r"(x\d+),\s*(x\d+),\s*#(0x[0-9a-f]+|[0-9]+)"
                    r"(?:,\s*lsl\s*#(12))?",
                    previous.op_str,
                    re.I,
                )
                adrp = instructions[index - 2]
                if add_match is not None:
                    destination, source, immediate, shift = add_match.groups()
                    adrp_match = re.fullmatch(
                        r"(x\d+),\s*#(?:0x[0-9a-f]+|[0-9]+)",
                        adrp.op_str,
                        re.I,
                    )
                    if (
                        adrp.mnemonic.lower() == "adrp"
                        and destination.lower() == register
                        and source.lower() == register
                        and adrp_match is not None
                        and adrp_match.group(1).lower() == register
                        and len(adrp.scalar_references) == 1
                        and adrp.next_address == previous.address
                    ):
                        target = adrp.scalar_references[0] + (
                            int(immediate, 0) << (12 if shift else 0)
                        )
            if (
                target is None
                or not _is_executable_address(analyzer.image, target)
                or target % 4
                or target == branch.address
            ):
                continue
        else:
            continue
        analyzer.instructions[branch.address] = replace(
            branch,
            branch_target=target,
            computed_targets=(target,),
        )
        _record_arm_xref(analyzer, branch.address, target, "computed jump")
    _finalize_recovered_tables(analyzer, tables, data_ranges)


def _decode_arm_thumb_pointer_target(analyzer, target: int) -> None:
    if target in analyzer.instructions:
        return
    section = analyzer.image.section_at(target, file_backed=True)
    if section is None or not section.executable:
        return
    if analyzer._active_analysis_ranges is not None:
        requested = [
            (start, end)
            for start, end in analyzer._active_analysis_ranges
            if start <= target < end
        ]
        if not requested:
            return
        end = min(
            section.data_end, target + 128, max(right for _left, right in requested)
        )
    else:
        end = min(section.data_end, target + 128)
    if end <= target:
        return
    offset = target - section.start
    _decode_range(
        analyzer,
        section.data[offset : offset + end - target],
        target,
        target,
        end,
        True,
    )


def _arm_switch_entry_count(instructions, branch_index: int, index_register: str):
    register = index_register.lower()
    compare_re = re.compile(
        rf"{re.escape(register)}\s*,\s*#(0x[0-9a-f]+|\d+)",
        re.IGNORECASE,
    )
    compare_index = None
    maximum = None
    for cursor in range(branch_index - 1, max(-1, branch_index - 13), -1):
        if cursor < 0:
            break
        previous = instructions[cursor]
        compare_match = compare_re.fullmatch(previous.op_str.strip())
        if previous.mnemonic.lower() == "cmp" and compare_match:
            compare_index = cursor
            maximum = _parse_arm_immediate(compare_match.group(1))
            break
        if previous.is_return or (
            previous.is_jump and not previous.is_conditional_jump
        ):
            break
    if compare_index is None or maximum is None:
        return None

    delta = 0
    adjust_re = re.compile(
        rf"{re.escape(register)}\s*,\s*{re.escape(register)}\s*,\s*"
        r"#(0x[0-9a-f]+|\d+)",
        re.IGNORECASE,
    )
    for item in instructions[compare_index + 1 : branch_index]:
        mnemonic = item.mnemonic.lower()
        if mnemonic in {"add", "sub"}:
            adjust_match = adjust_re.fullmatch(item.op_str.strip())
            if adjust_match:
                value = _parse_arm_immediate(adjust_match.group(1))
                delta += value if mnemonic == "add" else -value
                continue
        if item.op_str.strip().lower().startswith(register + ",") and mnemonic not in {
            "cmp",
            "cmn",
            "tst",
            "teq",
        }:
            return None
    count = maximum + delta + 1
    return count if 3 <= count <= 512 else None


def _parse_arm_immediate(value: str) -> int:
    negative = value.startswith("-")
    number = value[1:] if negative else value
    parsed = int(number, 0)
    return -parsed if negative else parsed


def _record_arm_xref(analyzer, source: int, target: int, kind: str) -> None:
    key = (source, target, kind)
    if key in analyzer._xref_keys:
        return
    analyzer._xref_keys.add(key)
    xref = Xref(*key)
    analyzer.xrefs.append(xref)
    analyzer.xrefs_by_target[target].append(xref)
    analyzer.xrefs_by_source[source].append(xref)


def _decode_range(
    analyzer, data: bytes, address: int, start: int, end: int, thumb: bool
) -> None:
    md = (
        analyzer._md_thumb
        if thumb and analyzer._md_thumb is not None
        else analyzer._md_arm
    )
    try:
        for raw in md.disasm(data, address):
            if not raw.id:
                continue
            instruction = _make_instruction(analyzer, raw, thumb)
            if instruction.address not in analyzer.instructions:
                analyzer.instructions[instruction.address] = instruction
                _record_xrefs(analyzer, instruction)
    except Exception as exc:
        raise RuntimeError(f"Error desensamblando ARM en {address:#x}: {exc}") from exc


def _make_instruction(analyzer, raw, thumb: bool) -> Instruction:
    groups: list[str] = []
    if raw.group(CS_GRP_CALL):
        groups.append("call")
    if raw.group(CS_GRP_JUMP):
        groups.append("jump")
    if raw.group(CS_GRP_RET):
        groups.append("ret")
    mnemonic = raw.mnemonic.lower()
    op_types = (
        (ARM64_OP_IMM, ARM64_OP_MEM)
        if analyzer.image.bits == 64
        else (ARM_OP_IMM, ARM_OP_MEM)
    )
    imm_type, mem_type = op_types
    target = None
    memory_refs: list[int] = []
    scalar_refs: list[int] = []
    mask = (1 << analyzer.image.bits) - 1
    for operand in getattr(raw, "operands", ()):
        if operand.type == imm_type:
            value = int(operand.imm) & mask
            if "call" in groups or "jump" in groups:
                if target is None:
                    target = _normalize_target(analyzer, value)
            elif _is_address(analyzer, value):
                scalar_refs.append(value)
        elif operand.type == mem_type:
            memory = operand.mem
            base_name = raw.reg_name(getattr(memory, "base", 0)).lower()
            if base_name == "pc":
                if analyzer.image.bits == 64:
                    pc = raw.address
                elif thumb:
                    pc = (raw.address + 4) & ~3
                else:
                    pc = raw.address + 8
                ref = (pc + int(memory.disp)) & mask
                if _is_address(analyzer, ref):
                    memory_refs.append(ref)
            elif not getattr(memory, "base", 0) and int(memory.disp) >= 0:
                ref = int(memory.disp) & mask
                if _is_address(analyzer, ref):
                    memory_refs.append(ref)
    if analyzer.image.bits == 32 and "jump" not in groups:
        try:
            _registers_read, registers_written = raw.regs_access()
            if any(
                raw.reg_name(register).lower() == "pc" for register in registers_written
            ):
                groups.append("jump")
        except Exception:
            pass
    if "call" in groups and "jump" in groups:
        groups.remove("jump")
    if mnemonic in _RETURN_MNEMONICS:
        if "ret" not in groups:
            groups.append("ret")
        if "jump" in groups:
            groups.remove("jump")
    elif mnemonic in {"bx", "bxj"} and raw.op_str.strip().lower() in {"lr", "r14"}:
        if "ret" not in groups:
            groups.append("ret")
        if "jump" in groups:
            groups.remove("jump")
    elif mnemonic.startswith("pop") and ("pc" in raw.op_str.lower()):
        if "ret" not in groups:
            groups.append("ret")
        if "jump" in groups:
            groups.remove("jump")
    elif mnemonic in {"mov", "movs"} and raw.op_str.lower().replace(" ", "") in {
        "pc,lr",
        "pc,r14",
    }:
        if "ret" not in groups:
            groups.append("ret")
        if "jump" in groups:
            groups.remove("jump")
    return Instruction(
        address=raw.address,
        size=raw.size,
        raw=bytes(raw.bytes),
        mnemonic=raw.mnemonic,
        op_str=raw.op_str,
        groups=tuple(groups),
        branch_target=target,
        thumb=thumb,
        memory_references=tuple(dict.fromkeys(memory_refs)),
        scalar_references=tuple(dict.fromkeys(scalar_refs)),
    )


def _normalize_target(analyzer, target: int) -> int:
    if analyzer.image.bits == 32:
        return target & ~1
    return target


def _is_address(analyzer, value: int) -> bool:
    return any(section.contains(value) for section in analyzer.image.sections)


def _record_xrefs(analyzer, instruction: Instruction) -> None:
    targets = []
    if instruction.branch_target is not None:
        kind = (
            "call"
            if instruction.is_call
            else "conditional jump" if instruction.is_conditional_jump else "jump"
        )
        targets.append((instruction.branch_target, kind))
    targets.extend((item, "memory") for item in instruction.memory_references)
    targets.extend((item, "scalar") for item in instruction.scalar_references)
    for target, kind in targets:
        key = (instruction.address, target, kind)
        if key in analyzer._xref_keys:
            continue
        analyzer._xref_keys.add(key)
        xref = Xref(*key)
        analyzer.xrefs.append(xref)
        analyzer.xrefs_by_target[target].append(xref)
        analyzer.xrefs_by_source[instruction.address].append(xref)


def _add_seed(analyzer, address: int, name: str, source: str) -> None:
    address = _normalize_target(analyzer, address)
    if address in analyzer.instructions:
        analyzer.function_seeds.setdefault(address, (name, source))


def _find_seeds(analyzer) -> None:
    image = analyzer.image
    if image.entrypoint is not None:
        _add_seed(analyzer, image.entrypoint, "entry", "entry point")
    for symbol in (*image.symbols, *image.exports):
        if symbol.imported or not symbol.name or symbol.name.startswith("$"):
            continue
        _add_seed(analyzer, symbol.address, symbol.name, "symbol")
    for instruction in analyzer.instructions.values():
        if instruction.is_call and instruction.branch_target is not None:
            _add_seed(
                analyzer,
                instruction.branch_target,
                f"FUN_{instruction.branch_target:X}",
                "direct call",
            )
    for address, _end in getattr(image, "pe_exception_function_ranges", ()):
        _add_seed(
            analyzer,
            address,
            analyzer._name_by_address.get(address, ""),
            "PE ARM exception directory",
        )
    # ARM functions are often only named in the dynamic symbol table; ensure
    # those names survive normalization of the Thumb pointer bit.
    for symbol in (*image.symbols, *image.exports):
        if symbol.name and symbol.address & 1:
            analyzer._name_by_address.setdefault(symbol.address & ~1, symbol.name)


def _discover_thumb_switch_helpers(analyzer) -> None:
    """Name exact Thumb-1 switch dispatch helpers from Ghidra's pattern XML.

    The ARM switch-pattern list declares these five routines with ``funcstart``
    labels and a Thumb context. They are matched by their fully decoded
    instruction/operand sequence rather than copying the XML bit-mask parser.
    """
    if analyzer.image.bits != 32:
        return
    patterns = {
        "__gnu_thumb1_case_si": (
            ("push", "{r0,r1}"),
            ("mov", "r1,lr"),
            ("adds", "r1,#2"),
            ("lsrs", "r1,r1,#2"),
            ("lsls", "r0,r0,#2"),
            ("lsls", "r1,r1,#2"),
            ("ldr", "r0,[r1,r0]"),
            ("adds", "r0,r0,r1"),
            ("mov", "lr,r0"),
            ("pop", "{r0,r1}"),
            ("mov", "pc,lr"),
        ),
        "__gnu_thumb1_case_uqi": (
            ("push", "{r1}"),
            ("mov", "r1,lr"),
            ("lsrs", "r1,r1,#1"),
            ("lsls", "r1,r1,#1"),
            ("ldrb", "r1,[r1,r0]"),
            ("lsls", "r1,r1,#1"),
            ("add", "lr,r1"),
            ("pop", "{r1}"),
            ("bx", "lr"),
        ),
        "__gnu_thumb1_case_sqi": (
            ("push", "{r1}"),
            ("mov", "r1,lr"),
            ("lsrs", "r1,r1,#1"),
            ("lsls", "r1,r1,#1"),
            ("ldrsb", "r1,[r1,r0]"),
            ("lsls", "r1,r1,#1"),
            ("add", "lr,r1"),
            ("pop", "{r1}"),
            ("bx", "lr"),
        ),
        "__gnu_thumb1_case_shi": (
            ("push", "{r0,r1}"),
            ("mov", "r1,lr"),
            ("lsrs", "r1,r1,#1"),
            ("lsls", "r0,r0,#1"),
            ("lsls", "r1,r1,#1"),
            ("ldrsh", "r1,[r1,r0]"),
            ("lsls", "r1,r1,#1"),
            ("add", "lr,r1"),
            ("pop", "{r0,r1}"),
            ("bx", "lr"),
        ),
        "__gnu_thumb1_case_uhi": (
            ("push", "{r0,r1}"),
            ("mov", "r1,lr"),
            ("lsrs", "r1,r1,#1"),
            ("lsls", "r0,r0,#1"),
            ("lsls", "r1,r1,#1"),
            ("ldrh", "r1,[r1,r0]"),
            ("lsls", "r1,r1,#1"),
            ("add", "lr,r1"),
            ("pop", "{r0,r1}"),
            ("bx", "lr"),
        ),
    }
    instructions = sorted(analyzer.instructions.values(), key=lambda item: item.address)
    for name, signature in patterns.items():
        size = len(signature)
        for start in range(len(instructions) - size + 1):
            sequence = instructions[start : start + size]
            if not sequence[0].thumb or any(
                right.address != left.next_address
                for left, right in zip(sequence, sequence[1:])
            ):
                continue
            actual = tuple(
                (item.mnemonic.lower(), re.sub(r"\s+", "", item.op_str.lower()))
                for item in sequence
            )
            expected = tuple(
                (mnemonic, re.sub(r"\s+", "", operands))
                for mnemonic, operands in signature
            )
            if actual != expected:
                continue
            address = sequence[0].address
            analyzer.function_seeds.setdefault(address, (name, "Ghidra switch pattern"))
            analyzer._name_by_address.setdefault(address, name)
            break


def _discover_aarch64_windows_helpers(analyzer) -> None:
    """Recognize Windows security-cookie helpers from AARCH64_win_patterns.xml."""
    if analyzer.image.format != "PE" or analyzer.image.bits != 64:
        return
    patterns = {
        "__security_push_cookie": (
            ("sub", r"sp,sp,#(?:0x10|16)"),
            ("adrp", r"x17,#(?:0x[0-9a-f]+|[0-9]+)"),
            ("ldr", r"x17,\[x17,#(?:0x[0-9a-f]+|[0-9]+)\]"),
            ("sub", r"x17,sp,x17"),
            ("str", r"x17,\[sp,#(?:0x8|8)\]"),
            ("ret", r"(?:|x30)"),
        ),
        "__security_pop_cookie": (
            ("adrp", r"x17,#(?:0x[0-9a-f]+|[0-9]+)"),
            ("ldr", r"x16,\[sp,#(?:0x8|8)\]"),
            ("ldr", r"x17,\[x17,#(?:0x[0-9a-f]+|[0-9]+)\]"),
            ("sub", r"x16,sp,x16"),
            ("cmp", r"x16,x17"),
            ("b.ne", r"#(?:0x[0-9a-f]+|[0-9]+)"),
            ("add", r"sp,sp,#(?:0x10|16)"),
            ("ret", r"(?:|x30)"),
            ("nop", ""),
        ),
    }
    instructions = sorted(analyzer.instructions.values(), key=lambda item: item.address)
    for name, signature in patterns.items():
        size = len(signature)
        for start in range(len(instructions) - size + 1):
            sequence = instructions[start : start + size]
            if any(
                right.address != left.next_address
                for left, right in zip(sequence, sequence[1:])
            ):
                continue
            actual = tuple(
                (item.mnemonic.lower(), re.sub(r"\s+", "", item.op_str.lower()))
                for item in sequence
            )
            expected = tuple(
                (mnemonic, expression) for mnemonic, expression in signature
            )
            if any(
                actual_mnemonic != mnemonic
                or re.fullmatch(expression, operands, re.I) is None
                for (actual_mnemonic, operands), (mnemonic, expression) in zip(
                    actual, expected
                )
            ):
                continue
            address = sequence[0].address
            analyzer.function_seeds.setdefault(
                address, (name, "Ghidra AArch64 Windows pattern")
            )
            analyzer._name_by_address.setdefault(address, name)
            break


def _recover_thumb_switch_callfixups(analyzer) -> None:
    """Port bounded Thumb switch-callfixup layouts from ARM.cspec.

    This recognizes inline tables following calls to Ghidra's named GNU
    Thumb-1 helpers. It requires a nearby CMP/conditional guard, a bounded
    table within executable file-backed bytes, and executable decoded targets.
    It does not evaluate arbitrary p-code callfixups or the more complex
    ``switch8_r3`` helper.
    """
    if analyzer.image.bits != 32:
        return
    helper_specs = {
        "__gnu_thumb1_case_uqi": (1, False, 2),
        "switch8_r0": (1, False, 2),
        "__gnu_thumb1_case_sqi": (1, True, 2),
        "switchS8_r0": (1, True, 2),
        "__gnu_thumb1_case_shi": (2, True, 2),
        "switch16_shi_r0": (2, True, 2),
        "__gnu_thumb1_case_uhi": (2, False, 2),
        "switch16_uhi_r0": (2, False, 2),
        "__gnu_thumb1_case_si": (4, True, 4),
        "switch32_si_r0": (4, True, 4),
    }
    instructions = sorted(analyzer.instructions.values(), key=lambda item: item.address)
    tables = []
    data_ranges = []
    byteorder = "big" if analyzer._arm_big_endian else "little"
    for index, call in enumerate(instructions):
        if not call.is_call or call.branch_target is None:
            continue
        seed = analyzer.function_seeds.get(call.branch_target)
        helper_name = (seed[0] if seed else "") or analyzer._name_by_address.get(
            call.branch_target, ""
        )
        specification = helper_specs.get(helper_name)
        if specification is None:
            continue
        entry_size, signed, scale = specification
        if not any(
            item.is_conditional_jump
            for item in instructions[max(0, index - 12) : index]
        ):
            continue
        count = _arm_switch_entry_count(instructions, index, "r0")
        if count is None:
            continue
        table_address = call.next_address
        if entry_size == 4:
            table_address = (table_address + 3) & ~3
        section = analyzer.image.section_at(table_address, file_backed=True)
        if section is None or not section.executable:
            continue
        try:
            raw_table = analyzer.image.read_memory(table_address, count * entry_size)
        except ValueError:
            continue
        targets = []
        for offset in range(0, len(raw_table), entry_size):
            displacement = int.from_bytes(
                raw_table[offset : offset + entry_size], byteorder, signed=signed
            )
            targets.append((call.next_address + displacement * scale) & ~1)
        target_tuple = tuple(targets)
        table_end = table_address + count * entry_size
        if any(
            table_address <= target < table_end
            or target & 1
            or not _is_executable_address(analyzer.image, target)
            or (
                (
                    analyzer._active_analysis_ranges is None
                    or any(
                        start <= target < end
                        for start, end in analyzer._active_analysis_ranges
                    )
                )
                and target not in analyzer.instructions
            )
            for target in target_tuple
        ):
            continue
        tables.append(
            AddressTable(
                table_address,
                section.name,
                entry_size,
                target_tuple,
                jump_sources=(call.address,),
            )
        )
        data_ranges.append((table_address, table_end))
        analyzer.instructions[call.address] = replace(
            call, computed_targets=target_tuple
        )
        for target in target_tuple:
            _record_arm_xref(analyzer, call.address, target, "computed jump")
        for entry_index, target in enumerate(target_tuple):
            _record_arm_xref(
                analyzer, table_address + entry_index * entry_size, target, "table"
            )
    _finalize_recovered_tables(analyzer, tables, data_ranges)


def _promote_arm_tail_branch_targets(analyzer) -> None:
    """Seed decoded targets of symbol/entrypoint tail-branch thunks."""
    for start in tuple(analyzer.function_seeds):
        address = start
        for _ in range(6):
            instruction = analyzer.instructions.get(address)
            if instruction is None:
                break
            mnemonic = instruction.mnemonic.lower()
            if (
                mnemonic in {"nop", "bti", "adr", "adrp", "add", "ldr"}
                and not instruction.is_jump
            ) or (mnemonic == "stp" and _aarch64_saves_link_register(instruction)):
                address = instruction.next_address
                continue
            if (
                instruction.is_jump
                and not instruction.is_conditional_jump
                and instruction.branch_target is not None
                and instruction.branch_target != start
                and instruction.branch_target in analyzer.instructions
            ):
                analyzer.function_seeds.setdefault(
                    instruction.branch_target,
                    (
                        analyzer._name_by_address.get(
                            instruction.branch_target,
                            f"FUN_{instruction.branch_target:X}",
                        ),
                        "direct thunk target",
                    ),
                )
            break


def _aarch64_prologue_kind(instruction: Instruction):
    """Recognize stack-save patterns used by Ghidra's AArch64 XML patterns."""
    mnemonic = instruction.mnemonic.lower()
    operands = instruction.op_str.strip()
    if mnemonic == "stp" and re.fullmatch(
        r"(?:x\d+|d\d+|q\d+),\s*(?:x\d+|d\d+|q\d+),\s*"
        r"\[sp,\s*#-?(?:0x[0-9a-f]+|[0-9]+)\]!",
        operands,
        re.I,
    ):
        if operands.lower().replace(" ", "").startswith("x29,x30,"):
            return "AARCH64 stp x29,x30,[sp,#-imm]! prologue", "medium", 3
        return "AARCH64 stp register pair,[sp,#-imm]! prologue", "medium", 3
    if mnemonic in {"str", "stp"} and re.fullmatch(
        r"x30(?:,\s*xzr)?,\s*\[sp,\s*#-(?:0x[0-9a-f]+|[0-9]+)\]!",
        operands,
        re.I,
    ):
        return "AARCH64 link-register stack save prologue", "medium", 3
    return None


def _aarch64_saves_link_register(instruction: Instruction) -> bool:
    return instruction.mnemonic.lower() == "stp" and bool(
        re.fullmatch(
            r"(?:x29,\s*x30|x\d+,\s*x30|x30,\s*xzr),\s*"
            r"\[sp(?:,\s*#-?(?:0x[0-9a-f]+|[0-9]+))?\]!?",
            instruction.op_str.strip(),
            re.I,
        )
    )


def _arm32_saves_link_register(instruction: Instruction) -> bool:
    mnemonic = instruction.mnemonic.lower()
    operands = instruction.op_str.lower().replace(" ", "")
    stack_list = (
        mnemonic.startswith("push")
        or (mnemonic in {"stmdb", "stmfd"} and operands.startswith("sp!,"))
    ) and ("lr" in operands or "r14" in operands)
    stores_lr = mnemonic == "str" and re.fullmatch(
        r"(?:lr|r14),\s*\[sp,\s*#-(?:0x[0-9a-f]+|[0-9]+)\]!",
        instruction.op_str.strip(),
        re.I,
    )
    return bool(stack_list or stores_lr)


def _discover_arm_prologues(analyzer) -> None:
    """Port a deliberately small subset of Ghidra's ARM function patterns.

    Ghidra's XML pattern engine handles context bits, pre/post patterns and
    pseudo-disassembly. Here we recognize high-signal stack-frame instructions
    at decoded boundaries, then require a preceding control-flow boundary and a
    short contiguous code run before adding a lower-confidence seed.
    """
    addresses = analyzer.instruction_addresses
    discovered: list[FunctionStartCandidate] = []
    for index, address in enumerate(addresses):
        if address in analyzer.function_seeds or index == 0:
            continue
        instruction = analyzer.instructions[address]
        operands = instruction.op_str.lower().replace(" ", "")
        mnemonic = instruction.mnemonic.lower()
        if analyzer.image.bits == 64:
            prologue = _aarch64_prologue_kind(instruction)
            if (
                prologue is None
                and mnemonic == "sub"
                and re.fullmatch(
                    r"sp,\s*sp,\s*#(?:0x[0-9a-f]+|[0-9]+)",
                    instruction.op_str.strip(),
                    re.I,
                )
                and index + 1 < len(addresses)
            ):
                next_instruction = analyzer.instructions[addresses[index + 1]]
                if (
                    next_instruction.address == instruction.next_address
                    and _aarch64_saves_link_register(next_instruction)
                ):
                    prologue = (
                        "AARCH64 sub sp; save x29/x30 stack prologue",
                        "high",
                        4,
                    )
            if prologue is None and mnemonic in {"paciasp", "pacibsp", "bti"}:
                next_index = index + 1
                if next_index >= len(addresses):
                    continue
                next_instruction = analyzer.instructions[addresses[next_index]]
                if next_instruction.address != instruction.next_address:
                    continue
                if mnemonic == "bti":
                    prologue = _aarch64_prologue_kind(next_instruction)
                elif (
                    next_instruction.mnemonic.lower() == "sub"
                    and re.fullmatch(
                        r"sp,\s*sp,\s*#(?:0x[0-9a-f]+|[0-9]+)",
                        next_instruction.op_str.strip(),
                        re.I,
                    )
                ) or _aarch64_prologue_kind(next_instruction):
                    prologue = (
                        f"AARCH64 {mnemonic} stack prologue",
                        "high",
                        3,
                    )
            if prologue is None:
                continue
            pattern, confidence, minimum_run = prologue
            if instruction.mnemonic.lower() == "stp" and operands.replace(
                " ", ""
            ).startswith("x29,x30,[sp,"):
                has_frame_pointer_setup = (
                    index + 1 < len(addresses)
                    and analyzer.instructions[addresses[index + 1]].address
                    == instruction.next_address
                    and analyzer.instructions[addresses[index + 1]].mnemonic.lower()
                    == "mov"
                    and analyzer.instructions[addresses[index + 1]]
                    .op_str.lower()
                    .replace(" ", "")
                    == "x29,sp"
                )
                if has_frame_pointer_setup:
                    confidence = "high"
        else:
            stack_save = _arm32_saves_link_register(instruction)
            paired_allocation = False
            if (
                not stack_save
                and mnemonic == "sub"
                and re.fullmatch(
                    r"sp,\s*sp,\s*#(?:0x[0-9a-f]+|[0-9]+)",
                    instruction.op_str.strip(),
                    re.I,
                )
                and index + 1 < len(addresses)
            ):
                next_instruction = analyzer.instructions[addresses[index + 1]]
                paired_allocation = (
                    next_instruction.address == instruction.next_address
                    and _arm32_saves_link_register(next_instruction)
                )
            if not stack_save and not paired_allocation:
                continue
            if paired_allocation:
                pattern = "ARM sub sp; push/stmdb stack frame saving lr"
                confidence = "high"
                minimum_run = 4
            else:
                pattern = (
                    "ARM str lr,[sp,#-imm]! stack frame"
                    if mnemonic == "str"
                    else "ARM push/stmdb stack frame saving lr"
                )
                confidence = "medium"
                minimum_run = 4
        # The previous instruction must end exactly here and be terminal; this
        # filters most mid-function stack saves without rejecting section starts.
        previous = analyzer.instructions[addresses[index - 1]]
        if previous.next_address != address:
            continue
        if not (
            previous.is_return
            or previous.is_trap
            or (previous.is_jump and not previous.is_conditional_jump)
        ):
            continue
        cursor = address
        valid = 0
        for next_address in addresses[index : index + minimum_run]:
            item = analyzer.instructions[next_address]
            if next_address != cursor:
                break
            valid += 1
            cursor = item.next_address
        if valid < minimum_run:
            continue
        source = f"Ghidra pattern: {pattern}"
        analyzer.function_seeds[address] = (f"FUN_{address:X}", source)
        discovered.append(
            FunctionStartCandidate(address, pattern, analyzer.image.bits, confidence)
        )
    analyzer.function_start_candidates.extend(discovered)


def _recover_functions(analyzer) -> None:
    starts = set(analyzer.function_seeds)
    owners: dict[int, int] = {}
    for start in sorted(starts):
        name, source = analyzer.function_seeds[start]
        body: dict[int, Instruction] = {}
        pending = deque([start])
        while pending and len(body) < 100_000:
            pc = pending.popleft()
            while len(body) < 100_000:
                instruction = analyzer.instructions.get(pc)
                if instruction is None or pc in body:
                    break
                if pc in owners and owners[pc] != start:
                    break
                if pc in starts and pc != start:
                    break
                body[pc] = instruction
                next_pc = instruction.next_address
                if instruction.is_return or instruction.is_trap:
                    break
                if instruction.is_call and instruction.computed_targets:
                    for target in instruction.computed_targets:
                        if target in analyzer.instructions and (
                            target == start or target not in starts
                        ):
                            pending.append(target)
                    break
                if instruction.is_jump:
                    targets = instruction.computed_targets
                    if instruction.branch_target is not None:
                        targets = (*targets, instruction.branch_target)
                    for target in targets:
                        if target in analyzer.instructions and (
                            target == start or target not in starts
                        ):
                            pending.append(target)
                    if instruction.is_conditional_jump:
                        pc = next_pc
                        continue
                    break
                pc = next_pc
        ordered = [body[address] for address in sorted(body)]
        if not ordered:
            continue
        thunk_target, thunk_name = _classify_arm_thunk(analyzer, start, ordered)
        if thunk_target is not None:
            branch_index = next(
                index
                for index, item in enumerate(ordered)
                if item.is_jump and item.branch_target == thunk_target
            )
            ordered = ordered[: branch_index + 1]
        function = Function(
            start,
            analyzer._user_or_symbol_name(start, name or f"FUN_{start:X}"),
            ordered,
            source=source,
            is_thunk=thunk_target is not None or thunk_name is not None,
            thunk_target=thunk_target,
            thunk_target_name=thunk_name,
        )
        function.blocks = _build_blocks(ordered)
        analyzer.functions[start] = function
        for address in body:
            owners.setdefault(address, start)


def _classify_arm_thunk(analyzer, start: int, body: list[Instruction]):
    """Recognize direct tail-branch thunks and AArch64 ELF GOT stubs.

    This intentionally does not follow arbitrary register dataflow: the ELF
    stub must match Ghidra's bounded ``adrp; ldr; add; br`` pattern exactly and
    resolve to a loader-known import slot.
    """
    code = list(body)
    while code and code[0].mnemonic.lower() in {"nop", "bti"}:
        code.pop(0)
    if (
        code
        and len(code) <= 6
        and code[-1].is_jump
        and not code[-1].is_conditional_jump
        and code[-1].branch_target is not None
        and code[-1].branch_target != start
        and all(
            item.mnemonic.lower() in {"adr", "adrp", "add", "ldr"} for item in code[:-1]
        )
    ):
        target = code[-1].branch_target
        return target, analyzer._name_by_address.get(target)

    if analyzer.image.bits != 64:
        return None, None
    if code and code[0].mnemonic.lower() == "stp":
        operands = code[0].op_str.lower().replace(" ", "")
        if re.fullmatch(r"x16,x30,\[sp,#-0x[0-9a-f]+\]!", operands):
            code.pop(0)
    if len(code) != 4:
        return None, None
    adrp, load, add, branch = code
    adrp_match = re.fullmatch(r"(x\d+),\s*#(?:0x[0-9a-f]+|\d+)", adrp.op_str, re.I)
    load_match = re.fullmatch(
        r"(x\d+),\s*\[\s*(x\d+)\s*,\s*#(0x[0-9a-f]+|\d+)\s*\]",
        load.op_str,
        re.I,
    )
    add_match = re.fullmatch(
        r"(x\d+),\s*(x\d+),\s*#(0x[0-9a-f]+|\d+)", add.op_str, re.I
    )
    branch_match = re.fullmatch(r"x\d+", branch.op_str.strip(), re.I)
    if (
        adrp.mnemonic.lower() != "adrp"
        or load.mnemonic.lower() != "ldr"
        or add.mnemonic.lower() != "add"
        or branch.mnemonic.lower() != "br"
        or adrp_match is None
        or load_match is None
        or add_match is None
        or branch_match is None
        or len(adrp.scalar_references) != 1
    ):
        return None, None
    page_register = adrp_match.group(1).lower()
    destination, load_base, load_offset = load_match.groups()
    add_destination, add_base, add_offset = add_match.groups()
    if not (
        load_base.lower() == page_register
        and add_destination.lower() == page_register
        and add_base.lower() == page_register
        and destination.lower() == branch_match.group(0).lower()
    ):
        return None, None
    page = adrp.scalar_references[0]
    slot = page + int(load_offset, 0)
    if page + int(add_offset, 0) != slot:
        return None, None
    name = analyzer.image.import_slots.get(slot)
    if not name:
        return None, None
    _record_arm_xref(analyzer, branch.address, slot, "thunk import")
    return None, name


def _build_blocks(instructions: list[Instruction]) -> list[BasicBlock]:
    ordered = sorted(instructions, key=lambda item: item.address)
    if not ordered:
        return []
    members = {item.address for item in ordered}
    boundaries = {ordered[0].address}
    for item in ordered:
        if item.is_jump or (item.is_call and item.computed_targets):
            for target in item.computed_targets:
                if target in members:
                    boundaries.add(target)
            if item.is_jump and item.branch_target in members:
                boundaries.add(item.branch_target)
            if item.is_jump and item.next_address in members:
                boundaries.add(item.next_address)
    chunks: list[list[Instruction]] = []
    current: list[Instruction] = []
    for item in ordered:
        if current and item.address in boundaries:
            chunks.append(current)
            current = []
        current.append(item)
        if (
            item.is_return
            or item.is_trap
            or (item.is_jump and not item.is_conditional_jump)
            or (item.is_call and item.computed_targets)
        ):
            chunks.append(current)
            current = []
    if current:
        chunks.append(current)
    starts = {chunk[0].address for chunk in chunks}
    blocks = []
    for chunk in chunks:
        last = chunk[-1]
        successors = []
        if last.is_jump or (last.is_call and last.computed_targets):
            successors.extend(
                target for target in last.computed_targets if target in starts
            )
            if last.is_jump and last.branch_target in starts:
                successors.append(last.branch_target)
            if last.is_conditional_jump and last.next_address in starts:
                successors.append(last.next_address)
        elif not last.is_return and not last.is_trap and last.next_address in starts:
            successors.append(last.next_address)
        blocks.append(
            BasicBlock(chunk[0].address, tuple(chunk), tuple(dict.fromkeys(successors)))
        )
    return blocks
