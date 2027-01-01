"""First-stage ARM32/AArch64 static-analysis backend.

This deliberately provides disassembly, direct control-flow/xrefs, and
conservative function recovery.  The x86-specific prototype and decompiler
passes are not run on ARM until their register/dataflow assumptions have been
ported as well.
"""

from __future__ import annotations

import re
import sys
from collections import defaultdict, deque
from dataclasses import replace

from .function_starts import FunctionStartCandidate, pattern_pair_context_allows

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

#: Pesos de las fases del análisis ARM/AArch64 para el progreso.
_ARM_ANALYSIS_PHASES = {
    "índices": 1.0,
    "desensamblado": 55.0,
    "tablas de salto": 8.0,
    "semillas": 6.0,
    "prólogos y patrones": 10.0,
    "funciones": 20.0,
}


def _progress_of(analyzer):
    """Tracker de progreso del analyzer (mudo si no se configuró)."""
    tracker = getattr(analyzer, "_progress", None)
    if tracker is None:
        from .progress import ProgressTracker

        tracker = ProgressTracker()
        analyzer._progress = tracker
    return tracker


from .model import (
    ARMLandingPad,
    ARMUnwindInfo,
    AddressTable,
    BasicBlock,
    Function,
    Instruction,
    Xref,
)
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
    analyzer._placeholder_fixed = set()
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
    _tracker = _progress_of(analyzer)
    _tracker.declare(_ARM_ANALYSIS_PHASES)
    _tracker.begin("índices")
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

    _tracker.begin("desensamblado")
    _disassemble(analyzer)
    _tracker.begin("tablas de salto")
    if is_arm32:
        _recover_arm32_jump_tables(analyzer)
        _recover_arm32_pc_literal_branches(analyzer)
    else:
        _recover_aarch64_jump_tables(analyzer)
    _recover_arm_register_branches(analyzer)
    _tracker.begin("semillas")
    analyzer.instruction_addresses = sorted(analyzer.instructions)
    _find_seeds(analyzer)
    _discover_thumb_switch_helpers(analyzer)
    _discover_arm_switch8_helpers(analyzer)
    _discover_aarch64_windows_helpers(analyzer)
    if is_arm32:
        _recover_thumb_switch_callfixups(analyzer)
        _recover_switch8_callfixups(analyzer)
        analyzer.instruction_addresses = sorted(analyzer.instructions)
    _promote_arm_tail_branch_targets(analyzer)
    _tracker.begin("prólogos y patrones")
    _discover_arm_prologues(analyzer)
    _discover_pointer_function_starts(analyzer)
    _discover_arm_exidx_functions(analyzer)
    _tracker.begin("funciones")
    _recover_functions(analyzer)
    # FunctionStartPatterns de Ghidra: la tabla completa portada también se
    # aplica en ARM/AArch64 (ARM_BE/LE_patterns.xml, AARCH64_LE_patterns.xml).
    # Sin esta llamada los prólogos stmdb/stp que Ghidra marca no aparecían
    # (verificado con el diferencial Ghidra 12.2: arm32 stmdb y a64 stp;mov).
    analyzer._discover_pattern_function_starts()
    # Subroutine References (FunctionAnalyzer de Ghidra): funciones en los
    # destinos de call, iterado hasta punto fijo (cada función nueva trae
    # instrucciones cuyos calls siembran más funciones).
    while _promote_subroutine_references(analyzer):
        _recover_functions(analyzer)
    analyzer.resynced_flow_boundaries = 0
    analyzer.noreturn_catalog = None
    analyzer._catalog_noreturns = set()
    _tracker.finish()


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
    _tracker = _progress_of(analyzer)
    _requested = analyzer._active_analysis_ranges
    _total_bytes = 0
    for _section in analyzer.image.executable_sections:
        _ss = _section.start
        _se = _ss + len(_section.data)
        if _requested is None:
            _total_bytes += len(_section.data)
        else:
            _total_bytes += sum(
                min(_se, end) - max(_ss, start)
                for start, end in _requested
                if start < _se and _ss < end
            )
    _done_bytes = 0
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
                if analyzer._arm_big_endian and analyzer.image.format == "ELF":
                    # Comportamiento verificado contra Ghidra 12.2 vivo:
                    # su loader trata las palabras de código de un ELF
                    # aarch64_be como little-endian en fichero (las de
                    # zig vienen así y Ghidra las desensambla bien con
                    # AARCH64:BE; un fichero con palabras ya en orden BE
                    # da halt_baddata). El mini normaliza igual: invierte
                    # cada palabra de 4B solo para el desensamblado, de
                    # modo que Capstone (BE) y el wrapper SLEIGH (que
                    # revierte para pypcode) ven palabras BE.
                    data = b"".join(
                        data[i : i + 4][::-1] for i in range(0, len(data), 4)
                    )
                _decode_range(
                    analyzer,
                    data,
                    start,
                    start,
                    end,
                    False,
                    _pb_base=_done_bytes,
                    _pb_total=_total_bytes,
                    _pb_label=section.name,
                )
                _done_bytes += len(data)
                _tracker.advance(_done_bytes, _total_bytes, section.name)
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
                    _decode_range(
                        analyzer,
                        data,
                        start,
                        start,
                        end,
                        thumb,
                        _pb_base=_done_bytes,
                        _pb_total=_total_bytes,
                        _pb_label=section.name,
                    )
                    _done_bytes += len(data)
                    _tracker.advance(_done_bytes, _total_bytes, section.name)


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
            count = _arm_switch_entry_count(
                instructions,
                index,
                index_register,
                read_word=lambda address: int.from_bytes(
                    analyzer.image.read_memory(address, 4), byteorder
                ),
            )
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
            count = _arm_switch_entry_count(
                instructions,
                index,
                index_register,
                read_word=lambda address: int.from_bytes(
                    analyzer.image.read_memory(address, 4), byteorder
                ),
            )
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
                instructions,
                sequence_start,
                index_register,
                read_word=lambda address: int.from_bytes(
                    analyzer.image.read_memory(address, 4),
                    "big" if analyzer._arm_big_endian else "little",
                ),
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


def _aarch64_switch_entry_count(
    instructions, sequence_start: int, index_register: str, read_word=None
):
    index_register = index_register.lower()
    normalized_register = re.sub(r"^[wx]", "", index_register)
    comparison = re.compile(r"(?:w|x)(\d+)\s*,\s*#(0x[0-9a-f]+|\d+)", re.I)
    comparison_reg = re.compile(r"(?:w|x)(\d+)\s*,\s*([wx]\d+)\s*$", re.I)
    load_re = re.compile(r"(?:w|x)(\d+)\s*,\s*#(0x[0-9a-f]+|\d+)\s*$", re.I)
    for cursor in range(sequence_start - 1, max(-1, sequence_start - 25), -1):
        item = instructions[cursor]
        if item.mnemonic.lower() != "cmp":
            if item.is_return or (item.is_jump and not item.is_conditional_jump):
                break
            continue
        maximum = None
        match = comparison.fullmatch(item.op_str.strip())
        if match and match.group(1) == normalized_register:
            maximum = int(match.group(2), 0)
        else:
            register_match = comparison_reg.fullmatch(item.op_str.strip())
            if register_match and register_match.group(1) == normalized_register:
                # ``cmp xN, xM`` with the bound moved into xM first
                # (``mov xM, #imm``/``movz``/``movk``): common when the
                # limit does not fit the compare's immediate field.
                source = register_match.group(2).lower()
                movk_re = re.compile(
                    r"(?:w|x)(\d+)\s*,\s*#(0x[0-9a-f]+|\d+)"
                    r"(?:\s*,\s*lsl\s*#(\d+))?\s*$",
                    re.I,
                )
                partial = 0
                bias = 0
                target = source
                copies = 0
                copy_re = re.compile(r"(?:w|x)(\d+)\s*,\s*([wx]\d+)\s*$", re.I)
                add_re = re.compile(
                    r"(?:w|x)(\d+)\s*,\s*([wx]\d+)\s*,\s*"
                    r"#(0x[0-9a-f]+|\d+)(?:\s*,\s*lsl\s*#\d+)?\s*$",
                    re.I,
                )
                for look in range(cursor - 1, max(-1, cursor - 9), -1):
                    loaded = instructions[look]
                    if not loaded.op_str.strip().lower().startswith(target + ","):
                        continue
                    if loaded.mnemonic.lower() == "movk":
                        movk_match = movk_re.fullmatch(loaded.op_str.strip())
                        if movk_match:
                            partial |= int(movk_match.group(2), 0) << int(
                                movk_match.group(3) or 0
                            )
                            continue
                    load_match = load_re.fullmatch(loaded.op_str.strip())
                    copy_match = copy_re.fullmatch(loaded.op_str.strip())
                    add_match = add_re.fullmatch(loaded.op_str.strip())
                    mnemonic = loaded.mnemonic.lower()
                    if (
                        mnemonic in {"add", "sub"}
                        and add_match
                        and add_match.group(1) is not None
                        and copies < 3
                    ):
                        # ``add/sub xN, xM, #imm``: accumulate the bias and
                        # keep following the composite chain.
                        amount = int(add_match.group(3), 0)
                        bias += amount if mnemonic == "add" else -amount
                        target = add_match.group(2).lower()
                        copies += 1
                        continue
                    if (
                        mnemonic == "mov"
                        and copy_match
                        and not load_match
                        and copies < 3
                    ):
                        # ``mov xN, xM``: follow the copy chain.
                        target = copy_match.group(2).lower()
                        copies += 1
                        continue
                    if (
                        mnemonic in {"mov", "movz"}
                        and load_match
                    ):
                        maximum = (int(load_match.group(2), 0) | partial) + bias
                        break
                    if (
                        mnemonic == "ldr"
                        and read_word is not None
                        and loaded.memory_references
                    ):
                        # ``ldr wN, =imm``: the bound comes from a literal
                        # pool word (symmetric to the ARM resolver).
                        try:
                            value = read_word(loaded.memory_references[0])
                        except Exception:
                            value = None
                        if value is not None:
                            maximum = (value | partial) + bias
                        break
                    break
        if maximum is None:
            continue
        guard_mnemonics = {
            previous.mnemonic.lower()
            for previous in instructions[cursor + 1 : sequence_start]
            if previous.is_conditional_jump
        }
        if guard_mnemonics & {"b.hi", "b.gt"}:
            count = maximum + 1
        elif guard_mnemonics & {"b.hs", "b.ge"}:
            count = maximum
        else:
            return None
        return count if 2 <= count <= 512 else None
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


_CONSTANT_FLOW_WINDOW = 8

# Harmless address-formation instructions allowed before a tail branch when
# classifying a jump thunk (extended from Ghidra's ARM pattern prefixes to
# cover movw/movt address materialization resolved by the window scan).
_THUNK_PREFIX_MNEMONICS = {
    "nop",
    "bti",
    "adr",
    "adrp",
    "add",
    "ldr",
    "mov",
    "movs",
    "movw",
    "movt",
    "movz",
}

_ARM32_REGISTER_ALIASES = {"ip": "r12", "fp": "r11", "sb": "r10", "sl": "r9"}
_AARCH64_REGISTER_ALIASES = {"fp": "x29", "lr": "x30"}


def _normalize_register_name(name: str) -> str:
    lowered = name.lower()
    if lowered in _ARM32_REGISTER_ALIASES:
        return _ARM32_REGISTER_ALIASES[lowered]
    if lowered in _AARCH64_REGISTER_ALIASES:
        return _AARCH64_REGISTER_ALIASES[lowered]
    return lowered


def _register_writes(analyzer, instruction: Instruction) -> frozenset[str]:
    """Registers written by one instruction (Capstone detail, cached)."""
    cache = getattr(analyzer, "_arm_register_write_cache", None)
    if cache is None:
        cache = {}
        analyzer._arm_register_write_cache = cache
    cached = cache.get(instruction.address)
    if cached is not None:
        return cached
    md = analyzer._md
    if analyzer.image.bits == 32:
        md = analyzer._md_thumb if instruction.thumb else analyzer._md_arm
    written: set[str] = set()
    try:
        for raw in md.disasm(instruction.raw, instruction.address, count=1):
            _reads, writes = raw.regs_access()
            for register in writes:
                written.add(_normalize_register_name(raw.reg_name(register)))
    except Exception:
        pass
    result = frozenset(written)
    cache[instruction.address] = result
    return result


def _register_is_killed(writes: frozenset[str], register: str, bits: int) -> bool:
    """True when ``writes`` redefines ``register`` (AArch64 wN clobbers xN)."""
    if register in writes:
        return True
    if bits == 64 and register.startswith("x") and "w" + register[1:] in writes:
        return True
    return False


def _register_indirect_transfer(analyzer, branch: Instruction):
    """Return ``(register, is_call)`` for unresolved register-indirect transfers."""
    if branch.branch_target is not None:
        return None
    mnemonic = branch.mnemonic.lower()
    operands = branch.op_str.strip()
    if analyzer.image.bits == 32:
        if mnemonic in {"bx", "bxj", "blx"}:
            match = re.fullmatch(r"(r\d+|ip)", operands, re.I)
            if match:
                return (
                    _normalize_register_name(match.group(1)),
                    mnemonic == "blx",
                )
        elif mnemonic in {"mov", "movs"}:
            match = re.fullmatch(r"pc,\s*(r\d+|ip)", operands, re.I)
            if match:
                return _normalize_register_name(match.group(1)), False
    else:
        if mnemonic in {"br", "blr"}:
            match = re.fullmatch(r"x\d+", operands, re.I)
            if match:
                return match.group(0).lower(), mnemonic == "blr"
    return None


def _constant_for_register(analyzer, instructions, branch_index: int, register: str):
    """Follow the bounded straight-line flow window to a provable constant.

    Returns ``(encoded_value, literal_address_or_None)`` or ``None``.  The walk
    stops at any control-flow barrier or at the most recent definition of the
    register, mirroring Ghidra's bounded ``getSimpleFlow`` style checks.
    """
    bits = analyzer.image.bits
    start = max(-1, branch_index - 1 - _CONSTANT_FLOW_WINDOW)
    for cursor in range(branch_index - 1, start, -1):
        item = instructions[cursor]
        if item.is_return or item.is_trap or item.is_jump or item.is_call:
            return None
        if not _register_is_killed(_register_writes(analyzer, item), register, bits):
            continue
        return _constant_from_definition(analyzer, instructions, cursor, register)
    return None


def _walk_back_for_definition(
    analyzer, instructions, cursor: int, register: str, matcher
):
    """Find the previous definition of ``register`` feeding ``cursor``.

    ``matcher(instruction)`` returns a constant or ``None``; the walk stops at
    barriers or at any other write to the register.
    """
    bits = analyzer.image.bits
    start = max(-1, cursor - _CONSTANT_FLOW_WINDOW - 1)
    for previous in range(cursor - 1, start, -1):
        item = instructions[previous]
        if item.is_return or item.is_trap or item.is_jump or item.is_call:
            return None
        if not _register_is_killed(_register_writes(analyzer, item), register, bits):
            continue
        return matcher(item)
    return None


def _immediate_operand(operands: str) -> int | None:
    match = re.fullmatch(r"#?(0x[0-9a-f]+|\d+)", operands.strip(), re.I)
    return _parse_arm_immediate(match.group(1)) if match else None


def _register_immediate(instruction: Instruction, register: str) -> int | None:
    """Immediate ``#imm`` assigned to ``register``, else ``None``."""
    match = re.fullmatch(
        rf"{re.escape(register)},\s*#(0x[0-9a-f]+|[0-9]+)",
        instruction.op_str.strip(),
        re.I,
    )
    return _parse_arm_immediate(match.group(1)) if match else None


def _constant_from_definition(analyzer, instructions, cursor: int, register: str):
    """Constant produced by the definition at ``instructions[cursor]``."""
    item = instructions[cursor]
    mnemonic = item.mnemonic.lower()
    operands = item.op_str.strip()
    byteorder = "big" if analyzer._arm_big_endian else "little"
    mask = (1 << analyzer.image.bits) - 1

    def read_literal(address: int, width: int):
        try:
            return int.from_bytes(
                analyzer.image.read_memory(address, width), byteorder
            )
        except ValueError:
            return None

    if analyzer.image.bits == 32:
        if mnemonic == "ldr":
            match = re.fullmatch(
                rf"{re.escape(register)},\s*\[\s*pc\s*"
                r"(?:,\s*#-?(?:0x[0-9a-f]+|[0-9]+))?\s*\]",
                operands,
                re.I,
            )
            if match is None or len(item.memory_references) != 1:
                return None
            literal = item.memory_references[0]
            value = read_literal(literal, 4)
            return (value, literal) if value is not None else None
        if mnemonic == "movt":
            match = re.fullmatch(
                rf"{re.escape(register)},\s*#(0x[0-9a-f]+|[0-9]+)", operands, re.I
            )
            if match is None:
                return None
            high = _parse_arm_immediate(match.group(1))
            low = _walk_back_for_definition(
                analyzer,
                instructions,
                cursor,
                register,
                lambda candidate: (
                    _register_immediate(candidate, register)
                    if candidate.mnemonic.lower() == "movw"
                    else None
                ),
            )
            if low is None:
                return None
            return ((high << 16) | low) & mask, None
        if mnemonic in {"mov", "movs", "movw"}:
            match = re.fullmatch(
                rf"{re.escape(register)},\s*#(0x[0-9a-f]+|[0-9]+)", operands, re.I
            )
            if match is not None:
                return _parse_arm_immediate(match.group(1)) & mask, None
        return None

    # AArch64
    if mnemonic == "ldr":
        match = re.fullmatch(
            rf"{re.escape(register)},\s*#?(0x[0-9a-f]+|[0-9]+)", operands, re.I
        )
        if match is None:
            return None
        literal = _parse_arm_immediate(match.group(1))
        width = 8 if register.startswith("x") else 4
        value = read_literal(literal, width)
        return (value & mask, literal) if value is not None else None
    if mnemonic == "adr":
        match = re.fullmatch(
            rf"{re.escape(register)},\s*#?(0x[0-9a-f]+|[0-9]+)", operands, re.I
        )
        if match is not None:
            return _parse_arm_immediate(match.group(1)) & mask, None
        return None
    if mnemonic == "add":
        match = re.fullmatch(
            rf"{re.escape(register)},\s*{re.escape(register)},\s*"
            r"#(0x[0-9a-f]+|[0-9]+)(?:,\s*lsl\s*#(12))?",
            operands,
            re.I,
        )
        if match is None:
            return None
        immediate = _parse_arm_immediate(match.group(1))
        if match.group(2):
            immediate <<= 12
        page = _walk_back_for_definition(
            analyzer,
            instructions,
            cursor,
            register,
            lambda candidate: (
                _register_immediate(candidate, register)
                if candidate.mnemonic.lower() == "adrp"
                else None
            ),
        )
        if page is None:
            return None
        return (page + immediate) & mask, None
    if mnemonic in {"mov", "movz"}:
        match = re.fullmatch(
            rf"{re.escape(register)},\s*#(0x[0-9a-f]+|[0-9]+)", operands, re.I
        )
        if match is not None:
            return _parse_arm_immediate(match.group(1)) & mask, None
    return None


def _recover_arm_register_branches(analyzer) -> None:
    """Resolve constant register-indirect ARM/AArch64 branches and calls.

    ``bx``/``mov pc, reg``/``br`` register branches and ``blx``/``blr``
    register calls are followed through a bounded straight-line window (at
    most ``_CONSTANT_FLOW_WINDOW`` instructions, stopping at control flow or
    any redefinition of the register) looking for provable constants:
    PC-relative literal loads, ``movw``/``movt`` pairs, immediate ``mov``,
    ``adr`` and ``adrp``/``add`` address formation.  Resolved branches keep
    the historical ``computed jump``/``table`` bookkeeping; resolved calls get
    a normal ``call`` xref and a function seed so callers can corroborate
    arguments at the call site.
    """
    instructions = sorted(analyzer.instructions.values(), key=lambda item: item.address)
    tables = []
    data_ranges = []
    for index, branch in enumerate(instructions):
        transfer = _register_indirect_transfer(analyzer, branch)
        if transfer is None:
            continue
        register, is_call = transfer
        resolved = _constant_for_register(analyzer, instructions, index, register)
        if resolved is None:
            continue
        encoded, literal_address = resolved
        section = None
        entry_size = 4
        thumb_target = False
        if literal_address is not None:
            section = analyzer.image.section_at(literal_address, file_backed=True)
            if section is None:
                continue
            entry_size = 4 if analyzer.image.bits == 32 or not register.startswith(
                "x"
            ) else 8
        if analyzer.image.bits == 32:
            thumb_target = bool(encoded & 1)
            target = encoded & ~1
            misaligned = target % 2 if thumb_target else target % 4
        else:
            target = encoded
            misaligned = target % 4
        if (
            misaligned
            or not _is_executable_address(analyzer.image, target)
            or target == branch.address
        ):
            continue
        if thumb_target and target not in analyzer.instructions:
            _decode_arm_thumb_pointer_target(analyzer, target)
        if literal_address is not None and section is not None:
            tables.append(
                AddressTable(
                    literal_address,
                    section.name,
                    entry_size,
                    (target,),
                    jump_sources=(branch.address,),
                )
            )
            if section.executable:
                data_ranges.append(
                    (literal_address, literal_address + entry_size)
                )
            _record_arm_xref(analyzer, literal_address, target, "table")
        if is_call:
            analyzer.instructions[branch.address] = replace(
                branch, branch_target=target
            )
            _record_arm_xref(analyzer, branch.address, target, "call")
            _add_seed(
                analyzer,
                target,
                analyzer._name_by_address.get(target, f"FUN_{target:X}"),
                "indirect call",
            )
        else:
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


def _arm_switch_entry_count(
    instructions, branch_index: int, index_register: str, read_word=None
):
    register = index_register.lower()
    compare_re = re.compile(
        rf"{re.escape(register)}\s*,\s*#(0x[0-9a-f]+|\d+)",
        re.IGNORECASE,
    )
    compare_reg_re = re.compile(
        rf"{re.escape(register)}\s*,\s*(r\d+|ip)\s*$",
        re.IGNORECASE,
    )
    load_re = re.compile(
        r"(r\d+|ip)\s*,\s*#(0x[0-9a-f]+|\d+)\s*$",
        re.IGNORECASE,
    )
    copy_re = re.compile(
        r"(r\d+|ip)\s*,\s*(r\d+|ip)\s*$",
        re.IGNORECASE,
    )
    add_re = re.compile(
        r"(r\d+|ip)\s*,\s*(r\d+|ip)\s*,\s*#(0x[0-9a-f]+|\d+)\s*$",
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
        register_match = compare_reg_re.fullmatch(previous.op_str.strip())
        if previous.mnemonic.lower() == "cmp" and register_match:
            # ``cmp rX, rN`` with the bound moved into rN first
            # (``movs rN, #imm``/``mov rN, #imm``): common when the limit
            # does not fit the compare's immediate field.
            source = register_match.group(1).lower()
            partial = 0
            bias = 0
            target = source
            copies = 0
            for look in range(cursor - 1, max(-1, cursor - 9), -1):
                loaded = instructions[look]
                if not loaded.op_str.strip().lower().startswith(target + ","):
                    continue
                load_match = load_re.fullmatch(loaded.op_str.strip())
                copy_match = copy_re.fullmatch(loaded.op_str.strip())
                add_match = add_re.fullmatch(loaded.op_str.strip())
                mnemonic = loaded.mnemonic.lower()
                if (
                    mnemonic in {"movs", "mov", "movw"}
                    and load_match
                    and load_match.group(1).lower() == target
                ):
                    compare_index = cursor
                    maximum = (
                        _parse_arm_immediate(load_match.group(2)) | partial
                    ) + bias
                    break
                if (
                    mnemonic in {"add", "sub"}
                    and add_match
                    and add_match.group(1).lower() == target
                    and copies < 3
                ):
                    # ``add/sub rN, rM, #imm``: accumulate the bias and
                    # keep following the composite chain.
                    amount = _parse_arm_immediate(add_match.group(3))
                    bias += amount if mnemonic == "add" else -amount
                    target = add_match.group(2).lower()
                    copies += 1
                    continue
                if (
                    mnemonic == "mov"
                    and copy_match
                    and copy_match.group(1).lower() == target
                    and copies < 3
                ):
                    # ``mov rN, rM``: follow the composite copy chain to
                    # the register that really holds the bound.
                    target = copy_match.group(2).lower()
                    copies += 1
                    continue
                if (
                    mnemonic == "movt"
                    and load_match
                    and load_match.group(1).lower() == source
                ):
                    # movw/movt pair: accumulate the high half.
                    partial |= _parse_arm_immediate(load_match.group(2)) << 16
                    continue
                if (
                    mnemonic == "ldr"
                    and "[pc" in loaded.op_str.lower()
                    and read_word is not None
                    and loaded.memory_references
                ):
                    # ``ldr rN, [pc, #X]``: the bound comes from a literal
                    # pool word (common for tables beyond the cmp immediate).
                    try:
                        value = read_word(loaded.memory_references[0])
                    except Exception:
                        value = None
                    if value is not None:
                        compare_index = cursor
                        maximum = (value | partial) + bias
                    break
                break
            if compare_index is not None:
                break
            continue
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
    analyzer,
    data: bytes,
    address: int,
    start: int,
    end: int,
    thumb: bool,
    *,
    _pb_base: int = 0,
    _pb_total: int = 0,
    _pb_label: str = "",
) -> None:
    md = (
        analyzer._md_thumb
        if thumb and analyzer._md_thumb is not None
        else analyzer._md_arm
    )
    try:
        # capstone-python materializa TODAS las CsInsn de una llamada a
        # disasm() (no es perezoso): con un .text de 10 MB el proceso moría
        # OOM antes de 50K instrucciones.  Decodificar por trozos alineados a
        # fronteras de instrucción mantiene la memoria plana (verificado con
        # ICM.bin: 2.66M instrucciones, RSS constante).
        pos = 0
        total = len(data)
        while pos < total:
            piece = data[pos : pos + _DECODE_CHUNK]
            chunk_start = address + pos
            last_end = pos
            for raw in md.disasm(piece, chunk_start):
                last_end = pos + (raw.address - chunk_start) + raw.size
                if not raw.id:
                    continue
                instruction = _make_instruction(analyzer, raw, thumb)
                if instruction.address not in analyzer.instructions:
                    analyzer.instructions[instruction.address] = instruction
                    _record_xrefs(analyzer, instruction)
            pos = last_end if last_end > pos else pos + _DECODE_CHUNK
            if _pb_total:
                _progress_of(analyzer).advance(
                    _pb_base + pos,
                    _pb_total,
                    f"{_pb_label} @{address + pos:#x}",
                )
    except Exception as exc:
        raise RuntimeError(f"Error desensamblando ARM en {address:#x}: {exc}") from exc


def _interned_groups(groups: list[str]) -> tuple[str, ...]:
    """Comparte las tuplas de grupos: hay millones de instrucciones con la
    misma combinación y cada tupla nueva gastaba ~100 bytes."""
    key = tuple(groups)
    cached = _GROUPS_CACHE.get(key)
    if cached is not None:
        return cached
    _GROUPS_CACHE[key] = key
    return key


_GROUPS_CACHE: dict[tuple[str, ...], tuple[str, ...]] = {}
_DECODE_CHUNK = 64 * 1024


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
                # The branch target is the *last* immediate operand:
                # AArch64 `tbz`/`tbnz` (bit number first) and `cbz`/`cbnz`
                # carry earlier immediates that are not targets; x86 and the
                # plain AArch64/ARM branch forms have a single immediate.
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
    _instruction = Instruction(
        address=raw.address,
        size=raw.size,
        raw=bytes(raw.bytes),
        mnemonic=sys.intern(raw.mnemonic),
        op_str=sys.intern(raw.op_str),
        groups=_interned_groups(groups),
        branch_target=target,
        thumb=thumb,
        memory_references=tuple(dict.fromkeys(memory_refs)),
        scalar_references=tuple(dict.fromkeys(scalar_refs)),
    )
    if analyzer.image.bits == 32:
        # Capstone nombra las instrucciones predicadas con el sufijo de
        # condicion (`bxlt lr`, `movne`, ...); bajo un bloque IT el
        # mnemonico es el base y no hay sufijo, pero el `bx lr` de IT
        # aparece de todos modos como `bx<cond>` en los bytes que
        # emite el ensamblador (IT + bx<cond>), asi que el sufijo
        # cubre el caso real. AL explicito (`bxal`) no es predicado.
        _m = mnemonic.lower().rstrip('s')
        if any(_m.endswith(_sfx) for _sfx in (
            'eq', 'ne', 'hs', 'cs', 'lo', 'cc', 'mi', 'pl', 'vs', 'vc',
            'hi', 'ls', 'ge', 'lt', 'gt', 'le',
        )):
            object.__setattr__(_instruction, "_conditional", True)
    return _instruction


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
        # A FUNC symbol at the entry point replaces the generic seed name and
        # source (Ghidra names the entry function after that symbol).
        target = _normalize_target(analyzer, symbol.address)
        existing = analyzer.function_seeds.get(target)
        if existing is not None and existing[1] == "entry point":
            analyzer.function_seeds[target] = (symbol.name, "symbol")
    # Los destinos de call se promueven en _promote_subroutine_references
    # (port de FunctionAnalyzer), no aquí.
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


def _is_placeholder_function(analyzer, address: int) -> bool:
    """Réplica de ``isPlaceHolderFunctionThatShouldBeFixed`` (1 byte, no terminal)."""
    function = analyzer.functions.get(address)
    if function is None or len(function.instructions) != 1:
        return False
    instruction = function.instructions[0]
    if instruction.size > 1:
        return False
    return not (
        instruction.is_return
        or instruction.is_trap
        or (instruction.is_jump and not instruction.is_conditional_jump)
    )


def _promote_subroutine_references(analyzer) -> int:
    """Port de FunctionAnalyzer ("Subroutine References", Ghidra).

    Crea funciones en los destinos de las referencias call de cada
    instrucción call — primero dentro de los cuerpos de función, y también en
    el código huérfano del barrido lineal (el desensamblado de Ghidra llega a
    esas regiones por los flujos y los prólogos posibles).  Guardas fieles:
    call al siguiente PC ignorado, funciones existentes no se recrean salvo
    placeholders de una dirección.
    """
    added = 0
    body_addresses: set[int] = set()
    for function in analyzer.functions.values():
        for instruction in function.instructions:
            body_addresses.add(instruction.address)
    for instruction in analyzer.instructions.values():
        if not instruction.is_call:
            continue
        if instruction.branch_target is not None:
            targets = (instruction.branch_target,)
        else:
            targets = instruction.computed_targets
        for target in targets:
            target = _normalize_target(analyzer, target)
            if target == instruction.next_address:
                continue
            if target not in analyzer.instructions:
                continue
            if target in analyzer.function_seeds:
                if (
                    not _is_placeholder_function(analyzer, target)
                    or target in analyzer._placeholder_fixed
                ):
                    continue
                analyzer._placeholder_fixed.add(target)
            _add_seed(
                analyzer,
                target,
                analyzer._name_by_address.get(target, ""),
                "call target",
            )
            added += 1
    return added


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


_SWITCH8_BODY_PATTERNS = (
    # armcc Thumb-1 __ARM_common_switch8 saving r4,r5 (the body named by
    # ARM_switch_patterns.xml).  Wildcard byte: the local bhs/bcs offset.
    (
        "__ARM_common_switch8",
        True,
        "30b47446641e2578641cab42??d21d46635d5b00e31830bc1847",
    ),
    # armcc Thumb-1 variant saving r0-r3 instead.
    (
        "__ARM_common_switch8",
        True,
        "0fb47046401e0178401c8b42??d21900435c5b00c01884460fbc6047",
    ),
    # armcc Thumb-2 variant (ite lo around the two conditional loads).
    (
        "__ARM_common_switch8",
        True,
        "1ef801cc634534bf1ef803301ef80c300eeb430c6047",
    ),
    # Ghidra ARM_switch_patterns.xml ARM-mode switch8_r3 bodies: the two
    # conditional-load orderings times the add ip/bx ip and add lr/bx lr tails.
    (
        "switch8_r3",
        False,
        "01c05ee50c0053e10330de370c30de2783c08ee01cff2fe1",
    ),
    (
        "switch8_r3",
        False,
        "01c05ee50c0053e10c30de270330de3783c08ee01cff2fe1",
    ),
    (
        "switch8_r3",
        False,
        "01c05ee50c0053e10330de370c30de2783e08ee01eff2fe1",
    ),
    (
        "switch8_r3",
        False,
        "01c05ee50c0053e10c30de270330de3783e08ee01eff2fe1",
    ),
)


def _discover_arm_switch8_helpers(analyzer) -> None:
    """Name the armcc/Ghidra ``switch8_r3`` helper bodies by byte signature.

    ``ARM_switch_patterns.xml`` labels the Thumb-1 ``__ARM_common_switch8``
    body and the two ARM-mode ``switch8_r3`` orderings with ``funcstart``
    labels.  The armcc Thumb-1/Thumb-2 siblings save different registers but
    share the same dispatch semantics, so they are matched by their exact
    instruction bytes (one wildcard byte: the local branch offset) instead of
    copying the XML bit-mask parser.
    """
    if analyzer.image.bits != 32:
        return
    patterns = []
    for name, thumb, text in _SWITCH8_BODY_PATTERNS:
        blob = bytes.fromhex(text.replace("??", "00"))
        mask = bytes(0x00 if token == "??" else 0xFF for token in _hex_tokens(text))
        patterns.append((name, thumb, blob, mask))
    for address in sorted(analyzer.instructions):
        instruction = analyzer.instructions[address]
        for name, thumb, blob, mask in patterns:
            if bool(instruction.thumb) != thumb:
                continue
            try:
                data = analyzer.image.read_memory(address, len(blob))
            except ValueError:
                continue
            if any(
                (datum & bit) != (wanted & bit)
                for datum, wanted, bit in zip(data, blob, mask)
            ):
                continue
            analyzer.function_seeds.setdefault(
                address, (name, "Ghidra switch pattern")
            )
            analyzer._name_by_address.setdefault(address, name)
            break


def _hex_tokens(text: str) -> list[str]:
    return [text[index : index + 2] for index in range(0, len(text), 2)]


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
        count = _arm_switch_entry_count(
            instructions,
            index,
            "r0",
            read_word=lambda address: int.from_bytes(
                analyzer.image.read_memory(address, 4),
                "big" if analyzer._arm_big_endian else "little",
            ),
        )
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
        displacements = [
            int.from_bytes(
                raw_table[offset : offset + entry_size], byteorder, signed=signed
            )
            for offset in range(0, len(raw_table), entry_size)
        ]
        # ``__gnu_thumb1_case_si`` adds the loaded word to the word-aligned
        # table base (compact PIC entries relative to the table, as libgcc's
        # runtime does), while the ARM.cspec callfixup models scaled entries
        # relative to the return address.  Accept whichever interpretation
        # validates for the whole table, preferring the libgcc body rule.
        rule_targets = []
        if entry_size == 4:
            rule_targets.append(
                tuple((table_address + item) & ~1 for item in displacements)
            )
        rule_targets.append(
            tuple((call.next_address + item * scale) & ~1 for item in displacements)
        )
        table_end = table_address + count * entry_size

        def _table_targets_valid(target_tuple: tuple[int, ...]) -> bool:
            return not any(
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
            )

        target_tuple = ()
        for candidate in rule_targets:
            if _table_targets_valid(candidate):
                target_tuple = candidate
                break
        if not target_tuple:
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


_SWITCH8_HELPER_NAMES = {
    "switch8_r3",
    "__ARM_common_switch8",
    "__ARM_common_switch8_thumb",
}


def _recover_switch8_callfixups(analyzer) -> None:
    """Port the ``switch8_r3`` callfixup table layout from ARM.cspec.

    armcc's ``__ARM_common_switch8`` (and Ghidra's ``switch8_r3`` p-code
    model) reads the case count ``N`` from the byte before the inline table,
    clamps the index in ``r3`` to ``N`` (entry ``N`` is the default) and
    branches to ``lr + 2 * entry``.  A Thumb caller's ``lr`` carries the mode
    bit, so the count byte sits at the return address and the ``N + 1``
    unsigned byte entries follow it; the literal p-code layout (count at
    ``lr - 1``) covers ARM-mode callers.  Unlike the ``__gnu_thumb1_case_*``
    helpers the bounds check lives inside the helper, so no caller-side CMP
    guard is required: the identity gate is the helper name or body.
    """
    if analyzer.image.bits != 32:
        return
    instructions = sorted(
        analyzer.instructions.values(), key=lambda item: item.address
    )
    tables = []
    data_ranges = []
    for call in instructions:
        if not call.is_call or call.branch_target is None:
            continue
        seed = analyzer.function_seeds.get(call.branch_target)
        candidate_names = {
            (seed[0] if seed else ""),
            analyzer._name_by_address.get(call.branch_target, ""),
        }
        if not candidate_names & _SWITCH8_HELPER_NAMES:
            continue
        return_address = call.next_address
        if call.thumb:
            count_address = return_address
            table_address = return_address + 1
            base = return_address | 1
        else:
            count_address = return_address - 1
            table_address = return_address
            base = return_address
        if count_address < 0:
            continue
        try:
            case_count = analyzer.image.read_memory(count_address, 1)[0]
            if case_count < 1:
                continue
            entries = analyzer.image.read_memory(table_address, case_count + 1)
        except ValueError:
            continue
        section = analyzer.image.section_at(table_address, file_backed=True)
        if section is None or not section.executable:
            continue
        targets = tuple((base + 2 * entry) & ~1 for entry in entries)
        table_end = table_address + case_count + 1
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
            for target in targets
        ):
            continue
        tables.append(
            AddressTable(
                table_address,
                section.name,
                1,
                targets,
                jump_sources=(call.address,),
            )
        )
        data_ranges.append((table_address, table_end))
        analyzer.instructions[call.address] = replace(
            call, computed_targets=targets
        )
        for target in targets:
            _record_arm_xref(analyzer, call.address, target, "computed jump")
        for entry_index, target in enumerate(targets):
            _record_arm_xref(analyzer, table_address + entry_index, target, "table")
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
                mnemonic in _THUNK_PREFIX_MNEMONICS and not instruction.is_jump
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
    mnemonic = _arm_mnemonic(instruction)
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
        mnemonic = _arm_mnemonic(instruction)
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
            if prologue is None and mnemonic == "sub" and re.fullmatch(
                r"sp,\s*sp,\s*#(?:0x[0-9a-f]+|[0-9]+)",
                instruction.op_str.strip(),
                re.I,
            ):
                # AARCH64_LE_patterns.xml also admits a bare ``sub sp, sp``
                # as a postpattern: leaf functions never save the link
                # register.  The terminal-predecessor filter below stands in
                # for the XML prepatterns.
                prologue = ("AARCH64 sub sp leaf stack prologue", "medium", 3)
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
            delayed_allocation = False
            str_lr_companion = False
            if (
                not stack_save
                and mnemonic == "sub"
                and _ARM_STACK_SUB_OPERANDS.fullmatch(
                    instruction.op_str.strip()
                )
                and index + 1 < len(addresses)
            ):
                next_instruction = analyzer.instructions[addresses[index + 1]]
                paired_allocation = (
                    next_instruction.address == instruction.next_address
                    and _arm32_saves_link_register(next_instruction)
                )
            if stack_save and index + 1 < len(addresses):
                # ARM_LE_patterns.xml also admits the lr save followed by
                # ``sub sp,sp,#imm`` immediately or after one intervening
                # instruction (the ``stmdb; <instr>; sub`` form).
                cursor = instruction
                for _ in range(2):
                    later = analyzer.instructions.get(cursor.next_address)
                    if later is None:
                        break
                    if (
                        _arm_mnemonic(later) == "sub"
                        and _ARM_STACK_SUB_OPERANDS.fullmatch(
                            later.op_str.strip()
                        )
                    ):
                        delayed_allocation = True
                        break
                    cursor = later
            if (
                not stack_save
                and not paired_allocation
                and mnemonic in {"stmdb", "stmfd", "push", "stm"}
                and index + 1 < len(addresses)
            ):
                # ``stmdb sp!,{r4...}`` without lr followed by ``str lr,[sp,#..]``
                # saves the link register across two instructions.
                next_instruction = analyzer.instructions[addresses[index + 1]]
                str_lr_companion = (
                    next_instruction.address == instruction.next_address
                    and "lr" not in instruction.op_str.lower()
                    and "r14" not in instruction.op_str.lower()
                    and (
                        mnemonic == "push"
                        or "sp!" in instruction.op_str.replace(" ", "").lower()
                    )
                    and _arm_mnemonic(next_instruction) == "str"
                    and _arm32_saves_link_register(next_instruction)
                )
            ip_prelude = False
            if (
                not stack_save
                and not paired_allocation
                and not str_lr_companion
                and mnemonic == "mov"
                and instruction.op_str.strip().lower().replace(" ", "")
                in {"ip,sp", "r12,sp"}
                and index + 1 < len(addresses)
            ):
                # ``cpy ip,sp; stmdb sp!,{...}`` (ARM_LE_patterns.xml L71):
                # the frame prelude moves sp into ip before the stmdb.
                next_instruction = analyzer.instructions[addresses[index + 1]]
                ip_prelude = (
                    next_instruction.address == instruction.next_address
                    and _arm32_saves_link_register(next_instruction)
                )
            if (
                not stack_save
                and not paired_allocation
                and not str_lr_companion
                and not ip_prelude
            ):
                continue
            if (
                paired_allocation
                or delayed_allocation
                or str_lr_companion
                or ip_prelude
            ):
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
        # Ghidra: el contexto delante es el PRE de un patternpair (bytes
        # previos con el filtro totalbits del grupo).  La aproximación legacy
        # por instrucción ("fin de función + hasta dos rellenos")
        # sobre-disparaba frente al diferencial (tras pop{pc}/b sin pre
        # válido); el contexto por bytes la sustituye.
        if not pattern_pair_context_allows(analyzer.image, address):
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


def _recover_functions(analyzer, _rounds: int = 3) -> None:
    starts = set(analyzer.function_seeds)
    _called_targets = {
        target
        for item in analyzer.instructions.values()
        if item.is_call
        for target in item.computed_targets
    }
    owners: dict[int, int] = {}
    thunk_targets: set[int] = set()
    for start in sorted(starts):
        name, source = analyzer.function_seeds[start]
        # Seeds interiores generados por patrones de prologo (`push {...}`)
        # sobre el fallthrough de un retorno condicional (IT + `bx<cond>
        # lr`) no son funciones cuando caen dentro del rango declarado
        # por el simbolo FUNC de esta funcion (p. ej. `memcpy_fwd` en
        # Thumb: el `push` del cuerpo principal parece un inicio).
        # Sin simbolo con tamano (fixtures en crudo) no se absorbe: el
        # patron sigue reclamando su inicio como en Ghidra.
        _symbol_end = start
        for _sym in (*analyzer.image.symbols, *analyzer.image.exports):
            if _sym.address & ~1 == start and _sym.size:
                _symbol_end = max(_symbol_end, start + _sym.size)
        _absorbable_starts = {
            addr
            for addr in starts
            if addr != start
            and start <= addr < _symbol_end
            and analyzer.function_seeds[addr][1].startswith("Ghidra pattern")
            and addr not in _called_targets
        }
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
                if pc in starts and pc != start and pc not in _absorbable_starts:
                    break
                body[pc] = instruction
                next_pc = instruction.next_address
                if instruction.is_return or instruction.is_trap:
                    if instruction.is_return and instruction.is_conditional:
                        # Retorno predicado (`bx lr` en bloque IT o
                        # `bxeq lr`): el cuerpo continua en fallthrough.
                        pc = next_pc
                        continue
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
            thunk_targets.add(thunk_target)
            # Truncate at a direct tail jump when there is one; literal
            # veneers jump through a register and keep their full body.
            branch_index = next(
                (
                    index
                    for index, item in enumerate(ordered)
                    if item.is_jump and item.branch_target == thunk_target
                ),
                None,
            )
            if branch_index is not None:
                ordered = ordered[: branch_index + 1]
        function = Function(
            start,
            analyzer._user_or_symbol_name(start, name or f"FUN_{start:X}"),
            ordered,
            source=source,
            is_thunk=thunk_target is not None or thunk_name is not None,
            thunk_target=thunk_target,
            thunk_target_name=thunk_name,
            arm_unwind_info=getattr(analyzer, "_arm_unwind_by_address", {}).get(
                start
            ),
        )
        function.blocks = _build_blocks(ordered)
        analyzer.functions[start] = function
        for address in body:
            owners.setdefault(address, start)

    # Ghidra promotes thunk targets to functions: a veneer reached only
    # through the thunk must still own its target body.  One extra round
    # per batch of new seeds (bounded) covers veneer chains.
    promoted = False
    for target in sorted(thunk_targets):
        if (
            target in analyzer.instructions
            and target not in starts
            and target not in analyzer.functions
        ):
            analyzer._add_seed(
                target,
                analyzer._name_by_address.get(target, ""),
                "thunk target",
            )
            promoted = True
    if promoted and _rounds > 0:
        _recover_functions(analyzer, _rounds - 1)


_ARM_STACK_SUB_OPERANDS = re.compile(
    r"(?:sp,\s*)?sp,\s*#(?:0x[0-9a-f]+|[0-9]+)", re.I
)


def _arm_mnemonic(instruction) -> str:
    """Base mnemonic: Thumb-2 wide forms render as ``push.w``/``sub.w``."""
    return instruction.mnemonic.lower().removesuffix(".w")


def _classify_arm_veneer(analyzer, code: list[Instruction]):
    """Recognize Ghidra's pattern thunks: literal-veneer tails.

    ARM_LE_patterns.xml thunk entries jump through a register loaded from a
    literal slot instead of a direct branch, so ``_detect_thunk``'s direct
    tail-jump check cannot see them:

    - Thumb ``push {r0,r1}; ldr r0,[pc]; str r0,[sp]; pop {r0,pc}`` and the
      five-instruction ``push {r4,lr}; ldr; ldr; str; pop {r4,pc}`` variant
      (the second dereferences a GOT slot);
    - ARM ``adr r12,#..; add r12,r12,#..; ldr pc,[r12,#..]``.

    Returns ``(target, name)``; ``(None, None)`` when the body is not one of
    these veneers or the literal slot cannot be resolved.
    """
    byteorder = "big" if analyzer._arm_big_endian else "little"

    def read_word(address):
        try:
            raw = analyzer.image.read_memory(address, 4)
        except Exception:
            return None
        if len(raw) != 4:
            return None
        value = int.from_bytes(raw, byteorder)
        if analyzer.image.bits == 32:
            # Thumb targets carry the mode bit; function starts are aligned.
            value &= ~1
        return value

    def name_for(target, slot=None):
        for candidate in (target, slot):
            if candidate is None:
                continue
            imported = analyzer.image.import_slots.get(candidate)
            if imported:
                return imported
            name = analyzer._name_by_address.get(candidate)
            if name:
                return name
        return None

    mnemonics = [item.mnemonic.lower() for item in code]

    # Thumb veneer 1: push {r0,r1}; ldr r0,[pc,#..]; str r0,[sp,#..]; pop {r0,pc}.
    if (
        len(code) == 4
        and mnemonics[0] == "push"
        and mnemonics[1] == "ldr"
        and mnemonics[2] == "str"
        and mnemonics[3] == "pop"
        and "pc" in code[3].op_str.lower()
        and code[1].memory_references
    ):
        target = read_word(code[1].memory_references[0])
        if target is not None:
            return target, name_for(target)

    # Thumb veneer 2: push {r4,lr}; ldr r4,[pc]; ldr r4,[r4]; str; pop {r4,pc}.
    # The literal holds a slot address (GOT/pointer); the target lives there.
    if (
        len(code) == 5
        and mnemonics[0] == "push"
        and mnemonics[1] == "ldr"
        and mnemonics[2] == "ldr"
        and mnemonics[3] == "str"
        and mnemonics[4] == "pop"
        and "pc" in code[4].op_str.lower()
        and code[1].memory_references
    ):
        slot = read_word(code[1].memory_references[0])
        if slot is not None:
            target = read_word(slot)
            if target is not None:
                return target, name_for(target, slot)
            return None, name_for(None, slot)

    # ARM veneer: adr r12,#..; add r12,r12,#..; ldr pc,[r12,#..].
    immediate_re = re.compile(r"#(0x[0-9a-f]+|\d+)", re.IGNORECASE)

    def last_immediate(instruction) -> int:
        found = immediate_re.findall(instruction.op_str)
        return int(found[-1], 0) if found else 0

    if (
        len(code) == 3
        and mnemonics[0] in {"adr", "add"}
        and mnemonics[1] == "add"
        and mnemonics[2] == "ldr"
        and re.match(r"^(r12|ip)\s*,\s*pc\s*,", code[0].op_str.strip(), re.I)
        and re.match(
            r"^(r12|ip)\s*,\s*(r12|ip)\s*,", code[1].op_str.strip(), re.I
        )
        and re.match(
            r"^(pc|r15)\s*,\s*\[\s*(r12|ip)\b",
            code[2].op_str.strip(),
            re.I,
        )
    ):
        base = code[0].address + (4 if code[0].thumb else 8) + last_immediate(code[0])
        slot = (
            base + last_immediate(code[1]) + last_immediate(code[2])
        ) & 0xFFFFFFFF
        target = read_word(slot)
        if target is not None:
            return target, name_for(target, slot)

    return None, None


def _classify_arm_thunk(analyzer, start: int, body: list[Instruction]):
    """Recognize direct tail-branch thunks and AArch64 ELF GOT stubs.

    This intentionally does not follow arbitrary register dataflow: the ELF
    stub must match Ghidra's bounded ``adrp; ldr; add; br`` pattern exactly and
    resolve to a loader-known import slot.
    """
    code = list(body)
    while code and code[0].mnemonic.lower() in {"nop", "bti"}:
        code.pop(0)
    veneer = _classify_arm_veneer(analyzer, code)
    if veneer != (None, None):
        return veneer
    if (
        code
        and len(code) <= 6
        and code[-1].is_jump
        and not code[-1].is_conditional_jump
        and code[-1].branch_target is not None
        and code[-1].branch_target != start
        and all(
            item.mnemonic.lower() in _THUNK_PREFIX_MNEMONICS for item in code[:-1]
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


def _discover_pointer_function_starts(analyzer) -> None:
    """Port the ``funcstart after="ptr"`` family of the ARM pattern XMLs.

    Ghidra promotes a code address referenced by a read-only data pointer to
    a function start when valid code follows it.  Here a word-aligned pointer
    in non-writable memory (``.rodata`` or literal pools inside code) seeds a
    function only when the target begins with one of the recognized stack
    prologues; the pointer's Thumb bit must match the decoded mode.  This is
    deliberately narrower than Ghidra's ``validcode`` heuristic and only
    scans 32-bit words (a 64-bit pointer is seen through its low half).
    """
    big_endian = analyzer._arm_big_endian
    byteorder = "big" if big_endian else "little"
    executable_ranges = tuple(
        (section.start, section.start + max(section.virtual_size, len(section.data)))
        for section in analyzer.image.sections
        if section.executable
    )
    candidates: dict[int, int] = {}
    for section in analyzer.image.sections:
        if section.writable or not section.data:
            continue
        data = section.data
        for offset in range(0, len(data) - 3, 4):
            word = int.from_bytes(data[offset : offset + 4], byteorder)
            target = word & ~1
            if target in candidates or target in analyzer.function_seeds:
                continue
            if not any(
                start <= target < end for start, end in executable_ranges
            ):
                continue
            instruction = analyzer.instructions.get(target)
            if instruction is None or bool(instruction.thumb) != bool(word & 1):
                continue
            if not _is_executable_address(analyzer.image, target):
                continue
            candidates[target] = section.start + offset
    for target, pointer_address in sorted(candidates.items()):
        if not _starts_stack_prologue(analyzer, target):
            continue
        _add_seed(
            analyzer,
            target,
            analyzer._name_by_address.get(target, f"FUN_{target:X}"),
            "data function pointer",
        )
        _record_arm_xref(analyzer, pointer_address, target, "data pointer")


def _arm_prel31(entry_address: int, word: int) -> int:
    """Decode an ARM EHABI PREL31 word: a PC-relative 31-bit signed offset."""
    offset = word & 0x7FFFFFFF
    if offset & 0x40000000:
        offset -= 0x80000000
    return (entry_address + offset) & ~1


def _arm_unwind_core_register(bit: int) -> str:
    return {13: "sp", 14: "lr", 15: "pc"}.get(bit, f"r{bit}")


def _decode_arm_unwind_bytes(index_address: int, opcodes: bytes) -> ARMUnwindInfo:
    """Run the unwind opcode interpreter over a byte stream.

    The opcode semantics mirror libgcc's ``__gnu_unwind_execute``
    (``pr-support.c``): vsp adjustments, register pops and the finish
    code.  Exhausted bytes count as an implicit finish; multi-byte
    opcodes cut short mark the model incomplete.
    """
    stack = 0
    saved: list[str] = []
    complete = True
    index = 0

    def take() -> int | None:
        nonlocal index
        if index >= len(opcodes):
            return None
        value = opcodes[index]
        index += 1
        return value

    while True:
        op = take()
        if op is None or op == 0xB0:  # implicit or explicit finish
            break
        if op < 0x40:
            stack += ((op & 0x3F) << 2) + 4
            continue
        if op < 0x80:
            stack -= ((op & 0x3F) << 2) + 4
            continue
        if (op & 0xF0) == 0x80:
            second = take()
            if second is None:
                complete = False
                break
            pair = (op << 8) | second
            if pair == 0x8000:  # refuse to unwind
                complete = False
                break
            mask = (pair << 4) & 0xFFF0
            saved.extend(
                _arm_unwind_core_register(bit)
                for bit in range(4, 16)
                if mask & (1 << bit)
            )
            continue
        if (op & 0xF0) == 0x90:
            if (op & 0xF) in (13, 15):  # reserved
                complete = False
                break
            continue  # vsp = r[n]: frame-pointer restore, no allocation
        if (op & 0xF0) == 0xA0:
            mask = (0xFF0 >> (7 - (op & 7))) & 0xFF0
            if op & 8:
                mask |= 1 << 14
            saved.extend(
                _arm_unwind_core_register(bit)
                for bit in range(4, 16)
                if mask & (1 << bit)
            )
            continue
        if op == 0xB1:
            second = take()
            if second is None or second == 0 or second & 0xF0:
                complete = False
                break
            saved.extend(
                _arm_unwind_core_register(bit)
                for bit in range(0, 4)
                if second & (1 << bit)
            )
            continue
        if op == 0xB2:
            shift = 2
            while True:
                byte = take()
                if byte is None:
                    complete = False
                    break
                stack += (byte & 0x7F) << shift
                shift += 7
                if not byte & 0x80:
                    stack += 0x204
                    break
            continue
        if op == 0xB3:
            # Pop VFP D[b>>4].. with fldmx (two-byte form).
            second = take()
            if second is None:
                complete = False
                break
            start = second >> 4
            count = (second & 0xF) + 1
            saved.append(f"d{start}-d{start + count - 1}")
            continue
        if op == 0xB4:
            # Pop PAC off the stack (Pointer Authentication extension).
            saved.append("pac")
            continue
        if op == 0xB5:
            # Current VSP becomes the PAC validation modifier.
            saved.append("pac-sp")
            continue
        if (op & 0xFC) == 0xB4:  # 0xb6-0xb7: obsolete FPA
            complete = False
            break
        if (op & 0xF8) in {0xB8, 0xD0}:
            saved.append(f"d8-d{8 + (op & 7)}")
            continue
        if op == 0xC6:
            # Pop iWMMXt D registers (two-byte form).
            second = take()
            if second is None:
                complete = False
                break
            start = second >> 4
            count = (second & 0xF) + 1
            saved.append(f"wD{start}-wD{start + count - 1}")
            continue
        if op == 0xC7:
            # Pop iWMMXt wCGR{3,2,1,0} under mask.
            second = take()
            if second is None or second == 0 or second & 0xF0:
                complete = False
                break
            saved.extend(
                name
                for bit, name in enumerate(
                    ("wCGR0", "wCGR1", "wCGR2", "wCGR3")
                )
                if second & (1 << bit)
            )
            continue
        if (op & 0xF8) == 0xC0:
            # Pop iWMMXt wR[10]..wR[10+n] (0xc0-0xc5).
            count = (op & 0xF) + 1
            saved.append(f"wR10-wR{10 + count - 1}")
            continue
        if op == 0xC8:
            # Pop VFPv3 D[16+b>>4].. with vldm (two-byte form).
            second = take()
            if second is None:
                complete = False
                break
            start = 16 + (second >> 4)
            count = (second & 0xF) + 1
            saved.append(f"d{start}-d{start + count - 1}")
            continue
        if op == 0xC9:
            # Pop VFP D[b>>4].. with fldmd (two-byte form).
            second = take()
            if second is None:
                complete = False
                break
            start = second >> 4
            count = (second & 0xF) + 1
            saved.append(f"d{start}-d{start + count - 1}")
            continue
        complete = False
        break
    return ARMUnwindInfo(
        index_address, opcodes, stack, tuple(dict.fromkeys(saved)), complete
    )


def _decode_arm_compact_unwind(index_address: int, word2: int) -> ARMUnwindInfo | None:
    """Decode the inline compact unwind model of an ``.ARM.exidx`` entry.

    When bit 31 of the exception-table word is set the low 24 bits carry up
    to three unwind opcodes (personality index in bits 27-24 = 0).
    """
    if not word2 & 0x80000000:
        return None
    opcodes = bytes(((word2 >> 16) & 0xFF, (word2 >> 8) & 0xFF, word2 & 0xFF))
    return _decode_arm_unwind_bytes(index_address, opcodes)


def _decode_arm_extab_unwind(
    index_address: int,
    extab_address: int,
    word0: int,
    read_word,
    fnstart: int = 0,
    big_endian: bool = False,
) -> ARMUnwindInfo | None:
    """Decode an ``.ARM.extab`` extended unwind entry.

    The first word is the ``_Unwind_EHT_Header``.  With bit 31 set it names
    a standard personality routine in bits 27-24 (libgcc
    ``__gnu_unwind_pr_common``): index 0 carries three opcode bytes inline
    (bits 23-0); indices 1 and 2 carry two opcode bytes plus a count of
    continuation words in bits 23-16, each contributing three more opcode
    bytes (bits 31-8).  A clear bit 31 is a PREL31 pointer to a custom
    personality routine whose layout is opaque -> left undecoded.

    After the opcode words, extended entries carry exception descriptors
    (``EHT16`` records for personality 1, ``EHT32`` for personality 2),
    terminated by a zero word; they are decoded into ``landing_pads``
    relative to ``fnstart``.
    """
    if not word0 & 0x80000000:
        return None
    personality = (word0 >> 24) & 0xF
    if personality == 0:
        opcodes = bytes(
            ((word0 >> 16) & 0xFF, (word0 >> 8) & 0xFF, word0 & 0xFF)
        )
        descriptors_at = extab_address + 4
        info = _decode_arm_unwind_bytes(index_address, opcodes)
    elif personality in (1, 2):
        count = (word0 >> 16) & 0xFF
        stream = bytearray(((word0 >> 8) & 0xFF, word0 & 0xFF))
        for position in range(count):
            try:
                word = read_word(extab_address + 4 + position * 4)
            except Exception:
                return ARMUnwindInfo(index_address, bytes(stream), 0, (), False)
            stream += bytes(
                ((word >> 24) & 0xFF, (word >> 16) & 0xFF, (word >> 8) & 0xFF)
            )
        opcodes = bytes(stream)
        descriptors_at = extab_address + 4 + 4 * count
        info = _decode_arm_unwind_bytes(index_address, opcodes)
    else:
        return None
    descriptors = _decode_arm_extab_descriptors(
        read_word,
        descriptors_at,
        personality,
        fnstart,
        big_endian,
    )
    if descriptors:
        info = replace(info, landing_pads=descriptors)
    return info


def _arm_decode_typeinfo_word(word: int, word_address: int, read_word):
    """Port of libgcc ``_Unwind_decode_typeinfo_ptr`` (``unwind-arm.h``).

    A zero word is NULL.  On Linux/NetBSD/FreeBSD/fuchsia the word is a
    pc-relative *indirect* pointer: it addresses a GOT slot holding the
    real RTTI pointer.  When that slot cannot be read the pc-relative
    direct form (bare-metal default) applies instead.  The raw word stays
    available in ``ARMLandingPad.typeinfo``.
    """
    if not word:
        return None
    slot = (word + word_address) & 0xFFFFFFFF
    try:
        value = read_word(slot)
    except Exception:
        return slot
    return value


def _decode_arm_extab_descriptors(
    read_word,
    address: int,
    personality: int,
    fnstart: int,
    big_endian: bool,
) -> tuple[ARMLandingPad, ...]:
    """Walk the exception descriptor block of an extended unwind entry.

    Mirrors the ``while (*data)`` loop of ``__gnu_unwind_pr_common``:
    ``EHT16`` records (one word: length and offset halves) for personality
    1, ``EHT32`` records (two words: length, then offset) for personality
    2, and per-record payloads: a landing-pad PREL31 for cleanups, a
    landing-pad word plus one RTTI word for catches, and an RTTI count word
    with its list plus an optional landing pad for specifications.  The low
    bits of the length/offset fields flag the record kind and are cleared
    in the decoded absolute range.
    """
    records: list[ARMLandingPad] = []
    while True:
        try:
            word = read_word(address)
        except Exception:
            return tuple(records)
        if word == 0:
            return tuple(records)
        if personality == 2:
            length = word
            try:
                offset = read_word(address + 4)
            except Exception:
                return tuple(records)
            address += 8
        else:
            if big_endian:
                length, offset = word >> 16, word & 0xFFFF
            else:
                length, offset = word & 0xFFFF, word >> 16
            address += 4
        start = fnstart + (offset & ~1 & 0x7FFFFFFF)
        end = start + (length & ~1 & 0x7FFFFFFF)
        kind_bits = ((offset & 1) << 1) | (length & 1)
        if kind_bits == 0:
            try:
                lp_word = read_word(address)
            except Exception:
                return tuple(records)
            records.append(
                ARMLandingPad(
                    "cleanup", start, end, _arm_prel31(address, lp_word)
                )
            )
            address += 4
        elif kind_bits == 1:
            try:
                lp_word = read_word(address)
                rtti_word = read_word(address + 4)
            except Exception:
                return tuple(records)
            records.append(
                ARMLandingPad(
                    "catch",
                    start,
                    end,
                    _arm_prel31(address, lp_word),
                    is_reference=bool(lp_word & 0x80000000),
                    typeinfo=(rtti_word,),
                    typeinfo_addresses=(
                        _arm_decode_typeinfo_word(rtti_word, address + 4, read_word),
                    ),
                )
            )
            address += 8
        elif kind_bits == 2:
            try:
                count_word = read_word(address)
            except Exception:
                return tuple(records)
            count = count_word & 0x7FFFFFFF
            address += 4
            typeinfo = []
            typeinfo_addresses = []
            for _ in range(count):
                try:
                    raw_word = read_word(address)
                except Exception:
                    return tuple(records)
                typeinfo.append(raw_word)
                typeinfo_addresses.append(
                    _arm_decode_typeinfo_word(raw_word, address, read_word)
                )
                address += 4
            landing_pad = None
            if count_word & 0x80000000:
                try:
                    landing_pad = _arm_prel31(address, read_word(address))
                except Exception:
                    return tuple(records)
                address += 4
            records.append(
                ARMLandingPad(
                    "spec",
                    start,
                    end,
                    landing_pad,
                    typeinfo=tuple(typeinfo),
                    typeinfo_addresses=tuple(typeinfo_addresses),
                )
            )
        else:
            records.append(ARMLandingPad("invalid", start, end))
            return tuple(records)


def _discover_arm_exidx_functions(analyzer) -> None:
    """Seed function starts from the ARM ELF unwind index (``.ARM.exidx``).

    The ARM EHABI unwind index is an array of 8-byte entries: a PREL31
    pointer to the function start plus an exception-table word (the inline
    compact model when bit 31 is set, ``EXIDX_CANTUNWIND`` == 1, or a PREL31
    pointer into ``.ARM.extab``).  Ghidra's ARM unwind support turns each
    entry into a function start; here the PREL31 is decoded and the start is
    seeded when it lands on decoded executable code, with an ``unwind`` xref
    from the index entry.
    """
    byteorder = "big" if analyzer._arm_big_endian else "little"
    for section in analyzer.image.sections:
        if not section.name.startswith(".ARM.exidx"):
            continue
        data = section.data
        for offset in range(0, len(data) - 7, 8):
            entry_address = section.start + offset
            word_fn = int.from_bytes(data[offset : offset + 4], byteorder)
            word_tab = int.from_bytes(data[offset + 4 : offset + 8], byteorder)
            target = _arm_prel31(entry_address, word_fn)
            if not _is_executable_address(analyzer.image, target):
                continue
            _add_seed(
                analyzer,
                target,
                analyzer._name_by_address.get(target, f"FUN_{target:X}"),
                "ARM.exidx unwind",
            )
            _record_arm_xref(analyzer, entry_address, target, "unwind")
            if word_tab == 1:
                # EXIDX_CANTUNWIND: the frame cannot be unwound.
                continue
            if word_tab & 0x80000000:
                unwind = _decode_arm_compact_unwind(entry_address, word_tab)
            else:
                # PREL31 pointer into .ARM.extab (base: the content word).
                extab_address = _arm_prel31(entry_address + 4, word_tab)

                def read_word(address: int) -> int:
                    return int.from_bytes(
                        analyzer.image.read_memory(address, 4), byteorder
                    )

                try:
                    word0 = read_word(extab_address)
                except Exception:
                    continue
                unwind = _decode_arm_extab_unwind(
                    entry_address,
                    extab_address,
                    word0,
                    read_word,
                    fnstart=target,
                    big_endian=analyzer._arm_big_endian,
                )
                if unwind is not None:
                    _record_arm_xref(
                        analyzer, entry_address, extab_address, "extab"
                    )
            if unwind is not None:
                stash = getattr(analyzer, "_arm_unwind_by_address", None)
                if stash is None:
                    stash = {}
                    analyzer._arm_unwind_by_address = stash
                stash.setdefault(target, unwind)


def _starts_stack_prologue(analyzer, address: int) -> bool:
    addresses = analyzer.instruction_addresses
    try:
        index = addresses.index(address)
    except ValueError:
        return False
    instruction = analyzer.instructions[address]
    if analyzer.image.bits == 64:
        if _aarch64_prologue_kind(instruction) is not None:
            return True
        if instruction.mnemonic.lower() in {"paciasp", "pacibsp", "bti"}:
            return True
        if (
            instruction.mnemonic.lower() == "sub"
            and re.fullmatch(
                r"sp,\s*sp,\s*#(?:0x[0-9a-f]+|[0-9]+)",
                instruction.op_str.strip(),
                re.I,
            )
            and index + 1 < len(addresses)
        ):
            return True
        return False
    if _arm32_saves_link_register(instruction):
        return True
    mnemonic = _arm_mnemonic(instruction)
    if mnemonic in {"stmdb", "stmfd", "push", "stm"}:
        # ``stmdb sp!,{r4...}`` without lr followed by ``str lr,[sp,#..]``
        # (ARM_LE_patterns.xml) saves the link register across two
        # instructions.
        later = analyzer.instructions.get(instruction.next_address)
        return bool(
            later
            and _arm_mnemonic(later) == "str"
            and _arm32_saves_link_register(later)
            and "lr" not in instruction.op_str.lower()
            and "r14" not in instruction.op_str.lower()
            and (
                mnemonic == "push"
                or "sp!" in instruction.op_str.replace(" ", "").lower()
            )
        )
    if mnemonic == "mov" and instruction.op_str.strip().lower().replace(
        " ", ""
    ) in {"ip,sp", "r12,sp"}:
        # ``cpy ip,sp`` followed by the stmdb that saves lr.
        later = analyzer.instructions.get(instruction.next_address)
        return bool(later and _arm32_saves_link_register(later))
    if mnemonic == "sub" and _ARM_STACK_SUB_OPERANDS.fullmatch(
        instruction.op_str.strip()
    ):
        later = analyzer.instructions.get(instruction.next_address)
        return bool(later and _arm32_saves_link_register(later))
    return False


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
