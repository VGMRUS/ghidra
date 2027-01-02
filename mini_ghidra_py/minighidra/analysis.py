"""x86/x86-64 disassembly, lightweight function recovery and xrefs."""

from __future__ import annotations

import gc
import re
import sys
from bisect import bisect_right
from collections import defaultdict, deque
from collections.abc import Iterable
from dataclasses import replace

try:
    from capstone import (
        CS_ARCH_X86,
        CS_GRP_CALL,
        CS_GRP_JUMP,
        CS_GRP_RET,
        CS_MODE_16,
        CS_MODE_32,
        CS_MODE_64,
        Cs,
    )
    from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
except ImportError as exc:  # pragma: no cover - dependency declared by the package
    raise RuntimeError(
        "Falta Capstone. Instálalo con: python -m pip install capstone"
    ) from exc

from .abi import (
    CallingConvention,
    abi_argument_registers,
    calling_convention_by_name,
    calling_convention_for,
)
from .function_starts import FunctionStartCandidate, find_function_start_candidates
from .model import (
    AddressTable,
    BasicBlock,
    Function,
    FunctionSignature,
    Instruction,
    StringEntry,
    Xref,
)
from .noreturn import NoReturnCatalog
from .ssa import SSAFunction, SSAHeritage
from .typesys import TypeDatabase, TypeKind
from .progress import close_progress, coerce_progress, resolve_progress

# Centinela: ``compiler_hint`` sin valor ⇒ detección automática.
_COMPILER_HINT_UNSET: object = object()
# Comparte las tuplas de grupos entre millones de instrucciones con la misma
# combinación ("call", "jump"…) — cada tupla nueva gastaba ~100 bytes.
_INTERNED_GROUPS: dict[tuple[str, ...], tuple[str, ...]] = {}
_DECODE_CHUNK = 64 * 1024

# ---- Port fiel de PeLoader.CompilerOpinion (Ghidra 12.2) ----------------
# Constantes literales del loader PE de Ghidra: stub DOS, strings de error y
# magia Go.  La selección de scope es por CABECERA/SECCIONES, nunca por
# nombres de imports (al contrario que la heurística anterior, verificada
# incorrecta con GXSCC: un PE windows clasificado como borlanddelphi).
_ERR_STRING_BORLAND = b"This program must be run under Win32\r\n$"
_ERR_STRING_GCC_VS = b"This program cannot be run in DOS mode.\r\r\n$"
_ERR_STRING_CLANG = b"This program cannot be run in DOS mode.$"
_ASM16_BORLAND = bytes.fromhex(
    "ba 10 00 0e 1f b4 09 cd 21 b8 01 4c cd 21 90 90"
)
_ASM16_GCC_VS_CLANG = bytes.fromhex("0e 1f ba 0e 00 b4 09 cd 21 b8 01 4c cd 21")
_GO_BUILDID_MAGIC = b"\xff Go build ID: \""
_GO_BUILDINF_MAGIC = b"\xff Go buildinf:"

# Familia (``CompilerEnum.family``) → scope de patternconstraints.xml.
# borlandcpp carga x86win_patterns.xml; clangwindows/golang no cargan
# ningún archivo de patrones (ningún sig coincide con ese scope).
_PE_FAMILY_TO_PATTERN_SCOPE = {
    "visualstudio": "windows",
    "unknown": "windows",
    "cli": "windows",
    "gcc": "gcc",
    "borlanddelphi": "borlanddelphi",
    "borlandcpp": "windows",
    "clang": "clangwindows",
    "golang": "golang",
}


def _pe_compiler_family(path: str, section_names: Iterable[str] = ()) -> str:
    """Replica ``PeLoader.CompilerOpinion.getOpinion`` y devuelve la familia.

    Reglas exactas del loader PE de Ghidra 12.2 (en orden): CLI (.NET);
    posición de e_lfanew (0x80 gcc|vs, 0x78 clang, 0x100 borland pascal,
    0x200 borland cpp, >0x300 desconocido); Rich header "DanS" →
    VisualStudio; stub DOS en 0x40 (asm16 y string de error); tabla de
    símbolos COFF para desambiguar gcc; y por último los nombres de
    sección ("CODE" → Delphi, ".bss" → gcc, sin ".idata" → VS, ".tls" →
    Borland C++).
    """
    try:
        with open(path, "rb") as handle:
            data = handle.read()
    except OSError:
        return "unknown"

    def u32(offset: int) -> int:
        if offset + 4 > len(data):
            return 0
        return int.from_bytes(data[offset : offset + 4], "little")

    # Check for managed code (.NET): data directory 14 (COM descriptor).
    e_lfanew = u32(0x3C)
    if e_lfanew + 24 <= len(data) and data[e_lfanew : e_lfanew + 4] == b"PE\0\0":
        optional_magic = int.from_bytes(
            data[e_lfanew + 24 : e_lfanew + 26], "little"
        )
        dir_start = e_lfanew + 24 + (96 if optional_magic == 0x10B else 112)
        if u32(dir_start + 14 * 8) != 0:
            return "cli"

    offset_choice = "unknown"
    if e_lfanew == 0x80:
        offset_choice = "gcc_vs"
    elif e_lfanew == 0x78:
        offset_choice = "clang"
    elif e_lfanew >= 0x80:
        val1 = u32(0x80)
        val2 = u32(0x84)
        if val1 != 0 and val2 != 0 and (val1 ^ val2) == 0x536E6144:
            # Rich Image Header ("DanS") → siempre VisualStudio.
            return "visualstudio"
        if e_lfanew == 0x100:
            offset_choice = "borlanddelphi"
        elif e_lfanew == 0x200:
            offset_choice = "borlandcpp"
        elif e_lfanew > 0x300:
            return "unknown"

    if 0x40 + 256 > len(data):
        return "unknown"
    stub = data[0x40 : 0x40 + 256]
    asm_choice = "unknown"
    if stub[: len(_ASM16_BORLAND)] == _ASM16_BORLAND:
        asm_choice = "borlandunk"
    elif stub[: len(_ASM16_GCC_VS_CLANG)] == _ASM16_GCC_VS_CLANG:
        asm_choice = "gcc_vs_clang"

    def stub_string_matches(at: int, want: bytes) -> bool:
        # compareBytesToChars: match completo y estrictamente dentro del stub.
        return at + len(want) < len(stub) and stub[at : at + len(want)] == want

    err_choice = "unknown"
    this_at = stub.find(b"This")
    if this_at == -1:
        asm_choice = "unknown"
    elif stub_string_matches(this_at, _ERR_STRING_BORLAND):
        if offset_choice in ("borlandcpp", "borlanddelphi"):
            return offset_choice
        err_choice = "borlandunk"
    elif stub_string_matches(this_at, _ERR_STRING_GCC_VS):
        err_choice = "gcc_vs"
    elif stub_string_matches(this_at, _ERR_STRING_CLANG):
        err_choice = "clang"

    if err_choice == "gcc_vs" and asm_choice == "gcc_vs_clang" and e_lfanew == 0x80:
        # gcc antiguo vs VS: primero Go, luego PointerToSymbolTable != 0.
        names = list(section_names)
        text = _pe_section_bytes(data, e_lfanew, ".text")
        if text is not None and text.startswith(_GO_BUILDID_MAGIC):
            return "golang"
        data_sec = _pe_section_bytes(data, e_lfanew, ".data")
        if data_sec is not None and _GO_BUILDINF_MAGIC in data_sec[:512]:
            return "golang"
        if u32(e_lfanew + 12) != 0:
            return "gcc"
    elif (offset_choice == "clang" or err_choice == "clang") and (
        asm_choice == "gcc_vs_clang"
    ):
        return "clang"
    elif err_choice == "unknown" or asm_choice == "unknown":
        return "unknown"

    if err_choice == "borlandunk" or asm_choice == "borlandunk":
        return "borlandcpp"

    names = set(section_names)
    if "CODE" in names:
        return "borlanddelphi"
    if ".bss" in names:
        return "gcc"
    if ".idata" not in names:
        return "visualstudio"
    if ".tls" in names:
        return "borlandcpp"
    return "unknown"


def _pe_section_bytes(data: bytes, e_lfanew: int, name: str) -> bytes | None:
    """Devuelve los bytes crudos de una sección PE (para las magias Go)."""
    if e_lfanew + 24 > len(data) or data[e_lfanew : e_lfanew + 4] != b"PE\0\0":
        return None
    num_sections = int.from_bytes(data[e_lfanew + 6 : e_lfanew + 8], "little")
    size_optional = int.from_bytes(data[e_lfanew + 20 : e_lfanew + 22], "little")
    table = e_lfanew + 24 + size_optional
    for index in range(num_sections):
        entry = table + index * 40
        if entry + 40 > len(data):
            return None
        raw_name = data[entry : entry + 8].split(b"\0", 1)[0].decode("latin-1")
        if raw_name == name:
            raw_size = int.from_bytes(data[entry + 16 : entry + 20], "little")
            raw_ptr = int.from_bytes(data[entry + 20 : entry + 24], "little")
            return data[raw_ptr : raw_ptr + raw_size]
    return None

_SCALAR_SENTINELS = frozenset(
    {
        0xFFFF,
        0xFF00,
        0xFFFFFF,
        0xFF0000,
        0xFF00FF,
        0xFFFFFFFF,
        0xFFFFFF00,
        0xFFFF0000,
        0xFF000000,
    }
)

#: Indicador de no-retorno **ambiguo**: que el fall-through de una llamada sea
#: la entrada de una función no prueba que la llamada no retorne. VC6 coloca el
#: bloque de ``throw`` justo antes del prólogo real, así que el indicador se
#: cumple también en llamadas que sí retornan (ver
#: ``_discard_returning_noreturns``).
_NORETURN_AMBIGUOUS_INDICATOR = "function entry at call fall-through"

#: Evidencia de la regla de propagación por *wrappers*. Se revalida tras cada
#: recuperación de cuerpos (ver ``_revalidate_wrapper_marks``).
_NORETURN_WRAPPER_EVIDENCE = (
    "all recovered terminal paths call or jump to a no-return function"
)


#: Pesos de las fases del análisis x86 para el informe de progreso.
_X86_ANALYSIS_PHASES = {
    "índices": 1.0,
    "desensamblado": 55.0,
    "resincronización": 4.0,
    "cadenas": 2.0,
    "semillas": 4.0,
    "funciones": 16.0,
    "patrones": 6.0,
    "tablas": 4.0,
    "punto fijo": 8.0,
}


def _release_after_interrupt(*objects: Any) -> None:
    """Libera los grafos de un build/emision interrumpido.

    En barridos largos, una interrupcion a mitad de un build
    (p.ej. timeout por alarma sobre una funcion monstruo) deja
    el grafo SSA y las caches del builder como basura ciclica:
    en CPython eso retiene >1M de objetos hasta el proximo
    ``gc.collect()`` generacional, y en PyPy la arena retenida
    llega a agotar la RAM y a retrasar la propia alarma.
    Severar las referencias del objeto interrumpido y forzar
    una recoleccion lo liberan ya; en el camino normal (sin
    excepcion) no se ejecuta nada de esto.
    """
    for obj in objects:
        if obj is not None:
            try:
                obj.__dict__.clear()
            except Exception:
                pass
    # Los frames del traceback enraizan los ciclos (locals con el
    # grafo SSA a medio construir); limpiarlos antes de recolectar
    # es lo que realmente libera la basura interrumpida.  Son
    # frames ya abandonados por la excepcion, no el actual.
    _tb = sys.exc_info()[2]
    while _tb is not None:
        try:
            _tb.tb_frame.clear()
        except Exception:
            pass
        _tb = _tb.tb_next
    gc.collect()


class Analyzer:
    """Build an in-memory static-analysis index for one :class:`BinaryImage`."""

    @classmethod
    def from_path(cls, path: str, project_state=None, **kwargs):
        from .image import BinaryImage

        img = BinaryImage.load(path)
        return cls(img, project_state=project_state, **kwargs)

    def __init__(
        self,
        image,
        project_state=None,
        *,
        noreturn_evidence_threshold: int = 3,
        analysis_ranges: Iterable[tuple[int, int]] | None = None,
        compiler_hint: str | None | object = _COMPILER_HINT_UNSET,
        progress=None,
    ) -> None:
        self._compiler_hint = compiler_hint
        self._progress, self._progress_owned = resolve_progress(progress)
        if (
            not isinstance(noreturn_evidence_threshold, int)
            or isinstance(noreturn_evidence_threshold, bool)
            or noreturn_evidence_threshold < 1
        ):
            raise ValueError(
                "El umbral de evidencia no-return debe ser un entero positivo."
            )
        self.image = image
        self.project_state = project_state
        if analysis_ranges is None:
            self.analysis_ranges = None
        else:
            normalized_ranges = []
            for start, end in analysis_ranges:
                if (
                    not isinstance(start, int)
                    or isinstance(start, bool)
                    or not isinstance(end, int)
                    or isinstance(end, bool)
                    or start < 0
                    or end <= start
                ):
                    raise ValueError(
                        "Cada rango de análisis debe ser [inicio, fin), con enteros no negativos"
                    )
                normalized_ranges.append((start, end))
            if not normalized_ranges:
                raise ValueError("Indica al menos un rango de análisis")
            self.analysis_ranges = tuple(sorted(normalized_ranges))
        arm_architectures = {
            "arm",
            "arm_be",
            "arm_thumb",
            "arm_thumb_be",
            "aarch64",
            "aarch64_be",
        }
        if (
            self.analysis_ranges is not None
            and image.architecture not in arm_architectures
        ):
            raise NotImplementedError(
                "Los rangos de análisis sólo se admiten para ARM/AArch64"
            )
        if image.architecture in {
            "arm",
            "arm_be",
            "arm_thumb",
            "arm_thumb_be",
            "aarch64",
            "aarch64_be",
        }:
            # ARM's control-flow and register conventions are not x86 variants;
            # keep the architecture-specific decoder, and do not send it through
            # the x86 semantic lifter.
            from .arm_backend import initialize_arm_analyzer

            try:
                initialize_arm_analyzer(self, noreturn_evidence_threshold)
            finally:
                if getattr(self, "_progress_owned", False):
                    close_progress(self._progress)
            return
        self.type_database = TypeDatabase(image.bits, image.format)
        self._calling_convention_overrides = {}
        self.noreturn_evidence_threshold = noreturn_evidence_threshold
        minimum_address = min((section.start for section in image.sections), default=0)
        self._scalar_reference_analysis_enabled = (
            image.format != "ELF" and minimum_address != 0
        )
        self._md = Cs(
            CS_ARCH_X86,
            CS_MODE_16
            if image.bits == 16
            else CS_MODE_32
            if image.bits == 32
            else CS_MODE_64,
        )
        self._md.detail = True
        self._md.skipdata = True

        self.instructions: dict[int, Instruction] = {}
        self.instruction_addresses: list[int] = []
        self.xrefs: list[Xref] = []
        self._xref_keys: set[tuple[int, int, str]] = set()
        self.xrefs_by_target: dict[int, list[Xref]] = defaultdict(list)
        self.xrefs_by_source: dict[int, list[Xref]] = defaultdict(list)
        self.function_seeds: dict[int, tuple[str, str]] = {}
        self._placeholder_fixed: set[int] = set()
        self.functions: dict[int, Function] = {}
        self.function_start_candidates: list[FunctionStartCandidate] = []
        self.macho_function_start_candidates: list[int] = []
        self.address_tables: list[AddressTable] = []
        self.strings: list[StringEntry] = []
        self.noreturn_catalog = NoReturnCatalog.for_format(image.format)
        self.no_return_addresses: set[int] = set()
        # Marcas del catálogo de nombres conocidos (`ExitProcess`, `abort`…).
        # Nunca se auditan contra el cuerpo recuperado: una importación no tiene
        # cuerpo en la imagen.
        self._catalog_noreturns: set[int] = set()
        self.no_return_matches: dict[int, str] = {}
        self.no_return_evidence: dict[int, list[str]] = {}
        self.no_return_imports: list[tuple[object, str]] = []
        self._name_by_address: dict[int, str] = {}
        self._progress.declare(_X86_ANALYSIS_PHASES)
        self._progress.begin("índices")
        self._index_names()
        self._progress.begin("desensamblado")
        self._disassemble_sections()
        self._progress.begin("resincronización")
        self.resynced_flow_boundaries = self._resync_flow_boundaries()
        self._progress.begin("cadenas")
        self._find_strings()
        self._progress.begin("semillas")
        self._find_function_seeds()
        self._mark_known_noreturns()
        self._catalog_noreturns = set(self.no_return_addresses)
        self._progress.begin("funciones")
        self._recover_functions()
        self._progress.begin("patrones")
        self._discover_macho_function_starts()
        self._discover_pattern_function_starts()
        self._progress.begin("tablas")
        self._record_scalar_reference_xrefs()
        # Las promociones van después de haber reunido *todas* las semillas
        # (símbolos, llamadas, patrones, escalares): si corren antes, un thunk
        # descubierto por la vía escalar no promueve su destino.
        if self._promote_boundary_jump_targets() + self._promote_thunk_targets():
            self._recover_functions()
        self._find_data_pointers()
        self._discover_address_tables()
        self._resolve_computed_jumps()
        if self._promote_pointer_table_targets():
            self._recover_functions()
        if self._promote_data_pointer_targets():
            self._recover_functions()
        # Subroutine References (FunctionAnalyzer, CODE_ANALYSIS.before()) +
        # Shared Return Calls iterados hasta punto fijo: en Ghidra la creación
        # de funciones por calls es TEMPRANA y la evidencia noreturn la ve.
        self._progress.begin("punto fijo")
        self._promote_by_flow_fixpoint()
        self._infer_no_return_functions()
        # Las llamadas no retornantes cierran el cuerpo en el sitio de llamada;
        # lo que viene detrás puede ser la entrada real de una función que nadie
        # más nombra (bloque de `throw` de VC6 colocado antes del prólogo).
        if self._promote_noreturn_fallthroughs():
            self._recover_functions()
        # Subroutine References (FunctionAnalyzer de Ghidra) + Shared Return
        # Calls (SharedReturnAnalysisCmd, opciones por defecto) iterados hasta
        # punto fijo: cada función nueva trae instrucciones cuyos calls y
        # tail-jumps siembran más funciones (cadenas de funclets MSVC).
        self._promote_by_flow_fixpoint()
        self._infer_stack_purge_sizes()
        self.instruction_addresses = sorted(self.instructions)
        self._progress.finish()
        if self._progress_owned:
            close_progress(self._progress)

    def _index_names(self) -> None:
        # Prefer user names, then exports/functions, then other symbols.
        for symbol in self.image.symbols:
            is_arm_mapping = symbol.name in {
                "$a",
                "$t",
                "$d",
            } or symbol.name.startswith(("$a.", "$t.", "$d."))
            if symbol.address > 0 and symbol.name and not is_arm_mapping:
                self._name_by_address.setdefault(symbol.address, symbol.name)
        for symbol in self.image.exports:
            if symbol.address > 0 and symbol.name:
                self._name_by_address[symbol.address] = symbol.name
        if self.project_state is not None:
            for address, name in self.project_state.labels.items():
                self._name_by_address[int(address)] = name
        self._imports_by_address: dict[int, list] = defaultdict(list)
        for symbol in self.image.imports:
            if symbol.address > 0:
                self._imports_by_address[symbol.address].append(symbol)
                self._name_by_address.setdefault(symbol.address, symbol.name)
        self._import_name_by_address: dict[int, str] = {}
        for address, name in self.image.import_slots.items():
            self._import_name_by_address[address] = name
            self._name_by_address.setdefault(address, name)

    def _disassemble_sections(self) -> None:
        _sections = list(self.image.executable_sections)
        _total_bytes = sum(len(section.data) for section in _sections)
        _prefix: dict[int, int] = {}
        _running = 0
        for section in _sections:
            _prefix[id(section)] = _running
            _running += len(section.data)
        for section in self.image.executable_sections:
            try:
                # capstone-python materializa todas las CsInsn de una llamada a
                # disasm(); por secciones grandes el proceso moría OOM.  Por
                # trozos alineados a instrucciones la memoria queda plana.
                data = section.data
                pos = 0
                total = len(data)
                while pos < total:
                    piece = data[pos : pos + _DECODE_CHUNK]
                    chunk_start = section.start + pos
                    last_end = pos
                    for raw_instruction in self._md.disasm(piece, chunk_start):
                        last_end = (
                            pos + (raw_instruction.address - chunk_start)
                            + raw_instruction.size
                        )
                        # Capstone's skip-data pseudo-instructions have id == 0.
                        if not raw_instruction.id:
                            continue
                        instruction = self._make_instruction(raw_instruction)
                        if instruction.address not in self.instructions:
                            self.instructions[instruction.address] = instruction
                            self._record_instruction_xrefs(instruction)
                    pos = last_end if last_end > pos else pos + _DECODE_CHUNK
                    self._progress.advance(
                        _prefix[id(section)] + pos,
                        _total_bytes,
                        f"{section.name} {pos}/{total}",
                    )
            except Exception as exc:
                raise RuntimeError(
                    f"Error desensamblando la sección {section.name} en {section.start:#x}: {exc}"
                ) from exc

    def _make_instruction(self, raw_instruction) -> Instruction:
        groups = []
        if raw_instruction.group(CS_GRP_CALL):
            groups.append("call")
        if raw_instruction.group(CS_GRP_JUMP):
            groups.append("jump")
        if raw_instruction.group(CS_GRP_RET):
            groups.append("ret")

        branch_target = None
        memory_references = []
        indexed_memory_references = []
        scalar_references = []
        mask = (1 << self.image.bits) - 1
        try:
            for operand in raw_instruction.operands:
                if operand.type == X86_OP_IMM:
                    value = int(operand.imm) & mask
                    if "call" in groups or "jump" in groups:
                        # The branch target is the *last* immediate operand.
                        # AArch64 `tbz`/`tbnz` (bit number first) and `cbz`/
                        # `cbnz` (register compare) carry earlier immediates
                        # that are not targets; x86 has a single immediate.
                        branch_target = value
                    elif self._is_scalar_reference_candidate(value):
                        if value not in scalar_references:
                            scalar_references.append(value)
                elif operand.type == X86_OP_MEM:
                    memory = operand.mem
                    references = memory_references
                    if memory.base == X86_REG_RIP:
                        target = (
                            raw_instruction.address
                            + raw_instruction.size
                            + int(memory.disp)
                        )
                    elif memory.base == 0:
                        target = int(memory.disp)
                        if memory.index:
                            references = indexed_memory_references
                    else:
                        continue
                    target &= mask
                    if target and target not in references:
                        references.append(target)
        except (AttributeError, TypeError, ValueError):
            # Some Capstone pseudo-instructions do not expose full x86 operands.
            pass

        return Instruction(
            address=int(raw_instruction.address),
            size=int(raw_instruction.size),
            raw=bytes(raw_instruction.bytes),
            mnemonic=sys.intern(str(raw_instruction.mnemonic)),
            op_str=sys.intern(str(raw_instruction.op_str)),
            groups=_INTERNED_GROUPS.setdefault(
                tuple(groups), tuple(groups)
            ),
            branch_target=branch_target,
            memory_references=tuple(memory_references),
            indexed_memory_references=tuple(indexed_memory_references),
            scalar_references=tuple(scalar_references),
        )

    def _is_scalar_reference_candidate(self, value: int) -> bool:
        if not self._scalar_reference_analysis_enabled:
            return False
        if value < 4096 or value in _SCALAR_SENTINELS:
            return False
        return self.image.section_at(value) is not None

    def _record_xref(self, source: int, target: int, kind: str) -> None:
        key = (source, target, kind)
        if key in self._xref_keys:
            return
        self._xref_keys.add(key)
        xref = Xref(source=source, target=target, kind=kind)
        self.xrefs.append(xref)
        self.xrefs_by_target[target].append(xref)
        self.xrefs_by_source[source].append(xref)

    def _record_instruction_xrefs(self, instruction: Instruction) -> None:
        if instruction.branch_target is not None:
            if instruction.is_call:
                kind = "call"
            elif instruction.is_conditional_jump:
                kind = "conditional jump"
            else:
                kind = "jump"
            self._record_xref(instruction.address, instruction.branch_target, kind)

        for target in (
            *instruction.memory_references,
            *instruction.indexed_memory_references,
        ):
            if instruction.is_call and instruction.branch_target is None:
                self._record_xref(instruction.address, target, "call")
                self._record_xref(instruction.address, target, "memory")
            elif instruction.is_jump and instruction.branch_target is None:
                self._record_xref(instruction.address, target, "jump")
                self._record_xref(instruction.address, target, "memory")
            else:
                self._record_xref(instruction.address, target, "memory")

    def _find_strings(self, min_length: int = 4) -> None:
        ascii_pattern = re.compile(rb"[\x20-\x7e]{" + str(min_length).encode() + rb",}")
        wide_pattern = re.compile(
            rb"(?=((?:[\x20-\x7e]\x00){" + str(min_length).encode() + rb",}))"
        )
        seen: set[tuple[int, str, str]] = set()
        for section in self.image.sections:
            data = section.data
            ascii_matches = list(ascii_pattern.finditer(data))
            ascii_spans = [(match.start(), match.end()) for match in ascii_matches]
            for match in ascii_matches:
                text = match.group().decode("ascii", errors="replace")
                key = (section.start + match.start(), text, "ascii")
                if key not in seen:
                    seen.add(key)
                    self.strings.append(
                        StringEntry(key[0], text, "ascii", section.name)
                    )

            wide_candidates = []
            for match in wide_pattern.finditer(data):
                start = match.start()
                raw_wide = match.group(1)
                end = start + len(raw_wide)
                # A final ASCII character + NUL can otherwise be mistaken for
                # the first UTF-16 code unit. Lookahead preserves the real wide
                # string immediately after that terminator.
                if any(
                    start < ascii_end and ascii_start < end
                    for ascii_start, ascii_end in ascii_spans
                ):
                    continue
                try:
                    text = raw_wide.decode("utf-16le")
                except UnicodeDecodeError:
                    continue
                wide_candidates.append((start, end, text))
            for start, end, text in wide_candidates:
                # Keep the longest run, rather than also reporting every suffix
                # of the same UTF-16 string as a separate string.
                if any(
                    other_start < start and other_end >= end
                    for other_start, other_end, _ in wide_candidates
                ):
                    continue
                key = (section.start + start, text, "utf-16le")
                if key not in seen:
                    seen.add(key)
                    self.strings.append(
                        StringEntry(key[0], text, "utf-16le", section.name)
                    )
        self.strings.sort(key=lambda item: item.address)

    def _add_seed(
        self, address: int | None, name: str = "", source: str = "heuristic"
    ) -> None:
        if address is None or address < 0:
            return
        section = self.image.section_at(address, file_backed=True)
        if section is None or not section.executable:
            return
        if name and source not in _ENTRY_SEED_SOURCES:
            # Ghidra names the entry point ELF_ENTRY_FUNCTION_NAME -- the
            # `entry` symbol the suite's fixtures define -- and only falls
            # back to `entry` when the loader did not name the address.  The
            # address map is keyed before any function heuristic runs, so the
            # generic `entry` of the entry point must not occupy it: a
            # recognised helper body at the base of a raw image keeps its
            # pattern name (`switch8_r3`, `__gnu_thumb1_case_si`, ...).
            self._name_by_address.setdefault(address, name)
        existing = self.function_seeds.get(address)
        if existing is None or (not existing[0] and name):
            self.function_seeds[address] = (name, source)
        elif source == "symbol" and name and existing[1] in _ENTRY_SEED_SOURCES:
            # The entrypoint seed is added before the symbols are walked, so a
            # FUNC symbol at the very same address replaces the generic
            # name/source.
            self.function_seeds[address] = (name, source)

    def _find_function_seeds(self) -> None:
        if self.image.entrypoint is not None:
            self._add_seed(self.image.entrypoint, "entry", "entrypoint")
            if not self._name_by_address.get(self.image.entrypoint):
                # The entry point was seeded before the symbols were walked;
                # only give it the generic `entry` name when nothing named
                # it (the symbol walk below overrides `setdefault`).
                self._name_by_address.setdefault(self.image.entrypoint, "entry")

        for symbol in self.image.symbols:
            kind = symbol.kind.lower()
            if "thunk" in kind:
                self._add_seed(symbol.address, symbol.name, "PLT thunk")
            elif "func" in kind or "function" in kind:
                self._add_seed(symbol.address, symbol.name, "symbol")
        for symbol in self.image.exports:
            self._add_seed(symbol.address, symbol.name, "export")

        # Ghidra's PE ExceptionDataDirectory marks non-chained x64 runtime
        # function entries at image-base + BeginAddress (an RVA).
        for start, _end in getattr(self.image, "pe_exception_function_ranges", ()):
            self._add_seed(
                start, self._name_by_address.get(start, ""), "PE exception directory"
            )
        for index, address in enumerate(getattr(self.image, "pe_tls_callbacks", ())):
            name = self._name_by_address.get(address, f"tls_callback_{index}")
            self._add_seed(address, name, "PE TLS callback")

        # Los destinos de call NO se siembran aquí: el port de FunctionAnalyzer
        # ("Subroutine References") lo hace por cuerpos de función en
        # `_promote_subroutine_references`, como el análisis incremental de
        # Ghidra.  Tampoco se siembran los destinos de punteros en código:
        # OperandReferenceAnalyzer.createFunctions está comentado en Ghidra
        # ("don't ever create functions from pointed to code").

        if not self.function_seeds and self.instructions:
            self._add_seed(min(self.instructions), "entry", "fallback")

    def _record_scalar_reference_xrefs(self) -> None:
        """Record valid scalar address operands without treating data as code.

        Ghidra NO crea funciones a partir de escalares sueltos en código
        (verificado con GXSCC: 3/271 semillas escalares existían como
        funciones en Ghidra); solo se registran los xrefs.
        """
        for instruction in self.instructions.values():
            for target in instruction.scalar_references:
                section = self.image.section_at(target)
                if section is None:
                    continue
                if section.executable:
                    if target not in self._name_by_address:
                        # If it points to an instruction we disassembled (or can),
                        # keep the xref; stale backward scalars are dropped.
                        if not (
                            target in self.instructions or target > instruction.address
                        ):
                            continue
                self._record_xref(instruction.address, target, "scalar")

    def _disassemble_from(self, address: int) -> None:
        """Disassemble starting from address to fix linear sweep desyncs."""
        section = self.image.section_at(address, file_backed=True)
        if section is None or not section.executable:
            return
        offset = address - section.start
        if offset < 0 or offset >= len(section.data):
            return

        # Disassemble a small chunk and add to instructions until we resync
        chunk = section.data[offset : offset + 128]
        try:
            decoded = self._md.disasm(chunk, address)
            for raw_instruction in decoded:
                if not raw_instruction.id:
                    continue
                # If we hit an existing instruction, we assume we've resynced
                if raw_instruction.address in self.instructions:
                    break
                instruction = self._make_instruction(raw_instruction)
                self.instructions[instruction.address] = instruction
                self.instruction_addresses.append(instruction.address)
        except Exception:
            pass
        self.instruction_addresses.sort()

    def _call_boundaries(self) -> set[int]:
        """Destinos de ``call`` directo: fronteras donde el barrido debe cuadrar.

        Son los puntos donde Ghidra reinicia el desensamblado al seguir el flujo.
        Se limitan a ``call`` a propósito: un ``jmp`` **sí** puede caer a mitad
        de una instrucción de forma legítima (trucos de alineación,
        ``jmp $+5`` para saltar un inmediato, parcheo en caliente), y
        re-sincronizar ahí destruiría código válido. Un ``call`` a mitad de
        instrucción no existe en la práctica: el destino necesita prólogo.
        """
        boundaries: set[int] = set()
        for instruction in self.instructions.values():
            target = instruction.branch_target
            if target is None or not instruction.is_call:
                continue
            if target == instruction.next_address:
                # Thunk call-next-PC: captura la dirección de retorno, no llama.
                continue
            section = self.image.section_at(target)
            if section is not None and section.executable:
                boundaries.add(target)
        if self.image.entrypoint is not None:
            boundaries.add(self.image.entrypoint)
        return boundaries

    def _resync_flow_boundaries(self) -> int:
        """Vuelve a desensamblar **siguiendo el flujo** donde el barrido se perdió.

        ``_disassemble_sections`` barre la sección de corrido con Capstone: tras
        un ``ret`` sigue decodificando datos o relleno de alineación y puede
        tragarse el primer byte de una función a la que sólo se llega por
        ``call`` o por vtable. En GXSCC.exe eso dejaba ``0x4058A0``
        (``SynthModeToggleFeedback``, 1 ``call`` entrante desde ``0x4052C8``)
        sin desensamblar: la basura ``add byte ptr [eax+0x56909090], dl`` de
        ``0x40589B`` cubría su ``push esi``.

        La corrección es dirigida y no toca nada cuando no hace falta: si todos
        los destinos de ``call`` son ya inicio de instrucción (caso de
        ``/bin/bash``, 23.415 fronteras de flujo y 0 desalineadas) el método
        devuelve 0 sin modificar el mapa de instrucciones.
        """
        pending = deque(
            sorted(
                boundary
                for boundary in self._call_boundaries()
                if boundary not in self.instructions
            )
        )
        if not pending:
            return 0
        dropped: set[int] = set()
        visited: set[int] = set()
        while pending:
            address = pending.popleft()
            if address in visited:
                continue
            visited.add(address)
            dropped |= self._drop_overlapping(address)
            self._follow_flow(address, pending)
        self._drop_xrefs_from(dropped)
        self.instruction_addresses = sorted(self.instructions)
        return len(visited)

    def _drop_overlapping(self, address: int) -> set[int]:
        """Borra las instrucciones del barrido cuyo rango cubre ``address``."""
        ordered = sorted(self.instructions)
        index = bisect_right(ordered, address) - 1
        dropped: set[int] = set()
        # Sólo pueden solapar las pocas instrucciones inmediatamente anteriores.
        while index >= 0 and len(dropped) < 8:
            previous = self.instructions.get(ordered[index])
            if previous is None or previous.address + previous.size <= address:
                break
            dropped.add(previous.address)
            del self.instructions[previous.address]
            index -= 1
        return dropped

    def _drop_xrefs_from(self, sources: set[int]) -> None:
        """Olvida las xrefs cuyo origen era una instrucción desalineada."""
        if not sources:
            return
        self.xrefs = [xref for xref in self.xrefs if xref.source not in sources]
        self._xref_keys = {(xref.source, xref.target, xref.kind) for xref in self.xrefs}
        self.xrefs_by_target = defaultdict(list)
        self.xrefs_by_source = defaultdict(list)
        for xref in self.xrefs:
            self.xrefs_by_target[xref.target].append(xref)
            self.xrefs_by_source[xref.source].append(xref)

    def _follow_flow(self, start: int, pending: deque, max_steps: int = 512) -> None:
        """Desensambla desde ``start`` siguiendo el flujo hasta re-sincronizar.

        Se para en cuanto alcanza una dirección que ya es inicio de instrucción
        (código alineado por el barrido), en un ``ret``/trampa, o al salir de una
        sección ejecutable. Los destinos de ``call`` que tampoco estén alineados
        se encolan para tratarlos igual.
        """
        pc = start
        for _ in range(max_steps):
            if pc in self.instructions and pc != start:
                return
            section = self.image.section_at(pc, file_backed=True)
            if section is None or not section.executable:
                return
            offset = pc - section.start
            if offset < 0 or offset >= len(section.data):
                return
            chunk = section.data[offset : offset + 16]
            decoded = next(self._md.disasm(chunk, pc), None)
            if decoded is None or not decoded.id:
                return
            instruction = self._make_instruction(decoded)
            self.instructions[instruction.address] = instruction
            self._record_instruction_xrefs(instruction)
            if instruction.is_return or instruction.is_trap:
                return
            target = instruction.branch_target
            if instruction.is_jump and not instruction.is_conditional_jump:
                if target is not None and target not in self.instructions:
                    pc = target
                    continue
                return
            if (
                instruction.is_call
                and target is not None
                and target != instruction.next_address
                and target not in self.instructions
            ):
                pending.append(target)
            pc = instruction.next_address

    def _promote_boundary_jump_targets(self) -> int:
        """Un ``jmp`` cuyo destino empieza tras un ``ret`` es otra función.

        Ghidra trata el final de una función (``ret``, trampa o salto
        incondicional) como frontera: lo que viene justo después no pertenece a
        la función anterior. Si el recorrido absorbe ese destino como salto de
        cola, la función resultante tiene una luz enorme y se traga direcciones
        documentadas. En GXSCC.exe, ``FUN_401500`` eran 23 instrucciones entre
        ``0x401500`` y ``0x40EEC4`` porque seguía ``jmp 0x40EE90``; al promover
        esos destinos la función vuelve a tener dos instrucciones y ``0x40EE90``
        es una función propia.
        """
        ordered = sorted(self.instructions)
        if len(ordered) < 2:
            return 0
        positions = {address: index for index, address in enumerate(ordered)}
        owned: set[int] = set()
        for function in self.functions.values():
            for instruction in function.instructions:
                owned.add(instruction.address)
        added = 0
        for instruction in self.instructions.values():
            if not instruction.is_jump:
                continue
            # Un ``jmp`` incondicional cuyo destino empieza tras un ``ret`` es un
            # salto de cola a otra función.  Los saltos **condicionales** NO
            # crean función: en GXSCC medían 0 aciertos / 256 falsos (y los
            # falsos partían los cuerpos, ocultando calls al cierre de
            # Subroutine References); los incondicionales, 44/5.
            if not instruction.is_jump or instruction.is_conditional_jump:
                continue
            target = instruction.branch_target
            if (
                target is None
                or target in self.function_seeds
                or target not in positions
                or positions[target] == 0
            ):
                continue
            previous = self.instructions.get(ordered[positions[target] - 1])
            if previous is None:
                continue
            # Sólo un ``ret``/trampa marca frontera de verdad: el salto
            # incondicional de un bucle (``jmp`` hacia atrás) no la marca, y
            # tomarlo partiría bucles irreducibles y cuerpos con ``goto``.
            if not (previous.is_return or previous.is_trap):
                continue
            self._add_seed(
                target,
                self._name_by_address.get(target, ""),
                "after-return jump target",
            )
            added += 1
        return added

    @staticmethod
    def _writes_memory(instruction) -> bool:
        """True si el primer operando es memoria (o sea, si la instrucción escribe)."""
        destination = instruction.op_str.split(",", 1)[0].strip()
        return destination.startswith("[") or " ptr [" in destination

    def _promote_thunk_targets(self, rounds: int = 4) -> int:
        """Promueve a función el destino de los thunks (incluidos los de ``this``).

        VC6 genera thunks ajustadores de ``this`` (``mov ecx, <global>`` seguido
        de ``jmp <impl>``). Sin promover su destino, el thunk absorbe todo el
        cuerpo de la función destino y su luz crece hasta donde llegue el código.
        """
        added = 0
        for _ in range(rounds):
            nuevos: list[int] = []
            for start in sorted(self.function_seeds):
                if start not in self.instructions:
                    continue
                thunk = self._detect_thunk(start)
                if thunk is None:
                    continue
                target = thunk[1]
                if (
                    target is None
                    or target in self.function_seeds
                    or target not in self.instructions
                ):
                    continue
                nuevos.append(target)
            if not nuevos:
                break
            for target in nuevos:
                self._add_seed(
                    target, self._name_by_address.get(target, ""), "thunk target"
                )
                added += 1
        return added

    def _promote_pointer_table_targets(self) -> bool:
        """Crea función en los destinos de tablas de punteros (vtables).

        Equivalente conservador del análisis de vtable/RTTI de Ghidra: una
        entrada de vtable es código, y si nada lo llama directamente (sólo se
        invoca por ``call [vtable+N]``) el barrido no lo promueve nunca. En
        GXSCC.exe eso dejaba fuera ``0x401070`` (``InitInstance``), que está en
        la ranura 20 (offset ``0x50``) de la tabla de ``0x443760``.

        Sólo se promueven destinos que son inicio de instrucción, viven en una
        sección ejecutable y **no** pertenecen ya al cuerpo de otra función, para
        no fragmentar funciones bien recuperadas.

        NOTA (GXSCC 2026-12-22): la promoción a FUNCIÓN está desactivada —
        de 265 destinos de tablas de punteros, solo 1 existía como función en
        Ghidra.  Las tablas siguen enlazándose para el flujo computado
        (``_resolve_computed_jumps``); aquí no se siembra nada.
        """
        return False

    def _promote_data_pointer_targets(self) -> bool:
        """Crea función donde un puntero de datos apunta a código.

        Equivalente al ``PointerReferenceAnalyzer`` de Ghidra: los mapas de
        mensajes de MFC y las vtables con huecos **no** son corridas de
        punteros consecutivos, así que ``_discover_address_tables`` no las
        reconoce, pero cada puntero suelto a código sigue siendo una entrada de
        función. En GXSCC.exe esto recupera ``0x4051F0`` (``Skin_OnLButtonDblClk``),
        cuya única referencia es el puntero de datos en ``0x443A24``.

        Mismo criterio conservador que las tablas de punteros: el destino debe
        ser inicio de instrucción, vivir en una sección ejecutable y no
        pertenecer ya al cuerpo de otra función.

        NOTA (GXSCC 2026-12-22): los destinos que pertenecen a una corrida de
        punteros consecutivos (vtable reconocida por
        ``_discover_address_tables``) NO se promueven: Ghidra no crea esas
        funciones (las entradas de vtable acaban dentro de otras funciones o
        sin crear).  Solo los punteros sueltos (mapas de mensajes MFC con
        huecos) son entradas de función en Ghidra.

        NOTA 2 (GXSCC, tarde): el destino NO puede empezar por `jmp`
        (0 aciertos / 15 fallos — los que empiezan por `call` sí se
        conservan: 2 reales).  Se probó además filtrar punteros en secciones
        escribibles (`.data`: 3 aciertos/61 fallos) pero los 3 aciertos son
        funciones reales (`0x43f7a7`, `0x43055e`…) y los huecos pesan más
        que los extras: se mantiene el criterio amplio de sección.
        """
        owned: set[int] = set()
        for function in self.functions.values():
            for instruction in function.instructions:
                owned.add(instruction.address)
        table_targets: set[int] = set()
        for table in self.address_tables:
            table_targets.update(table.targets)
        added = False
        pointer_slots: set[int] = set()
        for xref in self.xrefs:
            if xref.kind == "data":
                pointer_slots.add(xref.source)
        for xref in self.xrefs:
            if xref.kind != "data":
                continue
            target = xref.target
            if target in table_targets:
                continue
            # Corridas de ≥2 punteros adyacentes = tabla implícita: Ghidra no
            # crea funciones en sus entradas (GXSCC: 2 aciertos / 75 falsos);
            # solo los punteros sueltos son entradas (239/113).
            if (xref.source - 4 in pointer_slots) or (xref.source + 4 in pointer_slots):
                continue
            if target in self.function_seeds or target in owned:
                continue
            if target not in self.instructions:
                continue
            section = self.image.section_at(target)
            if section is None or not section.executable:
                continue
            first = self.instructions.get(target)
            if first is not None and first.mnemonic.startswith("jmp"):
                continue
            self._add_seed(
                target, self._name_by_address.get(target, ""), "data pointer"
            )
            added = True
        return added

    def _find_data_pointers(self) -> None:
        pointer_size = self.image.bits // 8
        for section in self.image.sections:
            if not section.data or section.executable:
                continue

            data = section.data
            for offset in range(0, len(data) - pointer_size + 1, pointer_size):
                target = int.from_bytes(data[offset : offset + pointer_size], "little")
                if target == 0:
                    continue

                target_section = self.image.section_at(target)
                if target_section is not None:
                    # If it points to an executable section, it could be a function pointer
                    if target_section.executable:
                        if (
                            target in self.instructions
                            or target in self.function_seeds
                            or target in self._name_by_address
                        ):
                            self._record_xref(section.start + offset, target, "data")
                    else:
                        # Data pointer to data
                        if target in self._name_by_address:
                            self._record_xref(section.start + offset, target, "data")

    def _discover_address_tables(
        self, minimum_entries: int = 3, max_entries: int = 512
    ) -> None:
        """Find referenced runs of absolute pointers into decoded code.

        This is a small, conservative subset of Ghidra's ``AddressTable`` and
        ``OperandReferenceAnalyzer``: it only scans a data-section address that
        an instruction already references, and it accepts a run when at least
        three consecutive pointer-sized values land on decoded instructions.
        """
        pointer_size = self.image.bits // 8
        candidates: set[int] = set()
        for instruction in self.instructions.values():
            for target in (
                *instruction.memory_references,
                *instruction.indexed_memory_references,
                *instruction.scalar_references,
            ):
                section = self.image.section_at(target, file_backed=True)
                if section is not None:
                    candidates.add(target)

        accepted_ranges: list[tuple[int, int]] = []
        for address in sorted(candidates):
            section = self.image.section_at(address, file_backed=True)
            if section is None:
                continue

            offset = address - section.start
            targets = []
            for index in range(max_entries):
                entry_offset = offset + index * pointer_size
                entry_end = entry_offset + pointer_size
                if entry_end > len(section.data):
                    break
                target = int.from_bytes(section.data[entry_offset:entry_end], "little")
                target_section = self.image.section_at(target, file_backed=True)

                if target not in self.instructions:
                    self._disassemble_from(target)

                if (
                    target not in self.instructions
                    or target_section is None
                    or not target_section.executable
                ):
                    break
                targets.append(target)

            if len(targets) < minimum_entries:
                continue
            table = AddressTable(address, section.name, pointer_size, tuple(targets))
            self.address_tables.append(table)
            accepted_ranges.append((table.address, table.end))
            for index, target in enumerate(table.targets):
                self._record_xref(table.address + index * pointer_size, target, "table")

    def _resolve_computed_jumps(self) -> bool:
        """Link indexed indirect jumps to any recognized absolute address table."""
        tables_by_address = {table.address: table for table in self.address_tables}
        jump_sources: dict[int, list[int]] = defaultdict(list)
        updated = False

        for address, instruction in list(self.instructions.items()):
            if not instruction.is_jump or instruction.branch_target is not None:
                continue
            linked_tables = [
                tables_by_address[target]
                for target in instruction.indexed_memory_references
                if target in tables_by_address
            ]
            if not linked_tables:
                continue

            computed_targets = tuple(
                dict.fromkeys(
                    target for table in linked_tables for target in table.targets
                )
            )
            self.instructions[address] = replace(
                instruction, computed_targets=computed_targets
            )
            for table in linked_tables:
                jump_sources[table.address].append(address)
            for target in computed_targets:
                self._record_xref(address, target, "switch")
            updated = True

        if not updated:
            return False
        updated_tables = []
        for table in self.address_tables:
            sources = tuple(sorted(set(jump_sources.get(table.address, ()))))
            updated_tables.append(replace(table, jump_sources=sources))
        self.address_tables = updated_tables
        # Rebuild bodies and CFGs now that computed jump destinations are known.
        self._recover_functions()
        return True

    def _mark_known_noreturns(self) -> None:
        """Apply Ghidra's known-name no-return analysis to this image."""
        self.no_return_addresses.clear()
        self.no_return_matches.clear()
        self.no_return_imports.clear()

        for address, name in self._name_by_address.items():
            match = self.noreturn_catalog.match(name)
            if match is not None:
                self.no_return_addresses.add(address)
                self.no_return_matches[address] = name

        for symbol in (*self.image.symbols, *self.image.exports):
            match = self.noreturn_catalog.match(symbol.name)
            if match is None or symbol.address < 0:
                continue
            self.no_return_addresses.add(symbol.address)
            self.no_return_matches.setdefault(symbol.address, symbol.name)

        seen_imports = set()
        for symbol in self.image.imports:
            match = self.noreturn_catalog.match(symbol.name)
            if match is None:
                continue
            key = (symbol.address, symbol.name, symbol.library)
            if key in seen_imports:
                continue
            seen_imports.add(key)
            self.no_return_imports.append((symbol, match))
            # PE IAT addresses are useful for recognizing indirect calls. ELF
            # imports often have no address, in which case the PLT symbol/name
            # or a direct function symbol provides the usable address instead.
            if symbol.address > 0:
                self.no_return_addresses.add(symbol.address)
                self.no_return_matches.setdefault(symbol.address, symbol.name)

        for address, name in self.image.import_slots.items():
            if self.noreturn_catalog.match(name) is not None:
                self.no_return_addresses.add(address)
                self.no_return_matches.setdefault(address, name)

    def _call_is_noreturn(self, instruction: Instruction) -> bool:
        if not instruction.is_call:
            return False
        if instruction.branch_target in self.no_return_addresses:
            return True
        return any(
            target in self.no_return_addresses
            for target in instruction.memory_references
        )

    def _discover_macho_function_starts(self) -> None:
        """Use Mach-O LC_FUNCTION_STARTS as a late, validated seed source.

        Ghidra deliberately runs this analyzer late because Mach-O metadata can
        contain false starts (for example, entries that overlap switch data).
        This subset requires a decoded instruction boundary in executable bytes,
        rejects traps, and avoids instructions already owned by recovered bodies.
        """
        if self.image.format != "Mach-O":
            return

        owned_instructions = {
            instruction.address
            for function in self.functions.values()
            for instruction in function.instructions
        }
        added = False
        for address in getattr(self.image, "macho_function_starts", ()):
            if address in self.function_seeds or address in owned_instructions:
                continue
            instruction = self.instructions.get(address)
            section = self.image.section_at(address, file_backed=True)
            if (
                instruction is None
                or instruction.is_trap
                or section is None
                or not section.executable
            ):
                continue
            self.macho_function_start_candidates.append(address)
            self._add_seed(
                address,
                self._name_by_address.get(address, ""),
                "Mach-O LC_FUNCTION_STARTS",
            )
            added = True
        if added:
            self._recover_functions()

    def _detect_compiler_hint(self) -> str | None:
        """Compiler scope for the pattern-constraints filter.

        Port fiel de la selección de compiler spec de los loaders de Ghidra
        12.2: PE → ``PeLoader.CompilerOpinion`` (cabecera/stub/secciones,
        NUNCA nombres de imports) → ``x86.opinion`` → scope de
        ``patternconstraints.xml``; ELF → "gcc"; raw x86 → "windows" (cspec
        por defecto del lenguaje, verificado: "Using Language/Compiler:
        x86:LE:64:default:windows"); raw x86-16 → "default".  Un PE de clang
        o golang devuelve "clangwindows"/"golang": cspecs sin archivos de
        patrones, así que ningún signature coincide.  Un ``compiler_hint``
        explícito anula todo (tests y llamadas que conocen el toolchain).
        """
        if self._compiler_hint is not _COMPILER_HINT_UNSET:
            return self._compiler_hint
        image_format = getattr(self.image, "format", "") or ""
        if image_format == "PE":
            family = _pe_compiler_family(
                str(getattr(self.image, "path", "") or ""),
                (section.name for section in self.image.sections),
            )
            return _PE_FAMILY_TO_PATTERN_SCOPE.get(family, "windows")
        if image_format == "ELF":
            return "gcc"
        architecture = getattr(self.image, "architecture", "") or ""
        if architecture.startswith("x86"):
            return "default" if "16" in architecture else "windows"
        # ARM/AARCH64 no tienen scope por compiler (patternconstraints.xml
        # selecciona el archivo solo por lenguaje).
        return None

    def _discover_pattern_function_starts(self) -> None:
        """Apply the conservative x86 signature subset after flow recovery.

        Ghidra's FunctionStartAnalyzer avoids marking code already owned by an
        existing function as a new start. We mirror that safeguard by ignoring
        instruction addresses already covered by recovered function bodies.
        """
        candidates = find_function_start_candidates(
            self.image,
            self.instructions,
            known_starts=self.function_seeds,
            pointer_targets=(
                target
                for table in self.address_tables
                if not table.jump_sources
                for target in table.targets
            ),
            compiler_hint=self._detect_compiler_hint(),
            function_bodies=(
                (
                    min(item.address for item in function.instructions),
                    max(
                        item.address + item.size - 1
                        for item in function.instructions
                    ),
                )
                for function in self.functions.values()
                if function.instructions
            ),
        )
        raw_image = str(getattr(self.image, "format", "") or "").upper() == "RAW"
        owned_instructions = (
            # Ghidra aplica los patrones sobre un listing VACÍO en raw (sin
            # entry que desensamblar): ningún flujo reclama el código y el
            # candidato crea la función aunque caiga dentro del flujo de la
            # entrada (verificado: el diferencial a64 marca 0x1004 dentro del
            # flujo del nop de entrada).  En formatos reales el listing ya
            # está desensamblado y el cuerpo existente sí bloquea, como en
            # Ghidra (``func != null`` → nada que hacer).
            set()
            if raw_image
            else {
                instruction.address
                for entry, function in self.functions.items()
                if self.function_seeds.get(entry, ("", ""))[1] != "fallback"
                for instruction in function.instructions
            }
        )
        added = False
        for candidate in candidates:
            if candidate.address in owned_instructions:
                continue
            self.function_start_candidates.append(candidate)
            name = candidate.label or self._name_by_address.get(candidate.address, "")
            self._add_seed(
                candidate.address, name, f"Ghidra pattern: {candidate.pattern}"
            )
            # Pattern-declared noreturn (``noreturn="true"`` in the XML) and
            # catalog matches for pattern labels seeded after the initial
            # ``_mark_known_noreturns`` pass (Ghidra's FunctionStartAnalyzer
            # feeds the same no-return bookkeeping).
            if candidate.noreturn:
                self.no_return_addresses.add(candidate.address)
                self.no_return_matches.setdefault(candidate.address, name)
            elif name and getattr(self, "noreturn_catalog", None) is not None:
                match = self.noreturn_catalog.match(name)
                if match is not None:
                    self.no_return_addresses.add(candidate.address)
                    self.no_return_matches.setdefault(candidate.address, name)
            added = True
        if added:
            self._recover_functions()

    def _infer_stack_purge_sizes(self) -> None:
        """Port the simple return-instruction subset of FunctionPurgeAnalysisCmd.

        A return without an immediate has purge size zero; ``ret imm16``
        supplies the number of stack bytes popped by the callee. If reachable
        return sites disagree, the value is left unknown rather than guessed.
        This does not infer stack frames, parameters, or a full calling convention.
        """
        for function in self.functions.values():
            purge_values: set[int] = set()
            uncertain_return = False
            for instruction in function.instructions:
                mnemonic = instruction.mnemonic.lower()
                if not instruction.is_return or not mnemonic.startswith("ret"):
                    continue
                operand = instruction.op_str.strip()
                if not operand:
                    purge_values.add(0)
                    continue
                try:
                    purge = int(operand.split(",", 1)[0].strip(), 0)
                except ValueError:
                    uncertain_return = True
                    break
                if purge < 0 or purge > 0xFFFF:
                    uncertain_return = True
                    break
                purge_values.add(purge)

            if not uncertain_return and len(purge_values) == 1:
                function.stack_purge_size = next(iter(purge_values))

    def _infer_no_return_functions(self) -> None:
        """Apply a bounded subset of Ghidra's evidence-based no-return pass.

        The Ghidra analyzer looks for suspicious call fall-throughs, aggregates
        evidence from call sites (default threshold: three), then propagates the
        result to functions whose reachable terminal paths only call known
        no-return functions. This port uses the strongest recoverable signals:
        a trap, a known function boundary, or the end of decoded code after a
        call. It deliberately omits Ghidra's data/listing repair machinery.
        """
        added_targets = self._infer_no_return_from_call_sites(
            self.noreturn_evidence_threshold
        )
        if added_targets:
            self._recover_functions()

        # Propagate wrapper chains using the already recovered instruction
        # bodies, then rebuild all callers once with the final no-return set.
        wrappers_added = False
        while self._infer_no_return_wrappers():
            wrappers_added = True
        if wrappers_added:
            self._recover_functions()
        # Punto fijo: descartar una marca alarga los cuerpos de quien la llamaba
        # (el flujo atraviesa la llamada), y un cuerpo más largo puede invalidar
        # otras marcas. Se itera hasta que ninguna regla cambie de opinión.
        for _ in range(8):
            descartadas = self._discard_returning_noreturns()
            revalidadas = self._revalidate_wrapper_marks()
            if not (descartadas or revalidadas):
                break

    def _revalidate_wrapper_marks(self) -> bool:
        """Exige a las marcas de *wrappers* que sigan cumpliendo su predicado.

        La regla de propagación marca una función cuando todos sus caminos
        terminales llaman o saltan a una función no retornante. Si otra marca se
        descarta después, el flujo atraviesa esa llamada y el cuerpo crece hasta
        un ``ret``: la marca queda obsoleta. En GXSCC.exe pasaba con 102 de las
        380 marcas inferidas al desmarcar ``_CxxThrowException`` (154 sitios),
        todas pequeñas funciones de 11-18 instrucciones que terminaban en throw.

        No es una heurística nueva: se reevalúa exactamente el predicado que
        generó la marca (``_function_paths_only_call_no_return``), que ya
        devuelve ``False`` ante un ``ret`` o una trampa alcanzables.
        """
        changed = False
        for address in sorted(self.no_return_addresses - self._catalog_noreturns):
            evidence = self.no_return_evidence.get(address, [])
            if not any(item == _NORETURN_WRAPPER_EVIDENCE for item in evidence):
                continue
            function = self.functions.get(address)
            if function is None or not function.instructions:
                continue
            if self._function_paths_only_call_no_return(function):
                continue
            self.no_return_addresses.discard(address)
            evidence.append(
                "descartada: el cuerpo recuperado ya tiene un camino que retorna"
            )
            changed = True
        if changed:
            self._recover_functions()
        return changed

    def _discard_returning_noreturns(self) -> bool:
        """Descarta marcas *inferidas* cuyo cuerpo recuperado contiene un ``ret``.

        El indicador ``function entry at call fall-through`` es ambiguo: VC6
        coloca el bloque de ``throw`` justo antes del prólogo de la función a la
        que pertenece, de modo que el fall-through de ``call _CxxThrowException``
        es una entrada de función legítima y la llamada **sí** retorna (al código
        muerto del throw, o al bloque siguiente). En GXSCC.exe marcaba
        ``0x41E748`` (``_CxxThrowException``, 154 sitios, cuerpo que termina en
        ``ret``) y ``0x41EA1C`` (12 sitios, termina en ``ret 8``).

        La auditoría sólo es válida con las marcas ya aplicadas: un cuerpo
        recuperado sin ellas se pasa de largo y absorbe el ``ret`` de la función
        vecina, lo que descartaría casi todas las marcas (probado: 383 → 2). Con
        las marcas puestas, 380 de 383 cuerpos no tienen ``ret`` y sobreviven.

        No veta la evidencia **fuerte** (trampa tras la llamada, fin del código
        descodificado o propagación por wrappers): ahí el ``ret`` del cuerpo
        puede ser código muerto o compartido, y Ghidra también agrega evidencia
        en vez de descartarla. Sólo deshace el empate cuando la marca se apoya
        únicamente en el indicador ambiguo.
        """
        dudosas = set()
        for address in self.no_return_addresses - self._catalog_noreturns:
            if not self._function_can_return(address):
                continue
            evidence = self.no_return_evidence.get(address, [])
            if not evidence:
                continue
            if any(
                not item.endswith(_NORETURN_AMBIGUOUS_INDICATOR) for item in evidence
            ):
                continue
            dudosas.add(address)
        if not dudosas:
            return False
        for address in dudosas:
            self.no_return_addresses.discard(address)
            self.no_return_evidence[address].append(
                "descartada: el cuerpo recuperado termina en `ret`"
            )
        self._recover_functions()
        return True

    def _infer_no_return_from_call_sites(self, threshold: int) -> bool:
        evidence: dict[int, dict[int, str]] = defaultdict(dict)
        for instruction in self.instructions.values():
            if not instruction.is_call or self._call_is_noreturn(instruction):
                continue
            reason = self._call_site_nonreturn_indicator(instruction)
            if reason is None:
                continue

            for target in self._call_target_addresses(instruction):
                if target in self.no_return_addresses:
                    continue
                evidence[target][instruction.address] = reason

        added = False
        for target, call_sites in evidence.items():
            accumulated = self.no_return_evidence.setdefault(target, [])
            for source, reason in sorted(call_sites.items()):
                detail = f"{source:#x}: {reason}"
                if detail not in accumulated:
                    accumulated.append(detail)
            if len(call_sites) < threshold or target in self.no_return_addresses:
                continue
            self.no_return_addresses.add(target)
            self.no_return_matches[target] = self.name_at(target) or f"FUN_{target:X}"
            added = True
        return added

    def _function_can_return(self, address: int) -> bool:
        """True si el cuerpo recuperado de ``address`` contiene un ``ret``.

        Sólo se consulta para descartar marcas *inferidas* desde sitios de
        llamada; las del catálogo (`ExitProcess`, `abort`…) no pasan por aquí.
        """
        function = self.functions.get(address)
        if function is None or not function.instructions:
            return False
        return any(instruction.is_return for instruction in function.instructions)

    def _could_have_fallthru_to(self, target: int) -> bool:
        """Puerta ``checkIfCouldHaveFallThruTo`` de SharedReturnAnalysisCmd.

        No crear función si el código alcanzable cae por flujo dentro de
        ``target`` (el listing de Ghidra solo desensambla código alcanzable,
        así que miramos las instrucciones de los cuerpos ya recuperados) o si
        la instrucción en ``target`` es un terminal aislado.
        """
        instruction = self.instructions.get(target)
        if instruction is None:
            return True
        if instruction.is_return or instruction.is_trap:
            return True
        if instruction.is_jump and not instruction.is_conditional_jump:
            return True
        for function in self.functions.values():
            for other in function.instructions:
                if other.next_address != target:
                    continue
                if other.is_return or other.is_trap:
                    continue
                if other.is_jump and not other.is_conditional_jump:
                    continue
                if self._call_is_noreturn(other):
                    continue
                return True
        return False

    def _promote_shared_return_targets(self) -> int:
        """Port de SharedReturnAnalysisCmd (opciones por defecto de Ghidra).

        Con "Assume Contiguous Functions Only", un salto incondicional cuyo
        destino queda en o más allá del inicio de la siguiente función
        (salto hacia delante) o antes del inicio de la función anterior
        (salto hacia atrás) se trata como tail-call compartido: el destino se
        promueve a función, salvo que tenga referencias condicionales
        ("Allow Conditional Jumps" está inactivo), flujo por caída hacia él,
        o sea un terminal aislado.
        """
        if not self.functions:
            return 0
        conditional_targets: set[int] = set()
        for instruction in self.instructions.values():
            if instruction.is_conditional_jump:
                if instruction.branch_target is not None:
                    conditional_targets.add(instruction.branch_target)
                conditional_targets.update(instruction.computed_targets)
        added = 0
        for function in list(self.functions.values()):
            for instruction in function.instructions:
                if not instruction.is_jump or instruction.is_conditional_jump:
                    continue
                if instruction.branch_target is not None:
                    targets = (instruction.branch_target,)
                else:
                    targets = instruction.computed_targets
                for target in targets:
                    if target in self.function_seeds:
                        continue
                    if target not in self.instructions:
                        continue
                    if target in conditional_targets:
                        continue
                    entries = sorted(self.functions)
                    if instruction.address < target:
                        after = [entry for entry in entries if entry > instruction.address]
                        if not after or target < after[0]:
                            continue
                    else:
                        before = [entry for entry in entries if entry < instruction.address]
                        if not before or target >= before[-1]:
                            continue
                    if self._could_have_fallthru_to(target):
                        continue
                    self._add_seed(
                        target,
                        self._name_by_address.get(target, ""),
                        "shared return jump",
                    )
                    added += 1
        return added

    def _promote_by_flow_fixpoint(self) -> None:
        """Fija el punto de FunctionAnalyzer + SharedReturnAnalysisCmd."""
        while True:
            progressed = False
            if self._promote_subroutine_references():
                progressed = True
            if self._promote_shared_return_targets():
                progressed = True
            if not progressed:
                break
            self._recover_functions()

    def _promote_subroutine_references(self) -> int:
        """Port de FunctionAnalyzer ("Subroutine References", Ghidra).

        Ghidra crea funciones en los destinos de las referencias *call* de
        cada instrucción de flujo call disensamblada.  Aquí el universo
        equivalente al conjunto de instrucciones nuevas de Ghidra son los
        cuerpos de las funciones ya recuperadas, y se itera hasta punto fijo
        (cada función nueva trae instrucciones nuevas cuyos calls siembran
        más funciones).  Guardas fieles al Java:

        - sólo flujo *call* (los ``jmp`` no crean funciones aquí);
        - se ignoran los call al siguiente PC (``fallthroughCall``);
        - los destinos que ya son entrada de función no se recrean, salvo las
          funciones placeholder de una sola instrucción no terminal.
        """
        if not self.functions:
            return 0
        added = 0
        body_addresses: set[int] = set()
        for function in self.functions.values():
            for instruction in function.instructions:
                body_addresses.add(instruction.address)
        for function in list(self.functions.values()):
            for instruction in function.instructions:
                if not instruction.is_call:
                    continue
                if instruction.branch_target is not None:
                    targets = (instruction.branch_target,)
                else:
                    targets = instruction.computed_targets
                for target in targets:
                    if target == instruction.next_address:
                        continue
                    if target not in self.instructions:
                        continue
                    if target in self.function_seeds:
                        if (
                            not self._is_placeholder_function(target)
                            or target in self._placeholder_fixed
                        ):
                            continue
                        self._placeholder_fixed.add(target)
                    self._add_seed(
                        target, self._name_by_address.get(target, ""), "call target"
                    )
                    added += 1
        # Universo ampliado: en Ghidra, FunctionAnalyzer corre sobre TODAS las
        # instrucciones disensambladas, no solo las de funciones.  El
        # desensamblado de Ghidra alcanza regiones (prólogos posibles,
        # funclets) que aquí solo cubre el barrido lineal y que quedan fuera
        # de los cuerpos.  Para esos calls huérfanos se aplica la misma regla.
        for instruction in self.instructions.values():
            if instruction.address in body_addresses or not instruction.is_call:
                continue
            if instruction.branch_target is not None:
                targets = (instruction.branch_target,)
            else:
                targets = instruction.computed_targets
            for target in targets:
                if target == instruction.next_address:
                    continue
                if target not in self.instructions:
                    continue
                if target in self.function_seeds:
                    if (
                        not self._is_placeholder_function(target)
                        or target in self._placeholder_fixed
                    ):
                        continue
                    self._placeholder_fixed.add(target)
                self._add_seed(
                    target, self._name_by_address.get(target, ""), "call target"
                )
                added += 1
        return added

    def _is_placeholder_function(self, address: int) -> bool:
        """True para las funciones placeholder de una sola dirección.

        Réplica de ``isPlaceHolderFunctionThatShouldBeFixed``: el cuerpo ocupa
        una única dirección (una instrucción de 1 byte) que no es terminal —
        placeholder candidata a ser recreada por un call posterior.
        """
        function = self.functions.get(address)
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

    def _promote_noreturn_fallthroughs(self) -> int:
        """Siembra función en el fall-through de una llamada no retornante.

        El seguimiento de flujo cierra el cuerpo en la llamada, que es correcto,
        pero lo que viene detrás sigue siendo código: si ninguna llamada, salto
        ni puntero lo nombra, queda desensamblado y fuera de toda función. Es el
        caso del bloque de `throw` de VC6, que el compilador coloca justo antes
        del prólogo real (en GXSCC.exe, 15.008 instrucciones huérfanas tras 696
        llamadas, el 76 % de todo el código sin función). Ghidra incluye esas
        direcciones en la función que arranca en el bloque de throw.

        Se descarta el fall-through que ya pertenece a una función (por flujo o
        por span) y el que es una trampa (relleno `int3` tras la llamada).
        """
        added = 0
        for instruction in self.instructions.values():
            if not self._call_is_noreturn(instruction):
                continue
            following = instruction.next_address
            if following in self.function_seeds:
                continue
            candidate = self.instructions.get(following)
            if candidate is None or candidate.is_trap:
                continue
            if candidate.mnemonic in {"call", "ret", "retn", "jmp"}:
                continue
            try:
                self.function_at(following)
            except ValueError:
                pass
            else:
                continue
            self._add_seed(
                following,
                self._name_by_address.get(following, ""),
                "noreturn fall-through",
            )
            added += 1
        return added

    def _call_site_nonreturn_indicator(self, call: Instruction) -> str | None:
        """Check a bounded fall-through chain for Ghidra-style warning signs."""
        address = call.next_address
        visited: set[int] = set()
        for _ in range(256):
            if address in self.function_seeds:
                return _NORETURN_AMBIGUOUS_INDICATOR
            if address in visited:
                return None
            visited.add(address)
            instruction = self.instructions.get(address)
            if instruction is None:
                return "no decoded instruction at call fall-through"
            if instruction.is_trap:
                return f"{instruction.mnemonic.upper()} on call fall-through"
            if instruction.is_call and self._call_is_noreturn(instruction):
                return None
            if instruction.is_return or (
                instruction.is_jump and not instruction.is_conditional_jump
            ):
                return None
            address = instruction.next_address
        return None

    def _call_target_addresses(self, instruction: Instruction) -> list[int]:
        if instruction.branch_target is not None:
            return [instruction.branch_target]
        targets = []
        for address in instruction.memory_references:
            if (
                address in self.image.import_slots
                or address in self._imports_by_address
                or address in self.function_seeds
                or address in self.no_return_addresses
            ):
                targets.append(address)
        return list(dict.fromkeys(targets))

    def _infer_no_return_wrappers(self) -> bool:
        added = False
        for function in list(self.functions.values()):
            if (
                function.address in self.no_return_addresses
                or not function.instructions
            ):
                continue
            if not self._function_paths_only_call_no_return(function):
                continue
            self.no_return_addresses.add(function.address)
            self.no_return_matches[function.address] = function.name
            self.no_return_evidence[function.address] = [_NORETURN_WRAPPER_EVIDENCE]
            added = True
        return added

    def _function_paths_only_call_no_return(self, function: Function) -> bool:
        """Return whether every recovered terminating path is no-return."""
        instructions = {item.address: item for item in function.instructions}
        pending = deque([function.address])
        visited: set[int] = set()
        saw_no_return = False

        while pending:
            address = pending.popleft()
            if address in visited:
                continue
            instruction = instructions.get(address)
            if instruction is None:
                return False
            visited.add(address)

            if instruction.is_call and self._call_is_noreturn(instruction):
                saw_no_return = True
                continue
            if instruction.is_return or instruction.is_trap:
                return False

            if instruction.is_jump:
                target = instruction.branch_target
                if instruction.is_conditional_jump:
                    if target in instructions:
                        pending.append(target)
                    elif self._jump_is_noreturn(instruction):
                        saw_no_return = True
                    else:
                        return False
                    if instruction.next_address not in instructions:
                        return False
                    pending.append(instruction.next_address)
                elif target in instructions:
                    pending.append(target)
                elif self._jump_is_noreturn(instruction):
                    saw_no_return = True
                else:
                    return False
                continue

            if instruction.next_address not in instructions:
                return False
            pending.append(instruction.next_address)

        return saw_no_return

    def _jump_is_noreturn(self, instruction: Instruction) -> bool:
        return instruction.is_jump and (
            instruction.branch_target in self.no_return_addresses
            or any(
                target in self.no_return_addresses
                for target in instruction.memory_references
            )
        )

    def _recover_functions(self) -> None:
        self.functions = {}
        starts = set(self.function_seeds)
        owners: dict[int, int] = {}
        for start in sorted(starts):
            if start not in self.instructions:
                continue
            seed_name, source = self.function_seeds[start]
            name = self._user_or_symbol_name(start, seed_name or f"FUN_{start:X}")
            thunk = self._detect_thunk(start)
            if thunk is None:
                body = self._walk_function(start, starts, owners)
                thunk_target = None
                thunk_target_name = None
            else:
                body, thunk_target, thunk_target_name = thunk
            if not body:
                continue
            function = Function(
                address=start,
                name=name,
                instructions=body,
                source=source,
                no_return=start in self.no_return_addresses,
                is_thunk=thunk is not None,
                thunk_target=thunk_target,
                thunk_target_name=thunk_target_name,
                pe_unwind_info=getattr(self.image, "pe_unwind_infos", {}).get(start),
            )
            function.blocks = self._build_blocks(function.instructions)
            self.functions[start] = function
            for instruction in body:
                owners.setdefault(instruction.address, start)

    def _detect_thunk(self, start: int):
        """Recognize simple x86 thunks, following Ghidra's bounded flow check.

        The full Ghidra implementation checks p-code register side effects for
        up to eight instructions. This subset accepts only harmless NOP/ENDBR
        prefixes followed by one unconditional direct jump or a jump through a
        loader-known import slot.
        """
        body = []
        address = start
        for _ in range(8):
            instruction = self.instructions.get(address)
            if instruction is None:
                return None
            mnemonic = instruction.mnemonic.lower()
            if mnemonic in {"nop", "endbr32", "endbr64"}:
                body.append(instruction)
                address = instruction.next_address
                continue
            if mnemonic in {
                "mov",
                "lea",
                "xor",
                "movzx",
                "movsx",
            } and not self._writes_memory(instruction):
                # Thunk ajustador de ``this`` (VC6): ``mov ecx, <global>`` o
                # ``mov ecx, [eax+4]`` seguido de ``jmp <impl>``. Ghidra los
                # acepta como thunks porque sólo cargan registros: no escriben
                # memoria ni llaman a nada.
                body.append(instruction)
                address = instruction.next_address
                continue
            if not instruction.is_jump or instruction.is_conditional_jump:
                return None
            body.append(instruction)
            if (
                instruction.branch_target is not None
                and instruction.branch_target != start
            ):
                return (
                    body,
                    instruction.branch_target,
                    self.name_at(instruction.branch_target),
                )
            for target in instruction.memory_references:
                target_name = self.image.import_slots.get(target)
                if target_name is None:
                    imported = self._imports_by_address.get(target, ())
                    target_name = imported[0].name if imported else None
                if target_name:
                    return body, None, target_name
            return None
        return None

    def _walk_function(
        self, start: int, known_starts: set[int], owners: dict[int, int]
    ) -> list[Instruction]:
        visited: dict[int, Instruction] = {}
        pending = deque([start])
        max_instructions = 100_000

        while pending and len(visited) < max_instructions:
            pc = pending.popleft()
            steps = 0
            while len(visited) < max_instructions and steps < max_instructions:
                if pc in visited:
                    break
                if pc in known_starts and pc != start:
                    break
                if pc in owners and owners[pc] != start:
                    break
                instruction = self.instructions.get(pc)
                if instruction is None:
                    break
                visited[pc] = instruction
                steps += 1
                following = instruction.next_address

                if (
                    instruction.is_return
                    or instruction.is_trap
                    or self._call_is_noreturn(instruction)
                ):
                    # Returns, traps, and calls to no-return targets are terminal;
                    # do not absorb unreachable instructions after them.
                    break
                if instruction.is_jump:
                    targets = (
                        (instruction.branch_target,)
                        if instruction.branch_target is not None
                        else instruction.computed_targets
                    )
                    for target in targets:
                        if target not in self.instructions:
                            continue
                        if target == start or target not in known_starts:
                            pending.append(target)
                    if instruction.is_conditional_jump:
                        pc = following
                        continue
                    break
                pc = following

        return [visited[address] for address in sorted(visited)]

    def _build_blocks(self, instructions: Iterable[Instruction]) -> list[BasicBlock]:
        ordered = sorted(instructions, key=lambda instruction: instruction.address)
        if not ordered:
            return []
        addresses = {instruction.address for instruction in ordered}
        boundaries = {ordered[0].address}
        for instruction in ordered:
            following = instruction.next_address
            if instruction.is_jump:
                if instruction.branch_target in addresses:
                    boundaries.add(instruction.branch_target)
                boundaries.update(
                    target
                    for target in instruction.computed_targets
                    if target in addresses
                )
                if following in addresses:
                    boundaries.add(following)
            elif (
                instruction.is_return or instruction.is_trap
            ) and following in addresses:
                boundaries.add(following)

        chunks: list[list[Instruction]] = []
        current: list[Instruction] = []
        for instruction in ordered:
            if current and instruction.address in boundaries:
                chunks.append(current)
                current = []
            current.append(instruction)
            if (
                instruction.is_return
                or instruction.is_trap
                or (instruction.is_jump and not instruction.is_conditional_jump)
            ):
                chunks.append(current)
                current = []
        if current:
            chunks.append(current)

        block_starts = {chunk[0].address for chunk in chunks}
        blocks: list[BasicBlock] = []
        for chunk in chunks:
            last = chunk[-1]
            successors: list[int] = []
            if last.is_jump:
                targets = (
                    (last.branch_target,)
                    if last.branch_target is not None
                    else last.computed_targets
                )
                successors.extend(
                    target for target in targets if target in block_starts
                )
                if last.is_conditional_jump and last.next_address in block_starts:
                    successors.append(last.next_address)
            elif (
                not last.is_return
                and not last.is_trap
                and last.next_address in block_starts
            ):
                successors.append(last.next_address)
            blocks.append(
                BasicBlock(
                    start=chunk[0].address,
                    instructions=tuple(chunk),
                    successors=tuple(dict.fromkeys(successors)),
                )
            )
        return blocks

    def _user_or_symbol_name(self, address: int, fallback: str) -> str:
        if self.project_state is not None:
            name = self.project_state.labels.get(address)
            if name:
                return name
        return self._name_by_address.get(address, fallback)

    def resolve_address(self, value: str | int) -> int:
        """
        Devuelve la dirección de memoria asociada a un nombre de símbolo,
        función o cadena hexadecimal. Si se pasa un entero, se devuelve tal cual.
        Para obtener el nombre asociado a una dirección, usa name_for_address().
        """
        if isinstance(value, int):
            return value
        token = value.strip()
        try:
            return int(token, 0)
        except ValueError:
            pass
        folded = token.casefold()
        for address, name in self._name_by_address.items():
            if name.casefold() == folded:
                return address
        for function in self.functions.values():
            if function.name.casefold() == folded:
                return function.address
        raise ValueError(f"No conozco la dirección o símbolo {token!r}.")

    def name_for_address(self, address: int) -> str | None:
        """
        Devuelve el nombre del símbolo, importación o función en la dirección dada.
        """
        if address in self._name_by_address:
            return self._name_by_address[address]
        if address in self.functions:
            return self.functions[address].name
        return None

    def _function_span_index(self):
        """Funciones ordenadas por dirección, con finales y máximos prefijo.

        Se construye una vez por tamaño de ``self.functions``: ``Analyzer``
        completa el análisis en su constructor, así que el índice se considera
        estable durante la vida del objeto.
        """
        token = len(self.functions)
        cached = getattr(self, "_function_span_cache", None)
        if cached is not None and cached[0] == token:
            return cached[1]
        ordered = sorted(self.functions.values(), key=lambda item: item.address)
        starts = [item.address for item in ordered]
        ends = [item.end for item in ordered]
        prefix_max: list[int] = [0] * (len(ordered) + 1)
        for position, end in enumerate(ends):
            previous = prefix_max[position]
            prefix_max[position + 1] = end if end > previous else previous
        index = (ordered, starts, ends, prefix_max)
        self._function_span_cache = (token, index)
        return index

    def function_at(self, value: str | int) -> Function:
        address = self.resolve_address(value)
        function = self.functions.get(address)
        if function is not None:
            return function
        # Permit a user to select an instruction inside a recovered function.
        # Con funciones solapadas se elige la de menor luz (la más específica),
        # en lugar de la primera en orden de descubrimiento, y la búsqueda es
        # binaria: 11.4 µs -> ~1 µs en el caso interior del informe.
        ordered, starts, ends, prefix_max = self._function_span_index()
        position = bisect_right(starts, address)
        best: Function | None = None
        best_span = 0
        while position > 0 and prefix_max[position] > address:
            candidate = ordered[position - 1]
            end = ends[position - 1]
            if end > address:
                span = end - candidate.address
                if best is None or span < best_span:
                    best, best_span = candidate, span
            position -= 1
        if best is not None:
            return best
        raise ValueError(f"No hay una función recuperada en {address:#x}.")

    def name_at(self, address: int) -> str | None:
        if self.project_state is not None and address in self.project_state.labels:
            return self.project_state.labels[address]
        if address in self._name_by_address:
            return self._name_by_address[address]
        function = self.functions.get(address)
        return function.name if function else None

    def iter_instructions(
        self, start: int | "Function" | None = None, count: int | None = None
    ) -> list[Instruction]:
        """
        Devuelve las instrucciones a partir de una dirección o dentro de una función.

        Si 'start' es una Function, devuelve las instrucciones de esa función.
        Si 'start' es una dirección, devuelve las instrucciones secuenciales
        (ignorando los límites de las funciones).
        """
        from .model import Function

        if isinstance(start, Function):
            if count is not None:
                return start.instructions[: max(0, count)]
            return start.instructions

        addresses = self.instruction_addresses
        if start is not None:
            index = _lower_bound(addresses, start)
            addresses = addresses[index:]
        if count is not None:
            addresses = addresses[: max(0, count)]
        return [self.instructions[address] for address in addresses]

    def translate_sleigh(
        self, start: int | Function | None = None, count: int | None = None
    ):
        """Translate decoded instructions to native SLEIGH p-code operations."""
        from .sleigh import SleighTranslator

        architecture = self.image.architecture
        big_endian = architecture.endswith("_be")
        architecture = architecture.removesuffix("_be")
        if architecture == "x86_64":
            architecture = "x86"
        translator = SleighTranslator(
            self.image.bits, architecture, big_endian=big_endian
        )
        return translator.translate_instructions(self.iter_instructions(start, count))

    def xrefs_to(self, address: int) -> list[Xref]:
        """
        Devuelve todas las referencias cruzadas (Xrefs) que apuntan a la dirección dada.
        """
        return sorted(
            self.xrefs_by_target.get(address, ()), key=lambda item: item.source
        )

    def xrefs_from(self, address: int) -> list[Xref]:
        return sorted(
            self.xrefs_by_source.get(address, ()), key=lambda item: item.target
        )

    def strings_matching(self, query: str = "") -> list[StringEntry]:
        folded = query.casefold()
        return [item for item in self.strings if folded in item.text.casefold()]

    def search_bytes(self, pattern: bytes) -> list[int]:
        if not pattern:
            raise ValueError("El patrón de búsqueda está vacío.")
        found: list[int] = []
        for section in self.image.sections:
            offset = 0
            while True:
                offset = section.data.find(pattern, offset)
                if offset < 0:
                    break
                found.append(section.start + offset)
                offset += 1
        return sorted(set(found))

    def format_instruction(self, instruction: Instruction) -> str:
        raw = " ".join(f"{byte:02x}" for byte in instruction.raw)
        text = f"{instruction.address:0{self.image.bits // 4}x}  {raw:<24} {instruction.mnemonic:<8} {instruction.op_str}".rstrip()
        annotation = None
        if instruction.branch_target is not None:
            target_name = self.name_at(instruction.branch_target)
            if target_name:
                annotation = f"->{target_name}"
        if annotation is None:
            for target in (
                *instruction.memory_references,
                *instruction.indexed_memory_references,
            ):
                target_name = self.name_at(target)
                if target_name:
                    annotation = f"[{target_name}]"
                    break
        if annotation is None and instruction.computed_targets:
            annotation = f"switch->{len(instruction.computed_targets)} destinos"
        if annotation is None and instruction.scalar_references:
            target = instruction.scalar_references[0]
            target_name = self.name_at(target) or format(target, "#x")
            annotation = f"scalar->{target_name}"
        comment = (
            self.project_state.comments.get(instruction.address)
            if self.project_state
            else None
        )
        suffix = " ; " + annotation if annotation else ""
        if comment:
            suffix += (" " if suffix else " ; ") + comment
        return text + suffix

    def format_function(self, function: Function) -> str:
        markers = []
        if function.is_thunk:
            target = function.thunk_target_name or (
                f"{function.thunk_target:#x}"
                if function.thunk_target is not None
                else "externa"
            )
            markers.append(f"THUNK -> {target}")
        if function.no_return:
            markers.append("NORETURN")
        if function.stack_purge_size is not None:
            markers.append(f"STACK_PURGE={function.stack_purge_size}")
        if function.pe_unwind_info is not None:
            allocation = function.pe_unwind_info.stack_allocation_bytes
            markers.append(
                f"UNWIND_STACK={allocation}" if allocation is not None else "UNWIND"
            )
        if function.arm_unwind_info is not None:
            unwind = function.arm_unwind_info
            markers.append(f"EHABI_STACK={unwind.stack_allocation_bytes}")
            if unwind.saved_registers:
                markers.append("EHABI_SAVES=" + ",".join(unwind.saved_registers))
            if unwind.landing_pads:
                markers.append(f"EHABI_LP={len(unwind.landing_pads)}")
        marker_text = f" [{' | '.join(markers)}]" if markers else ""
        lines = [
            f"{function.name} @ {function.address:#x}{marker_text}  "
            f"({len(function.instructions)} instrucciones, aprox. {function.size} bytes; origen: {function.source})"
        ]
        for instruction in function.instructions:
            if (
                instruction.address in self.function_seeds
                and instruction.address != function.address
            ):
                lines.append(
                    f"\n{self.name_at(instruction.address) or f'loc_{instruction.address:X}'}:"
                )
            lines.append("  " + self.format_instruction(instruction))
        return "\n".join(lines)

    def set_prototype(
        self,
        function: int | Function,
        signature: FunctionSignature,
        *,
        calling_convention: CallingConvention | str | None = None,
    ) -> FunctionSignature:
        """Attach a type-checked, ABI-resolved prototype to a function.

        ``FunctionSignature`` contains the source-level return/parameter types;
        the stored copy additionally records register, stack, aggregate-piece,
        hidden-sret, and variadic metadata. Registered aggregate types can be
        declared through ``analyzer.type_database`` before this call.
        """
        architecture = self.image.architecture
        arm_architecture = architecture in {
            "arm",
            "arm_be",
            "arm_thumb",
            "arm_thumb_be",
            "aarch64",
            "aarch64_be",
        }
        if architecture not in {"x86", "x86_64"} and not arm_architecture:
            raise NotImplementedError(f"No hay perfiles ABI para {architecture}.")
        target = self.functions.get(function) if isinstance(function, int) else function
        if target is None:
            raise KeyError(f"No existe función en {function:#x}")

        if arm_architecture:
            from .arm_abi import arm_calling_convention

            if isinstance(calling_convention, CallingConvention):
                convention = calling_convention
            else:
                name = (
                    calling_convention
                    if isinstance(calling_convention, str)
                    else signature.calling_convention
                )
                if name in {"", "inferred"}:
                    # Sin convencion explicita se conserva el modelo inferido
                    # para la funcion, incluido el `processEntry` que
                    # ElfProgramBuilder.processEntryPoints asigna a la funcion
                    # de entrada (verdad Ghidra 12.2: el prototipo editado de
                    # la entrada sigue imprimiendose `processEntry <nombre>`).
                    convention = calling_convention_for(self, target)
                else:
                    convention = arm_calling_convention(
                        self.image.bits,
                        architecture,
                        name,
                        floating_abi=getattr(self.image, "arm_float_abi", None),
                    )
        elif isinstance(calling_convention, CallingConvention):
            convention = calling_convention
        elif isinstance(calling_convention, str):
            convention = calling_convention_by_name(
                calling_convention, self.image.bits, self.image.format
            )
        elif signature.calling_convention not in {"", "inferred"}:
            convention = calling_convention_by_name(
                signature.calling_convention, self.image.bits, self.image.format
            )
        else:
            convention = calling_convention_for(self, target)

        return_type = self.type_database.resolve(
            signature.return_data_type or signature.return_type
        )
        return_base = return_type.unwrapped()
        if return_base.kind in {
            TypeKind.UNKNOWN,
            TypeKind.ARRAY,
            TypeKind.FUNCTION,
        }:
            raise ValueError(
                "Una función C no puede retornar un tipo desconocido, array o función"
            )
        if return_base.kind != TypeKind.VOID and return_base.size is None:
            raise ValueError("Una función C no puede retornar un agregado incompleto")
        for parameter in signature.parameters:
            parameter_type = self.type_database.resolve(
                parameter.data_type or parameter.type_name
            )
            parameter_base = parameter_type.unwrapped()
            parameter_kind = parameter_base.kind
            if parameter_kind in {TypeKind.VOID, TypeKind.UNKNOWN}:
                raise ValueError("Un parámetro requiere un tipo C definido y no void")
            if (
                parameter_kind not in {TypeKind.ARRAY, TypeKind.FUNCTION}
                and parameter_base.size is None
            ):
                raise ValueError(
                    "Un parámetro por valor no puede usar un agregado incompleto"
                )

        from .prototype import PrototypeResolver

        requested = replace(
            signature,
            parameters=tuple(
                replace(parameter, confidence=None, evidence=())
                for parameter in signature.parameters
            ),
            calling_convention=convention.name,
            source="user",
            locked=True,
            inference_confidence=None,
            inference_evidence=(),
        )
        if arm_architecture:
            from .arm_abi import ArmPrototypeResolver

            resolved = (
                ArmPrototypeResolver(
                    self.type_database,
                    self.image.bits,
                    architecture,
                    big_endian=architecture.endswith("_be"),
                )
                .resolve(requested, convention)
                .signature
            )
        else:
            resolved = (
                PrototypeResolver(self.type_database, self.image.bits)
                .resolve(requested, convention)
                .signature
            )
        target.calling_convention = convention.name
        target.signature = resolved
        self._calling_convention_overrides[target.address] = convention
        return resolved

    def infer_prototype(self, function: int | Function) -> FunctionSignature:
        """Return a locked signature or an unlocked candidate with heuristic evidence."""
        target = self.functions.get(function) if isinstance(function, int) else function
        if target is None:
            raise KeyError(f"No existe función en {function:#x}")
        if target.signature is not None and target.signature.locked:
            return target.signature
        if self.image.architecture in {
            "arm",
            "arm_be",
            "arm_thumb",
            "arm_thumb_be",
            "aarch64",
            "aarch64_be",
        }:
            from .arm_infer import infer_arm_signature

            target.signature = infer_arm_signature(self, target)
            return target.signature
        self.pseudocode(target)
        if target.signature is None:
            raise RuntimeError("No se pudo generar un candidato de prototipo")
        return target.signature

    def pseudocode(self, function: Function) -> str:
        """Return experimental semantic pseudocode for a recovered function."""
        if self.image.architecture in {
            "arm",
            "arm_be",
            "arm_thumb",
            "arm_thumb_be",
            "aarch64",
            "aarch64_be",
        }:
            from .arm_decompiler import decompile_arm

            return decompile_arm(self, function)
        if self.image.architecture not in {"x86", "x86_64"}:
            raise NotImplementedError(
                f"El pseudocódigo de {self.image.architecture} todavía no está portado."
            )
        from .decompiler import SemanticDecompiler

        return SemanticDecompiler(self).decompile(function)

    def print_function(
        self,
        function: int | Function,
        *,
        markup: bool = False,
        document: bool = True,
        max_line_size: int = 100,
        indent_increment: int = 2,
        flat: bool = False,
        comment_style: str = "c",
        integer_format: str = "best",
        casts: bool = True,
        convention: bool | None = None,
        brace: str | None = None,
        labels: str = "goto",
        for_loops: bool = True,
        packed: bool = False,
        progress=None,
        _follow_thunks: bool = True,
        _thunk_depth: int = 0,
    ) -> str | bytes:
        """Emit a whole function through the ported Ghidra printing engine.

        The decompiler backend still runs on its expression AST; this method
        feeds the recovered prototype, symbols, types, statements and
        control-flow structure to :class:`~minighidra.printc.PrintC`, which
        emits tokens through :class:`~minighidra.emit.EmitPrettyPrint` (Oppen
        pretty printing) and, with ``markup=True``, through
        :class:`~minighidra.emit.EmitMarkup` (Ghidra's ``<clang_document>``
        XML with ``<function>``, ``<funcproto>``, ``<statement>``, ``<op>``,
        ``<variable>`` and ``<datatype>`` tokens).

        ``for_loops`` mirrors Ghidra's ``analyze_for_loops`` architecture
        option: a ``while`` structure whose head merges a loop variable is
        printed with ``for`` syntax when it is on.  ``packed`` selects
        ``PackedEncode`` (Ghidra's binary marshaling format) instead of XML and
        returns ``bytes``; it requires ``markup=True``.
        """
        _tracker, _progress_owned = resolve_progress(
            progress, {"preparación": 35.0, "emisión": 65.0}
        )
        try:
            _result = self._print_function_body(
                function,
                markup=markup,
                document=document,
                max_line_size=max_line_size,
                indent_increment=indent_increment,
                flat=flat,
                comment_style=comment_style,
                integer_format=integer_format,
                casts=casts,
                convention=convention,
                brace=brace,
                labels=labels,
                for_loops=for_loops,
                packed=packed,
                _follow_thunks=_follow_thunks,
                _thunk_depth=_thunk_depth,
                _progress_tracker=_tracker,
            )
            _tracker.finish()
            return _result
        finally:
            if _progress_owned:
                close_progress(_tracker)

    def _print_function_body(
        self,
        function: int | Function,
        *,
        markup: bool = False,
        document: bool = True,
        max_line_size: int = 100,
        indent_increment: int = 2,
        flat: bool = False,
        comment_style: str = "c",
        integer_format: str = "best",
        casts: bool = True,
        convention: bool | None = None,
        brace: str | None = None,
        labels: str = "goto",
        for_loops: bool = True,
        packed: bool = False,
        _follow_thunks: bool = True,
        _thunk_depth: int = 0,
        _progress_tracker=None,
    ) -> str | bytes:
        if self.image.architecture not in {
            "x86",
            "x86_64",
            "arm",
            "arm_be",
            "arm_thumb",
            "arm_thumb_be",
            "aarch64",
            "aarch64_be",
        }:
            raise NotImplementedError(
                f"La impresión de {self.image.architecture} todavía no está portada."
            )
        # Thunks ARM de una sola rama (`b ext_fn`): Ghidra sigue el
        # thunk y despliega el cuerpo del destino con la firma propia
        # (`long tail_wrap(long param_1) { return param_1 * 3 + 1; }`,
        # verdad Ghidra 12.2), no una llamada `return ext_fn();`.
        # Solo en modo texto; las cadenas siguen el thunk con tope de
        # profundidad y los ciclos caen en la ruta normal.
        if (
            _follow_thunks
            and _thunk_depth < 8
            and not markup
            and not packed
            and self.image.architecture
            in {"arm", "arm_be", "arm_thumb", "arm_thumb_be", "aarch64", "aarch64_be"}
        ):
            _fn = function
            if isinstance(_fn, int):
                _fn = self.functions.get(_fn)
            if _fn is not None:
                _ins = list(getattr(_fn, "instructions", ()) or ())
                if (
                    len(_ins) == 1
                    and _ins[0].is_jump
                    and not _ins[0].is_conditional_jump
                    and not _ins[0].is_call
                    and not _ins[0].is_return
                    and _ins[0].branch_target is not None
                    and _ins[0].branch_target != _fn.address
                ):
                    _target = self.functions.get(_ins[0].branch_target)
                    if _target is not None:
                        _own_text = self.print_function(
                            _fn,
                            progress=False,
                            document=document,
                            max_line_size=max_line_size,
                            indent_increment=indent_increment,
                            flat=flat,
                            comment_style=comment_style,
                            integer_format=integer_format,
                            casts=casts,
                            convention=convention,
                            brace=brace,
                            labels=labels,
                            for_loops=for_loops,
                            _follow_thunks=False,
                        )
                        _target_text = self.print_function(
                            _target,
                            progress=False,
                            document=document,
                            max_line_size=max_line_size,
                            indent_increment=indent_increment,
                            flat=flat,
                            comment_style=comment_style,
                            integer_format=integer_format,
                            casts=casts,
                            convention=convention,
                            brace=brace,
                            labels=labels,
                            for_loops=for_loops,
                            _thunk_depth=_thunk_depth + 1,
                        )
                        if isinstance(_own_text, str) and isinstance(
                            _target_text, str
                        ):
                            _own_brace = _own_text.find("{\n")
                            _target_brace = _target_text.find("{\n")
                            if _own_brace >= 0 and _target_brace >= 0:
                                _body = _target_text[_target_brace:]
                                try:
                                    _own_sig = self.infer_prototype(_fn)
                                    _target_sig = self.infer_prototype(_target)
                                    _rename = {
                                        _tp.name: _op.name
                                        for _op, _tp in zip(
                                            _own_sig.parameters,
                                            _target_sig.parameters,
                                        )
                                        if _tp.name != _op.name
                                    }
                                except Exception:
                                    _rename = {}
                                if _rename:
                                    import re as _re

                                    _body = _re.sub(
                                        r"\b("
                                        + "|".join(
                                            _re.escape(k)
                                            for k in sorted(
                                                _rename, key=len, reverse=True
                                            )
                                        )
                                        + r")\b",
                                        lambda m: _rename[m.group(1)],
                                        _body,
                                    )
                                return _own_text[:_own_brace] + _body
        import io

        from .decompiler import SemanticDecompiler
        from .emit import BraceStyle
        from .printc import PrintC
        from .printdoc import build_printable_function

        target = self.functions.get(function) if isinstance(function, int) else function
        if target is None:
            raise KeyError(f"No existe función en {function:#x}")
        if packed and not markup:
            raise ValueError(
                "La salida empaquetada (PackedEncode) necesita markup=True"
            )

        _builder = None
        _decompiler = None
        try:
            if self.image.architecture in {
                "arm",
                "arm_be",
                "arm_thumb",
                "arm_thumb_be",
                "aarch64",
                "aarch64_be",
            }:
                from .arm_print import ArmArtifactsBuilder

                _builder = ArmArtifactsBuilder(
                    self, target, progress=_progress_tracker
                )
                artifacts = _builder.build()
            else:
                if _progress_tracker is not None:
                    _progress_tracker.begin(
                        "preparación", f"descompilar FUN_{target.address:x}"
                    )
                _decompiler = SemanticDecompiler(self)
                artifacts = _decompiler.decompile_artifacts(target)
        except BaseException:
            _release_after_interrupt(_builder, _decompiler)
            raise
        # El grafo del builder ya no se necesita: soltarlo ahora
        # baja el pico de memoria durante la emision PrintC.
        _builder = None
        _decompiler = None
        if _progress_tracker is not None:
            _progress_tracker.begin("emisión", "PrintC")
        printable = build_printable_function(artifacts)

        printer = PrintC(self)
        stream = io.BytesIO() if packed else io.StringIO()
        printer.set_output_stream(stream)
        printer.set_markup(markup)
        if packed:
            printer.set_packed_output(True)
        printer.set_max_line_size(max_line_size)
        printer.set_indent_increment(indent_increment)
        printer.set_comment_style(comment_style)
        printer.set_integer_format(integer_format)
        printer.set_no_cast_printing(not casts)
        if convention is not None:
            printer.set_convention(convention)
        if brace is not None:
            style = BraceStyle[brace]
            printer.set_brace_format_function(style)
            printer.set_brace_format_if_else(style)
            printer.set_brace_format_loop(style)
            printer.set_brace_format_switch(style)
        printer.set_flat(flat)
        # El pliegue return-condense de arm_print (verdad Ghidra 12.2:
        # `bool entry(long param_1) { return param_1 != 0; }`) deja un
        # cuerpo de una sola linea de return: la etiqueta de bloque del
        # unico bloque no se imprime (Ghidra no la emite).
        if (
            getattr(artifacts, "return_type", None) == "bool"
            and len(getattr(artifacts, "structured_body", ()) or ()) == 1
            and str((getattr(artifacts, "structured_body", ()) or ("",))[0]).strip().startswith("return ")
        ):
            labels = "none"
        printer.set_label_mode(labels)
        printer.set_analyze_for_loops(for_loops)
        printer.attach_document(printable)
        try:
            if document:
                document_id = printer.emit.begin_document()
            printer.doc_function(printable)
            if document:
                printer.emit.end_document(document_id)
            printer.emit.flush()
        except BaseException:
            _release_after_interrupt(printer)
            raise
        if packed:
            # The bytes live in the encoder when the caller passed a text
            # stream; a binary stream receives them directly.
            return printer.emit.get_packed_bytes() or stream.getvalue()
        return stream.getvalue()

    def clang_document(
        self,
        function: int | Function,
        *,
        packed: bool = False,
        max_line_size: int = 100,
        indent_increment: int = 2,
        flat: bool = False,
        comment_style: str = "c",
        integer_format: str = "best",
        casts: bool = True,
        convention: bool | None = None,
        brace: str | None = None,
        labels: str = "goto",
        for_loops: bool = True,
        resolver: object | None = None,
    ):
        """Emit a function and decode its markup into a Clang token tree.

        This is the consumer side of the printing engine, the equivalent of
        Ghidra's ``DecompileResults``/``ClangMarkup.buildClangTree``: the
        ``<clang_document>`` markup (XML, or Ghidra's packed byte format when
        ``packed=True``) is turned into
        :class:`~minighidra.clangdoc.ClangDocument`, whose lines carry one token
        per emitted element together with its ``syntax_highlight`` colour.  A
        graphical front-end renders those tokens directly instead of guessing
        the highlighting from the text.
        """
        from .clangdoc import ClangDocument

        target = self.functions.get(function) if isinstance(function, int) else function
        markup = self.print_function(
            target,
            markup=True,
            packed=packed,
            max_line_size=max_line_size,
            indent_increment=indent_increment,
            flat=flat,
            comment_style=comment_style,
            integer_format=integer_format,
            casts=casts,
            convention=convention,
            brace=brace,
            labels=labels,
            for_loops=for_loops,
        )
        return ClangDocument.parse(
            markup, packed=packed, function=target, resolver=resolver
        )

    def ssa(self, function: int | Function) -> SSAFunction:
        """Return the p-code SSA/heritage graph for a recovered function."""
        architecture = self.image.architecture
        big_endian = architecture.endswith("_be")
        architecture = architecture.removesuffix("_be")
        if architecture not in {"x86", "x86_64", "arm", "arm_thumb", "aarch64"}:
            raise NotImplementedError(
                f"El pipeline SSA/heritage no admite {self.image.architecture}."
            )
        from .sleigh import SleighTranslator

        target = self.functions.get(function) if isinstance(function, int) else function
        if target is None:
            raise KeyError(f"No existe función en {function:#x}")
        convention = calling_convention_for(self, target)
        translator_architecture = "x86" if architecture == "x86_64" else architecture
        translator = SleighTranslator(
            self.image.bits,
            translator_architecture,
            big_endian=big_endian,
        )
        translations = translator.translate_instructions(target.instructions)
        return SSAHeritage(
            target,
            translations,
            caller_saved_registers=convention.caller_saved_registers,
            return_registers=(
                *convention.integer_return_registers,
                *convention.floating_return_registers,
            ),
            call_argument_registers=abi_argument_registers(convention),
            no_return_calls=(
                instruction.address
                for instruction in target.instructions
                if self._call_is_noreturn(instruction)
                and instruction.branch_target != instruction.next_address
            ),
            registers=translator.registers,
            implicit_return_uses=architecture in {"arm", "arm_thumb", "aarch64"},
            nop_userops=translator.nop_userops,
            entry_stack_pointer=_entry_stack_pointer_register(
                self.image.bits, convention
            ),
        ).build()

    def cfg_dot(self, function: Function) -> str:
        safe_name = function.name.replace('"', r"\"")
        lines = [
            "digraph cfg {",
            "  rankdir=TB;",
            f'  label="{safe_name} @ {function.address:#x}";',
        ]
        for block in function.blocks:
            label_lines = [
                f"{instruction.address:#x}: {instruction.mnemonic} {instruction.op_str}"
                for instruction in block.instructions
            ]
            label = "\\l".join(line.replace('"', r"\"") for line in label_lines) + "\\l"
            lines.append(
                f'  n{block.start:x} [shape=box,fontname="monospace",label="{label}"];'
            )
        for block in function.blocks:
            for successor in block.successors:
                lines.append(f"  n{block.start:x} -> n{successor:x};")
        lines.append("}")
        return "\n".join(lines)

    def summary(self) -> dict[str, int | str | None]:
        return {
            "file": str(self.image.path),
            "format": self.image.format,
            "container_member": getattr(self.image, "container_member", None),
            "architecture": self.image.architecture,
            "bits": self.image.bits,
            "arm_float_abi": getattr(self.image, "arm_float_abi", None),
            "analysis_ranges": getattr(self, "_active_analysis_ranges", None),
            "entrypoint": self.image.entrypoint,
            "sections": len(self.image.sections),
            "executable_sections": len(self.image.executable_sections),
            "instructions": len(self.instructions),
            "functions": len(self.functions),
            "thunks": sum(function.is_thunk for function in self.functions.values()),
            "address_tables": len(self.address_tables),
            "computed_jumps": sum(
                bool(item.computed_targets) for item in self.instructions.values()
            ),
            "pattern_functions": len(self.function_start_candidates),
            "macho_function_starts": len(self.macho_function_start_candidates),
            "pe_exception_functions": len(
                getattr(self.image, "pe_exception_function_ranges", ())
            ),
            "pe_unwind_functions": sum(
                function.pe_unwind_info is not None
                for function in self.functions.values()
            ),
            "pe_tls_callbacks": len(getattr(self.image, "pe_tls_callbacks", ())),
            "no_return_functions": sum(
                function.no_return for function in self.functions.values()
            ),
            "stack_purge_functions": sum(
                function.stack_purge_size is not None
                for function in self.functions.values()
            ),
            "no_return_imports": len(self.no_return_imports),
            "strings": len(self.strings),
            "imports": len(self.image.imports),
            "exports": len(self.image.exports),
            "xrefs": len(self.xrefs),
            "sha256": self.image.sha256,
        }


# Seed sources that name a function only because it sits at the image entry
# point (e_entry of an ELF, the base address of a raw dump).
_ENTRY_SEED_SOURCES = frozenset({"entrypoint", "entry point"})

# Registro puntero de pila de entrada por arquitectura (StackSpacebase de
# Ghidra): el ``[rsp + k]``/``[esp + k]`` de entrada lee la ranura de entrada k.
_ENTRY_STACK_POINTER_BY_ARCHITECTURE = {
    "x86_64": "rsp",
    "x86": "esp",
    "aarch64": "sp",
    "arm": "sp",
    "arm_thumb": "sp",
}


def _entry_stack_pointer_register(bits: int, convention: Any) -> str | None:
    """Nombre SLEIGH del puntero de pila de entrada, None si no procede.

    ``sp``/``esp``/``rsp`` es la base del espacio de pila de entrada (el
    ``[rsp + k]``/``[esp + k]`` de entrada lee la ranura de entrada k).  El
    desbordamiento a traves de ``rbp``/``ebp`` se deja fuera: sin marco de
    pila Ghidra lo imprime como ``unaff_retaddr`` (verdad Ghidra 12.2,
    ``*(undefined4 *)(unaff_retaddr + -4) = 0x2a;``).
    """
    del convention
    return "rsp" if bits == 64 else "esp"


def _lower_bound(values: list[int], value: int) -> int:
    left, right = 0, len(values)
    while left < right:
        middle = (left + right) // 2
        if values[middle] < value:
            left = middle + 1
        else:
            right = middle
    return left
