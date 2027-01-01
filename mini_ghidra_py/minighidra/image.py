"""Executable loading and address/file-offset mapping."""

from __future__ import annotations

import hashlib
import io
import os
import sys
import zipfile
from bisect import bisect_right
from dataclasses import replace
from pathlib import Path
from typing import Any, Iterable, Optional

from .model import (
    MachOUnwindEntry,
    PEArm64UnwindInfo,
    PEArmUnwindInfo,
    PEUnwindInfo,
    PEUnwindOperation,
)


class LoadError(ValueError):
    """Raised when a file cannot be loaded as a supported binary image."""


def runtime_mode() -> str:
    """Modo de ejecucion efectivo: 'pypy' o 'cpython'.

    Por defecto se detecta el interprete actual (auto). Se puede
    forzar con la variable de entorno ``MINGHIDRA_RUNTIME=pypy``
    o ``MINGHIDRA_RUNTIME=cpython`` (valores invalidos o
    ``auto`` equivalen a detectar). Forzar 'pypy' usa el shim ELF
    del paquete aunque haya LIEF instalado (solo ELF); forzar
    'cpython' exige LIEF real incluso bajo PyPy.
    """
    forced = os.environ.get("MINGHIDRA_RUNTIME", "").strip().lower()
    if forced in ("pypy", "cpython"):
        return forced
    return "pypy" if sys.implementation.name == "pypy" else "cpython"


def is_pypy_runtime() -> bool:
    """True en modo PyPy (detectado o forzado con MINGHIDRA_RUNTIME)."""
    return runtime_mode() == "pypy"


class BinaryImage:
    """A lightweight, read-only view of a PE/ELF/Mach-O or raw image."""

    def __init__(
        self,
        *,
        path: Path,
        raw: bytes,
        format_name: str,
        architecture: str,
        bits: int,
        image_base: int,
        entrypoint: Optional[int],
        sections: list,
        symbols: list,
        imports: list,
        exports: list,
        libraries: list[str],
        lief_binary: Any = None,
        is_fat_macho: bool = False,
        plt_stubs: Optional[dict[int, str]] = None,
        import_slots: Optional[dict[int, str]] = None,
        macho_function_starts: Optional[list[int]] = None,
        pe_exception_function_ranges: Optional[list[tuple[int, int]]] = None,
        pe_tls_callbacks: Optional[list[int]] = None,
        pe_unwind_infos: Optional[dict[int, PEUnwindInfo]] = None,
        pe_arm_unwind_infos: Optional[dict[int, PEArmUnwindInfo]] = None,
        pe_arm64_unwind_infos: Optional[dict[int, PEArm64UnwindInfo]] = None,
        macho_unwind_infos: Optional[dict[int, MachOUnwindEntry]] = None,
        arm_float_abi: Optional[str] = None,
        container_member: Optional[str] = None,
        elf_osabi: Optional[int] = None,
        elf_type: Optional[int] = None,
    ) -> None:
        self.path = path
        self.raw = raw
        self._section_index_cache: dict[bool, tuple] = {}
        self.format = format_name
        self.architecture = architecture
        self.bits = bits
        self.arm_float_abi = _normalize_arm_float_abi(arm_float_abi)
        self.container_member = container_member
        # ELF e_ident[EI_OSABI] and e_type (ElfProgramBuilder.processEntryPoints
        # only assigns the ``processEntry`` model for Linux/NONE ET_EXEC/ET_DYN).
        self.elf_osabi = elf_osabi
        self.elf_type = elf_type
        if self.arm_float_abi is not None and architecture.removesuffix("_be") not in {
            "arm",
            "arm_thumb",
        }:
            raise LoadError("arm_float_abi sólo aplica a ARM de 32 bits")
        self.image_base = image_base
        self.entrypoint = entrypoint
        self.sections = sections
        self.symbols = symbols
        self.imports = imports
        self.exports = exports
        self.libraries = libraries
        self.lief_binary = lief_binary
        self.is_fat_macho = is_fat_macho
        self.plt_stubs = dict(plt_stubs or {})
        self.import_slots = dict(import_slots or {})
        self.macho_function_starts = sorted(set(macho_function_starts or []))
        self.pe_exception_function_ranges = sorted(
            set(pe_exception_function_ranges or [])
        )
        self.pe_tls_callbacks = sorted(set(pe_tls_callbacks or []))
        self.pe_unwind_infos = dict(pe_unwind_infos or {})
        self.pe_arm_unwind_infos = dict(pe_arm_unwind_infos or {})
        self.pe_arm64_unwind_infos = dict(pe_arm64_unwind_infos or {})
        self.macho_unwind_infos = dict(macho_unwind_infos or {})
        self.sha256 = hashlib.sha256(raw).hexdigest()
        self.pe = None
        if self.format == "PE":
            try:
                import pefile

                self.pe = pefile.PE(str(path))
            except ImportError:
                pass
            except Exception:
                pass

    @classmethod
    def load(
        cls,
        file_path: str | Path,
        *,
        raw_arch: Optional[str] = None,
        base: int = 0,
        arm_float_abi: Optional[str] = None,
        archive_member: Optional[str] = None,
    ) -> "BinaryImage":
        path = Path(file_path).expanduser().resolve()
        if not path.is_file():
            raise LoadError(f"No existe el archivo: {path}")

        try:
            raw = path.read_bytes()
        except OSError as exc:
            raise LoadError(f"No se pudo leer {path}: {exc}") from exc
        if not raw:
            raise LoadError("El archivo está vacío.")

        container_member = None
        is_archive = zipfile.is_zipfile(io.BytesIO(raw))
        if archive_member is not None or (is_archive and raw_arch is None):
            if raw_arch is not None:
                raise LoadError("--raw-arch no se combina con --member de APK/XAPK")
            raw, container_member = _select_android_native_library(raw, archive_member)

        if raw_arch:
            architecture, bits = _normalize_architecture(raw_arch)
            selected_float_abi = _normalize_arm_float_abi(arm_float_abi)
            if selected_float_abi is not None and architecture.removesuffix(
                "_be"
            ) not in {"arm", "arm_thumb"}:
                raise LoadError("arm_float_abi sólo aplica a ARM de 32 bits")
            from .model import Section

            section = Section(
                name=".raw",
                start=base,
                virtual_size=len(raw),
                file_offset=0,
                data=raw,
                executable=True,
                readable=True,
                writable=False,
            )
            return cls(
                path=path,
                raw=raw,
                format_name="RAW",
                architecture=architecture,
                bits=bits,
                image_base=base,
                entrypoint=base,
                sections=[section],
                symbols=[],
                imports=[],
                exports=[],
                libraries=[],
                arm_float_abi=selected_float_abi,
            )

        if runtime_mode() == "pypy":
            # Modo PyPy (detectado o forzado con MINGHIDRA_RUNTIME):
            # shim ELF puro del paquete (LIEF no publica ruedas para
            # PyPy; PE/Mach-O devuelven None y caen en el LoadError
            # de abajo).
            from . import _lief_shim as lief
        else:
            try:
                import lief
            except ImportError as exc:
                raise LoadError(
                    "Falta LIEF. Instálalo con: python -m pip install lief"
                ) from exc

        try:
            parsed = lief.parse(raw if container_member is not None else str(path))
        except Exception as exc:
            raise LoadError(
                f"LIEF no pudo reconocer el formato. Para un volcado crudo, usa --raw-arch x86, x86_64, arm o aarch64. ({exc})"
            ) from exc
        if parsed is None:
            raise LoadError(
                "Formato no reconocido. Para un volcado crudo, usa --raw-arch x86, x86_64, arm o aarch64."
            )

        parsed, is_fat_macho = _choose_macho_slice(parsed)
        format_name = _format_name(parsed)
        architecture, bits = _detect_architecture(parsed, format_name)
        if architecture in {"arm", "arm_thumb", "aarch64"} and _is_big_endian(
            parsed, format_name
        ):
            architecture += "_be"
        detected_float_abi = _detect_arm_float_abi(parsed, format_name, architecture)
        selected_float_abi = (
            _normalize_arm_float_abi(arm_float_abi)
            if arm_float_abi is not None
            else detected_float_abi
        )
        if selected_float_abi is not None and architecture.removesuffix("_be") not in {
            "arm",
            "arm_thumb",
        }:
            raise LoadError("arm_float_abi sólo aplica a ARM de 32 bits")
        image_base = _image_base(parsed, format_name)

        from .model import Section, Symbol

        sections: list[Section] = []
        for raw_section in getattr(parsed, "sections", ()):
            try:
                data = bytes(raw_section.content)
            except (AttributeError, TypeError, ValueError):
                data = b""
            try:
                virtual_address = int(raw_section.virtual_address)
            except (AttributeError, TypeError, ValueError):
                virtual_address = 0
            try:
                virtual_size = int(
                    getattr(
                        raw_section,
                        "virtual_size",
                        getattr(raw_section, "size", len(data)),
                    )
                )
            except (AttributeError, TypeError, ValueError):
                virtual_size = len(data)

            if format_name == "PE":
                start = image_base + virtual_address
                file_offset = _first_int_attr(
                    raw_section, ("pointerto_raw_data", "offset"), default=None
                )
                flags = (
                    _first_int_attr(raw_section, ("characteristics",), default=0) or 0
                )
                executable = bool(flags & 0x20000000)
                readable = bool(flags & 0x40000000)
                writable = bool(flags & 0x80000000)
            elif format_name == "ELF":
                start = virtual_address
                file_offset = _first_int_attr(raw_section, ("offset",), default=None)
                flags = _first_int_attr(raw_section, ("flags",), default=0) or 0
                executable = bool(flags & 0x4)  # SHF_EXECINSTR
                readable = bool(
                    flags & 0x2
                )  # SHF_ALLOC (best available section-level proxy)
                writable = bool(flags & 0x1)  # SHF_WRITE
            else:  # Mach-O
                start = virtual_address
                file_offset = _first_int_attr(raw_section, ("offset",), default=None)
                executable, readable, writable = _macho_permissions(raw_section)

            if format_name == "PE" and file_offset == 0 and not data:
                file_offset = None
            if file_offset is not None and file_offset < 0:
                file_offset = None
            if not executable and _looks_like_code_section(
                str(getattr(raw_section, "name", ""))
            ):
                executable = True
            if virtual_size <= 0:
                virtual_size = len(data)
            section_name = str(getattr(raw_section, "name", "")) or "<sin nombre>"
            sections.append(
                Section(
                    name=section_name,
                    start=start,
                    virtual_size=virtual_size,
                    file_offset=file_offset,
                    data=data,
                    executable=executable,
                    readable=readable,
                    writable=writable,
                )
            )

        if not sections:
            raise LoadError(
                "El archivo se reconoció, pero no contiene secciones analizables."
            )

        entrypoint = _entrypoint(parsed, format_name, image_base)
        elf_osabi = elf_type = None
        if format_name == "ELF":
            header = getattr(parsed, "header", None)
            ident = getattr(header, "identity", None)
            elf_osabi = _enum_int(getattr(ident, "osabi", None))
            elf_type = _enum_int(getattr(header, "file_type", None))
        symbols, imports, exports = _collect_symbols(
            parsed, format_name, image_base, sections
        )
        if format_name == "PE":
            for symbol in _pe_coff_symbols(path, parsed, image_base):
                if not any(
                    item.address == symbol.address and item.name == symbol.name
                    for item in symbols
                ):
                    symbols.append(symbol)
        plt_stubs, import_slots = _collect_elf_plt_metadata(parsed, format_name)
        for address, name in plt_stubs.items():
            if not _inside_any_section(address, sections):
                continue
            if not any(
                symbol.address == address and symbol.name == name for symbol in symbols
            ):
                symbols.append(Symbol(name, address, kind="thunk", imported=True))
        symbols.sort(key=lambda item: (item.address, item.name.lower()))
        libraries = _collect_libraries(parsed)
        macho_function_starts = _collect_macho_function_starts(parsed, format_name)
        macho_unwind_infos = _collect_macho_unwind_infos(
            parsed, format_name, sections, _collect_macho_text_base(parsed, format_name)
        )
        pe_exception_function_ranges = _collect_pe_exception_function_ranges(
            parsed, format_name, bits, image_base, sections, architecture
        )
        pe_tls_callbacks = _collect_pe_tls_callbacks(parsed, format_name, image_base)
        pe_unwind_infos: dict[int, PEUnwindInfo] = {}
        pe_arm_unwind_infos: dict[int, PEArmUnwindInfo] = {}
        pe_arm64_unwind_infos: dict[int, PEArm64UnwindInfo] = {}
        if format_name == "PE":
            if bits == 64 and architecture == "x86_64":
                pe_unwind_infos = _collect_pe_unwind_infos(
                    parsed,
                    format_name,
                    bits,
                    image_base,
                    sections,
                    pe_exception_function_ranges,
                )
            elif bits == 32 and architecture in {"arm", "arm_thumb"}:
                pe_arm_unwind_infos = _collect_pe_arm_unwind_infos(
                    parsed, image_base, sections, pe_exception_function_ranges
                )
            elif bits == 64 and architecture in {"aarch64", "aarch64_be"}:
                pe_arm64_unwind_infos = _collect_pe_arm64_unwind_infos(
                    parsed, image_base, sections, pe_exception_function_ranges
                )

        return cls(
            path=path,
            raw=raw,
            format_name=format_name,
            architecture=architecture,
            bits=bits,
            image_base=image_base,
            entrypoint=entrypoint,
            elf_osabi=elf_osabi,
            elf_type=elf_type,
            sections=sections,
            symbols=symbols,
            imports=imports,
            exports=exports,
            libraries=libraries,
            lief_binary=parsed,
            is_fat_macho=is_fat_macho,
            plt_stubs=plt_stubs,
            import_slots=import_slots,
            macho_function_starts=macho_function_starts,
            pe_exception_function_ranges=pe_exception_function_ranges,
            pe_tls_callbacks=pe_tls_callbacks,
            pe_unwind_infos=pe_unwind_infos,
            pe_arm_unwind_infos=pe_arm_unwind_infos,
            pe_arm64_unwind_infos=pe_arm64_unwind_infos,
            macho_unwind_infos=macho_unwind_infos,
            arm_float_abi=selected_float_abi,
            container_member=container_member,
        )

    @property
    def resources(self):
        """Devuelve el gestor de recursos de LIEF para binarios PE, o None."""
        if self.format == "PE" and self.lief_binary is not None:
            try:
                return self.lief_binary.resources_manager
            except Exception:
                pass
        return None

    @property
    def executable_sections(self):
        return [
            section for section in self.sections if section.executable and section.data
        ]

    def read_memory(self, address: int, size: int) -> bytes:
        section = self.section_at(address, file_backed=True)
        if section is None:
            raise ValueError(f"Address {address:#x} is not mapped.")
        offset = address - section.start
        if offset + size > len(section.data):
            raise ValueError(f"Read out of bounds at {address:#x}")
        return bytes(section.data[offset : offset + size])

    def _section_index(self, file_backed: bool):
        """Índice ordenado de secciones para ``section_at`` (P1 del informe).

        Devuelve ``(orden, arranques, máximos_prefijo, finales)`` donde
        ``orden[k]`` es el índice original de la k-ésima sección por dirección
        de inicio y ``máximos_prefijo[k]`` el mayor ``end`` de las ``k``
        primeras, que es lo que permite podar la búsqueda hacia atrás.
        """
        cached = self._section_index_cache.get(file_backed)
        if cached is not None:
            return cached
        sections = self.sections
        ends = [
            section.data_end if file_backed else section.end for section in sections
        ]
        order = sorted(range(len(sections)), key=lambda i: sections[i].start)
        starts = [sections[i].start for i in order]
        prefix_max = [0] * (len(order) + 1)
        for position, original in enumerate(order):
            previous = prefix_max[position]
            end = ends[original]
            prefix_max[position + 1] = end if end > previous else previous
        cached = (order, starts, prefix_max, ends)
        self._section_index_cache[file_backed] = cached
        return cached

    def section_at(self, address: int, *, file_backed: bool = False):
        """Sección que contiene ``address``, o ``None``.

        Equivalente al recorrido lineal anterior (devuelve la primera sección
        en el orden de ``self.sections`` que la contiene), pero con búsqueda
        binaria sobre los arranques: era el punto caliente del análisis
        (385.927 llamadas y 1,49 M de ``Section.contains`` en el informe).
        """
        order, starts, prefix_max, ends = self._section_index(file_backed)
        position = bisect_right(starts, address)
        best: int | None = None
        while position > 0 and prefix_max[position] > address:
            original = order[position - 1]
            if ends[original] > address and (best is None or original < best):
                best = original
            position -= 1
        return None if best is None else self.sections[best]

    def patch_to_file(
        self, address: int, patch: bytes, output_path: str | Path
    ) -> Path:
        """Write a patched copy; never modifies the input image."""
        if not patch:
            raise ValueError("No hay bytes que parchear.")
        if self.is_fat_macho:
            raise ValueError(
                "El parcheo de archivos Mach-O universales todavía no está soportado."
            )
        output = Path(output_path).expanduser().resolve()
        if output == self.path:
            raise ValueError(
                "La salida no puede ser el archivo original; elige otra ruta."
            )

        section = self.section_at(address, file_backed=True)
        if section is None:
            raise ValueError(
                f"La dirección {address:#x} no pertenece a bytes cargados de una sección."
            )
        if section.file_offset is None:
            raise ValueError(
                "LIEF no proporcionó el desplazamiento de archivo para esta sección."
            )
        relative = address - section.start
        if relative + len(patch) > len(section.data):
            raise ValueError("El parche cruza el final de los bytes de esta sección.")
        file_offset = section.file_offset + relative
        if file_offset < 0 or file_offset + len(patch) > len(self.raw):
            raise ValueError(
                "El rango del parche no corresponde a bytes existentes en el archivo."
            )

        updated = bytearray(self.raw)
        updated[file_offset : file_offset + len(patch)] = patch
        try:
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_bytes(updated)
        except OSError as exc:
            raise ValueError(f"No se pudo escribir {output}: {exc}") from exc
        return output


def _normalize_arm_float_abi(value: Optional[str]) -> Optional[str]:
    if value is None:
        return None
    normalized = str(value).strip().lower().replace("-", "_")
    if normalized in {"hard", "hardfloat", "hard_float", "hardfp", "vfp"}:
        return "hard"
    if normalized in {"soft", "softfloat", "soft_float", "softfp", "soft_float_abi"}:
        return "soft"
    raise LoadError("arm_float_abi debe ser 'hard' o 'soft'/'softfp'")


def _detect_arm_float_abi(
    binary: Any, format_name: str, architecture: str
) -> Optional[str]:
    """Read ARM ELF EABI float flags when LIEF exposes ``e_flags``."""
    if format_name != "ELF" or architecture.removesuffix("_be") not in {
        "arm",
        "arm_thumb",
    }:
        return None
    header = getattr(binary, "header", None)
    flags = _first_int_attr(header, ("processor_flag",), default=None)
    if flags is None:
        return None
    if flags & 0x400:  # EF_ARM_ABI_FLOAT_HARD
        return "hard"
    if flags & 0x200:  # EF_ARM_ABI_FLOAT_SOFT
        return "soft"
    return None


def _normalize_architecture(value: str) -> tuple[str, int]:
    normalized = value.strip().lower().replace("-", "_").replace(" ", "")
    if normalized in {"x86_16", "x8616", "i86", "16", "x86_real"}:
        return "x86_16", 16
    if normalized in {"x86", "i386", "i486", "i586", "i686", "32", "x86_32"}:
        return "x86", 32
    if normalized in {"x86_64", "amd64", "x64", "64", "x8664"}:
        return "x86_64", 64
    if normalized in {"thumb", "thumb32", "arm_thumb", "arm32_thumb"}:
        return "arm_thumb", 32
    if normalized in {"thumb_be", "arm_thumb_be", "arm32_thumb_be"}:
        return "arm_thumb_be", 32
    if normalized in {"arm", "arm32", "armv7", "armv7l", "armv8l", "arm_le"}:
        return "arm", 32
    if normalized in {"arm_be", "armeb", "arm32_be"}:
        return "arm_be", 32
    if normalized in {"aarch64", "arm64", "arm64_v8a", "aarch64_le"}:
        return "aarch64", 64
    if normalized in {"aarch64_be", "arm64_be", "aarch64eb"}:
        return "aarch64_be", 64
    raise LoadError(
        "Arquitectura no válida. Usa x86/x86_16, x86_64, arm/arm_be/arm_thumb o aarch64/aarch64_be."
    )


def _enum_name(value: Any) -> str:
    if value is None:
        return ""
    name = getattr(value, "name", None)
    if name:
        return str(name).upper()
    return str(value).upper().split(".")[-1]


def _format_name(binary: Any) -> str:
    value = getattr(binary, "format", "")
    name = _enum_name(value)
    if "ELF" in name:
        return "ELF"
    if "PE" in name:
        return "PE"
    if "MACHO" in name or "MACH_O" in name:
        return "Mach-O"
    return name or type(binary).__name__


def _choose_macho_slice(binary: Any) -> tuple[Any, bool]:
    """Pick the first x86 slice of a universal Mach-O, if LIEF returned one."""
    type_name = type(binary).__name__.lower()
    if "fatbinary" not in type_name:
        return binary, False
    try:
        slices = list(binary.it_binaries)
    except (AttributeError, TypeError):
        try:
            slices = list(binary)
        except TypeError:
            slices = []
    supported = []
    for item in slices:
        try:
            _detect_architecture(item, "Mach-O")
            supported.append(item)
        except LoadError:
            continue
    if not supported:
        raise LoadError(
            "El Mach-O universal no contiene una variante x86/x86-64/ARM/AArch64 compatible."
        )
    # Preserve x86-64 preference where present; otherwise select a 64-bit slice
    # (normally AArch64) before falling back to ARM32.
    chosen = next(
        (
            item
            for item in supported
            if _detect_architecture(item, "Mach-O")[0] == "x86_64"
        ),
        next(
            (
                item
                for item in supported
                if _detect_architecture(item, "Mach-O")[1] == 64
            ),
            supported[0],
        ),
    )
    return chosen, True


def _is_big_endian(binary: Any, format_name: str) -> bool:
    """Best-effort endian query for LIEF formats (PE is always little-endian)."""
    if format_name == "PE":
        return False
    header = getattr(binary, "header", None)
    candidates = (
        getattr(header, "identity_data", None),
        getattr(header, "endianness", None),
        getattr(binary, "endianness", None),
    )
    text = " ".join(_enum_name(value) for value in candidates if value is not None)
    return any(marker in text for marker in ("MSB", "BIG", "BE"))


def _detect_architecture(binary: Any, format_name: str) -> tuple[str, int]:
    header = getattr(binary, "header", None)
    if format_name == "ELF":
        raw_arch = getattr(header, "machine_type", None)
    elif format_name == "PE":
        raw_arch = getattr(header, "machine", None)
    else:
        raw_arch = getattr(header, "cpu_type", None)

    machine = _enum_name(raw_arch)
    # Test specific names before substrings: AARCH64 contains ARM and X86_64
    # contains X86. LIEF enum spellings differ slightly between object formats.
    if any(token in machine for token in ("AARCH64", "ARM64", "ARM64EC")):
        return "aarch64", 64
    if any(token in machine for token in ("X86_64", "AMD64", "EM64T")):
        return "x86_64", 64
    if any(
        token in machine for token in ("I386", "I486", "I586", "I686", "386", "X86")
    ):
        return "x86", 32
    if "ARMNT" in machine:
        # IMAGE_FILE_MACHINE_ARMNT denotes the Thumb-2 Windows ABI.
        return "arm_thumb", 32
    if any(token in machine for token in ("ARM", "EM_ARM")):
        return "arm", 32
    raise LoadError(
        f"Arquitectura no compatible ({machine or 'desconocida'})."
        " Se admite x86/x86-64, ARM de 32 bits y AArch64."
    )


def _image_base(binary: Any, format_name: str) -> int:
    if format_name == "PE":
        optional_header = getattr(binary, "optional_header", None)
        value = getattr(optional_header, "imagebase", None)
        if value is not None:
            return int(value)
    value = getattr(binary, "imagebase", 0)
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def _enum_int(value: Any) -> Optional[int]:
    if value is None:
        return None
    try:
        return int(getattr(value, "value", value))
    except (TypeError, ValueError):
        return None


def _entrypoint(binary: Any, format_name: str, image_base: int) -> Optional[int]:
    if format_name == "PE":
        optional_header = getattr(binary, "optional_header", None)
        rva = getattr(optional_header, "addressof_entrypoint", None)
        if rva is not None:
            rva = int(rva)
            return image_base + rva if rva else None
    try:
        value = int(getattr(binary, "entrypoint", 0) or 0)
    except (TypeError, ValueError):
        return None
    return value or None


def _first_int_attr(
    obj: Any, names: Iterable[str], *, default: Optional[int]
) -> Optional[int]:
    for name in names:
        try:
            value = getattr(obj, name)
            if value is not None:
                return int(value)
        except (AttributeError, RuntimeError, TypeError, ValueError):
            pass
    return default


def _macho_permissions(section: Any) -> tuple[bool, bool, bool]:
    segment = getattr(section, "segment", None)
    protection = _first_int_attr(segment, ("init_protection",), default=0) or 0
    name = str(getattr(section, "name", "")).lower()
    segment_name = str(getattr(section, "segment_name", "")).lower()
    executable = bool(protection & 0x4) or name in {
        "__text",
        "__stubs",
        "__stub_helper",
    }
    readable = bool(protection & 0x1) or segment_name == "__text"
    writable = bool(protection & 0x2)
    return executable, readable, writable


def _looks_like_code_section(name: str) -> bool:
    lowered = name.lower()
    return lowered in {".text", "__text", "text", "code"} or lowered.endswith(".text")


def _normalize_address(value: Any, format_name: str, image_base: int) -> int:
    try:
        address = int(value)
    except (TypeError, ValueError):
        return 0
    if format_name == "PE" and address and address < image_base:
        return image_base + address
    return address


def _inside_any_section(address: int, sections: list) -> bool:
    return any(section.contains(address) for section in sections)


def _decode_arm64_compact_unwind(encoding: int) -> dict:
    """Decode an ARM64 compact-unwind encoding (Apple ``compact_unwind_encoding.h``)."""
    mode_bits = encoding & 0x0F000000
    saved: list[str] = []
    pair_masks = (
        (0x00000001, ("x19", "x20")),
        (0x00000002, ("x21", "x22")),
        (0x00000004, ("x23", "x24")),
        (0x00000008, ("x25", "x26")),
        (0x00000010, ("x27", "x28")),
        (0x00000100, ("d8", "d9")),
        (0x00000200, ("d10", "d11")),
        (0x00000400, ("d12", "d13")),
        (0x00000800, ("d14", "d15")),
    )
    for mask, names in pair_masks:
        if encoding & mask:
            saved.extend(names)
    result: dict = {
        "mode": "none",
        "stack_size": None,
        "saved_registers": tuple(saved),
        "dwarf_offset": None,
        "pauth_lr_offset": None,
    }
    if mode_bits == 0x02000000:  # UNWIND_ARM64_MODE_FRAMELESS
        result["mode"] = "frameless"
        result["stack_size"] = 16 * ((encoding & 0x00FFF000) >> 12)
    elif mode_bits == 0x03000000:  # UNWIND_ARM64_MODE_DWARF
        result["mode"] = "dwarf"
        result["dwarf_offset"] = encoding & 0x00FFFFFF
    elif mode_bits == 0x04000000:  # UNWIND_ARM64_MODE_FRAME
        result["mode"] = "frame"
        result["saved_registers"] = ("fp", "lr", *saved)
    elif mode_bits == 0x05000000:  # UNWIND_ARM64_MODE_FRAME_PAUTH_LR
        result["mode"] = "frame_pauth_lr"
        result["pauth_lr_offset"] = (encoding & 0x00FFF000) >> 12
        result["saved_registers"] = ("fp", "lr", *saved)
    return result


def _collect_macho_text_base(binary: Any, format_name: str) -> int | None:
    """Virtual address of the Mach-O ``__TEXT`` segment (offset base)."""
    if format_name != "Mach-O":
        return None
    for segment in _iter_attr(binary, "segments"):
        if str(getattr(segment, "name", "")).strip() == "__TEXT":
            return _first_int_attr(segment, ("virtual_address",), default=None)
    return None


def _collect_macho_unwind_infos(
    binary: Any, format_name: str, sections: Iterable, text_base: int | None
) -> dict[int, MachOUnwindEntry]:
    """Decode the Mach-O ``__TEXT,__unwind_info`` compact-unwind table."""
    if format_name != "Mach-O" or text_base is None:
        return {}
    section = None
    for candidate in sections:
        name = str(getattr(candidate, "name", ""))
        if "unwind_info" in name:
            section = candidate
            break
    if section is None or not section.data:
        return {}

    def word(offset: int) -> int | None:
        if offset < 0 or offset + 4 > len(section.data):
            return None
        return int.from_bytes(section.data[offset : offset + 4], "little")

    version = word(0)
    if version != 1:
        return {}
    common_offset = word(4) or 0
    common_count = word(8) or 0
    personality_count = word(16) or 0
    index_offset = word(20) or 0
    index_count = word(24) or 0
    common_encodings = [
        value
        for value in (word(common_offset + 4 * i) for i in range(common_count))
        if value is not None
    ]
    # personalityCount words at personalityArraySectionOffset hold image-
    # relative personality RVAs; they are not referenced per entry.

    entries: dict[int, MachOUnwindEntry] = {}
    lsda_maps: dict[int, dict[int, int]] = {}
    page_bounds: list[tuple[int, int, int]] = []
    for top in range(index_count):
        base = index_offset + 12 * top
        function_offset = word(base)
        page_offset = word(base + 4)
        lsda_offset = word(base + 8)
        if function_offset is None or page_offset is None:
            continue
        page_bounds.append((function_offset, page_offset, lsda_offset or 0))

    for top, (function_offset, page_offset, lsda_offset) in enumerate(page_bounds):
        next_function_offset = (
            page_bounds[top + 1][0] if top + 1 < len(page_bounds) else None
        )
        page_address = page_offset
        kind = word(page_address)
        if kind is None:
            continue
        entry_page_offset = int.from_bytes(
            section.data[page_address + 4 : page_address + 6], "little"
        )
        entry_count = int.from_bytes(
            section.data[page_address + 6 : page_address + 8], "little"
        )
        page_encodings: list[int] = []
        encodings_page_offset = 0
        if kind == 3:  # compressed page
            encodings_page_offset = int.from_bytes(
                section.data[page_address + 8 : page_address + 10], "little"
            )
            encodings_count = int.from_bytes(
                section.data[page_address + 10 : page_address + 12], "little"
            )
            page_encodings = [
                value
                for value in (
                    word(page_address + encodings_page_offset + 4 * i)
                    for i in range(encodings_count)
                )
                if value is not None
            ]

        def encoding_for(index: int) -> int | None:
            if kind == 2:  # regular: encoding inline
                return word(page_address + entry_page_offset + 8 * index + 4)
            raw = word(page_address + entry_page_offset + 4 * index)
            if raw is None:
                return None
            encoding_index = (raw >> 24) & 0xFF
            if encoding_index < len(common_encodings):
                return common_encodings[encoding_index]
            page_index = encoding_index - len(common_encodings)
            if 0 <= page_index < len(page_encodings):
                return page_encodings[page_index]
            return None

        # LSDA map for this page range.
        lsda_map: dict[int, int] = {}
        if lsda_offset:
            cursor = lsda_offset
            while True:
                entry_function = word(cursor)
                entry_lsda = word(cursor + 4)
                if entry_function is None or entry_lsda is None:
                    break
                if entry_function > (next_function_offset or 0xFFFFFFFF):
                    break
                lsda_map[text_base + entry_function] = text_base + entry_lsda
                cursor += 8
        lsda_maps[top] = lsda_map

        previous_address = None
        previous_entry = None
        for index in range(entry_count):
            raw_offset = word(page_address + entry_page_offset + (8 if kind == 2 else 4) * index)
            if raw_offset is None:
                break
            function_page_offset = raw_offset & (0xFFFFFFFF if kind == 2 else 0x00FFFFFF)
            address = (
                text_base + function_page_offset
                if kind == 2
                else text_base + function_offset + function_page_offset
            )
            encoding = encoding_for(index)
            if encoding is None:
                continue
            decoded = _decode_arm64_compact_unwind(encoding)
            entry = MachOUnwindEntry(
                address=address,
                encoding=encoding,
                is_function_start=not bool(encoding & 0x80000000),
                has_lsda=bool(encoding & 0x40000000),
                **decoded,
            )
            entries[address] = entry
            if previous_entry is not None:
                entries[previous_address] = replace(
                    previous_entry, end_address=address
                )
            previous_address = address
            previous_entry = entry
        if previous_entry is not None:
            end_address = (
                text_base + next_function_offset if next_function_offset else None
            )
            entries[previous_address] = replace(previous_entry, end_address=end_address)

    for entry_address, entry in entries.items():
        if entry.has_lsda:
            for lsda_map in lsda_maps.values():
                if entry_address in lsda_map:
                    entries[entry_address] = replace(
                        entry, lsda_address=lsda_map[entry_address]
                    )
                    break
    _ = personality_count  # exposed by the header; not referenced per entry.
    return entries


def _collect_macho_function_starts(binary: Any, format_name: str) -> list[int]:
    """Translate LIEF's LC_FUNCTION_STARTS offsets to virtual addresses."""
    if format_name != "Mach-O":
        return []

    text_base = None
    for segment in _iter_attr(binary, "segments"):
        if str(getattr(segment, "name", "")).strip() == "__TEXT":
            text_base = _first_int_attr(segment, ("virtual_address",), default=None)
            break
    if text_base is None:
        return []

    try:
        command = getattr(binary, "function_starts", None)
    except (AttributeError, RuntimeError, TypeError):
        command = None
    if command is None:
        commands = [
            item
            for item in _iter_attr(binary, "commands")
            if "functionstarts" in type(item).__name__.casefold()
        ]
    elif isinstance(command, (list, tuple)):
        commands = list(command)
    else:
        commands = [command]

    starts = set()
    for item in commands:
        for offset in _iter_attr(item, "functions"):
            try:
                relative_address = int(offset)
            except (TypeError, ValueError):
                continue
            if relative_address >= 0:
                starts.add(text_base + relative_address)
    return sorted(starts)


def _collect_pe_exception_function_ranges(
    binary: Any,
    format_name: str,
    bits: int,
    image_base: int,
    sections: Iterable = (),
    architecture: str | None = None,
) -> list[tuple[int, int]]:
    """Read PE runtime-function entries for supported x86-64 and ARM32 forms.

    x64 entries are three little-endian DWORD RVAs. Ghidra's ARM32 loader uses
    two DWORDs: BeginAddress and packed UnwindData. Only packed entries expose
    a bounded function length without decoding ARM xdata, so xdata references
    are deliberately skipped here.
    """
    if format_name != "PE":
        return []
    if bits == 32 and architecture in {"arm", "arm_thumb"}:
        return _collect_pe_arm32_exception_ranges(binary, image_base, sections)
    if bits == 64 and architecture in {"aarch64", "aarch64_be"}:
        return _collect_pe_arm64_exception_ranges(binary, image_base, sections)
    if bits != 64 or architecture not in {None, "x86_64"}:
        return []

    ranges = set()
    for entry in _iter_attr(binary, "exception_functions"):
        start_rva = _first_int_attr(entry, ("rva_start", "begin_address"), default=None)
        end_rva = _first_int_attr(entry, ("rva_end", "end_address"), default=None)
        if (
            start_rva is None
            or end_rva is None
            or start_rva <= 0
            or end_rva <= start_rva
        ):
            continue
        if _has_chained_pe_unwind_info(entry):
            continue
        ranges.add((image_base + start_rva, image_base + end_rva))

    directory_rva, directory_size = _pe_exception_directory(binary)
    if directory_rva is not None and directory_size:
        table = _read_pe_rva(sections, image_base, directory_rva, directory_size)
        if table is not None:
            entry_count = min(len(table) // 12, 200_000)
            for index in range(entry_count):
                offset = index * 12
                start_rva = int.from_bytes(table[offset : offset + 4], "little")
                end_rva = int.from_bytes(table[offset + 4 : offset + 8], "little")
                unwind_rva = int.from_bytes(table[offset + 8 : offset + 12], "little")
                if start_rva == 0 or end_rva <= start_rva:
                    continue
                if unwind_rva:
                    unwind_header = _read_pe_rva(sections, image_base, unwind_rva, 1)
                    if unwind_header is not None:
                        unwind_flags = (unwind_header[0] >> 3) & 0x1F
                        if unwind_flags & 0x4:  # UNW_FLAG_CHAININFO
                            continue
                ranges.add((image_base + start_rva, image_base + end_rva))
    return sorted(ranges)


def _collect_pe_arm32_exception_ranges(
    binary: Any, image_base: int, sections: Iterable
) -> list[tuple[int, int]]:
    """Recover ARM32 function lengths from the PE exception table.

    Ghidra's ``ImageRuntimeFunctionEntries_ARM`` layout has a Thumb-mode bit in
    BeginAddress and a two-bit UnwindData discriminator. For packed entries,
    bits 2..12 hold FunctionLength in halfword units. Entries pointing to ARM
    xdata (low discriminator bits zero) take their length from the xdata
    header's 18-bit FunctionLength field (also in halfword units).
    """
    directory_rva, directory_size = _pe_exception_directory(binary)
    if directory_rva is None or directory_size < 8:
        return []
    table = _read_pe_rva(sections, image_base, directory_rva, directory_size)
    if table is None:
        return []
    ranges = set()
    for offset in range(0, min(len(table) - 7, 8 * 200_000), 8):
        begin_rva = int.from_bytes(table[offset : offset + 4], "little") & ~1
        unwind_data = int.from_bytes(table[offset + 4 : offset + 8], "little")
        if begin_rva == 0:
            continue
        if (unwind_data & 0x3) == 0:
            header = _read_pe_rva(sections, image_base, unwind_data, 4)
            if header is None:
                continue
            function_length = int.from_bytes(header, "little") & 0x3FFFF
        else:
            function_length = (unwind_data >> 2) & 0x7FF
        if function_length == 0:
            continue
        start = image_base + begin_rva
        end = start + function_length * 2
        if any(
            section.executable and section.start <= start < end <= section.end
            for section in sections
        ):
            ranges.add((start, end))
    return sorted(ranges)


def _pe_exception_directory(binary: Any) -> tuple[Optional[int], int]:
    for directory in _iter_attr(binary, "data_directories"):
        if "EXCEPTION" not in _enum_name(getattr(directory, "type", None)):
            continue
        rva = _first_int_attr(directory, ("rva", "virtual_address"), default=None)
        size = _first_int_attr(directory, ("size",), default=0) or 0
        return rva, size

    try:
        directory = getattr(binary, "exceptions_dir", None)
    except (AttributeError, RuntimeError, TypeError, ValueError):
        directory = None
    if directory is not None:
        rva = _first_int_attr(directory, ("rva", "virtual_address"), default=None)
        size = _first_int_attr(directory, ("size",), default=0) or 0
        return rva, size
    return None, 0


def _read_pe_rva(
    sections: Iterable, image_base: int, rva: int, size: int
) -> Optional[bytes]:
    if rva < 0 or size < 0:
        return None
    for section in sections:
        section_rva = int(section.start) - image_base
        relative = rva - section_rva
        if relative >= 0 and relative + size <= len(section.data):
            return section.data[relative : relative + size]
    return None


def _decode_pe_arm_unwind_codes(code_data: bytes) -> tuple[PEUnwindOperation, ...]:
    """Decode the shared ARMNT unwind-code byte stream (Wine ``ntdll`` rules)."""
    operations: list[PEUnwindOperation] = []
    offset = 0
    while offset < len(code_data):
        op = code_data[offset]
        if op <= 0x7F:
            length = 1
        elif op <= 0xBF:
            length = 2
        elif op <= 0xDF:
            length = 1
        elif op <= 0xE7:
            length = 1
        elif op <= 0xF6:
            length = 2
        elif op in (0xF7, 0xF9):
            length = 3
        elif op in (0xF8, 0xFA):
            length = 4
        else:
            length = 1
        if offset + length > len(code_data):
            break
        val = int.from_bytes(code_data[offset : offset + length], "big")
        name = "ARM_UNKNOWN"
        operand = None
        register = None
        op_info = val & 0xFF if length > 1 else op
        if op <= 0x7F:  # add sp, sp, #4*op
            name = "ARM_ALLOC_SMALL"
            operand = 4 * op
        elif op <= 0xBF:  # pop {r0-r12, lr}
            name = "ARM_POP_MASK"
            operand = val & 0x1FFF
            register = "lr" if val & 0x2000 else None
        elif op <= 0xCF:  # mov sp, rX
            name = "ARM_MOV_SP"
            register = f"r{val & 0x0F}"
        elif op <= 0xD7:  # pop {r4-rX, lr}
            name = "ARM_POP_RANGE"
            operand = (val & 0x03) + 4
            register = "lr" if val & 0x04 else None
        elif op <= 0xDF:  # pop {r4-rX, lr}
            name = "ARM_POP_RANGE"
            operand = (val & 0x03) + 8
            register = "lr" if val & 0x04 else None
        elif op <= 0xE7:  # vpop {d8-dX}
            name = "ARM_VPOP"
            operand = (val & 0x07) + 8
        elif op <= 0xEB:  # add sp, sp, #4*n
            name = "ARM_ALLOC_LARGE"
            operand = 4 * (val & 0x3FF)
        elif op <= 0xED:  # pop {r0-r7, lr}
            name = "ARM_POP_MASK"
            operand = val & 0xFF
            register = "lr" if val & 0x100 else None
        elif op <= 0xEE:  # Microsoft-specific extension opcode
            name = "ARM_MSFT_OP"
            operand = val & 0xFF
        elif op <= 0xEF and (val & 0xFF) <= 0x0F:  # ldr lr, [sp], #4*n
            name = "ARM_POP_LR"
            operand = 4 * (val & 0x0F)
        elif op <= 0xF4:
            name = "ARM_UNSUPPORTED"
            operand = val
        elif op <= 0xF5:  # vpop {dS-dE}
            name = "ARM_VPOP_RANGE"
            operand = ((val >> 4) & 0x0F) | ((val & 0x0F) << 8)
        elif op <= 0xF6:  # vpop {dS+16-dE+16}
            name = "ARM_VPOP_RANGE16"
            operand = ((val >> 4) & 0x0F) | ((val & 0x0F) << 8)
        elif op in (0xF7, 0xF9):
            name = "ARM_ALLOC_LARGE"
            operand = 4 * (val & 0xFFFF)
        elif op in (0xF8, 0xFA):
            name = "ARM_ALLOC_HUGE"
            operand = 4 * (val & 0xFFFFFF)
        elif op <= 0xFC:
            name = "ARM_NOP"
        elif op == 0xFD:
            name = "ARM_BX_LR"
        elif op == 0xFE:
            name = "ARM_BRANCH"
        else:
            name = "ARM_END"
        operations.append(
            PEUnwindOperation(
                opcode=op,
                name=name,
                code_offset=offset,
                op_info=op_info,
                operand=operand,
                register=register,
            )
        )
        if name in {"ARM_BX_LR", "ARM_BRANCH", "ARM_END"}:
            break
        offset += length
    return tuple(operations)


def _parse_pe_arm_unwind_info(
    unwind_rva: int, sections: Iterable, image_base: int
) -> Optional[PEArmUnwindInfo]:
    """Decode an ARMNT ``.xdata`` record (header, epilogs, codes, handler)."""
    header = _read_pe_rva(sections, image_base, unwind_rva, 4)
    if header is None:
        return None
    word = int.from_bytes(header, "little")
    function_length = word & 0x3FFFF
    version = (word >> 18) & 0x3
    exception_data_present = bool((word >> 20) & 1)
    epilog_in_header = bool((word >> 21) & 1)
    function_fragment = bool((word >> 22) & 1)
    epilog_count = (word >> 23) & 0x1F
    code_words = (word >> 28) & 0x0F
    cursor = unwind_rva + 4
    if epilog_count == 0 and code_words == 0:
        ext = _read_pe_rva(sections, image_base, cursor, 4)
        if ext is None:
            return None
        ext_word = int.from_bytes(ext, "little")
        epilog_count = ext_word & 0xFFFF
        code_words = (ext_word >> 16) & 0xFF
        cursor += 4
    epilogs: list[tuple[int, int, int]] = []
    if not epilog_in_header and epilog_count:
        descriptors = _read_pe_rva(sections, image_base, cursor, epilog_count * 4)
        if descriptors is None:
            return None
        for index in range(epilog_count):
            record = int.from_bytes(descriptors[index * 4 : index * 4 + 4], "little")
            epilogs.append((record & 0x3FFFF, (record >> 20) & 0xF, record >> 24))
        cursor += epilog_count * 4
    code_data = b""
    if code_words:
        raw = _read_pe_rva(sections, image_base, cursor, code_words * 4)
        if raw is None:
            return None
        code_data = raw
        cursor += code_words * 4
    operations = _decode_pe_arm_unwind_codes(code_data)
    handler_rva = None
    if exception_data_present:
        handler = _read_pe_rva(sections, image_base, cursor, 4)
        if handler is not None:
            value = int.from_bytes(handler, "little")
            if value:
                handler_rva = value
    saved: list[str] = []
    for operation in operations:
        if operation.name in {"ARM_POP_MASK", "ARM_POP_RANGE"} and operation.register:
            saved.append(operation.register)
        if operation.name == "ARM_POP_LR":
            saved.append("lr")
    stack_allocation = sum(
        operation.operand or 0
        for operation in operations
        if operation.name.startswith("ARM_ALLOC")
    )
    return PEArmUnwindInfo(
        unwind_rva=unwind_rva,
        version=version,
        exception_data_present=exception_data_present,
        epilog_in_header=epilog_in_header,
        function_fragment=function_fragment,
        function_length=function_length * 2,
        epilog_count=epilog_count,
        code_words=code_words,
        epilogs=tuple(epilogs),
        operations=operations,
        stack_allocation_bytes=stack_allocation or None,
        saved_registers=tuple(sorted(set(saved))),
        handler_rva=handler_rva,
    )


def _collect_pe_arm_unwind_infos(
    binary: Any,
    image_base: int,
    sections: Iterable,
    function_ranges: Iterable[tuple[int, int]],
) -> dict[int, PEArmUnwindInfo]:
    """Decode ARMNT ``.xdata`` records referenced by the PE exception table."""
    directory_rva, directory_size = _pe_exception_directory(binary)
    if directory_rva is None or directory_size < 8:
        return {}
    table = _read_pe_rva(sections, image_base, directory_rva, directory_size)
    if table is None:
        return {}
    valid_starts = {start for start, _end in function_ranges}
    result = {}
    for offset in range(0, min(len(table) - 7, 8 * 200_000), 8):
        begin_rva = int.from_bytes(table[offset : offset + 4], "little") & ~1
        unwind_data = int.from_bytes(table[offset + 4 : offset + 8], "little")
        if begin_rva == 0 or (unwind_data & 0x3) != 0:
            continue
        start = image_base + begin_rva
        if start not in valid_starts:
            continue
        info = _parse_pe_arm_unwind_info(unwind_data, sections, image_base)
        if info is not None:
            result[start] = info
    return result


def _decode_pe_arm64_unwind_codes(code_data: bytes) -> tuple[PEUnwindOperation, ...]:
    """Decode the ARM64 unwind-code byte stream (Wine ``ntdll`` rules)."""
    operations: list[PEUnwindOperation] = []
    offset = 0
    save_next = 2
    while offset < len(code_data):
        op = code_data[offset]
        if op <= 0xBF:
            length = 1
        elif op <= 0xDF:
            length = 2
        elif op == 0xE0:
            length = 4
        elif op == 0xE2:
            length = 2
        elif op == 0xE7:
            length = 3
        else:
            length = 1
        if offset + length > len(code_data):
            break
        val = int.from_bytes(code_data[offset : offset + min(2, length)], "big")
        name = "A64_UNSUPPORTED"
        operand = None
        register = None
        op_info = op
        if op < 0x20:
            name = "A64_ALLOC_S"
            operand = 16 * (val & 0x1F)
        elif op < 0x40:
            name = "A64_SAVE_R19R20"
            register = "x19"
            operand = save_next
        elif op < 0x80:
            name = "A64_SAVE_FPLR"
            register = "fp/lr"
            operand = (val & 0x3F) * 8
        elif op < 0xC0:
            name = "A64_SAVE_FPLR_X"
            register = "fp/lr"
            operand = (-(val & 0x3F) - 1) * 8
        elif op < 0xC8:
            name = "A64_ALLOC_M"
            operand = 16 * (val & 0x7FF)
        elif op < 0xCC:
            name = "A64_SAVE_REGP"
            register = f"x{19 + ((val >> 6) & 0xF)}"
            operand = save_next
        elif op < 0xD0:
            name = "A64_SAVE_REGP_X"
            register = f"x{19 + ((val >> 6) & 0xF)}"
            operand = -((val & 0x3F) + 1) * 8
        elif op < 0xD4:
            name = "A64_SAVE_REG"
            register = f"x{19 + ((val >> 6) & 0xF)}"
            operand = (val & 0x3F) * 8
        elif op < 0xD6:
            name = "A64_SAVE_REG_X"
            register = f"x{19 + ((val >> 5) & 0xF)}"
            operand = -((val & 0x1F) + 1) * 8
        elif op < 0xD8:
            name = "A64_SAVE_LRPAIR"
            register = f"x{19 + 2 * ((val >> 6) & 0x7)}"
            operand = (val & 0x3F) * 8
        elif op < 0xDA:
            name = "A64_SAVE_FREGP"
            register = f"d{8 + ((val >> 6) & 0x7)}"
            operand = save_next
        elif op < 0xDC:
            name = "A64_SAVE_FREGP_X"
            register = f"d{8 + ((val >> 6) & 0x7)}"
            operand = -((val & 0x3F) + 1) * 8
        elif op < 0xDE:
            name = "A64_SAVE_FREG"
            register = f"d{8 + ((val >> 6) & 0x7)}"
            operand = (val & 0x3F) * 8
        elif op == 0xDE:
            name = "A64_SAVE_FREG_X"
            register = f"d{8 + ((val >> 5) & 0x7)}"
            operand = -((val & 0x3F) + 1) * 8
        elif op == 0xE0:
            name = "A64_ALLOC_L"
            operand = 16 * int.from_bytes(code_data[offset + 1 : offset + 4], "big")
        elif op == 0xE1:
            name = "A64_SET_FP"
        elif op == 0xE2:
            name = "A64_ADD_FP"
            operand = 8 * (val & 0xFF)
        elif op == 0xE3:
            name = "A64_NOP"
        elif op == 0xE4:
            name = "A64_END"
        elif op == 0xE5:
            name = "A64_END_C"
        elif op == 0xE6:
            name = "A64_SAVE_NEXT"
            save_next += 2
            offset += length
            continue
        elif op == 0xE7:
            name = "A64_SAVE_ANY_REG"
            register = f"x{code_data[offset + 1] & 0x3F}"
            operand = code_data[offset + 2]
        elif 0xE9 <= op <= 0xEC:
            name = "A64_MSFT_OP"
            operand = op
        elif op == 0xFC:
            name = "A64_PAC_SIGN_LR"
        operations.append(
            PEUnwindOperation(
                opcode=op,
                name=name,
                code_offset=offset,
                op_info=op_info,
                operand=operand,
                register=register,
            )
        )
        if name == "A64_END":
            break
        save_next = 2
        offset += length
    return tuple(operations)


def _parse_pe_arm64_unwind_info(
    unwind_rva: int, sections: Iterable, image_base: int
) -> Optional[PEArm64UnwindInfo]:
    """Decode an ARM64 ``.xdata`` record (header, epilogs, codes, handler)."""
    header = _read_pe_rva(sections, image_base, unwind_rva, 4)
    if header is None:
        return None
    word = int.from_bytes(header, "little")
    function_length = word & 0x3FFFF
    version = (word >> 18) & 0x3
    exception_data_present = bool((word >> 20) & 1)
    epilog_in_header = bool((word >> 21) & 1)
    function_fragment = bool((word >> 22) & 1)
    epilog_count = (word >> 23) & 0x1F
    code_words = (word >> 28) & 0x0F
    cursor = unwind_rva + 4
    if epilog_count == 0 and code_words == 0:
        ext = _read_pe_rva(sections, image_base, cursor, 4)
        if ext is None:
            return None
        ext_word = int.from_bytes(ext, "little")
        epilog_count = ext_word & 0xFFFF
        code_words = (ext_word >> 16) & 0xFF
        cursor += 4
    epilogs: list[tuple[int, int]] = []
    if not epilog_in_header and epilog_count:
        descriptors = _read_pe_rva(sections, image_base, cursor, epilog_count * 4)
        if descriptors is None:
            return None
        for index in range(epilog_count):
            record = int.from_bytes(descriptors[index * 4 : index * 4 + 4], "little")
            epilogs.append((record & 0x3FFFF, record >> 22))
        cursor += epilog_count * 4
    code_data = b""
    if code_words:
        raw = _read_pe_rva(sections, image_base, cursor, code_words * 4)
        if raw is None:
            return None
        code_data = raw
        cursor += code_words * 4
    operations = _decode_pe_arm64_unwind_codes(code_data)
    handler_rva = None
    if exception_data_present:
        handler = _read_pe_rva(sections, image_base, cursor, 4)
        if handler is not None:
            value = int.from_bytes(handler, "little")
            if value:
                handler_rva = value
    saved: list[str] = []
    for operation in operations:
        if operation.name.startswith("A64_SAVE") and operation.register:
            if operation.name != "A64_SAVE_NEXT":
                saved.append(operation.register)
    stack_allocation = sum(
        operation.operand or 0
        for operation in operations
        if operation.name.startswith("A64_ALLOC")
    )
    return PEArm64UnwindInfo(
        unwind_rva=unwind_rva,
        version=version,
        exception_data_present=exception_data_present,
        epilog_in_header=epilog_in_header,
        function_fragment=function_fragment,
        function_length=function_length * 4,
        epilog_count=epilog_count,
        code_words=code_words,
        epilogs=tuple(epilogs),
        operations=operations,
        stack_allocation_bytes=stack_allocation or None,
        saved_registers=tuple(sorted(set(saved))),
        handler_rva=handler_rva,
    )


def _collect_pe_arm64_exception_ranges(
    binary: Any, image_base: int, sections: Iterable
) -> list[tuple[int, int]]:
    """Read the 12-byte ARM64 runtime-function entries (Begin/End/UnwindData)."""
    directory_rva, directory_size = _pe_exception_directory(binary)
    if directory_rva is None or directory_size < 12:
        return []
    table = _read_pe_rva(sections, image_base, directory_rva, directory_size)
    if table is None:
        return []
    ranges = set()
    for offset in range(0, min(len(table) - 11, 12 * 200_000), 12):
        start_rva = int.from_bytes(table[offset : offset + 4], "little")
        end_rva = int.from_bytes(table[offset + 4 : offset + 8], "little")
        if start_rva == 0 or end_rva <= start_rva:
            continue
        ranges.add((image_base + start_rva, image_base + end_rva))
    return sorted(ranges)


def _collect_pe_arm64_unwind_infos(
    binary: Any,
    image_base: int,
    sections: Iterable,
    function_ranges: Iterable[tuple[int, int]],
) -> dict[int, PEArm64UnwindInfo]:
    """Decode ARM64 ``.xdata`` records referenced by the PE exception table."""
    directory_rva, directory_size = _pe_exception_directory(binary)
    if directory_rva is None or directory_size < 12:
        return {}
    table = _read_pe_rva(sections, image_base, directory_rva, directory_size)
    if table is None:
        return {}
    valid_starts = {start for start, _end in function_ranges}
    result = {}
    for offset in range(0, min(len(table) - 11, 12 * 200_000), 12):
        start_rva = int.from_bytes(table[offset : offset + 4], "little")
        unwind_data = int.from_bytes(table[offset + 8 : offset + 12], "little")
        if start_rva == 0 or (unwind_data & 0x3) != 0:
            continue
        start = image_base + start_rva
        if start not in valid_starts:
            continue
        info = _parse_pe_arm64_unwind_info(unwind_data, sections, image_base)
        if info is not None:
            result[start] = info
    return result


def _collect_pe_unwind_infos(
    binary: Any,
    format_name: str,
    bits: int,
    image_base: int,
    sections: Iterable,
    function_ranges: Iterable[tuple[int, int]],
) -> dict[int, PEUnwindInfo]:
    """Parse UNWIND_INFO for function starts retained from the PE exception table."""
    if format_name != "PE" or bits != 64:
        return {}

    valid_starts = {start for start, _end in function_ranges}
    unwind_by_start: dict[int, int] = {}
    for entry in _iter_attr(binary, "exception_functions"):
        start_rva = _first_int_attr(entry, ("rva_start", "begin_address"), default=None)
        unwind_rva = _first_int_attr(entry, ("unwind_rva",), default=None)
        if start_rva is not None and unwind_rva:
            start = image_base + start_rva
            if start in valid_starts:
                unwind_by_start[start] = unwind_rva

    directory_rva, directory_size = _pe_exception_directory(binary)
    if directory_rva is not None and directory_size:
        table = _read_pe_rva(sections, image_base, directory_rva, directory_size)
        if table is not None:
            entry_count = min(len(table) // 12, 200_000)
            for index in range(entry_count):
                offset = index * 12
                start_rva = int.from_bytes(table[offset : offset + 4], "little")
                unwind_rva = int.from_bytes(table[offset + 8 : offset + 12], "little")
                start = image_base + start_rva
                if start_rva and unwind_rva and start in valid_starts:
                    unwind_by_start[start] = unwind_rva

    result = {}
    for start, unwind_rva in unwind_by_start.items():
        info = _parse_pe_unwind_info(unwind_rva, sections, image_base)
        if info is not None and not (info.flags & 0x4):
            result[start] = info
    return result


def _parse_pe_unwind_info(
    unwind_rva: int, sections: Iterable, image_base: int
) -> Optional[PEUnwindInfo]:
    """Decode the x64 UNWIND_INFO header/codes and summarize stack effects."""
    header = _read_pe_rva(sections, image_base, unwind_rva, 4)
    if header is None:
        return None

    version = header[0] & 0x07
    flags = (header[0] >> 3) & 0x1F
    prolog_size = header[1]
    code_slot_count = header[2]
    frame_register_id = header[3] & 0x0F
    frame_offset = (header[3] >> 4) * 16
    code_data = _read_pe_rva(sections, image_base, unwind_rva + 4, code_slot_count * 2)
    if code_data is None:
        return None

    registers = (
        "RAX",
        "RCX",
        "RDX",
        "RBX",
        "RSP",
        "RBP",
        "RSI",
        "RDI",
        "R8",
        "R9",
        "R10",
        "R11",
        "R12",
        "R13",
        "R14",
        "R15",
    )
    frame_register = registers[frame_register_id] if frame_register_id else None
    operations: list[PEUnwindOperation] = []
    saved_registers: list[str] = []
    stack_allocation = 0
    stack_allocation_known = True

    def slot_value(index: int, slot_count: int) -> Optional[int]:
        start = index * 2
        end = start + slot_count * 2
        if start < 0 or end > len(code_data):
            return None
        return int.from_bytes(code_data[start:end], "little")

    index = 0
    while index < code_slot_count:
        code_offset = code_data[index * 2]
        encoded_op = code_data[index * 2 + 1]
        opcode = encoded_op & 0x0F
        op_info = encoded_op >> 4
        name = f"UWOP_{opcode}"
        operand = None
        register = None
        extra_slots = 0
        stack_effect = 0
        known = True

        if opcode == 0:  # UWOP_PUSH_NONVOL
            name = "UWOP_PUSH_NONVOL"
            register = registers[op_info]
            saved_registers.append(register)
            stack_effect = 8
        elif opcode == 1:  # UWOP_ALLOC_LARGE
            name = "UWOP_ALLOC_LARGE"
            if op_info == 0:
                operand = slot_value(index + 1, 1)
                extra_slots = 1
                stack_effect = operand * 8 if operand is not None else 0
            elif op_info == 1:
                operand = slot_value(index + 1, 2)
                extra_slots = 2
                stack_effect = operand if operand is not None else 0
            else:
                known = False
            if operand is None:
                known = False
        elif opcode == 2:  # UWOP_ALLOC_SMALL
            name = "UWOP_ALLOC_SMALL"
            stack_effect = op_info * 8 + 8
            operand = stack_effect
        elif opcode == 3:  # UWOP_SET_FPREG
            name = "UWOP_SET_FPREG"
        elif opcode == 4:  # UWOP_SAVE_NONVOL
            name = "UWOP_SAVE_NONVOL"
            register = registers[op_info]
            saved_registers.append(register)
            raw_offset = slot_value(index + 1, 1)
            extra_slots = 1
            operand = raw_offset * 8 if raw_offset is not None else None
            known = operand is not None
        elif opcode == 5:  # UWOP_SAVE_NONVOL_FAR
            name = "UWOP_SAVE_NONVOL_FAR"
            register = registers[op_info]
            saved_registers.append(register)
            operand = slot_value(index + 1, 2)
            extra_slots = 2
            known = operand is not None
        elif opcode in (6, 7) and version == 1:  # Ghidra's legacy SAVE_XMM codes
            name = "UWOP_SAVE_XMM" if opcode == 6 else "UWOP_SAVE_XMM_FAR"
            register = f"XMM{op_info}"
            saved_registers.append(register)
            if opcode == 6:
                raw_offset = slot_value(index + 1, 1)
                extra_slots = 1
                operand = raw_offset * 8 if raw_offset is not None else None
            else:
                operand = slot_value(index + 1, 2)
                extra_slots = 2
            known = operand is not None
        elif opcode == 6 and version == 2:
            name = "UWOP_EPILOG"
        elif opcode == 7 and version == 2:
            name = "UWOP_SPARE_CODE"
            known = False
        elif opcode == 8:  # UWOP_SAVE_XMM128
            name = "UWOP_SAVE_XMM128"
            register = f"XMM{op_info}"
            saved_registers.append(register)
            raw_offset = slot_value(index + 1, 1)
            extra_slots = 1
            operand = raw_offset * 16 if raw_offset is not None else None
            known = operand is not None
        elif opcode == 9:  # UWOP_SAVE_XMM128_FAR
            name = "UWOP_SAVE_XMM128_FAR"
            register = f"XMM{op_info}"
            saved_registers.append(register)
            operand = slot_value(index + 1, 2)
            extra_slots = 2
            known = operand is not None
        elif opcode == 10:  # UWOP_PUSH_MACHFRAME
            name = "UWOP_PUSH_MACHFRAME"
            if op_info in (0, 1):
                stack_effect = 40 if op_info == 0 else 48
                operand = stack_effect
            else:
                known = False
        else:
            known = False

        operations.append(
            PEUnwindOperation(
                opcode=opcode,
                name=name,
                code_offset=code_offset,
                op_info=op_info,
                operand=operand,
                register=register,
            )
        )
        if not known:
            stack_allocation_known = False
        stack_allocation += stack_effect
        index += 1 + extra_slots

    handler_rva = None
    if flags & 0x03:  # UNW_FLAG_EHANDLER or UNW_FLAG_UHANDLER
        handler_offset = (4 + code_slot_count * 2 + 3) & ~3
        handler = _read_pe_rva(sections, image_base, unwind_rva + handler_offset, 4)
        if handler is not None:
            handler_rva = int.from_bytes(handler, "little")

    return PEUnwindInfo(
        unwind_rva=unwind_rva,
        version=version,
        flags=flags,
        prolog_size=prolog_size,
        frame_register=frame_register,
        frame_offset=frame_offset,
        code_slot_count=code_slot_count,
        operations=tuple(operations),
        stack_allocation_bytes=stack_allocation if stack_allocation_known else None,
        saved_registers=tuple(dict.fromkeys(saved_registers)),
        handler_rva=handler_rva,
    )


def _has_chained_pe_unwind_info(entry: Any) -> bool:
    """Check UNW_FLAG_CHAININFO (0x4) without depending on LIEF's enum type."""
    try:
        unwind_info = getattr(entry, "unwind_info", None)
    except (AttributeError, RuntimeError, TypeError, ValueError):
        return False
    if unwind_info is None:
        return False

    try:
        chained = getattr(unwind_info, "has_chained_unwind_info", None)
        if chained is not None and bool(chained() if callable(chained) else chained):
            return True
    except (RuntimeError, TypeError, ValueError):
        pass

    flags = _first_int_attr(unwind_info, ("flags", "unwind_flags"), default=None)
    if flags is not None and flags & 0x4:
        return True
    try:
        flag_text = str(getattr(unwind_info, "flags", "")).upper().replace("_", "")
    except (RuntimeError, TypeError, ValueError):
        flag_text = ""
    return "CHAININFO" in flag_text or "CHAINED" in flag_text


def _collect_pe_tls_callbacks(
    binary: Any, format_name: str, image_base: int
) -> list[int]:
    """Return PE TLS callback VAs, bounded like Ghidra's TLS markup loop."""
    if format_name != "PE":
        return []
    try:
        tls = getattr(binary, "tls", None)
    except (AttributeError, RuntimeError, TypeError, ValueError):
        return []
    if tls is None:
        return []

    callbacks = []
    for raw_address in _iter_attr(tls, "callbacks")[:20]:
        try:
            address = _normalize_address(int(raw_address), "PE", image_base)
        except (TypeError, ValueError):
            continue
        if address == 0:
            break
        if address > 0 and address not in callbacks:
            callbacks.append(address)
    return callbacks


def _pe_coff_symbols(path: Any, binary: Any, image_base: int) -> list:
    """Lee la tabla de símbolos COFF de un PE (lief 1.0 no la expone).

    Entradas IMAGE_SYMBOL de 18 bytes; las de tipo función (Type=0x20,
    DT_FUNCTION) con StorageClass EXTERNAL(2)/STATIC(3) apuntan a
    Value + RVA de la sección.  Necesario para emparejar con Ghidra, que
    crea funciones con esos nombres (p.ej. ``___report_gsfailure``).
    """
    import struct

    from .model import Symbol

    try:
        with open(path, "rb") as handle:
            data = handle.read()
    except OSError:
        return []
    if len(data) < 0x40 or data[:2] != b"MZ":
        return []
    (pe_off,) = struct.unpack_from("<I", data, 0x3C)
    if pe_off + 24 > len(data) or data[pe_off : pe_off + 4] != b"PE\0\0":
        return []
    coff = pe_off + 4
    _machine, num_sections, _ts, sym_ptr, num_syms = struct.unpack_from(
        "<HHIII", data, coff
    )
    if not sym_ptr or not num_syms or sym_ptr + num_syms * 18 > len(data):
        return []
    str_off = sym_ptr + num_syms * 18

    def sym_name(offset: int) -> str:
        raw = data[offset : offset + 8]
        if raw[:4] == b"\0\0\0\0":
            (str_at,) = struct.unpack_from("<I", data, offset + 4)
            if str_off + str_at >= len(data):
                return ""
            end = data.index(b"\0", str_off + str_at) if b"\0" in data[str_off + str_at :] else len(data)
            return data[str_off + str_at : end].decode("latin-1", "replace")
        return raw.split(b"\0", 1)[0].decode("latin-1", "replace")

    section_rva = []
    try:
        section_rva = [
            int(getattr(section, "virtual_address", 0)) for section in binary.sections
        ]
    except (TypeError, RuntimeError):
        pass

    results = []
    index = 0
    while index < num_syms:
        entry = sym_ptr + index * 18
        if entry + 18 > len(data):
            break
        name = sym_name(entry)
        (value,) = struct.unpack_from("<I", data, entry + 8)
        (section_number,) = struct.unpack_from("<h", data, entry + 12)
        (sym_type,) = struct.unpack_from("<H", data, entry + 14)
        storage_class = data[entry + 16]
        aux_count = data[entry + 17]
        if (
            name
            and sym_type == 0x20
            and storage_class in (2, 3)
            and 1 <= section_number <= len(section_rva)
        ):
            results.append(
                Symbol(
                    name,
                    image_base + section_rva[section_number - 1] + value,
                    kind="function",
                )
            )
        index += 1 + aux_count
    return results


def _collect_symbols(binary: Any, format_name: str, image_base: int, sections: list):
    from .model import Symbol

    symbols: list[Symbol] = []
    imports: list[Symbol] = []
    exports: list[Symbol] = []
    seen_symbols: set[tuple[int, str]] = set()
    seen_imports: set[tuple[int, str, Optional[str]]] = set()
    seen_exports: set[tuple[int, str]] = set()

    def add_symbol(name: Any, value: Any, kind: str, size: Any = 0) -> None:
        text = str(name or "").strip()
        address = _normalize_address(value, format_name, image_base)
        if not text or address <= 0 or not _inside_any_section(address, sections):
            return
        key = (address, text)
        if key in seen_symbols:
            return
        seen_symbols.add(key)
        try:
            size_value = int(size or 0)
        except (TypeError, ValueError):
            size_value = 0
        symbols.append(Symbol(text, address, kind=kind, size=size_value))

    def add_import(name: Any, value: Any = 0, library: Any = None) -> None:
        text = str(name or "").strip()
        if not text:
            return
        address = _normalize_address(value, format_name, image_base)
        if address < 0:
            address = 0
        lib = str(library) if library else None
        key = (address, text, lib)
        if key in seen_imports:
            return
        seen_imports.add(key)
        imports.append(Symbol(text, address, kind="import", imported=True, library=lib))

    def add_export(name: Any, value: Any, size: Any = 0) -> None:
        text = str(name or "").strip()
        address = _normalize_address(value, format_name, image_base)
        if not text or not address:
            return
        key = (address, text)
        if key in seen_exports:
            return
        seen_exports.add(key)
        try:
            size_value = int(size or 0)
        except (TypeError, ValueError):
            size_value = 0
        exports.append(Symbol(text, address, kind="export", size=size_value))
        add_symbol(text, address, "function", size_value)

    # ELF, Mach-O and PE expose different symbol collections; duck-typing keeps
    # this adapter compatible with LIEF's changing enum/type wrappers.
    try:
        raw_symbols = list(getattr(binary, "symbols", ()))
    except (TypeError, RuntimeError):
        raw_symbols = []
    for raw_symbol in raw_symbols:
        name = getattr(raw_symbol, "name", "")
        value = getattr(raw_symbol, "value", getattr(raw_symbol, "address", 0))
        kind_name = _enum_name(getattr(raw_symbol, "type", None)) or "symbol"
        add_symbol(name, value, kind_name.lower(), getattr(raw_symbol, "size", 0))

    for function in _iter_attr(binary, "functions"):
        add_symbol(
            getattr(function, "name", ""),
            getattr(function, "address", getattr(function, "value", 0)),
            "function",
            getattr(function, "size", 0),
        )

    for function in _iter_attr(binary, "exported_functions"):
        add_export(
            getattr(function, "name", ""),
            getattr(function, "address", getattr(function, "value", 0)),
            getattr(function, "size", 0),
        )

    for exported in _iter_attr(binary, "exported_symbols"):
        add_export(
            getattr(exported, "name", ""),
            getattr(exported, "value", getattr(exported, "address", 0)),
            getattr(exported, "size", 0),
        )

    if format_name == "PE":
        for library in _iter_attr(binary, "imports"):
            library_name = getattr(library, "name", None)
            for entry in _iter_attr(library, "entries"):
                entry_name = getattr(entry, "name", None)
                if not entry_name:
                    ordinal = getattr(entry, "ordinal", None)
                    entry_name = f"ordinal_{ordinal}" if ordinal is not None else ""
                add_import(entry_name, getattr(entry, "iat_address", 0), library_name)
    else:
        for function in _iter_attr(binary, "imported_functions"):
            add_import(
                getattr(function, "name", ""),
                getattr(function, "address", getattr(function, "value", 0)),
            )
        for symbol in _iter_attr(binary, "imported_symbols"):
            add_import(
                getattr(symbol, "name", ""),
                getattr(symbol, "value", getattr(symbol, "address", 0)),
            )

    symbols.sort(key=lambda item: (item.address, item.name.lower()))
    imports.sort(key=lambda item: (item.address, item.name.lower()))
    exports.sort(key=lambda item: (item.address, item.name.lower()))
    return symbols, imports, exports


def _collect_elf_plt_metadata(
    binary: Any, format_name: str
) -> tuple[dict[int, str], dict[int, str]]:
    """Map ELF PLT entries/GOT slots back to dynamic symbols when possible.

    This is deliberately limited to the common x86 layout: one resolver entry
    followed by fixed-width PLT stubs, or a `.plt.sec` section with one stub per
    PLT relocation. Unknown layouts are skipped instead of guessed.
    """
    if format_name != "ELF":
        return {}, {}
    relocations = _iter_attr(binary, "pltgot_relocations")
    if not relocations:
        return {}, {}
    sections = _iter_attr(binary, "sections")
    section_by_name = {
        str(getattr(section, "name", "")): section for section in sections
    }
    plt_section = section_by_name.get(".plt.sec")
    has_reserved_entry = plt_section is None
    if plt_section is None:
        plt_section = section_by_name.get(".plt")
    if plt_section is None:
        return {}, {}

    size = _first_int_attr(plt_section, ("size",), default=0) or 0
    virtual_address = _first_int_attr(plt_section, ("virtual_address",), default=0) or 0
    if size <= 0:
        return {}, {}
    denominator = len(relocations) + (1 if has_reserved_entry else 0)
    if denominator <= 0 or size % denominator:
        return {}, {}
    stride = size // denominator
    if stride < 4 or stride > 64:
        return {}, {}

    plt_stubs: dict[int, str] = {}
    import_slots: dict[int, str] = {}
    first_stub_index = 1 if has_reserved_entry else 0
    for index, relocation in enumerate(relocations):
        slot = _first_int_attr(relocation, ("address",), default=0) or 0
        raw_symbol = getattr(relocation, "symbol", None)
        name = str(getattr(raw_symbol, "name", "") or "").strip()
        if name and slot >= 0:
            import_slots[slot] = name
        if not name:
            continue
        stub_offset = (index + first_stub_index) * stride
        if stub_offset + stride > size:
            continue
        plt_stubs[virtual_address + stub_offset] = name
    return plt_stubs, import_slots


def _collect_libraries(binary: Any) -> list[str]:
    libraries = []
    for library in _iter_attr(binary, "libraries"):
        text = str(getattr(library, "name", library) or "").strip()
        if text and text not in libraries:
            libraries.append(text)
    return sorted(libraries, key=str.lower)


def _select_android_native_library(
    archive_bytes: bytes, requested_member: Optional[str]
) -> tuple[bytes, str]:
    """Select an ELF ``lib/<abi>/*.so`` from an APK/XAPK container."""
    candidates: list[tuple[str, bytes, str, int]] = []
    maximum_member_size = 128 * 1024 * 1024

    def collect(data: bytes, prefix: str, depth: int) -> None:
        try:
            archive = zipfile.ZipFile(io.BytesIO(data))
        except (OSError, zipfile.BadZipFile) as exc:
            raise LoadError(f"Contenedor Android ZIP no válido: {exc}") from exc
        with archive:
            for info in archive.infolist():
                name = info.filename
                if info.is_dir() or info.file_size > maximum_member_size:
                    continue
                if name.lower().endswith(".apk") and depth < 1:
                    nested = archive.read(info)
                    collect(nested, f"{prefix}{name}!", depth + 1)
                    continue
                parts = name.split("/")
                if (
                    len(parts) < 3
                    or parts[0] != "lib"
                    or not name.lower().endswith(".so")
                ):
                    continue
                qualified_name = f"{prefix}{name}"
                if requested_member is not None:
                    wanted = requested_member.casefold()
                    if not (
                        qualified_name.casefold() == wanted
                        or qualified_name.casefold().endswith("!" + wanted)
                        or parts[-1].casefold() == wanted
                    ):
                        continue
                candidates.append((qualified_name, data, name, info.file_size))

    collect(archive_bytes, "", 0)
    if not candidates:
        qualifier = (
            f" que coincida con {requested_member!r}" if requested_member else ""
        )
        raise LoadError(
            "No se encontró ninguna biblioteca ELF nativa en APK/XAPK" + qualifier
        )
    if len(candidates) > 1:
        listing = ", ".join(candidate[0] for candidate in candidates[:12])
        if len(candidates) > 12:
            listing += ", …"
        raise LoadError(
            "El contenedor incluye varias bibliotecas nativas; seleccione --member "
            f"(candidatas: {listing})"
        )
    member_name, source_archive, inner_name, _size = candidates[0]
    try:
        with zipfile.ZipFile(io.BytesIO(source_archive)) as archive:
            member_bytes = archive.read(inner_name)
    except (OSError, KeyError, zipfile.BadZipFile) as exc:
        raise LoadError(f"No se pudo leer {member_name}: {exc}") from exc
    if not member_bytes.startswith(b"\x7fELF"):
        raise LoadError(f"El miembro seleccionado no es ELF: {member_name}")
    return member_bytes, member_name


def _iter_attr(obj: Any, name: str):
    try:
        value = getattr(obj, name, ())
        return list(value)
    except (AttributeError, TypeError, RuntimeError):
        return []
