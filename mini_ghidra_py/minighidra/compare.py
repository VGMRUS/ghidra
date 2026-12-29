"""Modo CMP: comparación diferencial del pseudocódigo frente a una
referencia de Ghidra (la "verdad viva" capturada con el decompilador real).

Hasta ahora esta comparación vivía en scripts ad-hoc (el censo ARM de
``evidence/arm/arm_census.py`` y el runner de fixtures s32/s33 de
``tools/mini_spec_run.py``). El modo CMP la integra en el paquete, con
la misma semántica de ambas herramientas:

* **Modo binario** — la referencia es un JSON ``{nombre: texto}`` (o con
  clave ``ghidra``) sobre el binario ya cargado: por cada símbolo se
  imprime la función con :meth:`Analyzer.print_function` y se compara
  firma y cuerpo por separado (como el censo ARM).
* **Modo fixtures** — cada caso trae ``arch`` + ``hex`` (bytes de la
  función en 0x1000, símbolo de entrada): se construye un ELF mínimo,
  se analiza y se imprime con :meth:`Analyzer.pseudocode`, exactamente
  como hacía el runner s33 (incluido el modo ``stub``, donde la función
  medida va en 0x1010 tras un stub de retorno).

La comparación ignora comentarios y todo el espacio en blanco
(``int a,int b`` ≡ ``int a, int b``), pero exige igualdad de tokens:
devuelve por caso ``IDENTICO``/``DIFIERE``/``EXCEPCION``/``NO-FUNC``
con las marcas ``sig``/``body`` cuando hay ambos textos. El bucle es un
proceso largo típico: acepta ``progress`` (ver :mod:`.progress`).
"""

from __future__ import annotations

import json
import re
import struct
import tempfile
from dataclasses import dataclass
from pathlib import Path

from .progress import coerce_progress

__all__ = [
    "CmpCase",
    "CmpResult",
    "load_reference",
    "run_cmp",
    "compare_texts",
    "format_report",
    "format_summary",
    "normalize",
    "compact",
]

_ARCH_MAP = {
    "x86": ("x86", False),
    "x86_64": ("x86_64", False),
    "x86-64": ("x86_64", False),
    "arm": ("arm32", False),
    "arm32": ("arm32", False),
    "thumb": ("arm32", True),
    "arm_thumb": ("arm32", True),
    "thumb32": ("arm32", True),
    "aarch64": ("aarch64", False),
    "arm64": ("aarch64", False),
}

_TRUTH_KEYS = ("ghidra", "truth", "text", "live", "output", "code")


@dataclass
class CmpCase:
    """Un caso de la referencia: nombre, texto de Ghidra y, en modo
    fixtures, ``arch``/``hex`` (y ``stub``) para reconstruir el caso."""

    name: str
    truth: str
    arch: str | None = None
    hex: str | None = None
    symbol: str | None = None
    stub: bool = False


@dataclass
class CmpResult:
    """Veredicto de un caso. ``verdict`` es ``IDENTICO``, ``DIFIERE``,
    ``EXCEPCION`` (mini lanzó) o ``NO-FUNC`` (sin símbolo/función)."""

    name: str
    verdict: str
    sig_ok: bool = False
    body_ok: bool = False
    truth: str = ""
    mini: str = ""
    arch: str = ""
    hex: str = ""

    @property
    def exact(self) -> bool:
        return self.verdict == "IDENTICO"


# ---------------------------------------------------------------------------
# Normalización y comparación de textos (semántica histórica de las tools)
# ---------------------------------------------------------------------------

_COMMENT_RE = re.compile(r"/\*.*?\*/", re.S)


def normalize(text: str) -> str:
    """Sin comentarios y con el espacio colapsado a un solo espacio."""
    return " ".join(_COMMENT_RE.sub(" ", text or "").split())


def compact(text: str) -> str:
    """Clave de comparación s33: sin comentarios ni ningún espacio."""
    return re.sub(r"\s+", "", _COMMENT_RE.sub(" ", text or ""))


def _split_sig_body(text: str) -> tuple[str, str]:
    normalized = normalize(text)
    if "{" not in normalized:
        return normalized.rsplit(";", 1)[-1].strip(), ""
    proto, _, rest = normalized.partition("{")
    # La verdad viva puede repetir el prototipo antes de la definición
    # (`proto; proto { ... }`, formato del corpus ARM): la firma de la
    # definición es el último segmento separado por `;`.
    proto = proto.rsplit(";", 1)[-1].strip()
    body = rest.rsplit("}", 1)[0] if "}" in rest else rest
    return proto, body.strip()


def compare_texts(truth: str, mini: str) -> tuple[bool, bool, bool]:
    """``(exacto, sig_ok, body_ok)`` comparando sin espacios."""
    t_proto, t_body = _split_sig_body(truth)
    m_proto, m_body = _split_sig_body(mini)
    sig_ok = compact(t_proto) == compact(m_proto)
    body_ok = compact(t_body) == compact(m_body)
    if "{" in normalize(truth) and "{" in normalize(mini):
        # Con definición en ambos lados manda el split (la verdad puede
        # anteponer el prototipo duplicado, como en el censo ARM).
        exact = sig_ok and body_ok
    else:
        exact = compact(truth) == compact(mini)
    return exact, sig_ok, body_ok


# ---------------------------------------------------------------------------
# Carga de la referencia
# ---------------------------------------------------------------------------


def _truth_of(entry: object) -> str:
    if isinstance(entry, str):
        return entry
    if isinstance(entry, dict):
        for key in _TRUTH_KEYS:
            value = entry.get(key)
            if isinstance(value, str):
                return value
    raise ValueError(f"entrada de referencia sin texto de verdad: {entry!r}")


def load_reference(source) -> list[CmpCase]:
    """Carga una referencia CMP desde un JSON (ruta, texto o datos).

    Formatos aceptados: ``{nombre: texto}``, ``{nombre: {"ghidra": ...,
    "arch": ..., "hex": ..., "symbol": ..., "stub": ...}}`` y listas de
    objetos con ``name``.
    """
    if isinstance(source, (str, Path)) and Path(source).exists():
        data = json.loads(Path(source).read_text(encoding="utf-8"))
    elif isinstance(source, str) and source.lstrip()[:1] in "{[":
        data = json.loads(source)
    else:
        data = source
    cases: list[CmpCase] = []
    if isinstance(data, dict):
        items = [(str(name), entry) for name, entry in data.items()]
    elif isinstance(data, list):
        items = []
        for entry in data:
            if not isinstance(entry, dict) or "name" not in entry:
                raise ValueError(f"caso de referencia sin 'name': {entry!r}")
            items.append((str(entry["name"]), entry))
    else:
        raise ValueError(f"referencia CMP no reconocida: {type(data).__name__}")
    for name, entry in items:
        fields = entry if isinstance(entry, dict) else {}
        cases.append(
            CmpCase(
                name=name,
                truth=_truth_of(entry),
                arch=fields.get("arch"),
                hex=fields.get("hex"),
                symbol=fields.get("symbol"),
                stub=bool(fields.get("stub", False)),
            )
        )
    return cases


# ---------------------------------------------------------------------------
# Modo binario: símbolo -> print_function sobre el Analyzer dado
# ---------------------------------------------------------------------------


def _symbol_addresses(analyzer) -> dict[str, int]:
    """nombre -> dirección, con la prioridad del censo ARM."""
    addresses: dict[str, int] = {}
    image = analyzer.image

    def offer(symbol) -> None:
        name = getattr(symbol, "name", "")
        address = getattr(symbol, "address", 0)
        if name and address:
            addresses.setdefault(name, int(address))

    for symbol in image.symbols:
        if getattr(symbol, "kind", "") == "func" and getattr(symbol, "size", 0):
            offer(symbol)
    for symbol in image.symbols:
        if getattr(symbol, "kind", "") == "func":
            offer(symbol)
    for symbol in image.exports:
        offer(symbol)
    for symbol in image.symbols:
        offer(symbol)
    for function in analyzer.functions.values():
        if getattr(function, "name", ""):
            addresses.setdefault(function.name, function.address)
    return addresses


def _mini_for_symbol(analyzer, case: CmpCase, addresses: dict[str, int]) -> str:
    symbol = case.symbol or case.name
    address = addresses.get(symbol)
    if address is None:
        raise LookupError(f"símbolo {symbol!r} no encontrado en la imagen")
    function = analyzer.function_at(address)
    if function is None:
        raise LookupError(f"sin función recuperada en {address:#x} ({symbol})")
    return normalize(analyzer.print_function(function))


# ---------------------------------------------------------------------------
# Modo fixtures: ELF mínimo por caso (vendorizado de tools/make_elf.py)
# ---------------------------------------------------------------------------

_FX_EM = {"x86_64": 62, "aarch64": 183, "arm32": 40, "x86": 3}
_FX_ET_EXEC = 2
_FX_SHT_NULL, _FX_SHT_PROGBITS, _FX_SHT_SYMTAB, _FX_SHT_STRTAB = 0, 1, 2, 3
_FX_SHF_ALLOC, _FX_SHF_EXECINSTR = 0x2, 0x4
_FX_STB_GLOBAL, _FX_STT_FUNC, _FX_STT_SECTION = 1, 2, 3
_FX_PT_LOAD, _FX_PF_R, _FX_PF_X = 1, 4, 1


def _build_fixture_elf(arch: str, base: int, funcs: list, thumb: bool = False) -> bytes:
    """funcs: [(name, code, is_thumb)] consecutivos desde ``base``."""
    is64 = arch in ("x86_64", "aarch64")
    machine = _FX_EM[arch]
    code = b""
    layout = []
    for name, blob, is_thumb in funcs:
        layout.append((name, len(code), len(blob), is_thumb))
        code += blob
    strtab = b"\x00"
    name_off = {}
    for name, _, _, _ in layout:
        name_off[name] = len(strtab)
        strtab += name.encode() + b"\x00"
    shstrtab = b"\x00.text\x00.symtab\x00.strtab\x00.shstrtab\x00"
    shn = {n: shstrtab.index(n.encode()) for n in (".text", ".symtab", ".strtab", ".shstrtab")}
    if is64:
        syms = [
            struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0),
            struct.pack("<IBBHQQ", shn[".text"], _FX_STT_SECTION, 0, 1, 0, 0),
        ]
    else:
        syms = [
            struct.pack("<IIIBBH", 0, 0, 0, 0, 0, 0),
            struct.pack("<IIIBBH", shn[".text"], 0, 0, _FX_STT_SECTION, 0, 1),
        ]
    for name, off, size, is_thumb in layout:
        value = base + off + (1 if is_thumb else 0)
        info = _FX_STB_GLOBAL << 4 | _FX_STT_FUNC
        if is64:
            syms.append(struct.pack("<IBBHQQ", name_off[name], info, 0, 1, value, size))
        else:
            syms.append(struct.pack("<IIIBBH", name_off[name], value, size, info, 0, 1))
    symtab = b"".join(syms)
    ehdr_size = 64 if is64 else 52
    phdr_size = 56 if is64 else 32
    code_off = 0x1000
    sym_off = code_off + len(code)
    str_off = sym_off + len(symtab)
    shstr_off = str_off + len(strtab)
    shoff = shstr_off + len(shstrtab)
    shnum = 5
    if is64:
        ehdr = struct.pack(
            "<16sHHIQQQIHHHHHH",
            b"\x7fELF" + bytes([2, 1, 1, 0x03, 0]) + b"\x00" * 7,
            _FX_ET_EXEC, machine, 1, base + layout[0][1], ehdr_size, shoff, 0,
            64, 56, 1, 64, shnum, 4,
        )
        phdr = struct.pack(
            "<IIQQQQQQ", _FX_PT_LOAD, _FX_PF_R | _FX_PF_X, 0, base - code_off,
            base - code_off, shoff, shoff, 0x1000,
        )
        shdrs = b"".join([
            b"\x00" * 64,
            struct.pack("<IIQQQQIIQQ", shn[".text"], _FX_SHT_PROGBITS,
                        _FX_SHF_ALLOC | _FX_SHF_EXECINSTR, base, code_off,
                        len(code), 0, 0, 4, 0),
            struct.pack("<IIQQQQIIQQ", shn[".symtab"], _FX_SHT_SYMTAB, 0,
                        sym_off, len(symtab), 3, 2, 8, 24),
            struct.pack("<IIQQQQIIQQ", shn[".strtab"], _FX_SHT_STRTAB, 0,
                        str_off, len(strtab), 0, 0, 1, 0),
            struct.pack("<IIQQQQIIQQ", shn[".shstrtab"], _FX_SHT_STRTAB, 0,
                        shstr_off, len(shstrtab), 0, 0, 1, 0),
        ])
    else:
        entry = base + layout[0][1] + (1 if thumb else 0)
        ehdr = struct.pack(
            "<16sHHIIIIIHHHHHH",
            b"\x7fELF" + bytes([1, 1, 1, 0x03, 0]) + b"\x00" * 7,
            _FX_ET_EXEC, machine, 1, entry, ehdr_size, shoff, 0, 52, 32, 1,
            40, shnum, 4,
        )
        phdr = struct.pack(
            "<IIIIIIII", _FX_PT_LOAD, 0, base - code_off, base - code_off,
            shoff, shoff, _FX_PF_R | _FX_PF_X, 0x1000,
        )
        shdrs = b"".join([
            b"\x00" * 40,
            struct.pack("<IIIIIIIIII", shn[".text"], _FX_SHT_PROGBITS,
                        _FX_SHF_ALLOC | _FX_SHF_EXECINSTR, base, code_off,
                        len(code), 0, 0, 4, 0),
            struct.pack("<IIIIIIIIII", shn[".symtab"], _FX_SHT_SYMTAB, 0, 0,
                        sym_off, len(symtab), 3, 2, 4, 16),
            struct.pack("<IIIIIIIIII", shn[".strtab"], _FX_SHT_STRTAB, 0, 0,
                        str_off, len(strtab), 0, 0, 1, 0),
            struct.pack("<IIIIIIIIII", shn[".shstrtab"], _FX_SHT_STRTAB, 0, 0,
                        shstr_off, len(shstrtab), 0, 0, 1, 0),
        ])
    pad = b"\x00" * (code_off - ehdr_size - phdr_size)
    return ehdr + phdr + pad + code + symtab + strtab + shstrtab + shdrs


def _mini_for_fixture(case: CmpCase) -> str:
    """Semántica histórica de mini_spec_run: ELF mínimo + pseudocode()."""
    from .analysis import Analyzer
    from .image import BinaryImage

    if case.arch not in _ARCH_MAP:
        raise ValueError(f"arquitectura de fixture no soportada: {case.arch!r}")
    march, thumb = _ARCH_MAP[case.arch]
    blob = bytes.fromhex(case.hex or "")
    symbol = case.symbol or "entry"
    if case.stub:
        data = _build_fixture_elf(
            march, 0x1000,
            [("stub", b"\xc3" + b"\x90" * 15, False), (symbol, blob, thumb)],
            thumb=False,
        )
        target = 0x1010
    else:
        data = _build_fixture_elf(march, 0x1000, [(symbol, blob, thumb)], thumb=thumb)
        target = 0x1000
        # processEntry solo se marca si e_entry es par: se restaura la
        # entrada a la base (build_elf la deja impar para thumb).
        if march == "arm32":
            data = data[:0x18] + (0x1000).to_bytes(4, "little") + data[0x1C:]
        elif march in {"x86_64", "aarch64"}:
            data = data[:0x18] + (0x1000).to_bytes(8, "little") + data[0x20:]
    with tempfile.NamedTemporaryFile(suffix=".elf", delete=False) as handle:
        handle.write(data)
        path = handle.name
    try:
        analyzer = Analyzer(BinaryImage.load(path))
        function = analyzer.function_at(target)
        if function is None:
            raise LookupError(f"sin función recuperada en {target:#x}")
        return normalize(analyzer.pseudocode(function))
    finally:
        Path(path).unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# Ejecución e informes
# ---------------------------------------------------------------------------


def _run_case(case: CmpCase, analyzer, addresses: dict[str, int]) -> CmpResult:
    truth = normalize(case.truth)
    arch = case.arch or (analyzer.image.architecture if analyzer else "")
    result = CmpResult(
        name=case.name, verdict="DIFIERE", truth=truth,
        arch=arch or "", hex=case.hex or "",
    )
    try:
        if case.hex is not None:
            result.mini = _mini_for_fixture(case)
        elif analyzer is None:
            raise LookupError("caso sin hex y sin Analyzer para el modo binario")
        else:
            result.mini = _mini_for_symbol(analyzer, case, addresses)
    except LookupError as exc:
        result.verdict = "NO-FUNC"
        result.mini = f"NO-FUNC {exc}"
        return result
    except Exception as exc:  # noqa: BLE001 - todo fallo de mini es un veredicto
        result.verdict = "EXCEPCION"
        result.mini = f"EXCEPCION {type(exc).__name__}: {exc}"
        return result
    exact, sig_ok, body_ok = compare_texts(truth, result.mini)
    result.sig_ok, result.body_ok = sig_ok, body_ok
    result.verdict = "IDENTICO" if exact else "DIFIERE"
    if exact:
        result.sig_ok = result.body_ok = True
    return result


def run_cmp(cases, analyzer=None, progress=None) -> list[CmpResult]:
    """Compara cada caso; los que traen ``hex`` van por fixtures y el
    resto por símbolo sobre ``analyzer``. Acepta ``progress`` como en
    :class:`~minighidra.Analyzer` (callback, tracker o ``None``)."""
    cases = list(cases)
    tracker = coerce_progress(progress)
    addresses = _symbol_addresses(analyzer) if analyzer is not None else {}
    tracker.begin("comparación CMP")
    results: list[CmpResult] = []
    for index, case in enumerate(cases):
        results.append(_run_case(case, analyzer, addresses))
        tracker.advance(index + 1, len(cases), case.name)
    tracker.finish()
    return results


def format_summary(results) -> str:
    """Resumen estilo censo: ``EXACT a/b sig c/b body d/b``."""
    total = len(results)
    exact = sum(1 for r in results if r.verdict == "IDENTICO")
    sig = sum(1 for r in results if r.sig_ok)
    body = sum(1 for r in results if r.body_ok)
    crashes = sum(1 for r in results if r.verdict == "EXCEPCION")
    missing = sum(1 for r in results if r.verdict == "NO-FUNC")
    summary = f"EXACT {exact}/{total} sig {sig}/{total} body {body}/{total}"
    if crashes:
        summary += f" excepciones {crashes}"
    if missing:
        summary += f" sin-funcion {missing}"
    return summary


def format_report(results) -> str:
    """Informe completo en el formato ``.cmp.txt`` de la evidencia,
    seguido del resumen del censo."""
    lines: list[str] = []
    for r in results:
        lines.append(f"{r.name}\t{r.verdict}\t{r.arch}\t{r.hex}")
        lines.append(f"  ghidra: {r.truth}")
        lines.append(f"  mini  : {r.mini}")
    lines.append(format_summary(results))
    return "\n".join(lines) + "\n"
