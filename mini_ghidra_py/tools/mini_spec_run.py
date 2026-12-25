"""Compare mini's processEntry output with the live Ghidra 12.2 truth in a spec.

Usage: python tools/mini_spec_run.py <spec.json> [--only a,b] [--show]

Each spec entry carries `arch`, `hex` (function body, one function at 0x1000,
symbol `entry`) and `ghidra` (the one-line Ghidra 12.2 output captured live).
Writes `<spec>.mini.txt` and `<spec>.cmp.txt` next to the spec.
"""

from __future__ import annotations

import json
import re
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT))

from make_elf import build_elf  # noqa: E402
from minighidra.analysis import Analyzer  # noqa: E402
from minighidra.image import BinaryImage  # noqa: E402

ARCH_MAP = {
    "x86": ("x86", False),
    "x86_64": ("x86_64", False),
    "arm": ("arm32", False),
    "thumb": ("arm32", True),
    "aarch64": ("aarch64", False),
}


def one_line(text: str) -> str:
    """Comparison key: comments and ALL whitespace removed on both sides.

    Ghidra and mini differ only in spacing (`int a,int b` vs `int a, int b`,
    `(int)*p` vs `(int) *p`); identifiers and tokens still have to match.
    """
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    return re.sub(r"\s+", "", text)


def pretty(text: str) -> str:
    """Readable one line for the evidence files (comments dropped)."""
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    return re.sub(r"\s+", " ", text).strip()


def mini_output(arch: str, hex_bytes: str, symbol: str, stub: bool = False) -> str:
    march, thumb = ARCH_MAP[arch]
    blob = bytes.fromhex(hex_bytes)
    if stub:
        # Funcion normal (no entry): e_entry apunta a un stub `ret` en 0x1000;
        # la funcion medida queda en 0x1010 (espejo de live_fn.py).
        data = build_elf(march, 0x1000, [("stub", b"\xc3" + b"\x90" * 15, False), (symbol, blob, thumb)], thumb=False)
        with tempfile.NamedTemporaryFile(suffix=".elf", delete=False) as handle:
            handle.write(data)
            path = handle.name
        try:
            analyzer = Analyzer(BinaryImage.load(path))
            function = analyzer.function_at(0x1010)
            return pretty(analyzer.pseudocode(function))
        except Exception as error:  # noqa: BLE001
            return f"EXCEPCION {type(error).__name__}: {error}"
        finally:
            Path(path).unlink(missing_ok=True)
    data = build_elf(march, 0x1000, [(symbol, blob, thumb)], thumb=thumb)
    # Verdad Ghidra 12.2: `processEntry` solo se marca si e_entry es PAR
    # (un e_entry impar de thumb no cuenta). build_elf(thumb=True) lo deja
    # impar, asi que se restaura la entrada a la direccion base.
    if march == "arm32":
        data = data[:0x18] + (0x1000).to_bytes(4, "little") + data[0x1C:]
    elif march in {"x86_64", "aarch64"}:
        data = data[:0x18] + (0x1000).to_bytes(8, "little") + data[0x20:]
    with tempfile.NamedTemporaryFile(suffix=".elf", delete=False) as handle:
        handle.write(data)
        path = handle.name
    try:
        analyzer = Analyzer(BinaryImage.load(path))
        function = analyzer.function_at(0x1000)
        return pretty(analyzer.pseudocode(function))
    except Exception as error:  # noqa: BLE001 - report every crash as EXCEPCION
        return f"EXCEPCION {type(error).__name__}: {error}"
    finally:
        Path(path).unlink(missing_ok=True)


def main(argv: list[str]) -> int:
    spec_path = Path(argv[0])
    only = None
    if "--only" in argv:
        only = set(argv[argv.index("--only") + 1].split(","))
    show = "--show" in argv
    spec = json.loads(spec_path.read_text())
    mini_lines, cmp_lines = [], []
    identical = 0
    total = 0
    for name, case in spec.items():
        if only and name not in only:
            continue
        total += 1
        mini = mini_output(case["arch"], case["hex"], case.get("symbol", "entry"), stub=bool(case.get("stub")))
        truth = one_line(case["ghidra"])
        same = one_line(mini) == truth
        shown_mini = pretty(mini) if not mini.startswith("EXCEPCION") else mini
        shown_truth = pretty(case["ghidra"])
        identical += same
        mini_lines.append(f"{name}\t{case['arch']}\t{case['hex']}\t{shown_mini}")
        tag = "IDENTICO" if same else ("EXCEPCION" if mini.startswith("EXCEPCION") else "DIFIERE")
        cmp_lines.append(f"{name}\t{tag}\t{case['arch']}\t{case['hex']}")
        cmp_lines.append(f"  ghidra: {shown_truth}")
        cmp_lines.append(f"  mini  : {shown_mini}")
        if show and not same:
            print(name, tag)
            print("  ghidra:", shown_truth)
            print("  mini  :", shown_mini)
    spec_path.with_suffix(".mini.txt").write_text("\n".join(mini_lines) + "\n")
    spec_path.with_suffix(".cmp.txt").write_text("\n".join(cmp_lines) + "\n")
    print(f"{spec_path.stem}: {identical}/{total} IDENTICOS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
