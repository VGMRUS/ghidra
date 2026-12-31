"""Censo ARM: compara el pseudo-C del mini contra la verdad viva de
Ghidra 12.2 (corpus_live.json, generada con live_probe_corpus.py via
pyghidraRun) sobre corpus.elf. Firma/cuerpo exactos por funcion.
Uso: python arm_census.py [corpus.elf] [corpus_live.json] [--show]
"""
import json, pathlib, re, sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))
from minighidra.analysis import Analyzer
from minighidra.image import BinaryImage

elf = sys.argv[1] if len(sys.argv) > 1 and not sys.argv[1].startswith("-") else str(HERE / "corpus.elf")
live_path = str(HERE / "corpus_live.json")
show = "--show" in sys.argv
live = json.load(open(live_path))
img = BinaryImage.load(elf)
an = Analyzer(img)
syms = [s for s in img.symbols if s.kind == "func" and s.size and s.size > 0]
ok = sig_ok = body_ok = n = 0
for s in sorted(syms, key=lambda s: s.name):
    name = s.name
    truth = live.get(name)
    if truth is None:
        continue
    fn = an.function_at(s.address)
    if fn is None:
        print(name, "NO-FUNC")
        continue
    try:
        txt = re.sub(r"/\*.*?\*/", " ", an.print_function(fn), flags=re.S)
    except Exception as e:
        print(f"{name}: CRASH {type(e).__name__}: {e}")
        n += 1
        continue
    mini = " ".join(txt.split())
    proto = truth.split(";")[0].strip() if ";" in truth else truth
    body = truth.split("{", 1)[1].rsplit("}", 1)[0].strip() if "{" in truth else ""
    mproto = mini.split("{")[0].strip()
    mbody = mini.split("{", 1)[1].rsplit("}", 1)[0].strip() if "{" in mini else ""
    so, bo = mproto == proto, mbody == body
    n += 1; ok += so and bo; sig_ok += so; body_ok += bo
    print(f"{name}: sig={'OK' if so else 'X'} body={'OK' if bo else 'X'}")
    if show and not (so and bo):
        print("  MINI:", mini[:320])
        print("  LIVE:", truth[:320])
print(f"EXACT {ok}/{n} sig {sig_ok}/{n} body {body_ok}/{n}")
