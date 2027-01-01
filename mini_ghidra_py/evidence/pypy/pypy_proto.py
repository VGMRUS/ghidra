"""Prototipo de comparativa CPython vs PyPy para MiniGhidra (ICM).

Modo aislado: NO modifica la libreria; solo envuelve en proceso
`_flow_param_name_body` con un contador (monkeypatch local) para
medir throughput del paseo caliente, y mide una funcion completa
con hash de control.  Ejecutar con el interprete a medir:

  python pypy_proto.py 0x946b0 60     # throughput en ventana de Ns
  python pypy_proto.py 0xc8cc0 600    # funcion completa + hash

Baseline CPython 3.11 medido en sandbox (2027-01-01):
  0x946b0: 34.75M llamadas/60s (gc on) | 34.49M (gc off)
  0xc8cc0: 30.4s con este harness, sha 949c4f2772f7eebc (identico)
"""
import sys, os, time, signal, json, gc, hashlib, platform
import pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))
from minighidra.image import BinaryImage
from minighidra.analysis import Analyzer
from minighidra.arm_print import ArmArtifactsBuilder

impl = sys.implementation
print(f"interpreter: {impl.name} {platform.python_version()} "
      f"({sys.executable}) jit={getattr(sys, 'pypy_version', None) or 'n/a'}", flush=True)

addr = int(sys.argv[1], 16)
window = float(sys.argv[2])
recipes = {
    0x946b0: [(0x22610, 0x122610)],
    0xc8cc0: [(0x61c000, 0x623000), (0xc0000, 0xd0000)],
    0x7d140: [(0x22610, 0x122610)],
}
img = BinaryImage.load("/tmp/ICM.bin")
an = Analyzer(img, analysis_ranges=recipes[addr], progress=False)
fn = an.functions.get(addr) or an.function_at(addr)

count = [0]
orig = ArmArtifactsBuilder._flow_param_name_body
def counting(self, vid, already, _depth, ctx):
    count[0] += 1
    return orig(self, vid, already, _depth, ctx)
ArmArtifactsBuilder._flow_param_name_body = counting

class TO(Exception): pass
def handler(sig, frm): raise TO()
signal.signal(signal.SIGALRM, handler)

gc_off = os.environ.get("ICM_GC") == "off"
if gc_off:
    gc.collect(); gc.disable()
t = time.time()
signal.setitimer(signal.ITIMER_REAL, window)
done = False; out_len = None; sha = None
try:
    out = an.print_function(fn, progress=False)
    out = out if isinstance(out, str) else getattr(out, "text", str(out))
    done = True; out_len = len(out); sha = hashlib.sha256(out.encode()).hexdigest()[:16]
except TO:
    pass
finally:
    signal.setitimer(signal.ITIMER_REAL, 0)
    if gc_off: gc.enable()
el = time.time() - t
res = {"impl": impl.name, "addr": hex(addr), "secs": round(el, 2),
       "bodycalls": count[0], "calls_per_s": round(count[0] / max(el, 1e-9)),
       "done": done, "len": out_len, "sha": sha, "gc_off": gc_off}
print(json.dumps(res))
