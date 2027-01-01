import json, pathlib, re, sys, difflib
HERE = pathlib.Path("/home/user/ghidra/mini_ghidra_py/evidence/arm")
sys.path.insert(0, "/home/user/ghidra/mini_ghidra_py")
from minighidra.analysis import Analyzer
from minighidra.image import BinaryImage

elf = sys.argv[1]; live_path = sys.argv[2]
only = set(sys.argv[3:])
live = json.load(open(HERE/live_path if not live_path.startswith("/") else live_path))
img = BinaryImage.load(str(HERE/elf)); an = Analyzer(img)
syms = {s.name: s for s in img.symbols if s.name}

def tokens(t):
    return re.findall(r"[A-Za-z_]\w*|\d[\w.]*|'[^']*'|[^\w\s]", t)

def tokdiff(a, b):
    ta, tb = tokens(a), tokens(b)
    sm = difflib.SequenceMatcher(a=ta, b=tb, autojunk=False)
    d = 0
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag != "equal":
            d += max(i2-i1, j2-j1)
    return d

ok = sig_ok = body_ok = n = 0
missing = []
for name in sorted(live):
    if name not in syms: continue
    truth = re.sub(r"/\*.*?\*/", " ", live[name], flags=re.S)
    fn = an.function_at(syms[name].address)
    if fn is None: continue
    try:
        mine = re.sub(r"/\*.*?\*/", " ", an.print_function(fn), flags=re.S)
    except Exception as e:
        print(name, "CRASH", type(e).__name__, e); n += 1; missing.append(name); continue
    sig_t = truth.split("{")[0].strip().rstrip(";").strip().split(";")[-1].strip()
    sig_m = mine.split("{")[0].strip().rstrip(";").strip()
    s_ok = re.sub(r"\s+", " ", sig_t) == re.sub(r"\s+", " ", sig_m)
    body_t = truth.split("{", 1)[1].rsplit("}", 1)[0] if "{" in truth else ""
    body_m = mine.split("{", 1)[1].rsplit("}", 1)[0] if "{" in mine else ""
    b_ok = tokdiff(body_t, body_m) == 0 and s_ok
    n += 1; ok += (s_ok and b_ok); sig_ok += s_ok; body_ok += b_ok
    if not b_ok: missing.append(name)
    if only and name in only:
        print(f"===== {name} sig={'OK' if s_ok else 'X'} body={'OK' if b_ok else 'X'}")
        print("--- LIVE"); print(" ".join(truth.split()))
        print("+++ MINI"); print(" ".join(mine.split()))
print(f"EXACT {ok}/{n} sig {sig_ok}/{n} body {body_ok}/{n}")
print("missing body:", " ".join(missing))
