"""Usage: live_fn_multi.py <cases.json> <out.json>
Oraculo Ghidra 12.2 agrupado: una sola sesion headless por arquitectura para
todos los casos (evita el arranque de Ghidra por funcion).
"""
import json, os, pathlib, subprocess, sys, hashlib
sys.path.insert(0, "/home/user/ghidra/mini_ghidra_py/tools")
from make_elf import build_elf
import jdk4py
JR = os.path.join(os.path.dirname(jdk4py.__file__), "java-runtime")
env = dict(os.environ, JAVA_HOME=JR, PATH=JR + "/bin:/home/user/ghidra/.venv/bin:" + os.environ.get("PATH", ""))
cases = json.loads(pathlib.Path(sys.argv[1]).read_text())
MARCH = {"x86": ("x86", "32"), "x86_64": ("x86_64", "64")}
out = {}
for arch in sorted({c["arch"] for c in cases.values()}):
    group = {k: c for k, c in cases.items() if c["arch"] == arch}
    tag = "b" + hashlib.sha1((arch + ",".join(sorted(group))).encode()).hexdigest()[:10]
    d = pathlib.Path(f"/home/user/ghidra_diff/fixtures/batch_{tag}")
    d.mkdir(parents=True, exist_ok=True)
    files = []
    for name, c in group.items():
        march, _ = MARCH[arch]
        data = build_elf(march, 0x1000, [("stub", b"\xc3" + b"\x90" * 15, False), ("fn", bytes.fromhex(c["hex"]), False)], thumb=False)
        p = d / f"{name}.elf"
        p.write_bytes(data)
        files.append(str(p))
    cmd = ["/home/user/ghidra_dist/extract/ghidra_12.2_PUBLIC/support/pyghidraRun", "-H",
           "/home/user/ghidra_diff/proj_multi", f"multi_{tag}", "-overwrite"]
    for f in files:
        cmd += ["-import", f]
    cmd += ["-processor", "x86:LE:" + MARCH[arch][1] + ":default", "-cspec", "gcc",
            "-scriptPath", "/home/user/ghidra_diff/tools", "-postScript", "live_probe_batch.py",
            "-deleteProject"]
    r = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=1500)
    pathlib.Path("/tmp/multi_raw.txt").write_text(r.stdout + "\n----ERR----\n" + r.stderr)
    seen = set()
    for line in (r.stdout + r.stderr).splitlines():
        if line.startswith("LIVEB\t"):
            _, prog, rest = line.split("\t", 2)
            name = prog.rsplit(".elf", 1)[0]
            seen.add(name)
            c = group.get(name)
            if c is None:
                continue
            out[name] = {"arch": arch, "symbol": "fn", "hex": c["hex"], "live": rest}
    for name in group:
        if name not in seen:
            out[name] = {"arch": arch, "symbol": "fn", "hex": group[name]["hex"], "live": "EMPTY"}
    print(arch, "casos", len(group), "resultados", len(seen), "exit", r.returncode, flush=True)
pathlib.Path(sys.argv[2]).write_text(json.dumps(out, indent=1))
