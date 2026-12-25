import json, subprocess, sys, pathlib
cases = json.loads(pathlib.Path(sys.argv[1]).read_text())
out = {}
for name, case in cases.items():
    r = subprocess.run(["/home/user/ghidra/.venv/bin/python", "/home/user/ghidra_diff/tools/live_fn.py", case["arch"], case["hex"]],
                       capture_output=True, text=True, timeout=600, env={"PATH": "/usr/bin:/bin", "HOME": "/home/user"})
    line = [l for l in (r.stdout + r.stderr).splitlines() if l and not l.startswith("NO_LIVE")]
    last = line[-1] if line else "EMPTY"
    out[name] = {"arch": case["arch"], "symbol": "fn", "hex": case["hex"], "live": last}
    print(name, "|", last[:200], flush=True)
pathlib.Path(sys.argv[2]).write_text(json.dumps(out, indent=1))
