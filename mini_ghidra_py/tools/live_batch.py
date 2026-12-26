import json, subprocess, sys, pathlib
cases = json.loads(pathlib.Path(sys.argv[1]).read_text())
out = {}
for name, (arch, hexs) in cases.items():
    r = subprocess.run(["/home/user/ghidra/.venv/bin/python", "/home/user/ghidra_diff/tools/live_run.py", arch, hexs],
                       capture_output=True, text=True, timeout=600,
                       env={"PATH": "/usr/bin:/bin", "HOME": "/home/user"})
    line = [l for l in (r.stdout + r.stderr).splitlines() if l and not l.startswith("NO_LIVE")]
    last = line[-1] if line else "EMPTY"
    # live_run prints signature twice: "<sig>; <sig> { body }" -> keep the body with signature
    body = last.split(" ", 0)[0]
    out[name] = {"arch": arch, "symbol": "entry", "hex": hexs, "live": last}
    print(name, "|", last[:230], flush=True)
pathlib.Path(sys.argv[2]).write_text(json.dumps(out, indent=1))
