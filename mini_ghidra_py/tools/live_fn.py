"""Usage: live_run.py <arch> <hex> — build ELF (e_entry par) and print Ghidra's verdict."""
import subprocess, sys, tempfile, os
sys.path.insert(0, "/home/user/ghidra/mini_ghidra_py/tools")
from make_elf import build_elf
ARCH = {"x86": ("x86", False, "gcc"), "x86_64": ("x86_64", False, "gcc")}
arch, hexs = sys.argv[1], sys.argv[2]
march, thumb, cspec = ARCH[arch]
data = build_elf(march, 0x1000, [("stub", b"\xc3" + b"\x90" * 15, False), ("fn", bytes.fromhex(hexs), False)], thumb=False)
tag = arch + "_" + hexs
path = f"/home/user/ghidra_diff/fixtures/fn_{tag}.elf"
open(path, "wb").write(data)
import jdk4py
JR = os.path.join(os.path.dirname(jdk4py.__file__), "java-runtime")
env = dict(os.environ, JAVA_HOME=JR, PATH=JR + "/bin:/home/user/ghidra/.venv/bin:" + os.environ.get("PATH", ""))
out = subprocess.run(
    ["/home/user/ghidra_dist/extract/ghidra_12.2_PUBLIC/support/pyghidraRun", "-H",
     "/home/user/ghidra_diff/proj", "fnprobe_" + tag.replace("-", "_"), "-import", path,
     "-processor", "x86:LE:" + ("64" if arch == "x86_64" else "32") + ":default",
     "-cspec", cspec, "-overwrite", "-scriptPath", "/home/user/ghidra_diff/tools",
     "-postScript", "live_probe_fn.py", "-deleteProject"],
    capture_output=True, text=True, env=env, timeout=600)
for line in (out.stdout + out.stderr).splitlines():
    if line.startswith("LIVE\t"):
        print(line.split("\t", 1)[1]); break
else:
    print("NO_LIVE_LINE", (out.stdout + out.stderr)[-800:])
