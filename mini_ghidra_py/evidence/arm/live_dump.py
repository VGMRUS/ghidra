"""Vuelca la verdad viva de Ghidra 12.2 (pyghidraRun + probe) a JSON.

Uso: python live_dump.py <binario> <salida.json>

Misma semántica que live_probe_corpus.py: por cada función, 
`getSignature() + " " + getC()` en una sola línea (el prototipo va por
tanto duplicado: `proto; proto { ... }`). Requiere la dist de Ghidra
extraída (env GHIDRA_DIST o /tmp/ghidra_extract/ghidra_12.2_PUBLIC) y
un JDK usable por LaunchSupport (jdk4py + stub de javac, ver
AGENTS_INSTRUCTIONS_FOR_INSTALLING.md §4.3).
"""
import json
import os
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
DIST = pathlib.Path(
    os.environ.get("GHIDRA_DIST", "/tmp/ghidra_extract/ghidra_12.2_PUBLIC")
)


def main(binary: str, out: str) -> int:
    env = dict(os.environ)
    jh = env.get("JAVA_HOME")
    if jh:
        env["PATH"] = os.pathsep.join([str(pathlib.Path(sys.executable).parent), jh + "/bin", env.get("PATH", "")])
    proj = pathlib.Path("/tmp/ghidra_proj_live")
    proj.mkdir(exist_ok=True)
    script = HERE / "live_probe_corpus.py"
    cmd = [
        str(DIST / "support" / "pyghidraRun"),
        "-H", str(proj), "LiveDump",
        "-import", str(pathlib.Path(binary).resolve()),
        "-postScript", str(script),
        "-deleteProject",
    ]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=1500, env=env, cwd="/tmp")
    truth: dict[str, str] = {}
    fails: list[str] = []
    for line in (result.stdout + result.stderr).splitlines():
        if line.startswith("LIVEB\t"):
            parts = line.split("\t", 2)
            if len(parts) == 3 and not parts[2].startswith("FAIL"):
                truth[parts[1]] = parts[2]
            elif len(parts) >= 2:
                fails.append(parts[1])
    pathlib.Path(out).write_text(json.dumps(truth, indent=0, sort_keys=True) + "\n")
    print(f"{binary}: {len(truth)} funciones, {len(fails)} fallos {fails[:5]}")
    return 0 if truth else 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1], sys.argv[2]))
