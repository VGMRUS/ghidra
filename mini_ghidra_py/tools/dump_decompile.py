_script = globals().get("this")
_program = getattr(_script, "currentProgram", None) if _script is not None else None
if _program is None:
    raise SystemExit("solo como postScript de Ghidra")
import os
from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import TaskMonitor
targets = [int(x, 16) for x in os.environ.get("DUMP_ADDRS", "").split(",") if x]
decomp = DecompInterface()
ok = decomp.openProgram(_program)
print("openProgram:", ok, repr(decomp.getLastMessage()))
fm = _program.getFunctionManager()
base = _program.getImageBase().getOffset()
if not targets:
    targets = [f.getEntryPoint().getOffset() for f in fm.getFunctions(True)]
for raw in targets:
    addr = _program.getAddressFactory().getDefaultAddressSpace().getAddress(raw)
    f = fm.getFunctionAt(addr)
    if f is None:
        # Accept image offsets as well (DYN ELFs load at a nonzero base).
        alt = _program.getAddressFactory().getDefaultAddressSpace().getAddress(base + raw)
        if fm.getFunctionAt(alt) is not None or fm.getFunctionContaining(alt) is not None:
            addr = alt
            f = fm.getFunctionAt(addr)
    if f is None:
        f = fm.getFunctionContaining(addr)
    print("===== 0x%x %s =====" % (raw - base, f.getName() if f else "SIN_FUNCION"))
    if f is not None:
        res = decomp.decompileFunction(f, 120, TaskMonitor.DUMMY)
        print("completed:", res.decompileCompleted(), "timedout:", res.isTimedOut(), "err:", repr(res.getErrorMessage()))
        if res.decompileCompleted():
            print("----- C-BEGIN -----")
            print(res.getDecompiledFunction().getC())
            print("----- C-END -----")
