# Runs inside Ghidra 12.2 via pyghidraRun -H (analyzeHeadless postScript).
# Decompiles the function at 0x1000 (or the ELF entry) and prints one line.
import sys
from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor
prog = currentProgram
fm = prog.getFunctionManager()
f = fm.getFunctionAt(prog.getAddressFactory().getDefaultAddressSpace().getAddress(0x1000))
if f is None:
    f = getFunctionContaining(toAddr(0x1000))
di = DecompInterface()
di.openProgram(prog)
print("LIVE_DBG funcs=" + str([str(x.getEntryPoint()) + ":" + x.getName() for x in fm.getFunctions(True)][:5]))
if f is None:
    raise Exception("no function at 0x1000")
res = di.decompileFunction(f, 60, ConsoleTaskMonitor())
if res is None or res.getDecompiledFunction() is None:
    raise Exception("decompile failed: " + str(res and res.getErrorMessage()))
text = res.getDecompiledFunction().getSignature() + " " + res.getDecompiledFunction().getC()
print("LIVE\t" + " ".join(text.split()))
