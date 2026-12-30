from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor
prog = currentProgram
fm = prog.getFunctionManager()
di = DecompInterface()
di.openProgram(prog)
for f in fm.getFunctions(True):
    name = f.getName()
    res = di.decompileFunction(f, 60, ConsoleTaskMonitor())
    if res is None or res.getDecompiledFunction() is None:
        print("LIVEB\t" + name + "\tFAIL " + str(res and res.getErrorMessage()))
    else:
        text = res.getDecompiledFunction().getSignature() + " " + res.getDecompiledFunction().getC()
        print("LIVEB\t" + name + "\t" + " ".join(text.split()))
