# Ejecutado dentro de Ghidra 12.2 (analyzeHeadless -postScript) sobre varios programas a la vez.
# Igual que live_probe_fn.py, pero imprime el nombre del programa para emparejar resultados.
from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor
prog = currentProgram
fm = prog.getFunctionManager()
f = fm.getFunctionAt(prog.getAddressFactory().getDefaultAddressSpace().getAddress(0x1010))
if f is None:
    f = getFunctionContaining(toAddr(0x1010))
di = DecompInterface()
di.openProgram(prog)
if f is None:
    print("LIVEB\t" + prog.getName() + "\tNOFUNC")
else:
    res = di.decompileFunction(f, 60, ConsoleTaskMonitor())
    if res is None or res.getDecompiledFunction() is None:
        print("LIVEB\t" + prog.getName() + "\tFAIL " + str(res and res.getErrorMessage()))
    else:
        text = res.getDecompiledFunction().getSignature() + " " + res.getDecompiledFunction().getC()
        print("LIVEB\t" + prog.getName() + "\t" + " ".join(text.split()))
