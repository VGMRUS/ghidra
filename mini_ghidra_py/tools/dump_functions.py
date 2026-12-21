# postScript de Ghidra (PyGhidra): volcado de funciones a stdout.
_program = globals().get("currentProgram")
if _program is None:
    raise SystemExit("Este script solo funciona como postScript de Ghidra")
fm = _program.getFunctionManager()
for f in fm.getFunctions(True):
    print("FUNC 0x%x %s" % (f.getEntryPoint().getOffset(), f.getName()))
print("IMAGE %s %d bits" % (_program.getLanguageID(), _program.getDefaultPointerSize() * 8))
