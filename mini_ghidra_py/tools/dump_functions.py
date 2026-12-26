_script = globals().get("this")
_program = getattr(_script, "currentProgram", None) if _script is not None else None
if _program is None:
    raise SystemExit("solo como postScript de Ghidra")
print("COMPILER %s" % str(_program.getCompilerSpec().getCompilerSpecID()))
print("IMAGEBASE 0x%x" % _program.getImageBase().getOffset())
fm = _program.getFunctionManager()
for f in fm.getFunctions(True):
    tag = " EXT" if f.isExternal() else ""
    print("FUNC 0x%x %s%s" % (f.getEntryPoint().getOffset(), f.getName(), tag))
