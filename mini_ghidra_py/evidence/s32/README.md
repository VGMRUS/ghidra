# Evidencia de la sesión 32 (verdades vivas de Ghidra 12.2)

Cada spec es un JSON `nombre -> {arch, symbol, hex, ghidra}`. `ghidra` es la
salida viva de Ghidra 12.2 (cuerpo de la función, sin espacios significativos).
El lado mini se regenera con:

    .venv/bin/python tools/mini_spec_run.py evidence/s32/<spec>.json [--show]

Escribe `<spec>.mini.txt` y `<spec>.cmp.txt` junto al spec. La comparación
ignora espacios; identificadores y tokens deben coincidir.

| Spec | Casos | IDENTICOS | Qué prueba |
|---|---|---|---|
| `s32_truths.json` | 10 | 7/10 | Tipado de punteros por carga con signo, entradas sext, `CONCAT44` (fallo), subregistros BH (fallos). |
| `s32_stack.json` | 12 | 9/12 | Ancho de la lectura de pila; reglas de slots (fallos: slot 2). |
| `s32_stack2.json` | 10 | 7/10 | Sólo cuenta el valor vivo; slot 2 y slot 4 (fallos: slot 2). |
| `s32_stack3.json` | 5 | 5/5 | Slot 3 local aun con EDX/RDX vivo; slot 1 con EDX vivo. |

Los specs de sesiones previas (`s30_*`, `s31_ret`) siguen en `evidence/s31/`
y se regeneran con el mismo runner. Cifras de la sesión 32: `s30_reg_entry`
62/97, `s30_foo` 17/24, `s30_sig` 67/69, `s31_ret` 24/25.

Entradas de las sondas en vivo: `stack_cases2_inputs.json` (la batería 1 de
`s32_stack` y las de `s32_stack3` se regeneran con `tools/live_batch.py`).
Las sondas vivas requieren Ghidra 12.2 extraído y `JAVA_HOME` apuntando al
`java-runtime` de jdk4py (ver `tools/live_run.py`).
