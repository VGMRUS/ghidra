# Diferencial vs Ghidra Java 12.2 (FunctionStartPatterns)

Estado: **primera pasada ejecutada** (2026-12-20). Ghidra 12.2 oficial (dist del
repositorio `master`, `ghidra_12.2_PUBLIC_20261016`) sobre binarios raw,
análisis estándar (FunctionStartPatterns activo por defecto), volcado de
funciones vía postScript PyGhidra (`tools/dump_functions.py`). Harness:
`tools/differential_ghidra.py` (requiere el dist + JDK 25 con stub `javac`,
ver sección "Cómo reproducir").

## Tabla primera pasada

| fixture | Ghidra (FUNC) | mini (funciones) | veredicto |
|---|---|---|---|
| x86-32 frame `push ebp;mov ebp,esp` tras `ret;nop` | 0x1002 | 0x1002 | **IGUAL** |
| x86-64 `nop*3; sub rsp,0x20` (mark_offset) | 0x1004 | 0x1004 | **IGUAL** (valida mark_offset) |
| x86-64 `push r13;r12;rbx; sub rsp` | — | 0x1002, 0x1007 | DIFIERE (Ghidra no marca) |
| thumb `push;sub` tras `bx lr` | — | — | IGUAL (vacío; fixture posiblemente mal codificado, revisar) |
| arm32 `stmdb sp!` tras `mov` | 0x1004 | — | DIFIERE (mini no marca) |
| aarch64 `stp;mov` | 0x1000, 0x1004 | — | DIFIERE (mini no marca; Ghidra marca además el nop de entrada) |

## Divergencias abiertas (investigar)

- **D1 x86-64 `push r13;r12;rbx; sub rsp`**: Ghidra no crea función aunque el
  patrón es byte-exacto. Hipótesis: (a) filtro de scope/compiler (los twins
  `(gcc)` en la tabla son scoped; el unscoped igual exige contexto), (b) la
  secuencia tras `ret` nunca se desensambla en el flujo y el patrón exige
  byte anterior definido. Nota: analyzeHeadless NO acepta `-compiler`; el
  compiler id lo asigna el loader (ELF→"gcc" típico). Siguiente experimento:
  fixtures como ELF mínimo (lief) en vez de raw.
- **D2 thumb fixture vacío en ambos**: revisar codificación del fixture
  (`push {r4,lr}` = `b5 10`; mi `82 70` no era `sub sp,#8`). Refixturear.
- **D3 arm32 `stmdb` tras `mov r0,r0`**: Ghidra marca 0x1004, mini no.
  Revisar matching de `stmdb sp!` en el motor (bytes `00 40 2d e9` = LE de
  `e9 2d 40 00`) y el requisito `validcode`.
- **D4 aarch64**: Ghidra marca 0x1004 (stp) pero también 0x1000 (nop de
  entrada = función de entrada del programa, no patrón). mini no marca el stp:
  revisar matching A64 (`fd 7b bf a9`) y boundary.

## Ya validado contra Ghidra real

- mark_offset con nops (`nop*3; sub rsp` → 0x1004 en ambos).
- Prologo básico x86-32 tras `ret` (búsqueda de límites de función).
- El pipeline headless completo funciona: `pyghidraRun -H <projdir> <proj>
  -import <bin> -processor <lang> -loader BinaryLoader -loader-baseAddr 0x1000
  -postScript dump_functions.py -deleteProject`.

## Cómo reproducir

```sh
# .venv con jdk4py (JAVA_HOME) + stub bin/javac (requerido por LaunchSupport)
cd /home/user/ghidra_diff && /home/user/ghidra/.venv/bin/python differential.py
```

`differential.py` es la versión autocontenida; `mini_ghidra_py/tools/` guarda
la copia canónica. El dist de Ghidra vive fuera del repo
(`/home/user/ghidra_dist/extract/ghidra_12.2_PUBLIC`); los volúmenes `.7z.00x`
están en `master` (`ghidra_12.2_PUBLIC_20261016/`).
