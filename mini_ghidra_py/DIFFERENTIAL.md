# Diferencial vs Ghidra Java 12.2 (FunctionStartPatterns)

Estado: **segunda pasada (2026-12-21) — 6/6 fixtures coinciden con Ghidra 12.2.**
Ghidra 12.2 oficial (dist del repositorio `master`, `ghidra_12.2_PUBLIC_20261016`)
sobre binarios raw, análisis estándar (FunctionStartPatterns activo por defecto),
volcado de funciones vía postScript PyGhidra (`tools/dump_functions.py`).
Harness: `tools/differential_ghidra.py` (requiere el dist + JDK 25 con stub
`javac`, ver `AGENTS_INSTRUCTIONS_FOR_INSTALLING.md`).

## Tabla (fixtures raw, base 0x1000)

| fixture | Ghidra (FUNC) | mini (funciones) | veredicto |
|---|---|---|---|
| x86-32 frame `push ebp;mov ebp,esp` tras `ret;nop` | 0x1002 | 0x1000†, 0x1002 | IGUAL (†entry extra) |
| x86-64 `nop*3; sub rsp,0x20` (mark_offset) | 0x1004 | 0x1000†, 0x1004 | IGUAL (†entry extra) |
| x86-64 `push r13;r12;rbx; sub rsp` | — | — | IGUAL (ambos vacíos) |
| thumb `push;sub` tras `bx lr` | 0x1002 | 0x1000†, 0x1002 | IGUAL (†entry extra) |
| arm32 `stmdb sp!,{lr}` tras `mov r0,r0` | 0x1004 | 0x1000†, 0x1004 | IGUAL (†entry extra) |
| aarch64 `stp;mov` | 0x1000, 0x1004 | 0x1000, 0x1004 | **IGUAL** |

† mini siembra una función en la entrada raw (Ghidra no la crea); divergencia
de integración intencionada, no de patrones.

## Bugs de mini encontrados y REPARADOS (2026-12-21)

1. **Scope por compiler (fixture x86-64 push r13/r12)**: Ghidra selecciona el
   archivo de patrones por `(language, compiler)` — raw x86 usa el cspec por
   defecto `"windows"` (log: `Using Language/Compiler: x86:LE:64:default:windows`),
   de modo que los patrones de `x86-64gcc_patterns.xml` NO se aplican.  Mini
   disparaba scoped con hint `None`.  Reparado: `_detect_compiler_hint()` usa
   ahora el cspec por defecto (raw x86 → "windows", PE → "windows", ELF →
   "gcc") y `Analyzer` acepta `compiler_hint=` explícito.
2. **Tabla x86 mal scopeada**: `55 89 e5` vive en x86win Y x86gcc → sin scope;
   `55 8b ec` vive en x86win (twin delphi aparte) → scope "windows".
3. **Prepatterns de pares como "fin de función"**: el gate `after="function"`
   aproximaba los `<prepatterns>` con "return/branch + ≤2 fillers", pero los
   pre reales son contextos de bytes (incluyen fillers solos como el ARM
   `mov r0,r0` o `nop;nop` x86).  Reparado: campo `pre_patterns` transcribiendo
   los `<prepatterns>` de ARM_LE/AARCH64_LE (grupos thumb/arm32/a64) y el gate
   acepta coincidencia byte-a-byte inmediatamente anterior (como el
   `PatternPairSet` de Ghidra: pre+post concatenados, marca al inicio del post).
   Los pares x86 conservan la aproximación legacy (documentado).
4. **Filtro "owned" demasiado agresivo en raw**: mini descartaba candidatos
   dentro del cuerpo de la función de entrada; Ghidra aplica los patrones en
   raw sobre un listing vacío (sin entry que desensamblar) y el candidato crea
   la función aunque caiga dentro del flujo de la entrada.  Reparado: en
   imágenes RAW ninguna función bloquea patrones; en formatos reales el cuerpo
   existente sí bloquea (como `func != null` en Ghidra).
5. **Pipeline ARM/A64 sin la tabla de patrones** (el bug gordo): ARM y A64 usan
   `arm_backend.initialize_arm_analyzer` (early-return en `Analyzer.__init__`)
   y **nunca ejecutaban `_discover_pattern_function_starts`** — stmdb/stp que
   Ghidra marca no aparecían.  Reparado: el pipeline ARM llama al descubridor
   de patrones al final (con guarda de `noreturn_catalog`, que ARM lo pone a
   None).

## Semántica de Ghidra verificada en las fuentes (referencia)

- `PatternPairSet.createFinalPatterns`: concat(pre, post), marca = tamaño del
  pre; filtros `postbits`/`totalbits` (bits fijos mínimos).  El token `*` en
  `<data>` mueve la marca dentro del patrón (mark_offset).
  **Filtro exacto (el de la divergencia pendiente)**: para cada pareja
  `(pre, post)` se exige `fixed(post) >= postbits` (los posts que no llegan se
  descartan al PARSE del patrón) y `fixed(pre) + fixed(post) >= totalbits`
  (si no, la pareja no genera patrón final).  `fixed` = bits no comodín: en
  binario `.......0` aporta 1 bit, en hex cada dígito 4.  Grupos:
  thumb/arm32/a64 `totalbits=32 postbits=16`; x86-64gcc `40/24`.
  `AlignRule(mark, bits)` = `((matchoffset + mark) & bits) == 0` (ojo: `bits`
  del XML se usa como MÁSCARA literal: `bits="1"` = alineado a 2).
- `FunctionStartAction.checkAfterName`: `after` func*/inst*/data*/ptr*/def*;
  addr-1 fuera de memoria o inicio de bloque → pasa.
- `applyActionToSet`: datos sin definir → crea función SIN comprobar flujo;
  instrucción existente → `checkAlreadyInFunctionAbove` (mismo cuerpo →
  descarta; otra función → crea; sin función: si el anterior hace fall-thru a
  addr → descarta; refs de flujo/lectura → descarta).
- Alineación (`addr % instructionAlignment`) obligatoria; `validcode=N` =
  pseudo-disensamblado fall-thru ≥ N (`contiguous`); `validcode="function"` =
  sólo sobre funciones existentes; `noreturn` marca la función contenedora.
- `PossibleDelayedFunctionCreator`: los `possiblefuncstart` crean función más
  tarde salvo refs condicionales o solape con función existente (bookmark
  "Overlap").  Orden: los matches sobre listing vacío ganan al flujo posterior
  (el cuerpo del flujo entrante se corta en la nueva función).
- Selectores: `patternconstraints.xml` por (language, compiler); ARM/A64 no
  tienen scope por compiler (archivo por lenguaje).  `prepatternconstraints.xml`
  → `FunctionStartPreFuncAnalyzer` (PLT/thunks, prioridad temprana).
- x86 raw 32/64 → compiler "windows"; x86-16 → "default"; AARCH64 raw →
  "default".  Verificado en los logs del headless.

## Segunda pasada (2026-12-21): 10 fixtures

Los 6 primeros siguen IGUALES. Cuatro añadidos:

| fixture | Ghidra | mini | veredicto |
|---|---|---|---|
| x86-64 endbr64+frame tras ret;nop | — | — | IGUAL (endbr = gcc-scope, no aplica en windows) |
| thumb push;sub tras pop{r1,pc} | — | 0x1002 | **DIFIERE (bits de control)** |
| arm32 stmdb en inicio de bloque | — | — | IGUAL (sin pre no hay par) |
| a64 pacibsp;sub sp tras ret | 0x1004 | 0x1004 | IGUAL |

### Divergencia restante caracterizada al bit (próximo trabajo)

`PatternPairSet.createFinalPatterns` descarta parejas por bits de control:
`fixed(pre) + fixed(post) >= totalbits` y `fixed(post) >= postbits` (thumb:
32/16).  El pre `.......0 0xbd` (pop) tiene solo **9** bits fijos (los `.`
son comodines: `.......0` aporta 1 bit), y el post real `........ 0xb5
1....... 0xb0` aporta 17 → 26 < 32 → **el par (pop, push;sub) no existe en
Ghidra**.  El pre `70 47` (bx lr, 16 bits fijos) sí arma el par (16+17=33).
Mini lo marca porque (a) su post simplificado (`.......0 b5`) pierde bits
fijos y (b) el gate legacy "fin de función" acepta cualquier `pop {...,pc}`.
Arreglo pendiente: transcribir los posts REALES de los patternpairs y aplicar
los filtros `totalbits`/`postbits` por grupo (esto sustituye el gate legacy
`after="function"` en los pares ARM; los pares x86 igual).


## Cómo reproducir

```sh
export JAVA_HOME=/home/user/ghidra/.venv/lib/python3.11/site-packages/jdk4py/java-runtime
export PATH=$JAVA_HOME/bin:$PATH
cd /home/user/ghidra_diff && /home/user/ghidra/.venv/bin/python differential.py
```

Fixture mínimo de humo (§AGENTS_INSTRUCTIONS_FOR_INSTALLING.md §6): 22 bytes
x86-32 `c3 90 55 8b ec 83 ec 20 5d c3`+nops → `FUNC 0x1002`.
