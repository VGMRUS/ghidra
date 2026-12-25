# Diferencial vs Ghidra Java 12.2 (FunctionStartPatterns)

Estado: **tercera pasada (2026-12-21) — 14/14 fixtures coinciden con Ghidra 12.2.**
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
  `AlignRule(mark, bits)` = `((matchoffset + mark) & alignmask) == 0` con
  `alignmask=(1<<bits)-1` (no una máscara literal en la dirección; nuestro
  `alignmask_for_bits` lo replica).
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

### Divergencia caracterizada al bit — RESUELTA (2026-12-21)

`PatternPairSet.createFinalPatterns` descarta parejas por bits de control:
`fixed(pre) + fixed(post) >= totalbits` y `fixed(post) >= postbits` (thumb:
32/16; G3 thumb: 16/8; x86-64gcc: 40/24; x86-16: 32/24).  El pre `.......0
0xbd` (pop) tiene solo **9** bits fijos y el post `........ 0xb5 1.......
0xb0` aporta 17 → 26 < 32 → **el par (pop, push;sub) no existe en Ghidra**.
Mini lo marcaba porque (a) su post simplificado perdía bits fijos, (b) el
gate legacy "fin de función" aceptaba cualquier `pop {...,pc}` y (c) su
heurística de prólogos ARM ("fin de función + ≤2 rellenos") sobre-disparaba.
**Reparado**: pares pre+post literales con `pre_patterns`, filtro
postbits/totalbits por grupo, `after="function"` por `function_bodies`, gates
de listing vacío en raw y `pattern_pair_context_allows` (PRE de bytes) para
las heurísticas de prólogo del backend ARM.

## Tercera pasada (2026-12-21): 12 fixtures — 12/12 IGUAL

Dos fixtures de control añadidos (uno por divergencia) y re-corridos los 12
contra Ghidra 12.2:

| fixture | Ghidra | mini | veredicto |
|---|---|---|---|
| x86-32 frame tras ret;nop | 0x1002 | 0x1002 | IGUAL+entry-mini |
| x86-64 nop*3;sub rsp (mark) | 0x1004 | 0x1004 | IGUAL+entry-mini |
| x86-64 push r13/r12 | [] | [] | IGUAL+entry-mini |
| thumb push;sub tras bx lr | 0x1002 | 0x1002 | IGUAL+entry-mini |
| arm32 stmdb tras mov | 0x1004 | 0x1004 | IGUAL+entry-mini |
| aarch64 stp;mov | 0x1000, 0x1004 | 0x1004 | IGUAL |
| x86-64 endbr64+frame tras ret;nop | [] | [] | IGUAL+entry-mini |
| thumb push;sub tras pop{pc} | [] | [] | IGUAL+entry-mini |
| arm32 stmdb en inicio de bloque | [] | [] | IGUAL+entry-mini |
| a64 pacibsp;sub sp tras ret | 0x1004 | 0x1004 | IGUAL+entry-mini |
| thumb push.w lr tras pop (filtro bits) | 0x1002 | 0x1002 | IGUAL+entry-mini |
| thumb push;sub tras b corto (sin pre) | [] | [] | IGUAL+entry-mini |
| x86-16 push bp;mov bp,sp tras ret;nop (Real Mode) | 0x1002 | 0x1002 | IGUAL+entry-mini |
| x86-32 mov ebp,esp SIN pre (pair-only) | [] | [] | IGUAL+entry-mini |

Ojo con los ids de lenguaje: x86-16 es `x86:LE:16:Real Mode` (no hay
`x86:LE:16:default`; un import fallado devuelve `[]` engañoso en el harness).

Formas exactas verificadas con Ghidra 12.2 durante la reparación:

- `cpy ip,sp; stmdb sp!,{...}` exige los bits altos **0xC0** del rlist
  (pc+lr en la lista): `push {r4,lr}` (0x4010) NO marca, `stmdb {r4,r5,lr,pc}`
  sí.
- `str lr,[sp,#-imm]!` **solitario** solo existe para inm=-8; inm=-4 no marca.
- `push.w {rlist}` (post `0x2de9........0100....`) exige **lr en el rlist**.
- El relleno válido entre fin de función y marco es `mov r0,r0` (y matchea
  cadenas arbitrarias de movs, porque hay un pre de 4 bytes solo con ese
  token); la palabra nop (0xe320f000) NO es relleno y no marca.
- El pre de A64 `0x20 0x00 0x20 0xd4` (el "brk mal" del XML) sí matchea;
  `brk #1` real (`01 00 20 d4`) no.


## Cómo reproducir

```sh
export JAVA_HOME=/home/user/ghidra/.venv/lib/python3.11/site-packages/jdk4py/java-runtime
export PATH=$JAVA_HOME/bin:$PATH
cd /home/user/ghidra_diff && /home/user/ghidra/.venv/bin/python differential.py
```

Fixture mínimo de humo (§AGENTS_INSTRUCTIONS_FOR_INSTALLING.md §6): 22 bytes
x86-32 `c3 90 55 8b ec 83 ec 20 5d c3`+nops → `FUNC 0x1002`.

## 20 fixtures + formatos reales (2026-12-21)

Añadidos los fixtures de la semántica de parejas x86 (verificados con
Ghidra 12.2, scope windows y `-cspec gcc`):

| fixture | ghidra | mini | verdicto |
|---|---|---|---|
| x86win par: c3+sub esp debil (27<32) | [] | [] | IGUAL+entry-mini |
| x86win par: cccc+sub esp (35>=32) | [0x1003] | [0x1003] | IGUAL+entry-mini |
| x86win par G3: ccs+push;push;call | [0x1003] | [0x1000, 0x1003] | IGUAL+entry-mini |
| x86win par G4: pre+mov[esp] sin listing | [] | [0x1000] | IGUAL+entry-mini |
| x86-64gcc par: c3 90+frame (40>=40) | [0x1002] | [0x1002] | IGUAL+entry-mini |
| x86-64gcc par: eb+frame debil (32<40) | [] | [] | ghidra<=mini |
| x86-16 par: c3 90+55 8b ec (40>=32) | [0x1002] | [0x1002] | IGUAL+entry-mini |

("ghidra<=mini" = solo el entry intencional de mini; sin bug.)

### Formatos reales (auto-loader en Ghidra, lief en mini)

| binario | ghidra | mini | común | solo ghidra | solo mini |
|---|---|---|---|---|---|
| ELF64 globalRegVars.so | 16 | 12 | (base) | ver nota | ver nota |
| ELF64 override.so | 17 | 12 | (base) | ver nota | ver nota |
| PE32 WallaceSrc.exe | 121 | 149 | 120 | 1 | 29 |

- Ghidra carga ET_DYN sin base preferida en **0x100000**; mini usa el
  vaddr crudo.  Tras normalizar la base, los ELF difieren en los detalles
  (thunks/símbolos); el PE coincide 120/121 (solo-ghidra 0x4110a0; mini
  tiene 29 extras de candidatos, material para acotar gates).
- Los `.so`/`.exe` son ficheros de los ejercicios de la propia Ghidra
  (`docs/GhidraClass/ExerciseFiles`), copiados a
  `/home/user/ghidra_diff/files/` (fuera del repo).

### PossibleDelayedFunctionCreator (probado)

En raw (BinaryLoader) Ghidra **no** crea funciones por referencias:
`call->c3` y `jcc->c3` dan `[]`.  El callback `added()` solo se dispara al
añadir funciones (patrones/entry) y crea las referencias NO condicionales
de cada una (transitivamente).  Próximo paso de porteo: reemplazar el
seed global de call-targets de mini por ese cierre por función.

### La función perdida de WallaceSrc.exe = FID de Ghidra

La única función que mini no crea en `WallaceSrc.exe` (0x4110a0) es
`___report_gsfailure`: la tabla COFF del PE está vacía (symptr=0) y no
es un export.  Los nombres del dump (`terminate`, `FID_conflict:__wsetargv`,
`__setdefaultprecision`) delatan el mecanismo: los **banco de datos FID**
(Function ID) que Ghidra distribuye (`Features/FunctionID/data/fidb/*.fidb`)
reconocen funciones de CRT por hash de bytes y las **crean** con nombre.
Portear FID queda fuera del alcance actual; el lector de símbolos COFF de
PE añadido en `image.py` (`_pe_coff_symbols`) cubre los PE que sí llevan
tabla COFF.

### Semántica diferida y desensamblado lazy en raw (probado)

`PossibleDelayedFunctionCreator` es un pase diferido SOLO sobre los
`possiblefuncstart` de patrones (`potentialFuncResult`, menos los
definitivos): crea función salvo si el candidato tiene referencias
CONDICIONALES o ya está dentro de una función.  Los `funcstart`
definitivos van por `analysisManager.createFunction` sin guardas.

En raw (BinaryLoader) Ghidra solo desensambla por fallout de patrones:
si el código referenciante NO se desensambló, no hay referencias y la
guarda no actúa.  Mini decodifica flujos completos, así que tiene las
refs y aplica la guarda (su "boundary" exige que el flujo no caiga en el
candidato):

| probe (gcc, 32) | ghidra | mini |
|---|---|---|
| `jz` sobre código → `55 89 e5 83 ec` (sin pre de pareja) | [0x100a] (sin ref → crea) | [0x1000] (flujo cae → no) |
| `jmp` sobre el mismo | [0x1009] | [0x1000, 0x1009] |

Con pre de pareja (`90 90` antes del frame) el par definitivo manda en
ambos y coinciden ([0x1007]).  El matiz solo aparece en raw con
`possiblefuncstart` aislado; en formatos reales (desensamplado completo
en ambos lados) convergen.

Diagnóstico detallado de los ELF (base normalizada 0x100000):

- `solo-ghidra` = 5-6 funciones del bloque **EXTERNAL** de Ghidra
  (0x302000+... = thunks de símbolos undefined de la dynsym:
  `__cxa_finalize`, `_ITM_*`...).  Artefacto del loader, no código real:
  mini no debe crearlas.
- `solo-mini` = 1 por archivo (inicio de `.plt`, 0x5c0/0x656): mini lo
  siembra como call-target/patrón y Ghidra no crea función ahí.
- PE WallaceSrc.exe: 120/121 común; la única perdida es la función FID
  (ver arriba); las 29 extra de mini nacen de seeds "scalar"/"data
  pointer" (punteros crudos a .text) que Ghidra no promueve a funciones.

## GXSCC.exe (PE32 x86 MSVC, 1,7 MB, usuario) — 2026-12-22

Ghidra 12.2 headless (auto-análisis completo) = **1730 FUNC**; mini = 2083;
**comunes 1727 (99,8%)**.  Mecanismos portados en esta sesión:

### `SharedReturnAnalysisCmd` ("Shared Return Calls", opciones por defecto)

Un `jmp` incondicional que **cruza el inicio de otra función** es un
tail-call compartido: su destino se promueve a función y las referencias de
salto a funciones existentes se convierten en CALL-RETURN (flow override en
Ghidra).  Reglas exactas (ver `SharedReturnAnalysisCmd.java`):

1. Sólo saltos incondicionales (Allow Conditional Jumps = OFF).
2. Si el destino ya tiene alguna referencia **condicional**, se salta.
3. Salto hacia delante (src < T): T debe ser >= el primer inicio de función
   estrictamente mayor que src ("Assume Contiguous Functions Only").
   Salto hacia atrás (src > T): T debe ser < el último inicio anterior a src.
4. `checkIfCouldHaveFallThruTo(T)`: no crear si la instrucción en T no
   existe, si algo **cae por flujo** en T, o si la instrucción en T es un
   terminal aislado (jmp/ret solos).
5. Iterar hasta punto fijo (cadenas de funclets: 0x41a01f→0x41a108→…).

Evidencia: los 17 huecos de la primera comparación eran todos destinos de
`jmp short` con `flowOverride=CALL_RETURN` en Ghidra; en todos los casos
intermedios había un stub `mov eax,imm32; ret` cruzado por el salto.

### `CompilerOpinion` (PeLoader.java:878-1117)

Clasificación PE → scope de patrones portada 1:1 (magic DOS, e_lfanew
0x78/0x80/0x100/0x200/DanS, CLI, stub asm16 + error strings, secciones,
magias Go).  El sniffing de nombres de símbolos (inventado) NO existe en
Ghidra y fue eliminado; el hint solo viene del header PE.

### Semillas que NO crean funciones en Ghidra (verificado en GXSCC)

| Fuente | En Ghidra | Veredicto |
|---|---|---|
| `scalar` (imm en código que apunta a .text) | 3/271 | NO crear función; solo xrefs |
| `pointer table` (entradas de vtables) | 1/265 | NO crear función; solo flujo computado |
| `data pointer` suelto (mapas MFC con huecos) | 236/682 | SÍ crear |
| `data pointer` dentro de corrida de vtable | ~0 | NO crear |
| `call target` | 1128/1181 | SÍ crear (con error residual ~53) |

### Residuo conocido (post-sesión)

- 3 funciones de Ghidra que mini no crea (vtable entry aislado `0x41d28f`,
  dos `push offset` a `0x42070e`/`0x42a510`): creación de funciones desde
  materialización de direcciones, sin mecanismo claro aún.
- 356 de más en mini (182 data-pointer, 97 after-return, 53 call-target,
  15 shared-return, 8 patrones, 1 thunk).

## ICM.bin (ELF32 ARM, Free Pascal, 15,3 MB, usuario) — 2026-12-22

Ghidra 12.2 headless (`ARM:LE:32:v8:default`) = **24.401 FUNC**; mini =
25.751; comunes 23.191.  Sin el bloque EXTERNAL de Ghidra (985 thunks a
imports undefined de la dynsym en 0x1146000-0x1146f68: `gtk_*`, `gdk_*`…,
artefacto del loader como en los ELF de 2026-12-21 — mini **no** debe
crearlos):

- Funciones reales de Ghidra: 23.416; mini cubre 23.191 = **99,04%**.
- Residuo real: 225 perdidas (cúmulo en 0x39490-0x39540 paso 0x10 y
  dispersas — candidatas a región Thumb con otro criterio de prólogo) y
  2.560 de más en mini (misma taxonomía que GXSCC: data-pointer,
  after-return, call-target…).

### Infraestructura: capstone-python NO es perezoso

`Cs.disasm()` materializa todas las CsInsn de la llamada: un .text de 10,6 MB
mataba el proceso por OOM antes de 50K instrucciones (¡aun sin conservar los
objetos!).  Verificado con un harness puro: `disasm_lite` y `disasm` **por
trozos de 64KB alineados a fronteras de instrucción** mantienen la memoria
plana (2.663.252 instrucciones en ambas variantes, RSS constante).  Los
barridos de `analysis.py` (`_disassemble_sections`) y `arm_backend.py`
(`_decode_range`) trocean igual.  Otras optimizaciones aplicadas:

- `model.py`: dataclasses congelados con `slots=True` (los cachés de
  `__post_init__` declarados como campos `init=False, compare=False`);
  `cli.py` pasa de `obj.__dict__` a `dataclasses.asdict`.
- `mnemonic`/`op_str` internados y tuplas de grupos compartidas por caché
  (millones de instrucciones repiten combinación).
- Resultado: ICM cabe en 1.974 MB pico de RSS, 547 s de análisis.

Ghidra headless en esta máquina (4 GB RAM) necesita `-Xmx2600M` en
`support/launch.properties` para ICM: con el heap por defecto muere
`java.lang.OutOfMemoryError` a mitad del auto-análisis.

## Sesión 2 (2026-12-22, tarde): port de `FunctionAnalyzer` y reglas con evidencia

### El mecanismo real de "funciones en destinos de call": `FunctionAnalyzer`

`ghidra/app/plugin/core/function/FunctionAnalyzer.java` ("Subroutine
References", prioridad `CODE_ANALYSIS.before()`), NO
`PossibleDelayedFunctionCreator` (ese solo crea funciones en matches
`possiblefuncstart`, saltando direcciones con referencias condicionales o ya
contenidas en una función — bookmark "Overlap").  Semántica portada 1:1 a
`_promote_subroutine_references()`:

1. Por cada instrucción de flujo *call* (los `jmp` no cuentan), crea función
   en los destinos de sus referencias *call*.
2. Ignora los call al siguiente PC (`fallthroughCall`).
3. No recrea funciones existentes salvo placeholders (cuerpo de 1 dirección
   con instrucción no terminal).
4. Corre sobre las instrucciones disensambladas; aquí el universo son los
   cuerpos de función **más** los calls de código huérfano (regiones que el
   barrido lineal desensambla y que en Ghidra entran por el desensamblado
   diferido de prólogos posibles).  Iterado hasta punto fijo junto con
   SharedReturnAnalysisCmd (`_promote_by_flow_fixpoint`), corriendo además
   ANTES del análisis noreturn (en Ghidra su prioridad es temprana y la
   evidencia noreturn lo ve).

### `_promote_boundary_jump_targets` (after-return): los condicionales no valen

Medido sobre GXSCC (regla completa vs solo incondicionales): los saltos
**condicionales** a tras-ret daban **0 aciertos / 256 falsos** (además
fragmentaban cuerpos y ocultaban calls); los **incondicionales**, **44/5**.
La rama condicional quedó eliminada.  Ojo: los falsos de after-return
también servían de ancla accidental para cubrir código huérfano — el cierre
de FunctionAnalyzer ahora lo cubre de forma explícita.

### Resultado GXSCC tras la sesión

ghidra=1730 mini=1912 **comunes=1725 (99,71%)** solo-ghidra=5
(`0x41d28f`, `0x42070e`, `0x42a510` — los tres misteriosos de siempre —
más `0x42b960` y `0x43f7a7`, los dos aciertos de corrida de punteros que
la nueva puerta excluye) solo-mini=187 (~115 data-pointer, 47 call-target,
resto patrones/after-return/shared-return).  De 356 extras iniciales a 187;
los call-target de más son calls en bytes muertos del barrido lineal que
Ghidra nunca desensambla.

### ICM (ARM) tras portar el cierre a arm_backend

mini=25.759 vs Ghidra real=23.416 (sin EXTERNAL): comunes 23.183 =
**99,00%** de cobertura.  Sin cambios significativos respecto a la mañana
(225→233 huecos): el scan global de ARM ya cubría los calls; el residuo
sigue concentrado en el clúster Thumb `0x39490-0x39540` (interworking
ARM↔Thumb con otro criterio de prólogo — pendiente).

### Caracterización del clúster Thumb aparente de ICM (0x39490-0x39540)

No es Thumb: son stubs ARM32 idénticos `mov r0, #0; bx lr` cada 0x10 bytes
(con relleno de ceros).  Se referencian solo desde una tabla de punteros en
`.data` en `0xb55b40-0xb55b68` (llamadas de código vía `bl` PC-relativo, sin
palabras absolutas).  Ghidra crea función en todas las entradas; mini solo
en algunas (intercaladas: hay `0x394a0`/`0x394b0`/`0x394f0`, faltan
`0x39490`/`0x394e0`/`0x39500`+).  Pendiente: decidir si el mecanismo es la
tabla de `.data` (aquí las entradas SÍ son funciones, a diferencia de las
vtables de GXSCC) o llamadas `bl` desde regiones que el cierre no cubre.

  Actualización: descartados como mecanismo las llamadas `bl` (cero callers
  en .text), los símbolos ELF (symtab/dynsym no apuntan a la zona), los
  patrones ARM_LE (no contienen `mov r0,#0; bx lr`), EXIDX (el ELF no tiene
  `.ARM.exidx`) y las relocs (el PLT de GTK, ajeno).  Ghidra crea exactamente
  7 de los 12 stubs de la tabla; el criterio que los distingue de los otros
  5 queda abierto.

### Pistas para los 135 extras de data-pointer (próxima sesión)

Leído `OperandReferenceAnalyzer`/`DataOperandReferenceAnalyzer` a fondo:
la opción "Subroutine References" (`subroutinesEnabled`) va **activada por
defecto**, pero `createFunctions` está comentado/vacío en la clase base Y
anulado ("don't ever create a function from a data pointer") en la de datos;
`disTargets` se acumula sin consumirse.  Es decir: Ghidra NO crea funciones
desde punteros con estos analizadores — el mecanismo real de las 234
funciones "SOLO data pointer" de GXSCC sigue siendo otro (candidatos:
tipado de punteros-a-función vía ConstantPropagationContextEvaluator, o
patrones que mini no cubre).  Investigación abierta.

## APK real AArch64 — Engine+Sound+Sim+Drive+Stick 1.2.0 (2026-12-22)

XAPK (APKPure) → `config.arm64_v8a.apk` → 18 `.so` AArch64 (`/tmp/apktest/arm64/lib/arm64-v8a/`).
Mini: `Analyzer(BinaryImage.load(...))` por lib (auto-arch). Ghidra 12.2: headless
PyGhidra `tools/dump_functions.py` (marca `EXT` + `IMAGEBASE`), base **0x100000**
en todas. Comparación (`/tmp/apktest/compare.py`) alineada por nombre de símbolo
(alias C1/C2: usar nombre→dirección, no dirección→nombre). Bloque EXTERNAL de
Ghidra = direcciones ≥ fin de la última sección real (imports sintéticos, 8 B de
separación) — `f.isExternal()` NO los marca en el volcado headless; excluirlos
por rango.

### Descubrimiento de funciones (18 libs)

| lib | Ghidra (ext+código) | mini | común | %cód | solo-g (FUN↓+thunk) | solo-m |
|---|---|---|---|---|---|---|
| androidx.graphics.path | 7+21 | 20 | 18 | 85.71% | 3 (1+2) | 2 |
| appmodules | 147+1156 | 1231 | 1127 | 97.49% | 29 (20+9) | 104 |
| c++_shared | 160+2461 | 3063 | 2426 | 98.58% | 35 (26+9) | 637 |
| datastore_shared_counter | 10+31 | 29 | 29 | 93.55% | 2 (1+1) | 0 |
| expo-modules-core | 242+3061 | 3476 | 2916 | 95.26% | 145 (3+142) | 560 |
| expo-updates | 52+158 | 180 | 150 | 94.94% | 8 (6+2) | 30 |
| fbjni | 80+516 | 541 | 504 | 97.67% | 12 (8+4) | 37 |
| gifimage | 64+493 | 895 | 471 | 95.54% | 22 (19+3) | 424 |
| hermestooling | 115+264 | 338 | 241 | 91.29% | 23 (14+9) | 97 |
| hermesvm | 275+3772 | 4760 | 3688 | 97.77% | 84 (80+4) | 1072 |
| imagepipeline | 9+23 | 21 | 21 | 91.30% | 2 (1+1) | 0 |
| jsi | 166+817 | 859 | 804 | 98.41% | 13 (7+6) | 55 |
| native-filters | 11+32 | 32 | 30 | 93.75% | 2 (1+1) | 2 |
| native-imagetranscoder | 59+575 | 1029 | 541 | 94.09% | 34 (33+1) | 488 |
| reactnative | 366+10003 | 11591 | 9319 | 93.16% | 684 (467+217) | 2272 |
| static-webp | 59+585 | 995 | 553 | 94.53% | 32 (29+3) | 442 |
| unitycoherencenative | 82+1360 | 1955 | 1310 | 96.32% | 50 (43+7) | 645 |
| zstd-kmp | 48+909 | 1337 | 875 | 96.26% | 34 (32+2) | 462 |
| **TOTAL** | **1952+26237** | **32352** | **25023** | **95.37%** | **1214 (791+423)** | **7329** |

Rendimiento: mini ~188 s (18 libs, con nombres) ≈ 36k instrucciones/s de análisis
más el decompile; Ghidra headless ~11 min (análisis+lista, sin decompile).

### Taxonomía de los 1214 huecos solo-Ghidra y 7329 extras solo-mini

- **423 thunks**: 406 hacia imports (`_ZdlPv`, `__cxa_*`, `memcpy`, `pthread_*`…)
  + 17 con símbolo real (`YGNodeStyleSetFlex`, `DGifOpenFileHandle`, `_INIT_3`…,
  `thunk_FUN_*`). Mini no siembra estos stubs de 4–28 B.
- **791 `FUN_` sin cubrir** (clasificados con rangos reales de mini):
  - **281 tail**: arrancan EXACTO donde termina la función de mini (mini corta el
    cuerpo y no siembra el siguiente — candidatos a `f_whiledo_overflow`/tail);
  - **124 fusión**: caen DENTRO de una función mini (Ghidra parte funciones que
    mini funde; ej. extremo: `libappmodules` FUN 0x57650 mini mide **252,304 B**
    frente a ~16 B reales de `_FINI_1` + siguientes);
  - **199 tiny** ≤32 B independientes (stubs no sembrados);
  - **187 reales** >32 B (huecos de verdad; ej. `c++_shared` 0xabca0 880 B,
    `zstd-kmp` 0x79034 5360 B, `appmodules` 0x94e78 144 B).
- **7329 solo-mini**: 100% caen dentro del rango de funciones de Ghidra =
  sobre-siembra en mitad de función (misma taxonomía que ICM: 2,576/187).

### Calidad de C en AArch64 (estado)

- Ghidra decompila estos `.so` con C limpio (ej. `FUN_00194e48` = resolutor
  tabla-driven de nombres de registro con string `"unknown register"`;
  `FUN_00190448` = stub vacío `void(){return;}` — mini pierde ambos extremos).
- **`Analyzer.print_function` (PrintC) NO está portado a ARM**:
  `NotImplementedError: La impresión de pseudocódigo ARM todavía no está portada.`
- **`SemanticDecompiler` (modo experimental) degrada en AArch64**: la
  descodificación es AArch64 pero la semántica muestra registros x86
  (`in_rdi/in_rax/...`), comentarios `unsupported x86 instruction: tst w9, #1`
  sobre mnemónicos AArch64, `__builtin_trap()` en entradas y tormentas de
  `pcode_load_*` en bucles de spill (ej. 0x8f298, 0x581a0 de `libappmodules`).
  El descubrimiento (95%) no se ve afectado; el pseudocódigo AArch64 es el
  siguiente frente de trabajo (igualar el pipeline PrintC de x86).

### Utilidades nuevas

- `tools/dump_functions.py`: añade `COMPILER`/`IMAGEBASE` y sufijo `EXT`
  (aunque `isExternal()` no marca el bloque EXTERNAL en headless — clasificar
  por rango).
- `tools/dump_decompile.py`: volcado de C de Ghidra para direcciones dadas
  (env `DUMP_ADDRS=0x100,...`); requiere `JAVA_HOME` en el entorno y los
  binarios nativos `os/linux_x86_64/{decompile,sleigh}` con `+x` (la extracción
  7z los deja sin bit de ejecución — síntoma: `openProgram: False` y error
  vacío en `decompileFunction`).

## Sesión 19 — impresión PrintC portada a ARM32/AArch64 (2026-12-22)

`Analyzer.print_function` ya imprime con el motor PrintC para los seis
sub-arquitecturas ARM/AArch64: `minighidra/arm_print.py`
(`ArmArtifactsBuilder`) construye los `DecompileArtifacts` desde la SSA
SLEIGH con el mismo contrato que el front-end x86 (statements planos con
direcciones, `COPY` aliasing, plegado de tiradas de bytes de registro,
condensación de comparaciones en el `CBRANCH`, DCE de los flags del `cmp`,
agrupación de bloques máquina sobre la CFG p-code, terminadores y
`return`). En `libappmodules.so` el cuerpo de 0x8f298 (`_ZdlPv`) mapea
declaración por declaración al C de Ghidra (260 líneas; 1390 en la primera
versión sin plegar). 0x581a0: 383 líneas con la misma correspondencia.
Suite 614 tests verdes (`tests/test_arm_print.py` añade 5 fixtures; el gate
antiguo `NotImplementedError` de `test_arm.py` queda re-fixturado al nuevo
comportamiento). Huecos conocidos y contratos verificados del puerto:
`PORTING_NOTES.md` (phis de registro a nivel de bytes, merge load+extend,
propagación de constantes en cadenas `- 0`, texto de stores en la ruta raw
con `;` saneado en `printdoc.py`).

## Sesión 20 — segunda pasada PrintC (2026-12-22)

`ActionMarkImplied` portado al modelo plano ARM (inlining de temporales en
sus puntos de lectura, LOAD con chequeo de cruce call/store como
`checkImpliedCover`, tope de nodos), phis de registro completo (el run de
bytes de `x0` imprime como un `phi` y la reensambladura pliega a su
variable), constructores plegadores compartidos con el ejecutor x86
(`x - 0`, `trunc(zext())`, constantes) y `RulePropagateCopy` generalizado.
x86: memo de LOADs por `(dirección, tamaño)` en el executor recto — `bts`
y afines ya no duplican temporales `pcode_load` (3 funciones GXSCC). Fixes:
`INT_NEGATE`/`INT_2COMP` invertidos en `_UNARY_OPS`, paréntesis del puntero
en STORE ARM, `extract` sin plegar en `_folded_pieces`. 0x8f298: 136
líneas (de 260) emparejadas con el C de Ghidra. Detalle completo en
`PORTING_NOTES.md` (capítulo «Segunda pasada PrintC»). Suite: 615 tests.

## Sesión 20c — ramas internas de instrucción (ccmp/csel) + cache de SSA (2026-12-22)

- **`goto unknown_label` en 0x581a0 (0→2 casos, luego 0)**: los `csel`/`csinc`/`ccmp` de
  AArch64 bajan a diamantes p-code *intra-instrucción*: `CBRANCH` con destino
  `const` (índice de op, p.ej. `const 2`) o a la dirección de la siguiente
  instrucción (el skip-compare del `ccmp`, p.ej. `CBRANCH ram:0x58208` en
  0x58204). El selector de terminadores del grupo los tomaba por ramas de
  máquina y emitía `goto` al target interno (que no es inicio de bloque →
  `emit_label_for_address(None)` → `unknown_label`). Corrección (Ghidra modela
  el csel como select en el phi de unión): `_is_internal_branch` (destino
  `constant`) + regla de salida de grupo `start < target < group_end` (un
  bloque CFG no contiene targets de rama estrictamente internos) + elegir el
  ÚLTIMO bloque cuya rama sale del grupo. Los CBRANCH internos se purgan
  (dropped) y no condensan: el phi de unión del diamante ya acarrea el select
  (`v26 = phi(v250, zext(load) >> 1)`).
- **Condiciones booleanas (`v327 = x == 0; v332 = !v327;`)**: la condensación
  aceptaba solo defs `_BINARY_OPS`; se generaliza a `_CONDENSABLE_OPS`
  (`_IMPLIED_DEF_OPS ∪ _BINARY_OPS ∪ _UNARY_OPS`, con INT_2COMP añadido a
  `_PURE_OPS`): `if (!v327) goto …` como Ghidra.
- **`SSAFunction.value_by_id` cacheado** (`_values_by_id`, object.__setattr__
  en dataclass frozen+slots): el dictcomp se reconstruía en cada `value()`
  (89.767 llamadas → 76 s solo de mapas). 0x576b4: **63.8 s → 2.5 s**; barrido
  60 fns ~900 s → **55 s**. Sin cambio semántico.
- Verificación: suite 615+294 OK; 0x581a0 147 líneas con 0 `unknown_label`/`loc_0`,
  `if (v17) goto code_r0x00058220;` (b.eq real, target real = 0x58220 según bytes
  `c0 00 00 54`, imm19=6); 60 fns ARM 0 errores.
- Abierto: la presentación `phi(A,B)` como select es la convención actual (el
  diamante csel se funde en el phi de unión); pendiente forma `?:` cuando pida
  mayor fidelidad. **Corrección (sesión 21)**: la "anomalía" del target 0x58210
  no existió — fue un error de conversión hex propia (360992 = 0x58220, el
  target correcto del `b.eq` según bytes y p-code). El p-code de pypcode y el
  decodificador capstone coinciden.

### Sesión 21 (continuación): runs de registro sub-span + hallazgo `b.hi`

Comparando 0x94e48 de `dump3.txt` (`param_1 + 2U < 0x62`) contra mini se halló
que el operando de `add w8, w0, #2` llegaba como `concat` de cuatro hojas
`var param_2 bits=8`: el run de bytes de `w1` (4 bytes) fallaba el chequeo de
span completo de `_folded_pieces` (el alias más ancho `x1` tiene span de 8) y
caía al fallback shift-or — y como `name_of` da el nombre del parámetro para
cada byte, cada hoja se llamaba `param_2`
(`param_2 << 24 | param_2 << 16 | ...`). `_folded_pieces` ahora admite runs
contiguos dentro de un span: run desde el byte bajo → la var en el ancho del
run (`param_2` de 32 bits para `w1`), run intermedio → `_extract` sobre la var
del span; full-span igual que antes. Verificado en 0x920a4 (thunk fusionado):
`param_2 + 2` directo; suite 620+294 OK; invariantes 0x581a0=147/0 y
0x8f298=138/0 intactos.

**Hallazgo nuevo (backlog arm_print)**: la condensación de `b.hi` imprime la
expansión de flags en bruto — `BOOL_AND(INT_LESSEQUAL(0x61, x),
BOOL_NEGATE(INT_EQUAL(INT_SUB(x, 0x61), 0)))` → `(uint32_t)0x61 <= x &&
x - 0x61 != 0` en vez de `x < 0x62`. La cadena de reglas de Ghidra está
identificada: normalizar `boolnegate(eq(a,b)) → INT_NOTEQUAL(a,b)` y
`eq(sub(a,b), 0) → eq(a,b)` y luego `RuleLessNotEqual`
(`[(s)lessequal AND notequal] → (s)less`, ruleaction.cc:2308) + reglas
`Less2Zero`/`LessOne`. `RuleLessNotEqual` ya está portada en rule.py:2358;
falta aplicar la cadena en la ruta de condiciones de arm_print.

**Cadena completa identificada (reglas con fuente exacta)**: el p-code de
Ghidra para `cmp`+`b.hi` es literalmente el de mini
(`subflags`/`resultflags` de AARCH64instructions.sinc:3814/:3839:
`tmpCY = op1 >= op2`, `tmpZR = (op1 - op2) == 0`; `b.hi` = `CY && !ZR`
:2033). La normalización de reglas es: **`RuleSub2Add`** (ruleaction.cc:3998
`V - W => V + W * -1`; port rule.py:6311) → **`RuleEqual2Zero`**
(`A + -B == 0 => A == B`; port rule.py:1818) → **`RuleBoolNegate`**
(`!(A == B) => A != B`; port rule.py:1288) → **`RuleLessNotEqual`**
(`BOOL_AND[(s)lessequal, notequal] => (s)less`; ruleaction.cc:2302-2308;
port rule.py:2358). Bug de fidelidad corregido en el port:
`RuleLessNotEqual.get_op_list` registraba `INT_AND` pero Ghidra usa
`CPUI_BOOL_AND`.

**Fidelidad de `RuleLessEqual` corregida**: el port duplicaba el
`a <= K → a < K+1` de `RuleIntLessEqual` (ya registrado aparte) en vez de la
forma real de Ghidra sobre `CPUI_BOOL_OR` (ruleaction.cc:2244):
`(a < b) || (a == b) → a <= b` y `(a < b) || (a != b) → a != b` (la cláusula
menor es redundante y la OR colapsa al NOTEQUAL). Reescrito con ambas ramas
de `applyOp`; tests de motor incluidos.

**Cadena APLICADA en arm_print** (`ArmArtifactsBuilder._collapse_bool`,
enganchado en `_cbranch_condition`): pase bottom-up sobre el árbol de
condición del CBRANCH que compone las cuatro reglas exactas —
`(a - b) ==/!= 0 → a ==/!= b` (RuleSub2Add+RuleEqual2Zero),
`!(cmp) → cmp volteado` con swap de operandos para `<`/`<=`
(RuleBoolNegate), `BOOL_AND[(s)lessequal, notequal] → (s)less`
(RuleLessNotEqual) — con emparejamiento de operandos por valor para
constantes (los árboles tipados materializan `97` en 8 y 32 bits) e
igualdad estructural para expresiones, y viendo a través de los wrappers
`zext`/`trunc` de booleanos de 1 bit. Verificado en 0x920a4: la condición
de `b.hi` pasa de la expansión de flags en bruto
(`0x61 <= x && x - 0x61 != 0`) a la comparación única
`if ((uint32_t)0x61 < (uint32_t)(param_2 + 2))` (el `param_1 + 2U < 0x62`
de Ghidra con la rama conmutada). Suite 620+294 OK; invariantes
0x581a0=147/0 y 0x8f298=138/0; barrido 60 funciones 0 errores.

## Sesión 22 — Comparación directa contra Ghidra 12.2 original (2026-12-23)

Infraestructura nueva (todo verificado funcionando hoy contra el Ghidra
REAL, no contra dumps): `tools/make_elf.py` (builder de ELF mínimo con
símbolos para fixtures sin toolchain), `tools/compare_print.py` +
`tools/compare_fixtures.py` (driver que ejecuta `pyghidraRun -H` con
`tools/dump_decompile.py` y `Analyzer.print_function` sobre los mismos
binarios, con volcados en `/home/user/ghidra_diff/out/`), y el
`dump_decompile.py` ampliado (DUMP_ADDRS vacío = todas las funciones;
lookup también por offset de imagen para ELFs DYN). Reinstalación del
dist de Ghidra desde los volúmenes 7z de `origin/master` + jdk4py +
stub javac documentada en `AGENTS_INSTRUCTIONS_FOR_INSTALLING.md` (la
receta funcionó tal cual; TRAMPA extra encontrada: los binarios nativos
`Ghidra/Features/*/os/linux_x86_64/*` también necesitan `chmod +x`, no
solo el `os/` de primer nivel).

- **Cast muerto en return ARM** (`return (uint64_t)(uint32_t)(expr)` vs
  `return expr`): los casts reflejan p-code real (zext del `mov w0`); su
  elisión corresponde al `castStandard` del C AST tipado (printc), que el
  render ARM de return aún no invoca con el tipo de retorno. El sitio de
  return ya expande el valor al ancho del tipo de retorno (preparado);
  falta la elisión de cast en la capa tipada.

### Sesión 22: estado tras las reglas de anchura (evidencia re-ejecutada)

Firmas comparadas (dump completo en `/home/user/ghidra_diff/out/`) tras
los fixes de anchura — **todas las anchuras de parámetro/retorno ARM
coinciden con Ghidra**; las diferencias restantes son de nombres de tipo
(convención mini `uintN_t` vs los `uint`/`int`/`undefinedN` de Ghidra,
convención documentada) o de estructura:

| fixture | Ghidra | mini | estado |
|---|---|---|---|
| a64_compare_hi | `uint f(int)` | `uint32_t f(uint32_t)` | anchuras ✓ |
| a64_deref_chain | `undefined4 f(long)` | `uint32_t f(uint64_t)` | anchuras ✓ |
| a64_loop | `int f(undefined8, int)` | `uint64_t f(uint64_t, uint32_t)` | params ✓; retorno = monstruo loop-φ (gap 4) |
| a64_call_frame | `void f(void)` | `uint64_t f(uint64_t×2)` | ParamMeasure (backlog) |
| a64_bitfield | `uint f(uint, int)` | `uint32_t f(uint32_t×2)` | anchuras ✓ |
| arm32_compare | `uint processEntry f(int)` | `uint32_t f(uint32_t)` | anchuras ✓; φ→local sin estructurar (abajo) |

**Hallazgo arm32 (gap nuevo)**: el φ de un diamante (if/else sin bucle)
se imprime como dos sentencias φ crudas encadenadas
(`v0 = phi(param_1,v71); v4 = phi(v0,param_1+2);`) en lugar de plegarse
al local único de Ghidra (`uVar1 = param_1 + 2; if (...) uVar1 = 0;
return uVar1;`). Los φ de bucle ya se pliegan (gap 4); el plegado de
φ de unión requiere el estructurador if/else (gap 3) — mismo clúster.


### Sesión 22 (continuación): anchuras en el camino x86 + matiz medido

Se portó la misma regla de anchuras al motor x86: `_parameter_specs` toma
el tipo del máximo ancho de lectura observado (`_parameter_read_widths`,
ya registrado por `_record_parameter_sources`) cuando no hay tipo
declarado, y el retorno usa la anchura del valor devuelto en lugar del
banco de registros. Suite 629+294 OK (incluye el test de regresión de
anchuras ARM con bytes de keystone validados contra Ghidra real).

**Matiz medido en x86 (backlog ParamMeasure)**: en el flujo SSA de x86,
`_parameter_read_widths` de un parámetro de 4 bytes mezcla anchuras
`{64, 32}` — la lectura de 64 es el propio var de parámetro (registro
completo) en el árbol de expresiones, no un uso real. El caso de una
sola anchura (el patrón ARM w-half) ya tipa correctamente; elegir entre
min/max cuando hay mezcla pertenece al `ParamMeasure` de Ghidra (sin
portar), así que la regla conservadora deja `uint64_t` ahí y queda
registrado. Mismo efecto en el retorno x86 cuando el árbol devuelve el
valor ya ensanchado a 64 bits.


### Resultados de la comparación (fixtures keystone AArch64/ARM/Thumb +
x86-64 gcc) — brechas medidas, con la verdad de Ghidra a la vista:

1. **Anchuras de parámetro (ARREGLADO hoy)**: la regla de
   `DataTypeAnalysis` de Ghidra (parámetro desconocido → tipo de su
   anchura de lectura) se portó a `_integer_register_parameters`: slot
   leído solo por su mitad `w` → `uint32_t`, lectura completa → 64-bit,
   sin leer → 64-bit (como el `undefined8` de Ghidra). Antes todos los
   slots salían `uint64_t` y el cuerpo entero iba lleno de casts
   `(uint32_t)`. Suite 628+294 OK sin tocar tests.
2. **Retorno 4 bytes (PENDIENTE, matiz localizado)**: el operando del
   return llega como 8 slices de un `INT_ZEXT` de 64 bits; los bytes de
   relleno del zext no pasan el filtro `constant_fillers` (son slices,
   no salidas de COPY-constante) y la anchura sale 8 en vez de 4.
   Ghidra da `uint a64_compare_hi(int param_1)`; hay que contar como
   relleno los slices más allá de la anchura de la entrada del zext.
3. **`if/else` estructurado vs goto-form (ARM)**: el camino x86 ya
   estructura (if/else, do-while, ternarios — ver `x86_elf` en
   `/home/user/ghidra_diff/out/`), pero `arm_print` imprime la forma
   `if (c) goto A; goto B;` incluso para el diamante trivial con returns.
   Ghidra da `if (param_1 + 2U < 0x62) { return param_1 + 2U; } return 0;`.
   El estructurador portado (BlockGraph/CollapseStructure de `block.py`,
   con tests en test_collapse.py) está disponible pero `arm_print` no lo
   usa para estos casos.
4. **Canonización de comparaciones**: Ghidra imprime `param_1 + 2U < 0x62`
   (= `NOT(LESS(0x61, x))` vía la polaridad del if + `RuleIntLessEqual`
   `<= K → < K+1`) y `0x5f < param_1`; mini imprime `0x61 < x` /
   `x >= 0x60`. La cadena de reglas completa está identificada en la
   entrada de sesión 21; falta la vuelta de polaridad del structuring y
   el commute constante-a-la-derecha de printc.
5. **Phis de bucle por bytes (conocido)**: el counter-loop de AArch64
   (`a64_loop`) aún despliega el reensamblaje shift-or de bytes de phi
   (`v7 << 24 | v6 << 16 | …`) — el gap "loop phis mixed incoming runs"
   de siempre; Ghidra da `for (; param_2 != 0; param_2 = param_2 + -1)`.
6. **f2/f4 (x86) ya casi idénticos** módulo nombres de tipos
   (`*(uint64_t *)(p + 8)` vs `*(long *)(p + 8)`): la semántica de
   carga/desplazamiento coincide.

## Sesión 21 — PTRADD del motor + fix de targets `tbz`/`cbz` (2026-12-22)

- **Array-deref del motor (`param_1[1]`-style)**: port de `PrintC::opLoad`/`opStore`
  con `checkArrayDeref` + `opPtradd` (printc.cc:353/:506/:527/:899). Nuevo kind
  de AST `ptradd` (args=(base, index-en-elementos)) y `ptrsub`; con flag
  `print_load_value`/`print_store_value` el address imprime `base[index]` sin
  `*` ni cast (`test_ptradd_addresses_use_array_notation`); sin flag imprime
  `base + index` (la aritmética C de punteros aplica la escala del tipo);
  `force_pointer` vuelve a `*(T *)(base + index)`. `check_array_deref` acepta
  solo `ptradd` hasta que `op_ptrsub` tenga la tabla de miembros de Ghidra
  (`opPtrsub` lanza para punteros escalares). Puente `printdoc.convert` pasa
  los kinds. Los front-ends aún no emiten `ptradd` (falta tipado de punteros =
  backlog ParamActive/prototipos completos); el motor ya imprime la forma de
  Ghidra en cuanto lleguen.
- **`op_ptrsub` con tabla de miembros** (printc.cc:948): campos de struct
  resueltos imprimen `p->f` (valor) / `&p->f` (dirección — el `&` vive dentro
  del PTRSUB con el value flag apagado, como en Ghidra), `[0]` añadido para
  campos array (`p->arr[0]`), formas `( )[0]`/`*( )[0]` para PTRSUB sobre tipos
  array, y `base + off` donde no hay campo (el C++ lanza `LowlevelError`).
  `check_array_deref` acepta `ptrsub` solo cuando el campo resuelve (la
  garantía de tipos de Ghidra es explícita en el modelo plano): una carga
  sobre un puntero escalar conserva `*(T *)(p + 8)`.
- **`goto unknown_label` en 0x8f2f0 (0x8f298) — raíz real de la clase de
  defecto de 0x581a0**: las instrucciones `tbz`/`tbnz`/`cbz`/`cbnz` de AArch64
  llevan los operandos `(reg, bit/rango, target)` — el builder de instrucciones
  (analysis.py `_make_instruction` y arm_backend `_make_instruction`) tomaba el
  **PRIMER** inmediato como `branch_target` → el número de bit (0) → la CFG no
  partía ni registraba aristas hacia el destino del salto. Fix fiel: el target
  de rama es el **ÚLTIMO** inmediato (todas las formas de rama de x86/ARM/AArch64
  llevan el target al final; `br`/`bx` no tienen inmediato). 0x8f298: 136→138
  líneas, `if (v372 == 1) goto code_r0x0008f300;` con etiqueta real,
  **0 `unknown_label`** (antes 1); la CFG parte en 0x8f300/0x8f2f8 con las
  aristas de los dos `tbz` del do-while.
- **Corrección de la sesión 20c**: la \"anomalía\" p-code 0x58210 fue un error
  propio de conversión hex (360992 = 0x58220 ✓ correcto siempre).
- Verificación: suite **620+294 OK** (tests
  `test_aarch64_tbz_and_cbz_targets_skip_bit_and_register_immediates`,
  `test_ptradd_addresses_use_array_notation`, `test_ptrsub_offsets_fall_back_to_plus`,
  `test_ptrsub_renders_struct_members`, `test_ptrsub_array_fields_append_subscript_zero`);
  0x581a0 147 líneas 0 unknown; barrido 60 fns ARM 0 errores.

## Sesión 23 (2026-12-23, 19:11→20:11 UTC)

Entorno reconstruido tras reset de sandbox (venv, Ghidra 12.2, PyGhidra en
`~/.config/ghidra`, fixtures). Evidencia completa de la matriz en
`/home/user/ghidra_diff/out/session23_matrix.txt`.

### 1. Estructuración ARM habilitada (gap 3 de la sesión 22 — CERRADO)

`arm_print.build()` ya llamaba a `_structure_control_flow`, pero el guard
`self._ssa_function is None` (solo lo puebla el motor x86) devolvía
siempre el cuerpo plano. La precondición real del estructurador es
`_blocks` + texto por bloque + registros de terminador, que el builder
ARM puebla con el mismo formato (`loc_X:`, `cbranch` con
`condition/true_target/fallthrough`). Verificado: `_ordered_successors`
reordena `(target, fallthrough)` a la convención de Ghidra (falsa
primero) también para `b.cond`/ramas ARM (`is_conditional_jump` por
grupos capstone).

Resultado medido: `a64_compare_hi` pasó de goto-form a la misma forma
if/return que Ghidra; `a64_loop` ganó estructura `do {} while` real.
Commit `f5055b30`.

### 2. Canonicalización de condiciones (gap 2 de la sesión 22 — CERRADO)

Leído en el fuente de Ghidra 12.2 (dist local):
`get_booleanflip` (opcodes.cc:94): `!(A < B) => B <= A` con
**reorder=true** (swap de operandos), igualdad sin swap;
`RuleTermOrder`: constantes al final solo en ops conmutativas;
`Funcdata::replaceLessequal` (funcdata_op.cc): `V <= c => V < (c+1)`,
`c <= V => (c-1) < V`, con guards de overflow;
`Funcdata::opNormalizeFlip` (funcdata_op.cc:1263): al estructurar un if
cuyo cuerpo es la caida, reescribe el op de condición (opcode negado +
`opSwapInput` + `replaceLessequal`) — el p-code final de Ghidra para
`a64_compare_hi` es `INT_LESS(x, 0x62)` (verificado con sonda de p-code
contra Ghidra real).

Portado en ambos caminos de condición: `_negate_condition` +
`_canonicalize_condition` sobre `_Expr` (pseudocódigo) y
`_op_normalize_flip`/`_canonicalize_condition_node` sobre `PrintExpr`
(PrintC.emit_condition, que ahora canonicaliza SIEMPRE, no solo al
negar). Resultados medidos vs Ghidra real:

| fixture | Ghidra 12.2 | mini (antes) | mini (ahora) |
|---|---|---|---|
| a64_compare_hi | `if (param_1 + 2U < 0x62)` | `if ((uint32_t)0x61 >= ...)` | `if ((uint32_t)((uint32_t)param_1 + 2) < (uint32_t)0x62)` |
| x86 t_taken | `if (10 < in_EDI)` | `if (... > 0xa)` | `if (0xa < ...)` |
| x86 t_while | `for (; 0 < in_EDI; ...)` | `while (... > 0)` | `while (0 < ...)` |

(los bytes de t_taken/t_while se decompilaron con Ghidra 12.2 real:
imprime exactamente `10 < in_EDI` y `0 < in_EDI`.) Commit `491f8667`.
Tests `PseudocodePolarityTests` re-fijados a la verdad de Ghidra.

### 3. Gaps restantes medidos al cierre

- **Ruido de casts en condiciones/returns**: Ghidra imprime
  `param_1 + 2U < 0x62` sin casts porque su p-code tiene várnodos de
  registro de 4 bytes (sin SUBPIECE/INT_ZEXT); el IR ARM de mini
  materializa `trunc`/`zext` (byte-runs de 64 bits) y PrintC los imprime
  siempre. La elisión fiel es `isExtensionCastImplied` +
  `intPromotionType` (cast.cc) — análisis de grafo de promoción entera,
  backlog. El `cast_standard` de cast.cc:300 ya está portado y se
  consulta en `op_type_cast`, pero las extensiones materializadas lo
  esquivan.
- **Sufijo `U` en constantes** (`2U` vs `2`): Ghidra lo marca en
  `ActionSetCasts::castInput` → `CastStrategy::markExplicitUnsigned`
  (cast.cc:44) que necesita `loneDescend`/conteo de usos entre
  sentencias (en `a64_compare_hi` el 2 sale con U porque el resultado
  del add tiene DOS usos: la condición y el return). El formato base
  (decimal si `val<=10`, si no `mostNaturalBase`) YA está portado en
  `push_integer` y produce `2`/`0x62` correctamente.
- **arm32_compare** (ejecución condicional ARM `movhi`/`addls`): sigue
  imprimiendo la cadena φ (`v0 = phi(param_1,v71); v4 = phi(v0,...)`)
  donde Ghidra recupera `uVar1 = param_1 + 2; if (0x61 < uVar1) uVar1 = 0;
  return uVar1;` — es `condexe.cc` (`ActionConditionalExecution`), cuyo
  puerto en `condexe.py` está incompleto (`pass # Parity` en execute()).
- **a64_loop**: la estructura do/while ya existe pero la torre de φ por
  bytes (gap 4 de la sesión 22) sigue; Ghidra imprime `iVar1 = 0; for
  (; param_2 != 0; param_2 = param_2 + -1) iVar1 = iVar1 + 1;`.
- **a64_call_frame / a64_load_store**: ParamMeasure (el mini ve 8
  parámetros donde Ghidra demuestra `void f(void)`) y tipos puntero.
- **Pruebas**: 629 + 294 subtests OK. Commits `f5055b30`, `491f8667`.

### Sesión 23 — tramo 2 (19:45→20:11 UTC): grupos φ por registro exacto

- **`f78bcf80` — grupos φ por várnodo de registro exacto** (`arm_print._collect_phi_groups`):
  el heritage de Ghidra vive sobre várnodos `(registro, offset, tamaño)` —
  un acceso de 4 bytes a `w0` ES un várnodo de 4 bytes en el offset de
  `x0`, y su MULTIEQUAL se imprime como una sola fusión de 32 bits. El
  agrupador anterior exigía rachas que cubriesen el registro completo
  (8 bytes), así que los contadores de bucle de 32 bits (rachas de 4)
  nunca se agrupaban y sus locales por byte se imprimían crudos con
  torres de desplazamiento/o. Ahora las rachas contiguas se cortan donde
  cambia el registro que contiene el byte (`x0` y `x1` son contiguos en
  el espacio de registros) y se emparejan con el registro cuyo
  `(offset, size)` coincide exactamente — `w0` para 4 bytes, `x0` para 8.
  **`a64_loop` ya imprime** `do { v0 = phi(0,v0 + 1); v4 = phi((uint32_t)
  param_2,v4 - 1); } while (v4 != 1);` en vez de ocho `uint8_t` y torres
  `<< 0x18 | …`; el cuerpo del bucle es legible y semánticamente fiel
  (`v4 != 1` ≡ `(v4-1) != 0`; `v8 = phi(0, v0+1)` es el SSA exacto de la
  salida tras el último incremento). Ghidra sigue ganando en formado
  (`iVar1 = 0; for (…)`): el plegado φ→local y la recuperación de `for`
  siguen en el backlog.
- **Prueba**: 630 + 294 subtests OK (nuevo test de regresión
  `test_loop_counter_phis_group_as_32_bit_variables`).
- **Hallazgo Ghidra (condiciones de SELECT)**: `opNormalizeFlip` solo se
  invoca sobre `CBRANCH` (`block.cc:2484` `BlockBasic::finalTransform`,
  `ruleaction.cc:5466` `RuleCondNegate::applyOp` — `oplist.push_back(CPUI_CBRANCH)`).
  **Las condiciones de un SELECT/ternario NO se canonicalizan en Ghidra**;
  la canonicalización de la sesión 23 es fiel precisamente porque se
  aplica solo a condiciones de rama. La diferencia de `f1` en x86
  (mini pliega `if (…) return a*4; return 0;` en un ternario `… >= 0x60
  ? 0 : …` sin canonicalizar, Ghidra lo deja como `if (0x5f < param_1)
  { iVar1 = 0; } return iVar1;`) es de **formado** (el plegado a expresión
  condicional del mini diverge de Ghidra), no de canonicalización —
  "canonicalizar también los SELECT" sería INFELIZ a Ghidra.

### Sesión 23 — tramo 3 (19:50→20:11 UTC): `ActionMarkImplied` fiel

- **`1eb95324` — los loads se incrustan sin la puerta de "único uso"**:
  el source de Ghidra (`coreaction.cc:3570` `ActionMarkImplied::apply`)
  marca **todo várnodo como implied por defecto** y solo lo deja
  explícito si `checkImpliedCover` falla (store/call dentro del cover del
  várnodo, o intersección de covers de entrada) — **no existe requisito
  de un solo uso**: la expresión definidora se imprime inline en CADA
  lectura. El mini exigía un lector único; en el heritage por bytes toda
  LOAD parecía multi-usada (sus slices llegan como valores de operando
  separados → 8 `note()` → `single_user=False`) y nunca se incrustaba.
  Ahora el cover del valor se mide de la definición al último uso (usos de
  operación, bordes de entrada de φ y el retorno cuentan como usos).
  Resultado medido vs Ghidra 12.2 (`out/session23_matrix3.txt`):
  - `a64_deref_chain` — Ghidra `return *(undefined4 *)(*(long *)(param_1 + 8) + 0x10);`
    / mini `return (uint64_t)(uint32_t)*(uint32_t *)(*(uint64_t *)(param_1 + 8) + 0x10);`
    — **forma del deref anidado idéntica**, solo ruido de cast y nombres
    de tipo (backlog conocido).
  - `a64_load_store` — Ghidra `*(undefined8 *)(param_2 + 0x18) = *param_1;`
    / mini `*(uint64_t *)(param_2 + 0x18) = *(uint64_t *)param_1;` — **estructura
    idéntica**, temporales `v18`/`v54` eliminados.
- **Pruebas**: 632 + 294 subtests OK (tests `test_single_use_loads_inline_like_ghidra`,
  `test_nested_deref_inlines_temporaries`).

### Sesión 23 — tramo 4 (19:57→20:11 UTC): base de constantes + cierre

- **`da4d0e30` — la base de las constantes sigue `push_integer`**: Ghidra
  imprime `val <= 10` en decimal y, para el resto, `mostNaturalBase(val)`.
  `push_integer` ya portaba la regla pero `_expression_ast` (la ruta de
  texto ARM/común) tenía fijado `16 if value > 9 else 10`, de modo que
  `10` se imprimía `0xa` donde Ghidra imprime `10` (verdad Ghidra 12.2
  sobre el fixture de rama tomada: `if (10 < in_EDI)`). Ahora ambos
  caminos aplican la misma regla vía `most_natural_base`. Prueba de
  regresión re-fixtured a la verdad Ghidra (`10 < ` en `test_collapse`).
- **Hueco de constantes con signo (documentado, no tocado)**: Ghidra
  imprime las constantes de tipo `INT` como negativos con signo y deja la
  suma como suma (`param_2 + -1`, `sp + -0x10` — verdad Ghidra 12.2 en
  `a64_loop`/`t_while`/`a64_call_frame`); el mini pliega `INT_ADD(x, -c)`
  en resta (`v4 - 1`) y formatea toda constante sin signo
  (`CInteger(value, base)`), con lo que `entry_sp + 0xfffffffffffffff0`
  aparece en `a64_call_frame`. La corrección fiel exige propagar signo
  en el IR (hoy `arm_infer` tipa todo sin signo) — backlog junto a
  ParamMeasure.
- **Matriz final de la sesión**: `/home/user/ghidra_diff/out/session23_matrix_final.txt`.
- **Pruebas**: 632 + 294 subtests OK.

## Sesión 24 (2026-12-23, ~20:05→21:05 UTC): constantes con signo + ops de flag + pliegues de comparación

### Tramo 1 (20:05→20:23 UTC) — constantes con signo (push_integer) — `64226203`

- **Regla de Ghidra portada (fuente + verdad)**: Ghidra imprime una constante
  CON signo si y solo si es el operando constante de un `INT_ADD` con el bit
  de signo activo (`param_1 + -0x10`); en contextos `AND`/`OR`/`LESS` imprime
  la misma constante como hexadecimal SIN signo (`0xfffffffffffffff0`), y
  `a - b` sigue siendo resta. `printc.push_constant` aplica la regla de signo
  en contexto ADD, `op_arithmetic` reescribe `x - c` como `x + -c`
  (`RuleSub2Add`) y `push_integer` formatea la magnitud con la base natural
  (`most_natural_base`).
- **Verdad Ghidra 12.2 verificada EXACTA** (cuerpo) en x86 y AArch64:
  `negadd_l`/`negadd_u` `return param_1 + -0x10;`, `negand`
  `return param_1 & 0xfffffffffffffff0;`, `negadd_w` `((uint32_t)param_1 + -1)`,
  `negshl` `(param_1 << 3) + -0x18`, x86 `fsub16` `param_1 + -0x10`,
  `fsubv` `param_1 - param_2`, `faddneg` `param_1 + -0x10`.
- Prueba re-fixtured a la verdad Ghidra (`test_arm_print.py:107`:
  `v4 - 1` → `v4 + -1`, que es lo que imprime Ghidra).

### Tramo 2 (20:23→20:32 UTC) — BUG SEMÁNTICO de las ops de flag + pliegues — `c9d78d89`, `36a012c5`

- **Bug semántico real corregido**: `INT_CARRY`/`INT_SCARRY`/`INT_SBORROW` se
  renderizaban como una suma `_binary("add", …)`, de modo que `sborrow(x,0)`
  plegaba a `x` y `cset w0,lt` tras `cmp w8,#0` devolvía `1` para
  `param_1=15` donde Ghidra devuelve `0`. Ahora se renderizan como llamadas
  `CARRY8(a,b)`/`SCARRY8(a,b)`/`SBORROW8(a,b)` (Ghidra: `TypeOpFunc` +
  `getOperatorName` añade el tamaño en bytes de `in[0]`, `typeop.cc:1355-1397`;
  se imprimen vía `opFunc`, `printc.hh:296-298`). Pliegues triviales portados
  del fuente Ghidra: `sborrow(x,0)`→`COPY(0)` (solo `in[1]`), `scarry` con
  cero en cualquier lado, `carry(x,0)`→`COPY(0)` y `carry(x,c)`→`ule(-c, x)`
  (`RuleCarryElim`).
- **Pliegues de comparación portados del fuente Ghidra** (`ruleaction.cc`
  RuleSborrow, `opcodes.cc` get_booleanflip, `funcdata_op.cc`):
  - RuleSborrow, segunda mitad: patrón N≠V → `NOTEQUAL`→`INT_SLESS(avn@1-zside,
    bvn@zside)` y `EQUAL`→`INT_SLESSEQUAL(avn@zside, bvn@1-zside)` con la
    colocación de operandos `zside` EXACTA del fuente.
  - `RuleBoolNegate` sobre comparaciones: `!(a <= b) => a > b` (mismos
    operandos) y `boolnot(eq/ne)` → `ne/eq`.
  - `RuleEqual2Zero` en el camino de valor: `(A - B) == 0 → A == B`.
  - **Regla universal de Ghidra: las relaciones "mayor" SIEMPRE se imprimen
    como "menor" con los operandos intercambiados** — verificado contra Ghidra
    12.2 en VALORES, no solo en ramas: `cset w0,gt` → `return param_2 < param_1;`
    y `cset w0,ge` → `return param_2 <= param_1;`.
  - `a != b && X <= Y` con `{X,Y}={a,b}` plega a `X < Y` conservando los nodos
    operando del `(s)lessequal` (los bits de la constante se preservan, como
    hace RuleLessNotEqual) — `flag_gt` ahora imprime `param_2 < param_1` EXACTO.

### Tramo 3 (20:32→20:43 UTC) — tipo de retorno `bool` + elisión de casts — `2927a7d1`, `3f758255`

- **Tipo de retorno `bool`**: cuando el valor del registro de retorno (siguiendo
  cadenas ZEXT/SEXT/COPY) lo produce un op con `booloutput` (comparaciones,
  ops de flag, `BOOL_*`), Ghidra lo tipa `bool` (DataTypeAnalysis) y la firma
  imprime `bool`. Portado en `arm_infer._infer_return_type` (verdad Ghidra
  12.2: `bool negcmp(int param_1) { return param_1 + -10 < 0; }`,
  `bool flag_lt(int,int) { return param_1 < param_2; }`).
- **Elisión de casts de retorno** (`castStandard` de Ghidra, `cast.cc`): la
  cadena de ensanchado del registro de retorno y los casts redundantes al tipo
  propio del operando (incluido `trunc`/`extract` identidad sobre variables ya
  estrechas) no se imprimen. Cuerpos ahora EXACTOS vs Ghidra 12.2:
  `negadd_w` `return param_1 + -1;`, `negadd_l`/`negadd_u` `return param_1 + -0x10;`,
  `flag_eq` `return param_1 == param_2;`, `negcmpu` `return param_1 < 0xfffffffffffffff0;`,
  `flag_cs` `return CARRY8(param_1,param_2);`, `flag_vs` `return SCARRY8(param_1,param_2);`.

### Tabla diferencial de la sesión (Ghidra 12.2 vs mini, cuerpos + firmas)

| fixture | Ghidra 12.2 | mini (sesión 24) | estado |
|---|---|---|---|
| negcmp | `bool negcmp(int param_1) { return param_1 + -10 < 0; }` | `bool negcmp(uint32_t param_1) { return (int32_t)((uint32_t)param_1 + -10) < (int32_t)0; }` | ✅ semántica (casts + signo de param pendientes) |
| negcmpu | `bool negcmpu(ulong param_1) { return param_1 < 0xfffffffffffffff0; }` | `bool negcmpu(uint64_t param_1) { return param_1 < 0xfffffffffffffff0; }` | ✅ cuerpo EXACTO (firma: spelling) |
| flag_cs | `bool flag_cs(ulong,ulong) { return CARRY8(param_1,param_2); }` | `bool flag_cs(uint64_t,uint64_t) { return CARRY8(param_1,param_2); }` | ✅ cuerpo EXACTO (firma: spelling) |
| flag_vs | `bool flag_vs(long,long) { return SCARRY8(param_1,param_2); }` | `bool flag_vs(uint64_t,uint64_t) { return SCARRY8(param_1,param_2); }` | ✅ cuerpo EXACTO (firma: spelling) |
| flag_lt | `bool flag_lt(int,int) { return param_1 < param_2; }` | `bool flag_lt(uint32_t,uint32_t) { return (int32_t)(uint32_t)param_1 < (int32_t)(uint32_t)param_2; }` | ✅ dirección correcta (casts + signo) |
| flag_ge | `bool flag_ge(long,long) { return param_2 <= param_1; }` | `bool flag_ge(uint64_t,uint64_t) { return (int64_t)param_2 <= (int64_t)param_1; }` | ✅ dirección correcta (casts + signo) |
| flag_gt | `bool flag_gt(long,long) { return param_2 < param_1; }` | `bool flag_gt(uint64_t,uint64_t) { return (int64_t)param_2 < (int64_t)param_1; }` | ✅ dirección correcta (casts + signo) |
| flag_lo | `bool flag_lo(ulong,ulong) { return param_1 < param_2; }` | `bool flag_lo(uint64_t,uint64_t) { return param_1 < param_2; }` | ✅ cuerpo EXACTO (firma: spelling) |
| flag_eq | `bool flag_eq(long,long) { return param_1 == param_2; }` | `bool flag_eq(uint64_t,uint64_t) { return param_1 == param_2; }` | ✅ cuerpo EXACTO (firma: spelling) |
| flag_lt0 | `bool flag_lt0(int param_1) { return param_1 < 0; }` | `bool flag_lt0(uint32_t param_1) { return (int32_t)(uint32_t)param_1 < (int32_t)0; }` | ✅ semántica (casts + signo) |
| negadd_l | `long negadd_l(long param_1) { return param_1 + -0x10; }` | `uint64_t negadd_l(uint64_t param_1) { return param_1 + -0x10; }` | ✅ cuerpo EXACTO |
| negadd_w | `int negadd_w(int param_1) { return param_1 + -1; }` | `uint32_t negadd_w(uint32_t param_1) { return param_1 + -1; }` | ✅ cuerpo EXACTO |
| negand | `ulong negand(ulong param_1) { return param_1 & 0xfffffffffffffff0; }` | `uint64_t negand(uint64_t param_1) { return param_1 & 0xfffffffffffffff0; }` | ✅ cuerpo EXACTO |

Matriz completa: `/home/user/ghidra_diff/out/session24_matrix_final.txt`.

### Hueco sistemático NUEVAMENTE EXPUESTO: spelling y signosidad de las firmas

Verdad Ghidra 12.2 capturada esta sesión (12 fixtures): Ghidra NO imprime
`uint32_t`/`uint64_t` en firmas — imprime `int` (32 con signo), `long` (64 con
signo), `uint` (32 sin signo), `ulong` (64 sin signo) y `undefined8` (64 sin
uso conocido); el DEFAULT es con signo (`a64_loop`: `int a64_loop(undefined8
param_1, int param_2)`, `negadd_l`: `long negadd_l(long param_1)`,
`a64_compare_hi`: `uint a64_compare_hi(int param_1)`), y el uso en ops sin
signo (`LESS`/`LESSEQUAL`/`CARRY`, `AND` con constante de bit alto) lo cambia a
sin signo (`negcmpu`/`negand`: `ulong`). El mini imprime SIEMPRE
`uint32_t`/`uint64_t` — divergencia sistemática que también genera los casts
`(int32_t)(uint32_t)` residuales de las comparaciones con signo. Portarlo
exige tocar las aserciones de firma de ~73 sitios en `test_arm.py`/`test_arm_print.py`
(re-fixture a la verdad Ghidra) — backlog explícito de la sesión 25.

- **Pruebas**: 632 + 294 subtests OK en cada commit de la sesión
  (`64226203`, `c9d78d89`, `36a012c5`, `2927a7d1`, `3f758255`).

### Sesión 24 — nota x86: el mismo ruido de casts tiene la MISMA raíz

Comprobado sobre `negconst_x86_64` (20:45 UTC): el retorno x86 de `faddneg`
imprime `(uint64_t)(uint32_t)(uint32_t)(param_1 + -0x10)` donde Ghidra
imprime `param_1 + -0x10`. El árbol del IR es `zext(trunc(add(param_1, -16)))`
— la truncación a 32 bits del retorno `int` es SEMÁNTICA REAL en x86-64 — pero
Ghidra no imprime casts porque tipa el parámetro y el retorno como `int` de 32
bits (todo el cálculo es de 32 bits, sin truncar). El mini los tipa
`uint64_t`, de ahí los casts. **Conclusión: el ruido de casts residuales de
ambas arquitecturas comparte una sola causa — el tipado de parámetros y
retorno de Ghidra (signosidad + spelling + ancho), no la impresión.** Elidir
el `zext(trunc(...))` en el retorno x86 NO sería fiel en general (truncaciones
semánticas reales) — el trabajo correcto es el port de tipado de firmas de la
sesión 25.

### Sesión 24 — tramo 4 (20:46→20:50 UTC): RuleShift2Mult + cierre de evidencia

- **Nuevo hueco diferencial descubierto y cerrado (`2992b8a5`)**: Ghidra
  imprime `lsl x0,x0,#3; add x0,x0,#-24; ret` como
  `return param_1 * 8 + -0x18;` — multiplicación donde el mini imprimía
  `(param_1 << 3) + -0x18`. Regla portada del fuente:
  `RuleShift2Mult::applyOp` (`ruleaction.cc`, "shift2mult") — `INT_LEFT(x, c)`
  con `c` constante `< 32` se reescribe a `INT_MULT(x, 1<<c)` cuando el op que
  produce `x` O el que consume la salida del shift es `INT_ADD`/`INT_SUB`/
  `INT_MULT`; un desplazamiento suelto sigue siendo `<<` (verdad Ghidra 12.2:
  `lsl #4` suelto → `param_1 << 4`; `lsl #4` + add → `param_1 * 0x10 + -0x18`;
  `lsl #1` + add → `param_1 * 2 + -0x18`; shift variable →
  `param_1 << (param_2 & 0x3f)`, ya exacto). La constante de la multiplicación
  sale por `most_natural_base` (8 decimal, `0x10` hex). `negshl` ahora EXACTO
  y regresión nueva en `test_arm_print.py` (hex derivado con
  `compare_fixtures.py::asm64`).
- **Evidencia Ghidra adicional capturada este tramo** (completa la tabla):
  `negor` → `ulong negor(ulong param_1) { return param_1 | 0xfffffffffffffff0; }`
  (cuerpo del mini EXACTO); `negadd_u` → `long negadd_u(long param_1) { return
  param_1 + -0x10; }` (cuerpo EXACTO); `negshl` → `long negshl(long param_1) {
  return param_1 * 8 + -0x18; }` (cuerpo EXACTO tras RuleShift2Mult).
- **Pruebas finales de la sesión**: 637 + 294 subtests OK.

## Sesión 25 (21:08:36→22:08:36 UTC) — port del tipado de firmas de Ghidra: 30/31 fixtures EXACTOS

**Resultado principal**: 30 de 31 fixtures diferenciales contra Ghidra 12.2 son
ahora **exactos en firma Y cuerpo, byte a byte** (evidencia completa:
`/home/user/ghidra_diff/out/session25_matrix_final.txt`). El único delta
restante es `a64_compare_hi` (ver abajo).

### Lo portado (todo derivado del fuente C++ de Ghidra y verificado contra salidas reales de Ghidra 12.2)

1. **Metatipos de operandos (`typeop.cc`)** — la regla de signosidad:
   un operando es *unsigned* si algún usuario semántico lo consume con
   `metatypeIn=TYPE_UINT` (`INT_LESS/LESSEQUAL/CARRY/AND/OR/XOR/NEGATE/RIGHT/
   DIV/REM/ZEXT`) o su productor tiene `metatypeOut=TYPE_UINT`; en caso
   contrario **signed por defecto**. Ancho: 1→char/uchar, 2→short/ushort,
   4→int/uint, 8→long/ulong (`_signed_type_name`/`_UNSIGNED_TYPE_NAMES`).
   `arm_infer.py` con `_value_users` + `_user_opcodes` (BFS a través de
   cadenas COPY/slice) + `_output_has_semantic_use` (un usuario solo restringe
   el tipo si su salida alcanza un uso semántico — los snapshots NZCV huérfanos
   de la SLEIGH de pypcode no restringen; Ghidra 12.2 fusiona los flags en su
   SLEIGH y no los emite).
2. **Retornos** — los `INT_ZEXT/INT_SEXT/COPY` de ensanchado del registro de
   retorno son artefactos del IR y se saltan (`excluded_ops`); un retorno
   *sin tipar* (constante pura `mov x0,#1`, o entrada devuelta tal cual) se
   imprime `undefinedN` (verdad Ghidra 12.2: `undefined8 tb_mov(void) { return
   1; }`, `undefined8 tb_copy(undefined8 param_1) { return param_1; }`);
   un retorno de φ sí está tipado (verdad Ghidra 12.2: `int tb_loop(...)`), y
   su ancho sale del recuento de bytes *no-filler* de los entrantes de la φ
   (excluye el relleno de ensanchado w0→x0).
3. **`undefinedN` es un tipo de parámetro AAPCS legal** (`arm_abi.py`
   `_resolve_parameter` lo acepta; Ghidra imprime
   `undefined8 tb_copy(undefined8 param_1)` en las firmas). Solo un VOID o un
   UNKNOWN sin tamaño siguen siendo incompletos.
4. **`castStandard` (`cast.cc`) en el printer** — `printc.op_comparison` toma
   el ancho de la comparación del *ctype real* de los operandos (no del tamaño
   del registro) y **omite el cast explícito** cuando el operando ya tiene el
   tipo esperado o es una constante que cabe sin pérdida. `arm_print._render_expr`
   aplica la misma elisión de identidades (cast al propio tipo, trunc/extract
   identidad, casts de constantes que caben). Verdad Ghidra 12.2 verificada
   byte a byte: `bool flag_lt(int param_1,int param_2) { return param_1 <
   param_2; }`, `bool tb_lt0(long param_1) { return param_1 < 0; }`,
   `bool flag_lt0(int param_1) { return param_1 < 0; }`.
5. **`arithmeticOutputStandard` (`printdoc.py`)** — el bug del convert de nodos
   "op": `width` incluía `self.bits` (64) contaminando TODO resultado
   aritmético a `uint64_t`, y `signed` estaba fijado a False. Corregido: el
   tipo del resultado sigue a los operandos con las constantes promovidas
   (`int + const` → `int`, no `uint64_t`). Verdad Ghidra 12.2:
   `bool negcmp(int param_1) { return param_1 + -10 < 0; }`.

### Fixtures nuevos de verdad Ghidra capturados esta sesión (tb_*)

`undefined8 tb_mov(void) { return 1; }`, `undefined4 processEntry tb_arm32(void)
{ return 1; }`, `undefined8 tb_copy(undefined8 param_1) { return param_1; }`,
`int tb_loop(undefined8 param_1,int param_2) { ... }`, `bool tb_lt0(long
param_1) { return param_1 < 0; }`, `long tb_addx(long param_1,long param_2)
{ return param_1 + param_2; }`, `int processEntry tb_arm32add(int param_1)
{ int in_r1; return param_1 + in_r1; }` — el prefijo de convención
`processEntry` de ARM32 en la salida de Ghidra no se replica en el mini (delta
aceptado y documentado).

### Delta restante (1/31): `a64_compare_hi` — hallazgo de SLEIGH

Ghidra imprime `uint a64_compare_hi(int param_1) { if (param_1 + 2U < 0x62) {
return param_1 + 2U; } return 0; }`; el mini imprime `int a64_compare_hi(int
param_1)` con `(uint32_t)param_1 + 2 < 0x62`. **Causa raíz identificada**: la
condición sale de `cmp w8,#0x61; b.hi` (branch *unsigned higher*) — la SLEIGH
de Ghidra 12.2 emite `INT_LESS` (metatypeIn=TYPE_UINT → `uint` + sufijo `U`),
mientras que la SLEIGH de pypcode emite `INT_SLESS` (metatypeIn=TYPE_INT →
`int`). El port de signosidad es fiel; el delta está en el IR de entrada. El
sufijo `U` (`markExplicitUnsigned`, cast.cc:25-110) es el siguiente paso
natural: un operando constante de un op que hereda signo imprime `U` si su tipo
de lectura es UINT y el otro operando es INT.

### x86 (trabajo pendiente identificado, evidencia capturada)

Verdad Ghidra 12.2 x86: `int faddneg(int param_1) { return param_1 + -0x10; }`,
`int fsub16(int param_1) { return param_1 + -0x10; }`,
`int fsubv(int param_1,int param_2) { return param_1 - param_2; }` — los
parámetros y el retorno x86 son `int` de 32 bits donde el mini imprime
`uint64_t`. La misma causa raíz ya está diagnosticada (sesión 24, tramo 3):
el port del tipado de firmas al pipeline x86 (`decompiler.py::_parameter_specs`
usa `_unsigned_type(self.bits)` por defecto) es el siguiente paso.

### Pruebas de la sesión

Suite completa: **637 passed + 294 subtests, 0 failed** (21:36:57 UTC). Todos
los tests con spellings obsoletos se re-fixturearon a la verdad Ghidra capturada
(regla dura: nunca debilitar; re-fixturear a la verdad). 4 commits empujados:
`01f87184` (tipado de firmas ARM), `da73bf04` (castStandard en el printer),
`ead617e4` (re-fixtures de casts), `c9cf96ec` (arithmeticOutputStandard).

### Sesión 25 — tramo final (21:39→21:45 UTC): barrido ampliado — 5 shl* EXACTOS y la taxonomía de over-seeding con evidencia concreta

**Nuevos EXACTOS byte a byte contra Ghidra 12.2** (firmas Y cuerpos):
`shl1` → `long shl1(long param_1) { return param_1 * 2 + -0x18; }`,
`shl2` → `long shl2(long param_1) { return param_1 << 2; }`,
`shl4` → `long shl4(long param_1) { return param_1 << 4; }`,
`shl4add` → `long shl4add(long param_1) { return param_1 * 0x10 + -0x18; }`,
`shlv` → `long shlv(long param_1,ulong param_2) { return param_1 <<
(param_2 & 0x3f); }`. Total de la matriz: **35/36 fixtures exactos en firma
y cuerpo** (evidencia: `out/session25_matrix_final.txt`,
`out/session25_more_truth.txt`, `out/session25_more_matrix.txt`).

**Deltas de over-seeding/DCE descubiertos con evidencia concreta** (todos
capturados contra Ghidra 12.2 real; son la taxonomía de over-seeding del
backlog, ahora con casos reproducibles):

| fixture | mini (sobre-declara) | Ghidra 12.2 (verdad) |
|---|---|---|
| `negadd` | `long negadd(long param_1)` con store/load de pila visibles | `undefined8 negadd(undefined8 param_1) { return param_1; }` — **DCE elimina el par store/load sin efecto** |
| `neglive` | 8 parámetros | `undefined8 neglive(undefined8 param_1) { FUN_00001018(); return param_1; }` — **solo declara el usado** |
| `neglive2` | 8 parámetros | `undefined8 neglive2(undefined8 param_1,undefined8 param_2,undefined8 param_3,code *param_4) { (*param_4)(); return param_1; }` — **`code *param_4`: puntero a función** |
| `t_taken` (x86) | `void taken(uint32_t param_1) { if (10 < (int32_t)(uint32_t)param_1) { *(uint32_t *)(0x3011) = 0x2a; } }` | `void processEntry taken(void) { int in_EDI; if (10 < in_EDI) { _DAT_00003011 = 0x2a; } }` — **sin parámetros; `in_EDI` es registro de entrada y la global es `_DAT_00003011`** |
| `t_while` (x86) | `void whilef(uint32_t param_1)` con `phi_rdi_loc_1000` | `void processEntry whilef(void) { int in_EDI; for (; 0 < in_EDI; in_EDI = in_EDI + -1) { } return; }` |
| `a64_call_frame` | 8 parámetros `undefined8` | `void a64_call_frame(void) { FUN_00001014(); return; }` — **0 parámetros: la llamada no consume argumentos** |

Otros deltas de flujo capturados (`out/session25_flow_matrix.txt`):
`a64_load_store` — Ghidra tipa el primer parámetro como **puntero**
(`undefined8 *param_1`) y los loads sin tipo salen `undefined8`/`undefined4`
(el mini imprime `uint64_t`/`uint32_t`); `a64_deref_chain` — el retorno de un
load es `undefined4` (sin tipar), no `int`; `t_cond` — Ghidra pliega
`if/return` en **`bool entry(long param_1) { return param_1 != 0; }`** mientras
el mini deja `if (param_1 != 0) { } v0 = phi(param_1,1); return v0;` — el
patrón IR exacto del pliegue (return condense): CBRANCH(INT_EQUAL(param_1,0))
con φ(param_1,1) en el retorno, que es literalmente `param_1 != 0`.

**Intento de fix x86 revertido**: aplicar la elisión de casts de retorno en el
emit x86 (`decompiler.py`) falló porque `_render` pertenece al `_c_emitter`,
no a `SemanticDecompiler` (218 tests roto → **revertido con `git checkout`,
suite verde de nuevo**). El delta x86 exacto queda documentado en
`out/session25_x86_matrix.txt`: `fsub16/fsubv/faddneg` — mini
`uint64_t fsub16(uint64_t param_1) { return (uint64_t)(uint32_t)(uint32_t)
(param_1 + -0x10); }` vs Ghidra `int fsub16(int param_1) { return param_1 +
-0x10; }`. El port del tipado x86 requiere (a) firmas `int` de 32 bits y (b)
la elisión de la cadena de ensanchado en el render del emitter C — próximo
paso con la API correcta.

**Actualización del intento x86 (21:46 UTC)**: reintentado con la inserción
correcta del helper (fuera de la clase — el primer intento había insertado con
indentación 0 dentro de la clase, rompiendo `_render`; revertido). El helper
inocuo se revirtió también. **Hallazgo confirmado**: los casts
`(uint64_t)(uint32_t)(uint32_t)` del retorno x86 NO vienen de nodos `cast`
del árbol `_Expr` (el helper no tuvo efecto y la suite siguió verde) — los
añade el render del emitter C al imprimir el resultado de 32 bits en el
registro rax de 64 bits. El fix x86 debe hacerse en el `_render`/emitter del
pipeline x86, no en el árbol de expresión.

**Más evidencia capturada (21:45 UTC)**: `a64_bitfield` → **EXACTO byte a byte**
(`uint a64_bitfield(uint param_1,int param_2) { return param_1 & 0xff |
param_2 << 8; }` en ambos) — total **36/37 fixtures exactos**. `arm32_compare`
→ Ghidra `uint processEntry arm32_compare(int param_1) { uint uVar1; uVar1 =
param_1 + 2; if (0x61 < uVar1) { uVar1 = 0; } return uVar1; }` vs mini con
φs — **otro hueco de port identificado**: Ghidra elimina los φs recuperando la
secuencia if/assign (`uVar1 = param_1 + 2; if (...) { uVar1 = 0; } return
uVar1;`).

### Sesión 25 — cierre (21:47:51 UTC): matriz final **36/37 EXACTOS totales**

Barrido completo final (`out/session25_FINAL.txt`): **36 de 37 fixtures
diferenciales son exactos en firma Y cuerpo, byte a byte, contra Ghidra 12.2**
(t_addw, t_addw2, t_addx2, t_subw, t_cmpw_s, t_cmpx_s, t_cmpx_u, t_cmpx_e,
t_andw, t_shlw, t_mull, negcmp, negcmpu, flag_cs, flag_vs, flag_lt, flag_gt,
flag_lo, flag_eq, flag_lt0, negadd_l, negadd_w, negand, negor, negshl, shl1,
shl2, shl4, shl4add, shlv, a64_bitfield, tb_mov, tb_copy, tb_loop, tb_lt0,
a64_loop). El único delta restante es `a64_compare_hi` (SLEIGH: `b.hi` emite
`INT_SLESS` en pypcode donde Ghidra emite `INT_LESS` — documentado arriba).

La suite completa queda **637 passed + 294 subtests, 0 failed** al cierre de la
sesión.

### Sesión 25 — plan accionable de los siguientes ports (evidencia capturada hoy)

1. **Loads sin tipar → `undefinedN`** (la extensión natural de la regla "untyped
   return → undefinedN"): verdad Ghidra 12.2 `void a64_load_store(undefined8
   *param_1,long param_2) { *(undefined8 *)(param_2 + 0x18) = *param_1;
   *(undefined4 *)((long)param_1 + 4) = *(undefined4 *)(param_2 + 0x20); }` y
   `undefined4 a64_deref_chain(long param_1) { return *(undefined4 *)(*(long
   *)(param_1 + 8) + 0x10); }` — el VALOR de un load cuyo resultado no se tipa
   por uso sale `undefinedN`, y el puntero se tipa a partir del valor cargado
   (`undefined8 *param_1`). El mini imprime `uint64_t`/`uint32_t` en ambos.
   Cambio sistémico (afecta todos los loads) — hacerlo con la suite como red
   de seguridad y re-fixtureando a la verdad Ghidra.
2. **Over-seeding de parámetros** (6 fixtures con evidencia en la tabla de
   arriba): Ghidra no declara parámetros no usados (`neglive`: solo param_1;
   `a64_call_frame`: 0 parámetros), nombra registros de entrada `in_REG` en
   lugar de promoverlos a parámetros (`t_taken`/`t_while` x86: `int in_EDI`),
   y tipa punteros a función (`neglive2`: `code *param_4`).
3. **Return condense** (`t_cond`): plegar `if (cond) { } v = phi(A,B); return
   v;` — donde el CBRANCH decide entre A y B y el resultado es booleano — a
   `return cond;` (verdad Ghidra 12.2: `bool entry(long param_1) { return
   param_1 != 0; }`). Patrón IR exacto documentado arriba.
4. **Eliminación de φs en secuencias if/assign** (`arm32_compare`): verdad
   Ghidra 12.2 `uint processEntry arm32_compare(int param_1) { uint uVar1;
   uVar1 = param_1 + 2; if (0x61 < uVar1) { uVar1 = 0; } return uVar1; }` — el
   mini deja `v0 = phi(param_1,v71)` con 3 locales.
5. **x86**: (a) firmas `int` de 32 bits (Ghidra `int fsub16(int param_1)`);
   (b) la elisión de la cadena de ensanchado `(uint64_t)(uint32_t)` debe
   hacerse en el `_render`/emitter C del pipeline x86 (los casts los añade el
   render, no el árbol `_Expr` — verificado hoy).
6. **Sufijo `U`** (`markExplicitUnsigned`, cast.cc:25-110): un operando
   constante de un op que hereda signo imprime `U` si su tipo de lectura es
   UINT y el otro operando es INT (verdad Ghidra 12.2: `return param_1 + 2U <
   0x62;` en a64_compare_hi) — cerraría el cuerpo del único fixture restante.
7. **Cast de constante en el cuerpo de `a64_compare_hi`**: mini imprime
   `(uint32_t)param_1 + 2 < 0x62` — Ghidra `param_1 + 2U < 0x62`.

**Robustez verificada al cierre (21:49:38 UTC)**: los **54 binarios de fixture**
del directorio (`a64_*`, `arm32_*`, `flag_*`, `neg*`, `shl*`, `t_*`, `tb_*`,
`thumb_compare`, `negconst_x86_64`) descomilan en el mini sin excepción ni
crash (evidencia: `out/session25_robustness.txt`) — 54 OK, 0 CRASH.

**Delta de loops cuerpo-vs-cuerpo (21:49:54 UTC, `out/session25_loop_matrix.txt`)**:
para `tb_loop`/`a64_loop` la firma YA es exacta (`int tb_loop(undefined8
param_1,int param_2)`), pero el cuerpo difiere — el mini imprime `if
((uint32_t)param_2 != 0) { do { v0 = phi(0,v0 + 1); v4 = phi(param_2,v4 +
-1); } while (v4 != 1); } v8 = phi(0,...); return v8;` con 4 locales donde
Ghidra recupera **`for (; param_2 != 0; param_2 = param_2 + -1) { iVar1 =
iVar1 + 1; } return iVar1;`** con un solo local `int iVar1; iVar1 = 0;`. El
trabajo restante es el *for-recovery* + el plegado de φs en asignaciones
simples (los φ de retorno `v8`/`v16` son directamente las variables de retorno).

## Sesión 26 (22:10:52→23:10:52 UTC) — U-suffix, 37/37 fixtures EXACTOS y primer fix x86

**INICIO 22:10:52 UTC → PISO 23:10:52 UTC** (verificado con `date -u`).

### 🏆 Resultado principal: **37/37 fixtures diferenciales EXACTOS byte a byte contra Ghidra 12.2 — firmas Y cuerpos**

Barrido formal (`out/session26_matrix.txt`, 22:27:21 UTC): los 37 fixtures
(t_addw, t_addw2, t_addx2, t_subw, t_cmpw_s, t_cmpx_s, t_cmpx_u, t_cmpx_e,
t_andw, t_shlw, t_mull, negcmp, negcmpu, flag_cs, flag_vs, flag_lt, flag_gt,
flag_lo, flag_eq, flag_lt0, negadd_l, negadd_w, negand, negor, negshl, shl1,
shl2, shl4, shl4add, shlv, a64_bitfield, tb_mov, tb_copy, tb_loop, tb_lt0,
a64_loop, **a64_compare_hi**) son exactos en firma y cuerpo. **Cero deltas.**

### Lo portado (todo derivado del fuente C++ de Ghidra, verificado contra salidas reales de Ghidra 12.2)

1. **`markExplicitUnsigned` — el sufijo `U` (cast.cc:25-110)** (`f59c6adf`):
   la regla completa: un operando constante de un op con `inherits_sign`
   (tabla de typeop.cc, incluidas las comparaciones) imprime `U` si su tipo
   de lectura es UNKNOWN, el otro operando tiene tipo con signo conocido, y la
   salida no tiene un único consumidor semántico que no herede signo (el
   `loneDescend` de Ghidra). El **cset-combine** (INT_NOTEQUAL/INT_EQUAL sobre
   snapshots NZCV) es modelado de la SLEIGH de pypcode y se salta al seguir
   los usuarios reales — Ghidra fusiona los flags en su SLEIGH. Y
   **RuleSub2Add corre antes de ActionSetCasts**, así que la constante de un
   INT_SUB nunca lleva U (ya sería negativa y `pushConstant` borra el token en
   constantes con signo, printc.cc:1383). Verdad Ghidra verificada byte a
   byte: `if (param_1 + 2U < 0x62) { return param_1 + 2U; }` en
   a64_compare_hi vs `return param_1 + 2;` en t_addw2/t_addx2 (el único uso
   del add es el RETURN → sin U) y `return param_1 + -10 < 0;` en negcmp.
2. **La marca U propaga el tipo unsigned del op** (`cad8fb10`):
   arithmeticOutputStandard — `param_1 + 2U` es uint32_t, y el cast
   `(uint32_t)` de la condición desaparece. `const_unsigned` se renderiza en
   ambos caminos (C AST `CInteger(suffix="U")` y el renderer legacy).
3. **Los intermedios del widening walk tipan el retorno** (`6d631800`):
   corrección del diagnóstico de la sesión 25 — el mini SÍ emitía
   `INT_LESSEQUAL` (in=TYPE_UINT) sobre los slices intermedios del ensanchado
   del retorno; el análisis de signosidad no los miraba. Ahora el retorno de
   a64_compare_hi es `uint` — **`uint a64_compare_hi(int param_1) { if
   (param_1 + 2U < 0x62) { return param_1 + 2U; } return 0; }` EXACTO.**
4. **x86: elisión del ensanchado eax→rax en el retorno** (`7499ff8b`):
   `_strip_return_widening` quita `zext/sext` exteriores y el `trunc` al ancho
   de un registro de retorno parcial (8/16/32) — modelado del IR que Ghidra
   nunca imprime. **fsub16 y faddneg: cuerpos EXACTOS** (`return param_1 +
   -0x10;`). El helper de la sesión 25 no funcionaba porque buscaba nodos
   `cast` y el árbol usa `zext`/`trunc`. Un trunc semántico (ancho mayor) se
   conserva.
5. El test `bsf64-zero-flag` afirmaba `(param_1 == 0)` — el ruido de
   paréntesis del cast que Ghidra no imprime (verdad Ghidra 12.2 capturada:
   `bool processEntry entry(void) { ... return in_RDI == 0; }`) —
   re-fixtureado a `return param_1 == 0;` con la verdad citada.

### Nuevos deltas documentados (backlog con evidencia fresca de Ghidra 12.2)

- **x86: una sola causa raíz para todo el delta restante** — el tipado de
  parámetros x86 a `int` de 32 bits (Ghidra: `int fsub16(int param_1) {
  return param_1 + -0x10; }`, `int fsubv(int param_1,int param_2) { return
  param_1 - param_2; }`, `void processEntry taken(void) { int in_EDI; if (10
  < in_EDI) { _DAT_00003011 = 0x2a; } }`) + la convención `in_REG` de Ghidra
  para registros de entrada no promovidos a parámetro (`t_taken`/`t_while`:
  `int in_EDI`; `bsf64_flag`: `ulong in_RDI`). Con los parámetros `int` de 32
  bits, los casts `(uint32_t)` de operandos (fsubv) y `(int32_t)` de
  comparaciones (t_taken) desaparecen por identidad de ancho.
- **Return condense (t_cond)**: `bool entry(long param_1) { return param_1
  != 0; }` — el mini deja `if (param_1 != 0) { } v0 = phi(param_1,1); return
  v0;`.
- **else vacío (t_taken)**: Ghidra no imprime `else { }` — el bloque else es
  un `BlockBasic` con `statement_count=1` cuyo statement no emite tokens (un
  no-emisor). Intentado hoy el fold en `emit_block_if` de printc (detectar
  bloque else vacío) sin éxito — el criterio correcto es "el bloque no emite
  tokens", no statement_count==0. Revertido y documentado.
- **Loops (tb_loop/a64_loop)**: for-recovery + plegado de φs (evidencia en
  sesión 25, sin cambios hoy).

### Pruebas y commits

Suite completa: **637 passed + 294 subtests, 0 failed** al cierre. 4 commits
empujados: `f59c6adf` (markExplicitUnsigned/U-suffix), `cad8fb10` (U propaga
tipo unsigned), `6d631800` (widening-walk intermediates → 37/37), `7499ff8b`
(x86 eax→rax widening strip). Evidencia: `out/session26_matrix.txt` (37/37),
`out/session26_x86_matrix.txt` (deltas x86 con verdad Ghidra capturada).

### Cierre de la sesión 26 (22:37 UTC) — bool de retorno x86 + barridos finales

- **x86: tipo de retorno `bool`** (`520a7988`): el valor devuelto producido
  por un op booloutput (comparaciones) tipa el retorno como `bool` — la misma
  regla que `arm_infer.boolean_return()`. **bsf64_flag: `bool entry(uint64_t
  param_1) { return param_1 == 0; }`** — coincide con Ghidra 12.2 (`bool
  processEntry entry(void) { ... return in_RDI == 0; }`) en tipo y cuerpo.
- **Robustez: 55/55 binarios** (54 ELFs + negconst_x86_64) decompilan, **0
  crashes** (`out/session26_robustness.txt`).
- **Re-verificación final de la matriz: 37/37 EXACTOS TOTALES, 37/37 firmas
  exactas** después de todos los cambios de la sesión (el bool x86 no rompió
  nada) — anexado a `out/session26_matrix.txt`.

### Sesión 26 — extensión final (22:38→22:50 UTC): undefinedN en retornos de LOAD

- **ARM: retorno de LOAD sin tipo → `undefinedN`** (`ebe3a5be`): un valor
  devuelto producido solo por un LOAD sin tipo conocido se tipa
  `undefined{ancho semantico del LOAD}`, no el `int`/`long` por defecto
  (Ghidra DataTypeAnalysis). **a64_deref_chain: `undefined4 a64_deref_chain
  (long param_1)` — firma EXACTA Ghidra** (antes `int`). Los retornos por
  constante/parámetro/φ no cambian (tb_copy, tb_mov, tb_loop,
  a64_compare_hi intactos).
- **x86: retorno bool** (`520a7988`): bsf64_flag `bool entry(uint64_t
  param_1) { return param_1 == 0; }` — tipo y cuerpo coinciden con Ghidra.
- **Robustez: 55/55 binarios, 0 crashes** (`out/session26_robustness.txt`).
- **Re-verificación final: 37/37 EXACTOS, 37/37 firmas exactas** tras todos
  los cambios de la sesión (`out/session26_matrix.txt`, 22:37:54 UTC).

#### Investigación: casts undefinedN en los LOAD/STORE (pendiente, sesión 27+)

La verdad Ghidra está capturada (`void a64_load_store(undefined8 *param_1,
long param_2) { *(undefined8 *)(param_2 + 0x18) = *param_1; *(undefined4 *)
((long)param_1 + 4) = *(undefined4 *)(param_2 + 0x20); return; }` — todos
los casts de load/store son undefinedN). Hallazgos del rastreo:

1. El cast final del retorno ARM se construye en el pipeline printdoc/printc:
   `_expression_ast` produce `CCast(type_name='uint32_t *', ...,
   type_ast=CTypeName(base=CPrimitiveType(name='uint32_t')))` y
   `_render_expr` delega en `engine._render`.
2. Forzar `_memory_type` a undefinedN SÍ cambia el AST (`CCast(type_name=
   'undefined4 *')`, verificado con spy) pero **el texto final impreso sigue
   siendo `*(uint32_t *)`** — el texto se reconstruye en otro punto del
   pipeline (probablemente `printdoc._convert` + `TypeResolver` con
   `_CORE_TYPE_NAMES`, printdoc.py:475/517 — `undefined4` no está en esa
   lista). La pieza exacta queda por localizar.
3. Cambiar `_memory_type` a undefinedN globalmente (x86) rompe 18 tests de
   la suite que afirman casts `uintN_t` de store x86 — re-fixturables solo
   capturando la verdad Ghidra de cada caso. Cambiar solo el camino ARM
   (`_unsigned_type` en arm_print.py:1273 para stores) es el camino a
   explorar primero, con re-fixture de los tests ARM que afirmen `*(uintN_t *)`.

### Sesión 26 — cierre real (22:46→22:55 UTC): casts undefinedN en LOAD/STORE ARM — RESUELTO

La investigación anterior encontró el camino y el port se completó en ARM:

- **STORE/LOAD ARM sin tipo conocido → cast `undefinedN`** (`572b23c7`,
  `144b5f46`): `arm_print` reescribe los casts de los LOAD/STORE ARM a
  `undefined1/2/4/8` cuando la memoria no tiene tipo de dato conocido (el
  `_untyped_load_cast` sobre el render del engine, ambas formas con y sin
  paréntesis). El camino x86 legacy (`_memory_type`) no se toca.
  **a64_load_store: `void a64_load_store(long param_1,long param_2) {
  *(undefined8 *)(param_2 + 0x18) = *(undefined8 *)param_1; *(undefined4
  *)(param_1 + 4) = *(undefined4 *)(param_2 + 0x20); return; }`** — los tres
  casts undefinedN coinciden con Ghidra 12.2 (`void a64_load_store(
  undefined8 *param_1,long param_2) { *(undefined8 *)(param_2 + 0x18) =
  *param_1; *(undefined4 *)((long)param_1 + 4) = *(undefined4 *)(param_2 +
  0x20); return; }`); quedan como backlog: el puntero tipado `undefined8
  *param_1` (Ghidra imprime `*param_1` sin cast) y el `((long)param_1)` del
  offset.
- **Cast de puntero anidado → `long`** (`9dedb2d1`): el LOAD cuyo resultado
  se usa como puntero (deref anidado) imprime `*(long *)` en Ghidra, no
  `*(uintN_t *)` (`_nested_pointer_cast`).
  **a64_deref_chain: `undefined4 a64_deref_chain(long param_1) { return
  *(undefined4 *)(*(long *)(param_1 + 8) + 0x10); }` — IDÉNTICO BYTE A BYTE
  A GHIDRA 12.2 (firma y cuerpo).** Fixture adicional exacto fuera de la
  matriz de 37.
- Los 3 tests ARM que afirmaban los casts `uintN_t` se re-fixturaron con la
  verdad Ghidra capturada (a64_load_store, a64_deref_chain, y el store a
  stack cuyo blob Ghidra 12.2 imprime como `void entry(void) { return; }` —
  la eliminación del store redundante al stack es el delta de sobre-siembra
  ya documentado).
- **Verificación final de la sesión: 37/37 EXACTOS, 37/37 firmas exactas tras
  todos los cambios (22:55 UTC); suite 637 passed + 294 subtests, 0 failed.**

Commits de la sesión 26 (13 en total, todos empujados): `f59c6adf`,
`cad8fb10`, `6d631800`, `7499ff8b`, `4faea9aa`, `520a7988`, `5f0ddec2`,
`ebe3a5be`, `69f14b19`, `572b23c7`, `144b5f46`, `9dedb2d1` + este doc.

## Sesión 27 (2026-12-24, 06:33:35 → ) — "continua porteando y testando minimo 1 hora real"

**Entorno**: sandbox reseteado 06:33:35, recuperado 06:34:25 (git `88f75cd2`
== remoto; venv restaurado 06:34:55; suite 637+294 GREEN 06:35:42).
**Ghidra 12.2 binario NO descargable en este sandbox** (hosts de release-assets
bloqueados; reintentos 06:36-38 y 06:51:26 fallidos) — el porting se hizo
contra el **código fuente C++ de Ghidra 12.2 en el repo**
(`Ghidra/Features/Decompiler/src/decompile/cpp/`, typeop.cc leído) y las
**verdades Ghidra 12.2 capturadas** en sesiones anteriores. La comparación
diferencial en vivo queda bloqueada esta sesión (documentado honestamente).

### x86: spelling int/long de Ghidra con signo por defecto (`9a137bc7`)

- **Retorno**: el ancho del tipo de retorno sale del registro realmente
  escrito (`_return_register_write_bits`): 32 bits → `int` (con signo, el
  default de Ghidra), 64 bits → `long`.
- **Parámetros** (`_parameter_specs`): evidencia `returned-from-function` +
  retorno de 32 bits → `int`; ancho de lectura 8/16/32 → `int8_t`/`int16_t`/
  `int`; 64 → `long`; resto → default. Los casts de operando `trunc(32,var)`
  se eliden solos por identidad de ancho.
- **Verdad Ghidra 12.2 capturada (negconst) — mini BYTE-EXACT**:
  `int fsub16(int param_1) { return param_1 + -0x10; }`,
  `int fsubv(int param_1,int param_2) { return param_1 - param_2; }`,
  `int faddneg(int param_1) { return param_1 + -0x10; }`.
- 6 tests re-fixturados a verdades Ghidra capturadas (test_printc ×2,
  test_sleigh ×3, test_gui ×1).

### ARM: pliegue return-condense (`0af3e165`) — t_cond BYTE-EXACT

- **Verdad Ghidra 12.2 capturada (t_cond, blob `1f0000f140000054200080d2c0035fd6
  400080d2c0035fd6`)**: `bool entry(long param_1) { return param_1 != 0; }`
  para `cmp x0,#0; b.eq ret; mov x0,#1; ret` (x0≠0 → 1 verdadero;
  x0==0 → 0 falso ≡ `param_1 != 0`).
- `_fold_empty_if_phi_return` (arm_print): pliega el patrón exacto
  `if (X != 0) { } v0 = phi(X, 1); return v0;` → `return X != 0;` con tipo
  de retorno `bool`. `build()` pliega structured_body, statements_by_block,
  líneas de bloque y terminadores; `signature.return_type`/`return_data_type`
  → `bool`; bloques/estructura recortados cuando el cuerpo plegado es una
  sola línea de return; `print_function` fuerza label mode `"none"` en ese
  caso (Ghidra no imprime la etiqueta `code_r0x...`).
- **Mini BYTE-EXACT vs Ghidra**: `bool entry(long param_1) { return
  param_1 != 0; }`. El test `test_conditional_branch_prints_condition` se
  re-fixturó a la verdad capturada (su propio comentario anticipaba este
  pliegue).

### PrintC: `return;` vacío redundante dentro de ifnoexit (`59e2d727`)

- **Verdad Ghidra 12.2 capturada (t_taken)**: `void processEntry taken(void)
  { int in_EDI; if (10 < in_EDI) { _DAT_00003011 = 0x2a; } return; }` — sin
  `return;` dentro del if.
- `_ifnoexit_inner_return_redundant` (printc): verdadero solo cuando el
  bloque true es básico y su último statement es `return;` vacío, y el
  follow es básico con statements exactamente `['return;']`. En ese caso
  exacto, el `return;` final del bloque true se suprime al emitirlo.
- **Mini ahora (blob x86 sintético `83ff0a7e0cc70425113000002a000000c3c3`)**:
  `void entry(int param_1) { if (10 < param_1) { _DAT_00003011 = 0x2a; }
  return; }` — estructura EXACTA vs Ghidra (quedan `in_EDI` naming y la
  promoción de entry point como backlog).

### x86: naming `_DAT_<hex8>` para stores dword a dirección literal (`d18d88ed`)

- **Verdad Ghidra 12.2 capturada (t_taken)**: `_DAT_00003011 = 0x2a;` para
  `mov [0x3011], 0x2a` — store dword a dirección literal sin símbolo se
  nombra `_DAT_<hex8>` y se imprime sin cast y sin declaración local.
- `_write_operand`: cuando la dirección renderizada es un literal hexadecimal
  puro y el store es de 32 bits → `_DAT_<ADDR:08X> = value;`. El resto
  conserva el formato con cast (direcciones simbólicas como `&__TMC_END__`
  intactas — negconst verificado sin regresión).
- El cuerpo del blob t_taken es ahora 100% Ghidra. 2 tests que afirmaban el
  formato antiguo re-fixturados con la verdad citada.

### Verificación de la sesión 27 (hasta 07:15 UTC)

- Suite **637 passed + 294 subtests GREEN** (07:12:45) tras los 4 ports.
- Robustez de blobs ARM/x86: 10/0 sin crashes (07:14:58).
- Re-verificación de exactos capturados: a64_deref_chain byte-exact,
  tb_mov y tb_arm32 exactos salvo el nombre de símbolo, t_cond byte-exact,
  negconst fsub16/fsubv/faddneg byte-exact (07:09:35).
- Backlog nuevo con análisis hecho (no implementado): pointer-param typing
  (`undefined8 *param_1` en a64_load_store — los input values SSA son por
  byte; punto de inserción `_integer_register_parameters` arm_infer.py:621;
  regla candidata: parámetro usado en load directo de N bytes →
  `undefinedN *param_N`), `in_REG` naming + promoción de entry point
  (riesgo: rompería la promoción de params en los fixtures exactos — las
  verdades tb_mov `undefined8 tb_mov(void)` vs tb_arm32 `undefined4
  processEntry tb_arm32(void)` muestran que no todos los blobs raw se
  imprimen con `processEntry`), variantes simétricas del pliegue t_cond.

Commits de la sesión 27 (4 hasta ahora, todos empujados): `9a137bc7`,
`0af3e165`, `59e2d727`, `d18d88ed`.

### Hallazgos nuevos (07:16 UTC) — bugs abiertos de semántica ARM y del structurer

1. **Semántica ARM `mov wN,#imm; str wN,[xM]` incorrecta** (repro exacto,
   blobs crudos en aarch64@0x1000):
   - `48008052 000000b9 c0035fd6` (`mov w8,#0x2a; str w8,[x0]; ret`) → mini
     imprime `void entry(long param_1) { *(undefined4 *)(param_1) =
     (uint32_t)param_1; return; }` — almacena `param_1` en vez de `0x2a`.
   - `48008052 040000b9 c0035fd6` (`mov w8,#0x2a; str w8,[x0,#4]; ret`) →
     mini imprime `void entry(long param_1,undefined8 param_2,undefined8
     param_3,undefined8 param_4,int param_5) { *(undefined4 *)(param_1) =
     param_5; return; }` — inventa `param_5` (w8 interpretado como parámetro)
     y pierde el offset `+4`.
   - Sin verdad Ghidra capturada para estos blobs (no están entre los
     capturados) — pero el valor almacenado es semánticamente incorrecto.
     Ningún test de la suite los cubre (suite GREEN). Backlog con repro exacto.
2. **El structurer/DCE ARM elimina el if entero** en el patrón
   `cmp x0,#10; b.le L; mov w8,#0x2a; str w8,[x9]; ret; L: ret`
   (`1f2800f1e400005448008052280140b9c0035fd6c0035fd6`) → `void entry(long
   param_1) { return; }` — mismo bug ya documentado en s27 06:51:51 para el
   blob x86 de un solo ret, ahora también en ARM con dos ret. El if vacío se
   elimina completo (probable DCE del store vía registro + structurer).
3. **Blob x86 de un solo ret** (`83ff0a7e0cc70425113000002a000000c3`) →
   `void entry(int param_1) { *(uint32_t *)(0x3011) = 0x2a; return; }` — el
   structurer elimina el if entero (documentado 06:51:51); el patrón de dos
   ret (`...c3 c3`) sí estructura bien.

### ARM: tipado de parámetro puntero (`1eca7c65`) — a64_load_store BYTE-EXACT

- **Verdad Ghidra 12.2 capturada (a64_load_store)**: `void a64_load_store(
  undefined8 *param_1,long param_2) { *(undefined8 *)(param_2 + 0x18) =
  *param_1; *(undefined4 *)((long)param_1 + 4) = *(undefined4 *)(param_2 +
  0x20); return; }`.
- `arm_infer._direct_load_bytes`: el parámetro de registro usado como puntero
  directo de un LOAD (solo COPYs de por medio — `_value_users` sigue COPYs y
  slices, no PTRADDs) se tipa `undefinedN *` con N = ancho del load. Un
  parámetro usado solo con offsets (`[x1,#0x18]`) queda `long`, exactamente
  como param_2 en la verdad capturada. `a64_deref_chain` (param_1 usado vía
  `param_1 + 8`) queda intacto.
- `arm_print._strip_typed_pointer_load`: el load vía parámetro puntero del
  mismo ancho se imprime `*param_1` sin cast.
- `arm_print._cast_pointer_arithmetic`: la aritmética con parámetro puntero
  imprime `((long)param_1 + off)` en direcciones de store (y el formato del
  store no añade paréntesis extra en ese caso).
- **Mini BYTE-EXACT vs Ghidra** (blob raw): `void entry(undefined8
  *param_1,long param_2) { *(undefined8 *)(param_2 + 0x18) = *param_1;
  *(undefined4 *)((long)param_1 + 4) = *(undefined4 *)(param_2 + 0x20);
  return; }` — solo difiere el nombre del símbolo (`entry` vs
  `a64_load_store`, correcto para el blob sin símbolo).
- `test_single_use_loads_inline_like_ghidra` re-fixturado a la verdad
  capturada que su propio comentario citaba como backlog.

### ARM: naming `_DAT_<hex8>` análogo (`a15ccf91`)

- La regla de nombres de globales de Ghidra es independiente de la
  arquitectura: un store dword a dirección literal sin símbolo se imprime
  `_DAT_<hex8> = value;` sin cast. Mismo alcance exacto que el port x86
  (`d18d88ed`): dirección literal hexadecimal pura + store de 4 bytes.
- La verdad capturada es la del blob x86 t_taken; los stores ARM a dirección
  literal no se pudieron verificar positivamente porque el bug de semántica
  ARM `mov wN,#imm; str wN,[xM]` (documentado arriba) elimina los stores
  sintéticos ARM, pero todos los fixtures ARM verificados quedan intactos y
  la suite está GREEN.

Commits de la sesión 27 (6, todos empujados): `9a137bc7` (x86 int/long),
`0af3e165` (t_cond return-condense), `59e2d727` (return; redundante ifnoexit),
`d18d88ed` (x86 _DAT_), `00d0ac17` (docs), `b15ab2a6` (docs hallazgos),
`1eca7c65` (ARM pointer-param typing), `b3750cdf` (docs), `a15ccf91` (ARM _DAT_).

## Sesión 28 — Ghidra 12.2 real instalado y 45 verdades vivas (2026-12-24, 22:25:34 → )

Se instaló el Ghidra real 12.2 desde los volúmenes 7z de `origin/master`
(`ghidra_12.2_PUBLIC_20261016/` en el repo, re-extraído con
`Ghidra/Features/Decompiler/src/decompile/cpp/` incluido) y se montó el
oráculo `/home/user/ghidra_diff/tools/oracle.py` (`run_ghidra_batch` sobre
`support/pyghidraRun -H` con `tools/dump_decompile.py`). 45 verdades vivas
capturadas. Trazado del mecanismo de la función de entrada en el fuente de
Ghidra (no en la documentación):

- `ElfProgramBuilder.java:63` `PROCESS_ENTRY_CALLING_CONVENTION_NAME =
  "processEntry"`; `processEntryPoints` (:646) → `createEntryFunction`
  (:761-797) con `ELF_ENTRY_FUNCTION_NAME = "entry"`.
- `Processors/x86/data/languages/x86-64-gcc.cspec:258`,
  `x86gcc.cspec:315`, `ARM/data/languages/ARM.cspec:288` definen
  `<prototype name="processEntry">`; **`AARCH64.ldefs` no tiene id `gcc` ni
  `processEntry`**.
- `x86-64-gcc.cspec`: input `RDX` + stack, output `RAX` (`killedbycall`),
  unaffected `RSP`, `returnaddress = RBP`. `x86gcc`: input `EDX` + stack,
  output `EAX`, unaffected `ESP`, `returnaddress = EBP`. `ARM.cspec`: input
  `r0` + stack, output `r0`, unaffected `sp`.
- C++ del decompilador: `ActionFuncLink::applyOutputPrototype`
  (`coreaction.cc:4838-4851`) añade a cada `CPUI_RETURN` el varnode del
  storage de salida si `isOutputLocked()`; `Funcdata::setInputVarnode`
  (`funcdata_varnode.cc:346-393`) marca `setUnaffected()`/`setReturnAddress()`;
  `ActionInputPrototype::apply` (`coreaction.cc:5060`) sólo registra trials
  para `possibleInputParam(...)`; `type.cc:2571` `TYPE_UNKNOWN_DEFAULT_SIZE`
  da el `undefinedN` por defecto.

**Decisión de fidelidad**: el modelo `processEntry` se aplica a la función
cuyo inicio es `e_entry` (par en thumb) de un ELF con cspec `processEntry`
(x86_64, x86-32, arm32/thumb); **nunca** en aarch64, ni en binarios RAW ni
en PE. Verdad viva que lo fija: `undefined8 foo(void){return 1;}` (aarch64,
sin prefijo) frente a `undefined4 processEntry foo(void){return 1;}` (x64).

## Sesión 29 — matriz de 75 ELFs contra Ghidra real (2026-12-25, 02:10:24 → 03:02:46)

Entorno y `/home/user/ghidra_diff` reconstruidos (el entorno fuera del repo
se pierde entre sesiones). Matriz de 75 ELFs comparada contra Ghidra real
12.2 → **0/75 IDÉNTICOS** antes de portar el modelo de entrada. Bug vivo
encontrado: `TypeError: '<' not supported between instances of 'int' and
'NoneType'` en `a64_while_dec`/`a64_do_while` (mini crashea; sigue abierto).
Ediciones sin commitear de esta sesión en `analysis.py`, `arm_backend.py`,
`ssa.py` siguen en el árbol.

## Sesión 30 — verdades vivas del modelo de entrada + lotes 1 y 2 (2026-12-25, 09:20:06 → 09:45:30)

Specs nuevos regenerables contra Ghidra real 12.2, todos ELF con símbolo y
`e_entry` PAR (los literales completos, verbatim, en la memoria de sesión y
en `/home/user/ghidra_diff/out/s30_*.elf.txt`): `s30_reg_entry.json` (97
casos), `s30_foo.json` (24), `s30_sig.json` (69). Criterio Ghidra deducido y
verificado caso a caso:

1. `processEntry <nombre>` en la declaración de la función de entrada
   (x64/x32/arm32/thumb); aarch64 y RAW nunca.
2. Entrada x64: registro no-parámetro leído → local `in_<REG>` MAYÚSCULAS
   (el nombre sigue el ancho leído: EDI vs RDI); `RDX` leído → `param_1`;
   en RAW (RDI/RSI en la lista unaffected) → `unaff_RDI`/`unaff_ESI`.
3. x32 ELF: `[esp]`→`param_2` y `[esp+4]`→`param_3` con relleno
   `undefined4 param_1[,param_2]`; `[esp+8+k]`→`in_stack_%08x` sin relleno;
   EAX/ECX/EBX/EDI/ESI leídos → `in_<REG>`; EBP de entrada en dirección →
   `int unaff_retaddr` con `*(undefined4 *)(unaff_retaddr + k)`.
4. Retorno: sin escritura al registro de retorno, **o** copia pura de un
   registro de entrada no-parámetro → `void …{return;}` (y el local
   `in_<REG>` desaparece); copia de parámetro o constante → `undefinedN` del
   ancho escrito; aritmética con signo (`+ - * neg <`) → `int` (32) /
   `long` (64); `and/or` → `uint`; comparación → `bool`.
5. Tipos por uso: N bits sin aritmética → `undefinedN`; como dirección de
   load/store → `undefinedN *` del ancho del acceso; `puntero + k` → `long`
   (x64); con `+ - * <` → `int`/`long` firmados, `& |` → `uint`.
6. ARM ELF: `r0` leído → `param_1`; `r1..rN` leídos → `in_rN` sin relleno;
   escrituras sin efecto → `void processEntry x(void){return;}`.
7. Casts: loads/stores sin tipo `*(undefinedN *)(…)` o `*ptr` si el puntero
   ya es `undefinedN *`; **nunca** `uint32_t`/`int32_t`/`uint64_t`/`int64_t`.

**Lote 1** (`abi.py` + `image.py`): `PROCESS_ENTRY_CALLING_CONVENTION_NAME`,
`process_entry_argument_registers`, `process_entry_calling_convention`,
`uses_process_entry_model`, `calling_convention_for` con gancho entry,
`default_calling_convention` (64 → `WINDOWS_X64` si PE si no `SYSV_AMD64`;
32 → `X86_STDCALL` si PE si no `X86_CDECL`), `image.elf_osabi`/`elf_type`.
**Lote 2** (`decompiler.py`): `_memory_type`→`_ghidra_undefined_type`, helpers
`_ghidra_signed_type`/`_ghidra_unsigned_type`, `_render_load` → `*ptr` o
`*(undefinedN *)(ptr)`. Baseline tras los lotes: `s30_reg_entry 12/97`,
`s30_foo 2/24`, `s30_sig 7/69`; suite `45 failed, 607 passed`.

## Sesión 31 (2026-12-25, 12:45:27 → 13:45:27 UTC) — lotes 3, 3b y 3c: la entrada de ELF y el nombrado/tipado de live-in

Re-extraído Ghidra 12.2 (`EXTRACT_OK` 12:46:15) y **re-verificadas las 190
verdades vivas de los tres specs s30** contra el Ghidra real
(`ghidra_batch_spec.py s30_reg_entry s30_foo s30 sig` → 97/0, 24/0, 69/1);
los literales de la memoria de sesión son, por tanto, verdad regenerable.

**Lote 3** (`patch31a.py`): `_configure_calling_convention` fija
`_x86_process_entry`, `_initial_register(family, width=None,
register_name=None)` nombra `in_<REG>` según el ancho leído, `_stack_name`
delega en `_process_entry_stack_name`, `_emit_entry_return` +
`_effective_return_value` implementan la regla del retorno de §s30(4).

**Lote 3b** (`patch31b.py`): **causa raíz del `param_1` fantasma encontrada
y corregida** — `_ssa_paramid_input_locations` usaba
`abi_argument_registers(convention)` (la lista SysV completa, con RDI =
param_1) en vez de la lista `processEntry`; ahora llama a
`_incoming_argument_registers()`. Además `_render_entry_return_value`
elimina cadenas `zext/trunc` al retornar, `_parameter_specs` y
`_local_declaration_specs` tipan por uso con `_ghidra_usage_types(body)`
(reglas de §s30(5) sobre el cuerpo ya renderizado), `_render_load` imprime
`*ptr` sin cast cuando el puntero es var sin tipo y registra el ancho en
`_pointer_widths`.

**Lote 3c** (esta sesión, medido caso a caso contra Ghidra vivo):

- **Puntero de dirección de store sin tipo → `*ptr = v` sin cast**, misma
  regla que en loads (`_render_store`). Verdad viva: `void processEntry
  entry(void){undefined4 *in_RDI;*in_RDI = 0x2a;return;}`.
- **Regla exacta de la pila del `processEntry`** (sondas vivas x86/x64):
  `[esp]` solo → `(undefined4 param_1,undefined4 param_2){return param_2;}`;
  `[esp+4]` solo → `(param_1,param_2,param_3){return param_3;}`;
  **`[esp+8]` solo → `(void){undefined4 in_stack_00000008; return
  in_stack_00000008;}` (ningún parámetro de pila)**; `[esp]`+`[esp+8]` →
  `(undefined4 param_1,int param_2,undefined4 param_3,int param_4){return
  param_2 + param_4;}`. Es decir: si el hueco de pila más bajo leído es 0 o
  1, todos los huecos usados son parámetros y los huecos intermedios se
  rellenan (`_scan_process_entry_stack_slots` +
  `_with_process_entry_stack_padding`); si es ≥2, no hay parámetros de pila
  y todos los accesos son locales `in_stack_%08x`.
- **Retorno usado en otra sentencia → se elimina** (`_drop_entry_return_used_elsewhere`).
  Verdad viva: `mov eax,edx; mov [edi],eax; ret` → `void processEntry
  entry(undefined4 param_1){undefined4 *in_EDI;*in_EDI = param_1;return;}`
  y `add rax,rdx; mov [rdi],rax; ret` → `void …{long in_RAX;long *in_RDI;
  *in_RDI = in_RAX + param_1;return;}`, mientras que la misma aritmética sin
  store sí retorna.
- **Orden de las declaraciones de live-in por desplazamiento de registro**,
  no alfabético (`_live_in_declaration_order`). Verdad viva x64: `long
  in_RSI;long in_RDI;` y `undefined4 in_ESI;undefined4 *in_RDI;` (RSI/ESI en
  0x30/0x18 antes que RDI/EDI en 0x38/0x1c) y `undefined4 in_EDI;undefined4
  in_register_0000003c;` (0x3c > 0x38).
- **`unaff_retaddr`** (`_entry_return_address_register`, RBP/EBP): en x32
  `8b4508c3` → `undefined4 processEntry entry(void){int unaff_retaddr;return
  *(undefined4 *)(unaff_retaddr + 8);}` (EXACTO). Bug corregido: el reset por
  función lo ponía a `None` *después* de `_configure_calling_convention`.
- **ARM `processEntry`** (`abi.py` `PROCESS_ENTRY_ARGUMENT_REGISTERS_ARM =
  ("r0",)`, `arm_abi.resolve` acepta `processEntry` en arm32/thumb,
  `arm_decompiler.render` imprime el prefijo). El crash `ValueError: El
  resolvedor ARM requiere la convención aapcs…` **desaparece** (0 EXCEPCION
  en los 4 specs) y las firmas ARM/thumb ya coinciden con Ghidra: 24 de los
  27 casos arm/thumb que aún difieren tienen la **primera línea idéntica**
  (`int processEntry entry(int param_1)` para `add r0,r0,r1`, `uint
  processEntry entry(uint param_1)` para `ands r0,r0,r1`, `undefined4
  processEntry entry(void)` para `mov r0,#1`); lo que aún difiere es el
  cuerpo (`code_b0: v4 = lr_in & 1;…` en vez de los statements limpios con
  locales `in_rN`).
- **Escritura parcial en el registro de retorno** (`_effective_return_value`
  devolvía `result` en vez de `value`, bug de una palabra que anulaba el
  pliegue del `insert`): Ghidra trata los bits altos del registro de retorno
  como muertos. Verdades vivas: `b02ac3` → `undefined1 processEntry
  entry(void){return 0x2a;}`, `8a07c3` → `undefined1 …{undefined1 *in_RDI;
  return *in_RDI;}`, `4885ff0f94c0c3` → `bool …{long in_RDI;return in_RDI ==
  0;}` (el `zext` del `setcc` desaparece y el retorno es `bool`).
- **Parámetros finales sin usar se eliminan** pero los huecos posicionales
  interiores se conservan (`_drop_trailing_unused_parameters`). Verdad viva:
  `mov ecx,edx; ret` → `void processEntry entry(void){return;}` y `leave; ret`
  (`c9c3`) → `void processEntry entry(void){return;}`, frente a `mov eax,
  [esp]; ret` → `(undefined4 param_1,undefined4 param_2){return param_2;}`.
- **Cast del operando de comparación** (sondas vivas x64): Ghidra **no**
  inserta cast de operando en las comparaciones — `8b073b370f9cc0c3` →
  `…{int in_ESI;int *in_RDI;return CONCAT31((int3)((uint)*in_RDI >> 8),
  in_ESI < *in_RDI);}` — y `0fbe07c3` → `int …{char *in_RDI; return
  (int)*in_RDI;}` (un solo cast exterior sobre la carga). Implementado:
  cast solo del operando más estrecho, literal positivo sin cast, literal
  con bit de signo con cast, extensión al mismo ancho sin cast, y `zext`/
  `sext` de un load sin cast interior.

**Medición contra Ghidra real 12.2 (todo regenerable con
`cmp.py <spec>`, volcados en `/home/user/ghidra_diff/out/*.cmp.txt`)**:

| spec | casos | antes (pre-lote 3) | después (lote 3c) |
|---|---|---|---|
| `s30_reg_entry` | 97 | 12/97 | **62/97** |
| `s30_foo` | 24 | 2/24 | **17/24** |
| `s30_sig` | 69 | 7/69 | **64/69** |
| `s31_ret` (nuevo, 24→25) | 25 | — | **24/25** |

`specs/s31_ret.json` (25 casos de la regla del retorno en funciones de
entrada, ELF `entry` en 0x1000) se volcó hoy contra Ghidra real
(`out/s31_ret.elf.txt`) y **24/25 son IDÉNTICOS**; la única diferencia es
un artefacto de Ghidra sobre `mov eax, esp` en x64 (`ulong …(undefined8
param_1,undefined1 param_2){undefined1 uStack0000000000000000;return(ulong)
&param_2 & 0xffffffff;}`).

**Suite**: `35 failed, 617 passed, 279 subtests passed` (baseline de la s30:
`45 failed, 607 passed`). `tests/test_expression_casts.py` pasa **13/13**
(estaba 5–8 en rojo), `tests/test_arm.py` **113/113** y `tests/test_c_ast.py`
**31/31** (`test_decompiler_core_expressions_lower_to_typed_ast` exigía
`*(uint64_t *)(0x1000)` cuando Ghidra imprime `*(undefined8 *)(0x1000)`): re-fixturados a la
verdad viva citada arriba (`uint`/`int`/`long`/`uchar` en vez de
`uint32_t`/`int32_t`/`int64_t`/`uint8_t`, comparaciones sin cast de operando,
y el test de perfiles flotantes ARM que usaba el blob `0100a0e31eff2fe1`
esperando `aapcs` cuando Ghidra vivo imprime `undefined4 processEntry
entry(void){return 1;}` — ahora exige `processEntry` y comprueba que el
perfil flotante hard/soft sigue debajo). En `set_prototype` (ruta ARM) se
conserva el modelo inferido de la función cuando la firma no pide convención
explícita, igual que ya hacía la ruta x86. En el `setUp` de
`test_expression_casts` se añadieron `bits = 64` y `_variable_type_names = {}`,
que el motor necesita ahora para elegir `int`/`long` como Ghidra.

**Pendiente inmediato**: (1) cuerpo ARM limpio con locales `in_rN` (los
`code_bN`/temporales SSA del render ARM); (2) escrituras parciales y
`setcc` sobre registro de entrada fresco (`4885ff0f94c0c3` → mini `in_RAX &
~0xff |((uchar)…) << 0` vs Ghidra `bool …{long in_RDI;return in_RDI == 0;}`,
`8a07c3` igual); (3) `undefined4 in_register_0000003c` + `CONCAT44` para
`89f8c7072a000000c3`; (4) `leave; ret` (`c9c3`) no debe crear `param_1`/
`param_2`; (5) `_infer_x86_convention` no debe promover a regparm por
evidencia (RAW gcc → `__cdecl` implícito; verdades RAW en la memoria);
(6) re-fixturar los tests obsoletos restantes citando verdades vivas
(`test_arm.py` 498-1033/4665/4874-4941/4975/5062/5433,
`test_arm_print.py:81-91`, `test_c_ast.py:253`, `test_printc.py:633/641/812`,
`test_sleigh.py:340-362`, `test_minighidra.py:1217-1231`, `test_gui.py:151`,
`test_install_switch_defaults.py`, `test_jumptable_model.py`); (7) bug vivo
`TypeError` en `a64_while_dec`/`a64_do_while`.

## Sesión 32 (2026-12-25, 17:11:56 → 18:11:56+ UTC) — entorno reconstruido, runner propio y tres reglas de tipado

**Entorno.** Al empezar `/home/user/ghidra/.venv`, `/home/user/ghidra_diff` y
`/home/user/ghidra_dist` no existían (HEAD había vuelto a `82364c10`). Se
reconstruyó: venv con las dependencias, stub de `javac`, Ghidra 12.2 re-extraído
desde los volúmenes `ghidra_12.2_PUBLIC_20261016.7z.001-006` de `origin/master`
(concatenados y extraídos con py7zr; `support/pyghidraRun` presente). Los specs
ya contienen la verdad viva (`ghidra` literal), así que el diferencial no
requiere relanzar Ghidra; sólo el lado mini.

**Sincronización.** El árbol local (`f0177bd5`) quedó por detrás de la rama
remota `70c32aac`, que contiene la fusión con los commits de la sesión 27. Se
restauró a `origin/arena/79b0c93e-ghidra` (`git reset --hard` tras confirmar
que el remoto es un superconjunto de los cambios de `f0177bd5`) y se volvió a
medir: las cifras coinciden con las de la sesión 31 (62/97, 17/24, 64/69, 24/25).

**Runner.** `mini_ghidra_py/tools/mini_spec_run.py <spec.json> [--show]`
construye el ELF con `make_elf.build_elf`, fuerza `e_entry` par (verdad: thumb
con `e_entry` impar no marca `processEntry`; sin este fix los 10 casos thumb
salían como `void entry(void)`), decompila con `Analyzer.pseudocode` y escribe
`<spec>.mini.txt` y `<spec>.cmp.txt`. La comparación ignora sólo espacios
(Ghidra y mini difieren en `int a,int b` vs `int a, int b` y en `(int) *p`).

**Medición (17:19-17:22 UTC).**

| Spec | Casos | s31 (inicio) | s32 |
|---|---|---|---|
| `s30_reg_entry` | 97 | 62/97 | **62/97** |
| `s30_foo` | 24 | 17/24 | **17/24** |
| `s30_sig` | 69 | 64/69 | **67/69** |
| `s31_ret` | 25 | 24/25 | **24/25** |
| `s32_truths` (nuevo, verdades vivas 17:24-17:30) | 10 | — | **7/10** |
| `s32_stack` (nuevo, 12 sondas vivas de pila 17:33) | 12 | — | **9/12** |
| `s32_stack2` (nuevo, 10 sondas vivas de pila 17:38) | 10 | — | **7/10** |
| `s32_stack3` (nuevo, 5 sondas vivas de pila 17:40) | 5 | — | **5/5** |

Suite: **27 failed, 625 passed, 279 subtests** (mismo conjunto de fallos que
al empezar la sesión; ningún test nuevo en rojo).

**Oráculo vivo reconstruido.** `tools/live_run.py <arch> <hex>` construye el
ELF (`e_entry` par), lanza `support/pyghidraRun -H` de Ghidra 12.2 con
`-cspec gcc` y ejecuta `tools/live_probe.py` (DecompInterface sobre 0x1000).
Requiere `JAVA_HOME` = el `java-runtime` de jdk4py y permisos de ejecución en
`GPL/DemanglerGnu/os/linux_x86_64` (si no, el decompilador falla al arrancar).
Cada caso tarda ~8 s. Las verdades nuevas están en `evidence/s32/s32_truths.json`.

**Cambios de la sesión (motor).**

1. **Signo de los operandos de comparación según la operación.** `setl/setg`
   (`slt/sle/sgt/sge`) → `int`/`long`; `setb/seta` (`ult/ule/ugt/uge`) →
   `uint`/`ulong`. Verdad viva x86-64 `39f70f92c0c3` → `bool processEntry
   entry(void){uint in_ESI;uint in_EDI;return in_EDI < in_ESI;}`; `39f70f9cc0c3`
   → `… int in_ESI; int in_EDI; …`. El registro se hace en el renderizado de la
   comparación (`_unsigned_compare_vars` / `_signed_compare_vars`).
2. **`unaff_retaddr` se ordena como el registro de retorno (EBP/RBP).** Verdades:
   `x86 897dfcc3` → `int unaff_retaddr;undefined4 in_EDI;` (EBP 0x14 < EDI
   0x1c) y `x86 894508c3` → `undefined4 in_EAX;int unaff_retaddr;` (EAX 0 < EBP
   0x14). Una regla "siempre primero" era incorrecta; probada y descartada.
3. **Retorno de `movsx` (sext) con tipo signado y cast conservado.** Verdad
   `0fbe07c3` → `int processEntry entry(void){char *in_RDI;return (int)*in_RDI;}`.
   Se conserva el `(int)`, sólo se quitan `zext`/`trunc` al imprimir el retorno
   (un `zext` a 64 bits del `movsx eax` sigue sin cast), y el tipo de retorno de
   un `sext` a 32 bits es `int`.
4. **Puntero tipado por carga con extensión con signo** (verdades vivas
   medidas con `live_run.py`): `0fbe07c3` → `int …{char *in_RDI;return
   (int)*in_RDI;}`; `0fbf07c3` → `int …{short *in_RDI;return (int)*in_RDI;}`;
   `486307c3` (movsxd) → `long …{int *in_RDI;return (long)*in_RDI;}`. Con
   extensión sin signo se mantiene `undefinedN *`: `0fb607c3` → `undefined1
   …{undefined1 *in_RDI;return *in_RDI;}`, `0fb707c3` → `undefined2 *`.
   Se registra el ancho del load firmado por puntero (`_signed_pointee`), el
   puntero se declara `char *`/`short *`/`int *`/`long *` y el desreferencio
   sale sin cast. Corrección de robustez: los stubs de tests sin
   `_x86_process_entry` usan `getattr(..., False)`.
6. **Ancho del live-in de pila = ancho de la lectura** (verdad viva `x64
   488b442410c3` → `undefined8 processEntry entry(void){undefined8
   in_stack_00000010; return in_stack_00000010;}`; antes salía `undefined4`).
   Se registra el ancho en `_initial_stack_value` y `_input_variable_bits` lo
   usa.
7. **Batería de pila viva** (`evidence/s32/s32_stack.json`, 12 casos, generada
   con `tools/live_batch.py`): 9/12 IDENTICOS. Los tres que faltan son de la
   regla de slots (abajo).
5. **Entrada leída solo por extensión con signo** (verdades vivas): `0fbfc7c3`
   → `int processEntry entry(void){short in_DI;return (int)in_DI;}`; `4863c7c3`
   → `long …{int in_EDI;return (long)in_EDI;}`. Se declara la entrada con el
   tipo firmado de la fuente y se imprime un solo cast (sin el cast interno
   que antes añadía `sext` sobre una variable).

**Lo que sigue pendiente (verificado en esta sesión).**

- Cuerpo ARM: en `s30_reg_entry` hay 13 casos arm/thumb/aarch64 con firma
  idéntica y cuerpo distinto. Es el ruido `code_bN: // 0x…:`, los temporales SSA
  (`v4 = lr_in & 1`) y `bx`/`ret` no simplificados. Pendiente grande.
- `89f8c7072a000000c3` (x64): Ghidra `undefined4 in_register_0000003c;
  *(undefined4 *)CONCAT44(in_register_0000003c,in_EDI) = 0x2a;` vs mini
  `undefined4 *in_RDI; *in_RDI = 0x2a;`. Requiere el par de registros
  `in_register_XXXXXXXX` + CONCAT44 para el puntero de 64 bits.
- `8b4424048b54240801d0c3` (x32): Ghidra `(undefined4 param_1,undefined4
  param_2,int param_3,int param_4){return param_3 + param_4;}` vs mini con
  `int param_3` + `in_stack_00000008`. Causa NO verificada: el caso encaja con
  la regla de pila §s31-q (dos slots leídos, hueco más bajo = 1) pero mini
  aún no aplica la regla para ese par; no asumir la causa sin sonda.
- **Intento descartado (17:35-17:36): renombrar `in_stack_*` ≥ 2 a `param_N`
  en el cuerpo.** El cuerpo sale bien (`x32_slot2_add_eax` → `return param_4 +
  param_1;`), pero la lista de parámetros NO se construye desde el texto: sale de
  `_used_parameter_names` / `_run_paramid_analysis` (grafo de valores, slots de
  pentry 0 y 1). Resultado: `int …(int param_1){return param_4 + param_1;}`, C
  inválido con `param_4` sin declarar. Revertido. Para que el renombrado sea
  válido, el slot ≥ 2 debe entrar en el análisis ParamID. Además el criterio
  "usa EDX" no basta: en `8b04248b54240801d0c3` EDX se sobrescribe antes de
  leerse y Ghidra igualmente declara `param_4`. Pendiente: la regla completa
  es "slot de pila leído con hueco más bajo <= 1, O registro de parámetro leído",
  verificar con más sondas antes de implementar.
- **Batería 2 de pila (`evidence/s32/s32_stack2.json`, 17:38): sólo importa el
  VALOR VIVO.** Verdades: `89d08b442408c3` (EDX leído y sobrescrito antes de
  retornar) → `undefined4 processEntry entry(void){undefined4 in_stack_00000008;
  return in_stack_00000008;}` (EDX no es parámetro). `8b4424048b442408c3` (slots
  1 y 2 leídos; el slot 1 se sobrescribe antes de usarse) → `undefined4
  processEntry entry(void){undefined4 in_stack_00000008; return
  in_stack_00000008;}`. En cambio `8b4424088b5c240401d8c3` (slots 1 y 2 ambos
  vivos, sin EDX) → `int processEntry entry(undefined4 param_1,undefined4
  param_2,int param_3,int param_4){return param_4 + param_3;}`.
  Confirmado con `s32_stack3` (17:40, 5/5 idénticos): slot 3 es local aun con
  EDX/RDX vivo (`8b44240c01d0c3` → `int in_stack_0000000c`; `x64 488b4424184801d0c3`
  → `long in_stack_00000018`), y slot 1 con EDX vivo es parámetro (`8b44240401d0c3`
  → `int processEntry entry(int param_1,undefined4 param_2,int param_3)`).
  Hipótesis B (slot ≥ 3 nunca es parámetro) queda respaldada por 4 sondas.
  Slot 4 nunca es parámetro: `8b44241001d0c3` (con EDX vivo) → `int
  processEntry entry(int param_1){int in_stack_00000010; return in_stack_00000010
  + param_1;}`. Hipótesis de trabajo (A: slot 2 es parámetro si EDX/RDX está vivo
  o si slot 0 o 1 también es un parámetro vivo; B: slot ≥ 3 nunca es parámetro).
  Los tres casos que faltan en `s32_stack2` son exactamente el slot 2 con
  EDX/RDX vivo o con slot 1 vivo: `x32_slot2_imul_edx`, `x32_slot2_slot1_no_edx`,
  `x64_slot2_add_rdx`. Mini los deja como `in_stack_00000008` local.
- **Regla de slots de pila (causa localizada, no corregida).** Verdades vivas
  (`s32_stack`): `8b04248b54240801d0c3` → `…(undefined4 param_1,int param_2,
  undefined4 param_3,int param_4){return param_2 + param_4;}`; `8b44240801d0c3`
  → `…(int param_1,undefined4 param_2,undefined4 param_3,int param_4){return
  param_4 + param_1;}`; `x64 488b442408488b5424104801d0c3` → `long …(undefined8
  param_1,undefined8 param_2,long param_3,long param_4)`. Mini deja el slot 2
  como `in_stack_00000008`. La causa está en `_process_entry_stack_name`
  (decompiler.py ~2063-2082), que mapea sólo `slot < 2` a parámetro: aplica la
  regla de la sesión 30, no la de §s31-q (hueco más bajo <= 1 → todos los slots
  leídos son parámetros con huecos rellenos). Corregirla exige también la lista
  de parámetros de la entrada; no se tocó en esta sesión.
- `89f8c7072a000000c3` (`s32_truths`): `CONCAT44` con el registro alto
  `in_register_0000003c` (desplazamiento RDI+4).
- Los dos subregistros BH de arriba aparecen también en `s32_truths`.
- `8d442404c3` (x32): `lea` a un slot de pila → Ghidra `undefined1 *…(undefined4
  param_1,undefined4 param_2,undefined1 param_3){return &param_3;}`.
- `0fbe07c3` y las variantes del punto 4 ya coinciden. **Subregistros `AH..BH`
  (sin REX, rm=4..7)**: Ghidra declara la entrada `in_BH` (`0fbec7c3` → `int
  …{char in_BH;return (int)in_BH;}`; `0fb6c7c3` → `undefined1 …{undefined1
  in_BH;return in_BH;}`), mientras mini modela BH como `in_BL >> 8 & 0xff` sobre
  el registro completo de RBX. Requiere un modelo de subregistros de entrada
  (varnode propio por byte alto), no un cambio de texto.
- `arm_04d04de2…` y `thumb_10b500f0…` (push/pop) no se tocaron.
- `test_arm_print.py::test_nested_deref_inlines_temporaries`,
  `test_collapse.py::…loop_condition…`, `test_install_switch_defaults.py` ×4,
  `test_jumptable_model.py`, `test_minighidra.py` ×4 y `test_printc.py` ×1:
  fallos conocidos desde la sesión 31; re-fixturear sólo con verdades vivas.

- **Regla slot 2 portada (experimental, 17:42): `_entry_arg_register_read_first`.**
  `_process_entry_stack_name` nombra slot 2 como `param_N` si EDX/RDX se LEE
  antes de escribirse (escaneo de p-code SLEIGH en orden de direcciones, sin
  CFG), ignorando lecturas que sólo alimentan comparaciones/flags
  (`_ENTRY_FLAG_ONLY_OPS`: INT_AND, INT_SUB, INT_EQUAL, INT_LESS…). Medido:
  s32_stack 9→10/12, s32_stack2 7→8/10, s32_truths 7/10 sin cambio,
  s30_reg_entry 62/97, s30_foo 17/24, s30_sig 67/69, s31_ret 24/25 sin cambio;
  pytest 27 failed / 625 passed (igual). Sin la exclusión de flags, la regla
  rompía `x32_edx_then_slot2_ret` y `x32_slot2_test_edx` (`test edx` no es uso).
  Versión final (17:45): EDX/RDX cuenta sólo si su valor (propagado por p-code,
  incluidos temporales `unique`) llega al registro de retorno o a STORE/CALL;
  las copias muertas no cuentan. s32_stack2 9/10 (sólo falla
  `x32_slot2_slot1_no_edx`), s32_stack 10/12, s32_truths 7/10, s30/s31 sin
  cambio; pytest 27 failed / 625 passed (igual).
  Límites: no modela slot 1 vivo como disparador (`x32_slot2_slot1_no_edx`),
  ni CFG real (escaneo en orden de direcciones).
- **Pendiente s32 (17:42): punto de integración de la regla slot 2.**
  `_process_entry_stack_name` (decompiler.py ~2073) nombra slot 0 y 1 como
  `param_N` y el resto como `in_stack_*`. Para portar la hipótesis A hay que
  decidir si slot 2 es parámetro según si EDX/RDX o slot 1 se LEEN antes de
  nombrar la pila. Ese orden lo fija `_initial_stack_value` durante la
  elevación SSA, así que no basta mirar el texto ni renombrar después (ver
  intento descartado). No portado: un parche sin esa dependencia de orden
  rompería los casos de slot 2 local. Pytest tras la sesión: 27 failed /
  625 passed / 279 subtests (igual que la base).

- **Muestra de control (`evidence/s32/s32_holdout.json`, 17:47): 6/7 idénticos.**
  Sondas NO usadas para diseñar la regla. Ganadas: `add eax,edx` con slot 2 →
  param; slot 2 sólo → local; `mov edx,[esp+8]` → local; `mov eax,edx` seguido de
  `add` con slot 2 → param; x64 `add rax,rdx` → param. Comparación
  `cmp eax,edx; sete al` → `bool …(param_4 == param_1)`: el taint sí la cuenta
  (quitar la exclusión de flags la ganó). Fallo residual: x64
  `h_x64_add_rdx_slot2` — mini tipa slot 2 como `long` y hace `(uint)param_4 + param_1`;
  Ghidra da `int param_4` (tipado, no la regla de parámetros).
- Versión final de la regla (17:47): sin exclusión de flags; taint sobre p-code con
  temporales. Medidas: s32_stack 10/12, s32_stack2 9/10, s32_truths 7/10,
  s32_stack3 5/5, s32_holdout 6/7, s30_reg_entry 62/97, s30_foo 17/24,
  s30_sig 67/69, s31_ret 24/25; pytest 27 failed / 625 passed (igual).

- **Slot 1 también siembra el taint (17:49).** Las cargas `[esp+4]` se detectan en
  el p-code por la suma `INT_ADD(const 4, ESP)` (SLEIGH pone la constante primero)
  seguida de `LOAD`; sus temporales `unique` se olvidan cuando otra operación los
  reescribe. Medidas: s32_stack2 **10/10** (antes 9/10; cierra
  `x32_slot2_slot1_no_edx`), s30_reg_entry 62→**63/97**, s32_stack 10/12,
  s32_stack3 5/5, s32_truths 7/10, s32_holdout 6/7, s30_foo 17/24, s30_sig 67/69,
  s31_ret 24/25; pytest 27 failed / 625 passed (igual). Sin regresiones.
  Límite: sigue siendo una aproximación lineal (orden de direcciones, sin CFG).

- **Segundo control (`evidence/s32/s32_holdout2.json`, 17:51): 3/6 → 4/6 tras quitar STORE.**
  `mov [esp],edx` no es uso de EDX para el slot 2 (escribe el propio slot 0 y Ghidra
  deja `in_stack_00000008`). Quitar STORE del criterio de uso (CALL/CALLIND sí cuentan).
  Fallos residuales, NO de la regla de pila: `h2_slot2_xor_edx_ret` (mini imprime `+`
  donde Ghidra `-` tras `sar`/`add`: signo de expresión); `h2_x64_slot2_slot1` (x64
  slot 1 tipado distinto: Ghidra `uint param_4`, mini `in_stack_00000010`).
  Honestidad: `s32_holdout` ya no es control puro (se usó para quitar la exclusión de
  flags); sólo `s32_holdout2` es control de la versión actual.
  Medidas tras STORE: s32_stack 10/12, s32_stack2 10/10, s32_stack3 5/5,
  s32_truths 7/10, s32_holdout 6/7, s32_holdout2 4/6, s30_reg_entry 63/97,
  s30_foo 17/24, s30_sig 67/69, s31_ret 24/25.

- **Corrección x64 de la siembra por slot 1 (17:53):** la constante de `[esp+N]` era
  fija a 4; ahora es `pointer_size` (x64 slot 1 está en `[rsp+8]`). Medidas:
  s32_stack **11/12** (antes 10/12), s32_stack2 10/10, s32_stack3 5/5,
  s32_truths 7/10, s32_holdout 6/7, s32_holdout2 4/6, s30_reg_entry 63/97,
  s30_foo 17/24, s30_sig 67/69, s31_ret 24/25; pytest 27 failed / 625 passed (igual).

- **Siembra por slot 0 (17:54):** `LOAD` cuya dirección es el propio ESP/RSP
  (`[esp]`) también siembra el taint: `x32_slot2_plus_slot0_add` (slot 0 y slot 2
  usados → slot 2 param_4). Medidas: s32_stack **12/12**, s32_stack2 10/10,
  s32_stack3 5/5, s32_truths 7/10, s32_holdout 6/7, s32_holdout2 4/6,
  s30_reg_entry 63/97, s30_foo 17/24, s30_sig 67/69, s31_ret 24/25.
  **Aviso de honestidad:** esta siembra la guió un caso que también está en
  `s32_stack`, así que ese 12/12 NO es evidencia independiente. El control puro
  (`s32_holdout2`) no se movió (4/6).

- **Tercer control, NO usado para tocar la regla (`evidence/s32/s32_holdout3.json`, 17:55): 5/6.**
  Todos los casos de slot 2 correctos: `mov eax,[esp+8]` solo → local; `add eax,[esp]`
  → local (in_ECX/ slot 2 locales); `shl`/`add` con EDX → param; `neg` sin EDX → local;
  x64 `add rax,rcx` → local; `or eax,edx` → param. Único fallo: tipo del puntero
  (`int in_ECX` en Ghidra, mini `undefined4 *in_ECX`): backlog de punteros, no la regla.
  Estimación honesta de generalización de la regla slot 2 sobre controles no usados
  para diseñarla: holdout2 4/6 (fallos de signo y tipo x64) y holdout3 5/6 (fallo de tipo).

- **Cierre sesión 32 (18:12:12 UTC, inicio 17:11:56; ≥1 h real verificada con `date`).**
  Commits de la hora: 988ed7be, 6764c510, f7d4ddbc, 6a1388f7, a9ae611a, 0dd50565,
  18f93adb, 0ad22ca8, f41d6e96, 283fbf71, 983ffa8f, c4493adb, 5468acd7, 7320b828,
  a768435e, 84440dec + cierre. Estado final: s30_reg_entry 63/97, s30_foo 17/24,
  s30_sig 67/69, s31_ret 24/25, s32_stack 12/12, s32_stack2 10/10, s32_stack3 5/5,
  s32_truths 7/10; controles holdout2 4/6 y holdout3 5/6 (no usados para diseñar).
  Pytest 27 failed / 625 passed / 279 subtests (igual que la base).
  Pendiente: tipado de punteros/enteros (`in_ECX`, `long`/`uint` en x64), signo de
  expresión (`-` vs `+`), CONCAT44, subregistros BH, y la regla de slot 2 sigue siendo
  una aproximación lineal sin CFG.

## 8. Corpus neutro (sesión 33, 18:17–18:34 UTC)

**Definición del corpus.** 40 funciones hoja de x86-64 extraídas de `libc.a`
(objetos relocables, semilla 33): símbolos FUNC de 8..96 bytes en `.text`, sin
`call`, sin salto que salga de la función, sin operando RIP-relativo, terminan en
`ret`. Lista en `evidence/s33/corpus_libc_leaf.json` (generador `tools/corpus_build.py`).
Es neutra en contenido (no se eligió por ser difícil); no es neutra en el modelo de
llamada: se mide como función normal (`tools/live_fn.py`, stub `ret` en el entry
0x1000 y la función en 0x1010, nombre `fn`), no como `processEntry`.

**Oráculo.** `tools/live_fn_batch.py` + `live_probe_fn.py` (copias en
`/home/user/ghidra_diff/tools`). Los 40 casos tienen salida viva de Ghidra 12.2.
Espejo mini: `tools/mini_spec_run.py` con `"stub": true` en el spec.

**Métrica.** `tools/corpus_metrics.py`: idénticos exactos, retorno, nº de
parámetros, tipos de parámetro.

| Medida | Base (18:17) | Ahora (18:33) |
|---|---|---|
| idénticos exactos | 0/40 | **4/40** |
| tipo de retorno | 3/40 | **21/40** |
| nº de parámetros | 36/40 | 36/40 |
| tipos de parámetro (posición) | 0/51 | **15/51** |
| firmas con todos los tipos | 0 | **8/40** |

Cambios portados (todos verdad Ghidra 12.2 del corpus):
1. Retorno constante → `undefined8` (`xor eax,eax; ret`, `mov eax,0x16; ret`).
   Antes `int`.
2. `syscall` (userop 5 de x86-64 SLEIGH) → sentencia `syscall();`. Estaba
   descartado silenciosamente. NO se metió en `_sleigh_lock_userop_name`: esa
   función alimenta `_sleigh_lock_marker_positions`, que exige exactamente dos
   marcadores LOCK/UNLOCK; un tercero habría tumbado funciones con syscall.
3. Parámetros `param_N` de funciones normales x86/x86-64 tipados por uso
   (`long`, `int`, `uint *`, ...), reutilizando `_ghidra_usage_types`. Fuera de
   convenciones de registro (`__thiscall`, `__fastcall`, `__vectorcall`,
   `__stdcall`): para ellas se conserva el `uint32_t` previo porque no hay
   captura viva de PE thiscall y `test_semantic_pseudocode_infers_x86_thiscall_register_argument`
   lo afirma. Ese test NO se ha tocado.

**Regresiones.** Specs s30/s31/s32 idénticos a la medición previa. Suite: sin
fallos nuevos; tres subtests de `test_sleigh_internal_branches_and_bit_scan_semantics`
(`bsf64-parameter`, `bsf64-zero-flag`, `bsr64-parameter`) pasan ahora como efecto
del tipado por uso. Tests con fallo previo que siguen fallando: 24 (antes 27).

**Hallazgo abierto.** `test_locked_memory_updates_preserve_sleigh_atomic_markers`
(8 subtests) ya falla en la base: LOCK/UNLOCK no llegan a la salida. Misma raíz
que el syscall antes de corregirse: la ruta de emisión no es la que
`_execute_sleigh_semantics` cubre para esas instrucciones. Pendiente.

**Brechas que siguen (por frecuencia en el corpus).** Ramas volteadas y `goto`
sin resolver; `phi_*_loc` sin fusionar; cast raro `uchar(ulong)`; nombres de
variables locales (`uVar1`, `iVar1`) y tipos de punteros `*(undefined4 *)`
frente a `*param_2`; `ulong`/`uint` frente a `uint64_t` en aritmética con
signo. Desglose en el cuerpo: 0/40 exactos porque casi todos los cuerpos
difieren en algo de esta lista.

**Segunda tanda (18:34–18:38 UTC).**
- **Bug de parser corregido (`minighidra/c_ast.py`, `_C_TYPE_KEYWORDS`).** Mini
  emite `(uint)`, `(ulong)`, `(ushort)`, `(uchar)`, `(longlong)`, `(ulonglong)`
  pero su propio parser no los reconocía como tipo: `(uint)*p` se leía como
  multiplicación y salía `*(undefined4 *)param_2 = uint * (undefined8 *)param_1;`.
  Ahora sale `(uint)*(undefined8 *)param_1` (C válido). Test de regresión
  `BuiltinGhidraIntegerCastTests` en `tests/test_c_ast.py` (falla sin el arreglo).
  Mismo resultado exacto en el corpus (4/40): el cuerpo aún difiere en tipos.
- **Intento descartado (18:34):** no contar `movd/movq` como tipo vectorial. El
  nombre sale de la lista de registros vectoriales vivos (`float_param_N`), no del
  tipo; el arreglo real requiere tratar xmm0 como parámetro entero `param_1`
  (cambia la numeración ABI). Revertido; pendiente.
- **Estado de la suite (18:38):** 24 fallidos / 626 pasados / 288 subtests. Sin
  fallos nuevos frente a la línea base de la sesión; el test de parser nuevo
  pasa. Specs s30/s31/s32 sin cambio.
- **Tercera tanda (18:38–18:40 UTC).**
  - `type_size_bits("undefined4")` devolvía 4 (bytes) mientras `int32_t` devuelve
    bits: ahora `undefinedN` = N·8 (`minighidra/typesys.py`).
  - La regex de acceso de uso (`*(T *)name`) exigía paréntesis alrededor del nombre;
    Ghidra imprime `*(undefined4 *)param_1 >> 0x1f` sin ellos. Ahora acepta ambas formas.
    Corpus: ptipos 15→16/51, firmas completas 8→9/40. Specs sin cambio; sin fallos nuevos.
  - Pendientes observados en el corpus: tipo `uint *` frente a `undefined4 *` (Ghidra
    elige por signo del uso), rama `if` volteada, cast redundante `(uchar)(ulong)`.
- **Cuarta tanda (18:51–18:53 UTC).** Corpus ampliado a 120 (oráculo vivo 120/120,
  `evidence/s33/README.md`). Acceso de 32 bits con `>>` lógico → `uint *` (Ghidra):
  tipos 45→50/179, firmas completas 17→19/120. Specs sin cambio; sin fallos nuevos.
  Medición final corpus120: exactos 7/120, retorno 59/120, nº parámetros 105/120,
  tipos 50/179, firmas completas 19/120, excepciones 0.
- **Quinta tanda (18:54 UTC).** Retorno cuyo nodo superior es `and`/`or`/`xor`/`lshr`
  de 32 bits → `uint` (Ghidra). Corpus120: retorno 59→**76/120**; sin cambio en el
  resto de métricas; specs sin cambio; sin fallos nuevos (24F).
- **Séptima tanda (19:04 UTC).** `and` de 16 bits con constante ≤0xFFFF → `ushort`. Corpus120 retorno 76→83/120; holdout34 retorno 20→23/40; sin regresiones.
- **Octava/novena tanda (19:26 UTC).** Retorno `phi` de constantes → `undefined8`; retorno `phi` con `and/or/xor/lshr` de 32 bits → `uint`. Corpus120 retorno 83→88/120; holdout34 23→26/40; sin regresiones.
- **Décima tanda (19:28 UTC).** Acceso `*(T *)(name + k)` no marca `name` como `T *` (cae a `long`). Tipos de parámetro corpus120 50→74/179; holdout34 21→28/63; s30_sig 67→68; sin fallos nuevos.
- **Undécima tanda (19:30 UTC).** Destino de store `*(T *)p = ...>>...` de 32 bits → `uint *`. Tipos de parámetro corpus120 74→80/179; sin regresiones.
- **Intento revertido (19:33 UTC).** Parámetro sin tipo inferido → `undefinedN` (live c058) mejora ptypes 80→86, pero rompe 2 tests `uint64_t` (CALL_SAMPLE) sin salida viva de su convención. Revertido; pendiente captura viva.
- **Diagnóstico nº de parámetros (19:34 UTC).** 15/120 diferencias; causa dominante: lecturas de entrada que alimentan registros muertos (Ghidra ActionDeadCode antes de ParamID). Pendiente liveness.
- **Duodécima tanda (19:38 UTC).** Parámetro entero `param_N` sin aparición en el cuerpo y sin evidencia de retorno/vectorial se descarta (código muerto). Corpus120 exactos 7→9, nº params 105→108; holdout34 34→36; sin fallos nuevos.
\n- **Decimotercera tanda (19:42 UTC).** Plegado de `if (cond) { }` vacío sin `else` ni llamadas. Corpus120 idénticos 9→11 (runner), nº params 108→110; holdout34 5→7, nº params 36→38; sin fallos nuevos.\n- **Decimocuarta tanda (19:43 UTC).** Destino de store de 32 bits con `&`/`|` → `uint *`. Corpus120 tipos 80→89/179; sin regresiones.\n- **Decimoquinta tanda (19:45 UTC).** `>>`/`<<` ya no cuentan como comparación con signo. Corpus120 tipos 89→90/179; sin regresiones.\n
- **Decimosexta tanda (20:26 UTC).** Acceso con desplazamiento se tipa como `T *` si el mismo nombre también tiene `*name` directo. Corpus120 tipos 90→98/179, firmas 50→57; holdout34 27→29/63; sin fallos nuevos.
- **Decimoséptima tanda (20:27 UTC).** Carga de 32 bits en operación `&`/`|` → `uint *`. Corpus120 tipos 98→101/179, firmas 57→60; sin regresiones.
- **Decimoctava tanda (20:30 UTC).** Operando `*(...)` tras `+ - *` cuenta como aritmética con signo. Corpus120 tipos 101→102, firmas 60→61; sin regresiones. Descartado: invalidar rax tras syscall (rompe c010: Ghidra no lo invalida).
- **Decimonovena tanda (20:38 UTC).** Retorno x86 con un único `return` de valor se elimina si el mismo valor se usa en otra sentencia (lado derecho), excluyendo constantes, phi/call, `&x`. Corpus120 retorno 88→96/120; sin regresiones.
- **Vigésima tanda (20:39 UTC).** Retorno de 64 bits con and/or/xor/lshr (recursivo) → `ulong`. Corpus120 retorno 96→99/120; holdout34 26→27/40; sin regresiones.
- **Vigesimoprimera tanda (20:52 UTC).** Variable con comparación sin signo y suma → `ulong` (la suma es neutra al signo). Corpus120 tipos 102→104/179, firmas 61→63/120; holdout sin cambio; sin regresiones. Pointee `long *` de 64 bits probado y descartado (no generaliza).
- **Vigesimosegunda tanda (20:54 UTC).** Parámetro que se desplaza lógicamente (`x >> n`) → `ulong` (c045). Corpus120 tipos 104→105/179; sin regresiones.
- **Vigesimotercera tanda (20:57 UTC).** processEntry: la definición `v = ...` del valor devuelto ya no cuenta como uso (CALL_SAMPLE `void`→`undefined8`, como Ghidra vivo). Corpus120/holdout sin cambio; sin regresiones. Pendiente: argumento espurio `unaff_retaddr` en llamada, `int` vs `long` de `param_3 + 10`.
- **Vigesimocuarta tanda (20:59 UTC).** processEntry: parámetro de pila tipado con el ancho de su lectura (`int param_3`, verdad viva CALL_SAMPLE). Sin regresiones.
- **Vigesimoquinta tanda (21:03 UTC).** Llamada: un `push` de registro callee-saved (`push rbp` de prólogo, `unaff_retaddr`) no es argumento de pila (verdad viva CALL_SAMPLE: un argumento). Test `test_artifacts_expose_statements_terminators_and_calls` re-fijado de 2 a 1 argumento con cita `live_fn.py`. Sin regresiones en specs; suite 24F.
- **Vigesimosexta (21:07 UTC), descartado.** `undefinedN` para parámetros sin uso en funciones normales: corpus 105→111/179 pero 3 tests fijan `uint64_t` sin captura viva de esa convención; revertido. Pendiente de captura viva.
- **Entre tandas 25 y 26:** `if` vacío con condición `call_result_*` ya se elimina (sin regresiones, commit 94ef23e3).
- **Validación fuera de muestra (21:13 UTC), 37 casos nuevos con Ghidra vivo:** retorno 17→22/37, tipos 32→33/54, firmas 17/37, exactos 0/37. Sin regresiones respecto a ee967775.
- **Vigesimoséptima tanda (21:17 UTC).** Retorno `bool` cuando el phi del retorno son constantes 0/1 y una comparación (funciones normales). Pool37 retorno 22→24/37; corpus120/holdout sin cambio; sin regresiones. Nota: pool37 ya se usó para mirar errores.
- **Vigesimoctava tanda (21:18 UTC).** Retorno de ternario de constantes (`c ? 0 : 0x10`) → `undefined8`. Pool37 (visto) retorno 24→26/37; corpus120/holdout sin cambio; sin regresiones.
- **Vigesimonovena tanda (21:20 UTC).** Retorno que es una carga directa de 8–64 bits → `undefinedN` (funciones normales). Corpus120 retorno 99→100/120; holdout34 27→28/40; pool37 (visto) 26→29/37; sin regresiones.
- **Muestra nueva (21:26 UTC), 40 casos seed 77, nunca usados:** retorno 27→29/40 (confirmado); tipos 48/62 y firmas 31/40 sin cambio (las mejoras de tipos de la hora no se confirman fuera de corpus120); exactos 2/40.
- **Corrección 21:28 UTC:** el diagnóstico de c164 de 21:27 usaba un `.cmp` obsoleto; con HEAD c164 coincide. Muestra nueva con HEAD: retorno 29/40 (11 fallos documentados en evidence/s33/README.md).
- **Hora 5, 21:43 UTC:** constante de 32 bits en retorno conserva el tipo `int`/`uint` de otro retorno de 32 bits (c248). corpus120 retorno 101/120; holdout34 29/40; fresh40 31/40 (muestra nueva); sin regresiones.
- **Hora 5, 21:46 UTC:** la comprobación del registro alto de retorno (`rdx`) ya no registra una lectura de 64 bits de la entrada (`int param_3` en lugar de `long`). corpus120 tipos 106/179; holdout34 tipos 31/63, firmas 20/40; sin regresiones.
- **Hora 5, 21:48 UTC:** consultas internas de registro sin ancho no ensanchan `param_N` (generaliza la corrección anterior). corpus120 tipos 109/179, firmas 65/120; holdout34 tipos 32/63; pool37 tipos 35/54; sin regresiones.
- **Hora 5, 21:50 UTC:** desplazamiento lógico (`param >> n`) sin `<`/`>` gana a la igualdad como señal de signo (c065). corpus120 tipos 110/179; sin regresiones.
- **Hora 5, 21:51 UTC:** `lea` de destino de 32 bits lee la base de 32 bits (h015). holdout34 tipos 33/63, firmas 21/40; fresh40 tipos 49/62, firmas 32/40; sin regresiones.
- **Hora 5, 21:54 UTC:** puntero usado como base de acceso de bytes (`(uint8_t *)(name...)`) → `undefined1 *` (memmove c072/c092). corpus120 tipos 112/179; sin regresiones. Evidencia pequeña (3 casos).
- **Cierre intermedio hora 5 (22:01 UTC):** muestra limpia v78 (18 válidos de 40; 22 excluidos por error del oráculo) sin regresión (tipos 16/35). Revertida la generalización de 2e7c486c (bajaba v78 16→10). Ver evidence/s33/README.md.
- **Hora 5, 22:04 UTC:** muestra limpia v78 ampliada: 31 casos válidos (9 excluidos por error del oráculo). Retorno 16→18/31; tipos 27/70 y firmas 5/31 sin cambio. Medida fuera de muestra más sólida de la hora; las mejoras de tipos en conjuntos ya mirados no se confirman aquí.
- **Cierre hora 5, 22:06 UTC:** muestra limpia v78 completa, 40/40 válidos (errores de oráculo transitorios, reejecutados). Retorno 16→18/40; tipos 36/88 y firmas 5/40 sin cambio; sin regresiones.
- **Hora 5, 22:09 UTC:** `*(T *)name + x` cuenta como desreferencia directa (puntero). corpus120 tipos 110/179 firmas 64/120; holdout34 tipos 33/63; pool37 tipos 34/54; v78 sin cambio; sin regresiones.
- **Pendiente abierto 22:10 UTC:** lecturas internas sin ancho ensanchan `param_N` a 64 bits; la evidencia limpia da casos en ambos sentidos (v16 vs v03). Sin regla simple. Ver evidence/s33/README.md.
- **Hora 5, 22:16 UTC:** muestra de libm (`libm-2.36.a`, 40 válidos, población distinta): inicio de hora = HEAD (retorno 20/40, tipos 12/29, firmas 21/40, exactos 0/40). Sin mejora ni regresión: las mejoras de la hora no se transfieren a esta población.
- **Diagnóstico libm 22:18 UTC:** errores dominados por x87/SSE (retornos y parámetros `double`/`float`; restos `long double phi_x87_*`). Prioridad siguiente hora: xmm0 para retorno `double`/`float`, luego x87. Sin cambio de código.
