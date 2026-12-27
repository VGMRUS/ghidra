# Corpus neutro s33: funciones hoja de libc.a frente a Ghidra 12.2 vivo

- Corpus: `corpus_libc_leaf120.json` (120 funciones x86-64, semilla 33, generador
  `tools/corpus_build.py` sobre los objetos de `libc.a`). `corpus_libc_leaf.json`
  son las primeras 40 del mismo muestreo.
- Oráculo: Ghidra 12.2 vivo con `tools/live_fn.py` / `live_probe_fn.py`
  (stub `ret` como entry en 0x1000, función en 0x1010, nombre `fn`). Es modelo
  de función normal, NO `processEntry`.
- Espejo mini: `tools/mini_spec_run.py` con `"stub": true`.
- Specs: `s33_corpus.json` (40) y `s33_corpus120.json` (120; las salidas vivas
  están embebidas en el spec, no hace falta reejecutar el oráculo).
- Métricas: `tools/corpus_metrics.py <spec>`.

Regenerar la comparación:

    .venv/bin/python tools/mini_spec_run.py evidence/s33/s33_corpus120.json
    .venv/bin/python tools/corpus_metrics.py evidence/s33/s33_corpus120.json

## Resultados (18:55 UTC, tras los cambios de s33)

| Medida | 40 casos | 120 casos |
|---|---|---|
| idénticos exactos | 4/40 | **7/120** (5,8 %) |
| tipo de retorno | 21/40 | **76/120** (63 %) |
| número de parámetros | 36/40 | **105/120** (88 %) |
| tipos de parámetro (por posición) | 16/51 | **50/179** (28 %) |
| firma con todos los tipos | 9/40 | **19/120** (16 %) |
| excepciones de mini | 0 | 0 |

Base de la sesión (18:17, antes de tocar nada): 0/40 exactos, retorno 3/40,
parámetros 36/40, tipos 0/51.

Lectura honesta: el número exacto es bajo porque casi todos los cuerpos difieren
en estructura (ramas volteadas, `goto`, `phi` sin fundir), nombres de locales
(`uVar1`, `iVar1`) y tipos de puntero. El corpus sí es neutro en contenido
(no se eligió por dificultad), pero sólo cubre funciones hoja.

## Validación fuera de muestra (19:02 UTC)

Lote nuevo de 40 funciones (semilla 34, excluidas las 120 anteriores), no usado
para ajustar ninguna regla: `corpus_holdout34_40.json`, spec `s33_holdout34.json`.
Motor base = commit `57236b9b` (antes de la sesión 33), mismo runner
(`mini_spec_run.py` con `stub`).

| Medida | Base 57236b9b | Motor actual |
|---|---|---|
| idénticos exactos (runner) | 0/40 | **5/40** |
| tipo de retorno | 8/40 | **20/40** |
| número de parámetros | 34/40 | 34/40 |
| tipos de parámetro (posición) | 0/63 | **21/63** |
| firma con todos los tipos | 5/40 | **9/40** |

Nota: `corpus_metrics.py` normaliza espacios de otra forma y cuenta 4 exactos
donde el runner cuenta 5; las cifras de arriba son del runner.

## Séptima tanda (19:04 UTC): `and` de 16 bits → `ushort`

Regla: retorno de 32 bits cuyo `and` tiene una constante ≤ 0xFFFF y un operando
de 16 bits (`movzx eax, word [..]; and eax, 0x800; ret`) → `ushort` (verdad Ghidra
c023). Corpus120: retorno 76 → **83/120**; tipos 50/179 y firmas 19/120 sin cambio.
Lote fuera de muestra (40): retorno 20 → **23/40**. Specs s30/s31/s32 sin cambio;
suite 24F sin fallos nuevos.

Diagnóstico pendiente (sin cambio de código): los 9 casos `void`→`long` (mini
`long`, Ghidra `void`), p. ej. c028, son bucles cuyo `rax` final es un phi de
estados de bucle; Ghidra no lo trata como valor de retorno. No intentado: requiere
la regla de "valor de retorno vivo en todas las salidas", no un ajuste de tipo.

## Octava y novena tanda (19:26 UTC): phi de retorno

- Retorno que es una variable `phi_*` cuyas entradas son todas constantes
  (`mov eax,0x16` / `xor eax,eax` en ramas) → `undefined8` (c026, verdad Ghidra).
- Retorno `phi_*` con alguna entrada `and/or/xor/lshr` de 32 bits (tras quitar
  casts) → `uint` (c020, verdad Ghidra).
- Corpus120: retorno 83 → **88/120**. Holdout34: retorno 23 → **26/40**.
  Specs s30/s31/s32 sin cambio; suite 24F sin fallos nuevos.

## Décima tanda (19:28 UTC): acceso con desplazamiento no es puntero

Verdad Ghidra (c007, c001, c028): `*(T *)(name + k)` con desplazamiento constante
no tipa `name` como `T *`; Ghidra lo deja como `long name` (propagación de tipo
del registro base). Regla: si el acceso es `*(T *)(name + k)`, no se usa la regla
de acceso `T *`; cae a la regla de operando de `+` (`long`/`int`). El caso de
`param_1[2]` (c020, `int *`) se mantiene porque no aparece como `(name + k)`
parentizado en el texto del cuerpo.

Medidas (corpus120 / holdout34 / specs):
- Tipos de parámetro: corpus120 50 → **74/179**; holdout34 21 → **28/63**.
- Specs: s30_sig 67 → 68/69 idénticos; resto sin cambio.
- Suite: 24 fallidos, mismos que antes (sin fallos nuevos).
- Idénticos exactos corpus120: 7/120 (sin cambio).

## Undécima tanda (19:30 UTC): destino de store con `>>` → `uint *`

Verdad Ghidra (c003): `*param_2 = *param_1 >> 0x1f;` tipa `param_2` como `uint *`.
Misma regla que la de carga, aplicada al destino de la asignación.
- Tipos de parámetro corpus120: 74 → **80/179**. Holdout34 sin cambio (28/63).
- Specs sin cambio; suite 24F sin fallos nuevos.

## Intento revertido (19:33 UTC): tipo por defecto `undefinedN` para parámetros sin uso

Verdad Ghidra (c058 vivo): un parámetro de registro sin tipo inferido es
`undefined8 param_2`, no `uint64_t`. Cambiar el tipo por defecto a `undefinedN`
sube tipos de parámetro corpus120 80 → 86/179 y holdout34 28 → 32/63, pero rompe
2 tests que fijan `uint64_t param_1` para `CALL_SAMPLE` (test_clangdoc.py:305,
test_printc.py:634). No se re-fixturean porque no hay salida VIVA de Ghidra para
ese blob con su convención (el oráculo `live_fn.py` carga la función con
convención de pila: `fn(void)` con `in_stack_00000008`). **Revertido**; suite
vuelve a 24 fallidos (los mismos). Pendiente: capturar el blob con convención
SysV de 7 parámetros (processEntry de registros) y entonces re-fixturear.

### Captura viva del blob CALL_SAMPLE como processEntry (19:34 UTC)

`tools/live_run.py x86_64 <CALL_SAMPLE>` (ELF con e_entry):
`undefined8 processEntry entry(undefined8 param_1,undefined8 param_2,int param_3);`
Mini (tests): `int entry(undefined8 param_1,...,undefined8 param_6,long param_7)` (7 params).
Divergencia: sobre-siembra de registros no leídos (rcx,r8,r9) y de `[rbp+0x10]`
como `long param_7`, que Ghidra processEntry no trata como parámetro (regla de
slot ≥3 local de s32). Los dos tests que fijan `uint64_t` codifican esta
sobre-siembra; NO se cambian. Pendiente: corregir la sobre-siembra y luego
re-fixturear con esta salida viva.

### Diagnóstico de nº de parámetros (19:34 UTC, corpus120: 15 diferencias)

Causa dominante: lecturas de registro de entrada que solo alimentan registros
muertos. Ej. c010 `mov r10d, ecx; mov eax,0xdd; syscall; ...`: Ghidra elimina el
código muerto (r10 no se consume: `syscall` no tiene entradas de registro) y
emite `undefined8 fn(void)`; mini cuenta `rcx` como `param_4` porque registra la
lectura en `mov r10d, ecx` (`_record_parameter_sources`, `use_kind`). Afecta a
c010, c019, c067, c091, c108 y similares.
Arreglo correcto: liveness (ActionDeadCode) antes de sembrar parámetros. No es un
cambio local; pendiente. No intentado en s33 por riesgo de regresión.

## Duodécima tanda (19:38 UTC): parámetro enteros muertos fuera

Un `param_N` entero solo cuenta como parámetro si su nombre aparece en el cuerpo
final, o si su evidencia llega al retorno (`return`) o es vectorial (`vector-`,
xmm vivo en la entrada). Ghidra elimina antes (ActionDeadCode) las lecturas que
solo alimentan registros muertos (c010: `mov r10d, ecx; syscall`).
- Corpus120: exactos 7 → **9/120**; nº parámetros 105 → **108/120**.
- Holdout34: nº parámetros 34 → **36/40**.
- Specs s30/s31/s32 y s33 sin regresión. Suite: 24 fallidos, los mismos.
- Un primer intento (sin excepción vectorial) rompía
  `test_semantic_pseudocode_maps_windows_x64_float_parameter` (movss xmm0; ret);
  se corrigió con la excepción `vector-`, sin tocar el test.

## Decimotercera tanda (19:42 UTC): plegado de `if (cond) { }` vacío

Verdad Ghidra (c016, c108, h005, h008, h016): una rama vacía sin `else` hace muerta
la condición; ActionDeadCode elimina su lectura. Se pliega el par `if (cond) {`
+ `}` solo si la condición no tiene llamadas/syscall y NO va seguido de `else`
(un primer intento sin esa guarda dejó `else` huérfanos; corregido y medido).
- Corpus120: idénticos (runner) 9 → **11/120**; nº parámetros 108 → **110/120**;
  tipos 80/179 sin cambio.
- Holdout34: idénticos (runner) 5 → **7/40**; nº parámetros 36 → **38/40**;
  tipos 28 → 27/63 (un parámetro menos en h005/h016/h008, donde Ghidra tampoco
  lo tiene; el contador de tipos cambia por posición).
- Specs s30/s31/s32 y s33 sin regresión. Suite: 24 fallidos, los mismos.

## Decimocuarta tanda (19:43 UTC): destino de store con `&`/`|` de 32 bits → `uint *`

Verdad Ghidra (c027): `*param_1 = *param_1 & 0xfffffffe | param_2;` tipa
`param_1` como `uint *`. Misma regla que la de `>>` (tanda 11), ampliada a
operadores bit a bit (excluye `&&`/`||`).
- Corpus120: tipos de parámetro 80 → **89/179**. Idénticos 11/120 y nº params
  110/120 sin cambio.
- Holdout34: tipos 27/63 sin cambio. Specs sin cambio. Suite 24F sin fallos nuevos.

## Decimoquinta tanda (19:45 UTC): `>>`/`<<` no son comparaciones

Causa (c008): la regla de comparación `name\s*[<>]` casaba `param_1 >> 0xc` y
tipaba el parámetro como `long` con signo; Ghidra no infiere signo de un
desplazamiento (c008 `undefined8 param_1`). Corregido en la regla de comparación.
- Corpus120: tipos de parámetro 89 → **90/179**. Idénticos 11/120; nº params 110.
- Holdout34, specs y suite (24F) sin cambios ni fallos nuevos.
- Limitación: el parámetro sin uso tipado sigue como `uint64_t` (no `undefined8`),
  por el par de tests `CALL_SAMPLE`; ver tanda intentada revertida (19:33).

## Resumen de la hora 2 (inicio 2026-12-25 19:23:54 UTC; 20:23:54 UTC)

Corpus120 (`s33_corpus120.json`), inicio → estado actual:
| Medida | 19:23 (6cc56186) | Actual |
|---|---|---|
| idénticos exactos (runner) | 7 | **11** (metrics: 9) |
| tipo de retorno | 83 | **88** |
| número de parámetros | 105 | **110** |
| tipos de parámetro | 50/179 | **90/179** |
| firma completa (todos los tipos) | 19 | **50** |

Holdout34 (40, fuera de muestra): exactos 5 → 7 (runner); nº params 36 → 38;
retorno 26 (sin cambio desde 19:27); tipos 27/63.

Specs s30/s31/s32 sin regresión. Suite: 24 fallidos, los mismos que al inicio.

Pendientes documentados: (1) parámetros sin tipo `uint64_t` vs `undefined8` (live
confirma `undefined8`, pero 2 tests fijan `uint64_t` y 7 parámetros de CALL_SAMPLE
frente a 3 vivos); (2) void→long (9, liveness de rax); (3) c039 `if (c) {} else {}`
y c011 SSE; (4) nº parámetros sobre-siembra restante (c004, c082 `in_stack`).

## Decimosexta tanda (20:26 UTC, hora 3): acceso con desplazamiento + `*name` directo

Verdad Ghidra (c005): `*param_1` directo (`*(uint *)param_1 >> 0x13`) junto a
`param_1[4]` (desplazamiento 0x10) tipa `param_1` como `uint *`, no `long`. La
exclusión de la tanda 10 se levanta cuando el mismo nombre aparece también como
`*name` directo (forma con o sin cast).
- Corpus120: tipos 90 → **98/179**; firmas completas 50 → **57/120**. Idénticos 11.
- Holdout34: tipos 27 → **29/63**. Specs y suite (24F) sin cambios ni fallos nuevos.

## Decimoséptima tanda (20:27 UTC): carga con `&`/`|` de 32 bits → `uint *`

Verdad Ghidra (c037): `*param_1 & 0xf000dff` tipa `param_1` como `uint *`. La
regla de carga de la tanda 11 (solo `>>`) se amplía a `&` y `|`.
- Corpus120: tipos 98 → **101/179**; firmas 57 → **60/120**. Idénticos 11.
- Holdout34: tipos 29/63 sin cambio. Specs sin cambio; suite 24F sin fallos nuevos.

## Decimoctava tanda (20:30 UTC): operando `*(...)` tras `+ - *` cuenta como uso aritmético

Verdad Ghidra (c028): `param_2 - *(long *)(...)` tipa `param_2` como `long`. La
regla aritmética exigía `[A-Za-z0-9_(]` tras el operador; se admite también `*`.
- Corpus120: tipos 101 → **102/179**; firmas 60 → **61/120**. Idénticos 11.
- Holdout34, specs y suite (24F): sin cambios ni fallos nuevos.

### Pruebas descartadas en esta hora (20:24–20:30)
- Invalidar `rax` tras `syscall` (resultado nuevo `syscall_result_*`): idénticos
  11 → 2 y retorno 88 → 81. Ghidra pliega `cmp eax,0xfffff000` con el `rax` previo
  (0xdd) en c010: su modelo NO invalida rax. **Revertido.**
- `if (0) {` en c019/c067: no es un pliegue simple; Ghidra toma la rama contraria
  a la que sugiere el constante. No tocado.

## Decimonovena tanda (20:38 UTC, hora 3): retorno x86 usado en otra sentencia → `void`

Verdad Ghidra (c039, c057, c085, c086, c115; mismo mecanismo que processEntry):
si el valor que sale por `return` también aparece en otra sentencia (lado derecho
de una asignación o condición), Ghidra no lo devuelve. Se reutiliza
`_drop_entry_return_used_elsewhere` para funciones x86 con un único `return` de
valor, excluyendo constantes, `phi_*`/`call_result_*`, direcciones tomadas (`&x`,
verdad live: `(*in_RAX)(&local_8); return local_8;`) y, en funciones normales,
solo el lado derecho de las asignaciones (el destino de un store no es uso del valor).
- Corpus120: retorno 88 → **96/120**. Idénticos 11, tipos 102, firmas 61 sin cambio.
- Holdout34: sin cambio (26/40). Specs s30/s31/s32/s33 sin regresión.
- Suite: 24 fallidos, los mismos (los 12 de test_sleigh ya estaban en la línea base).

### Descartado / corregido en esta hora
- Versión sin exclusiones: retorno 88 → 76 (constantes y phi falsos positivos). Corregido.
- Versión sin `&` ni lado derecho: rompía `test_sleigh` `call-kills-escaped-stack-local` (live
  confirma `return local_8;`) y `s30_reg_entry` (processEntry sí cuenta el lado izquierdo).

## Vigésima tanda (20:39 UTC): retorno de 64 bits con and/or/xor/lshr → `ulong`

Verdad Ghidra (c043, c089): `0x7ff0... - (x & 0x7fff...) >> 0x3f` devuelve `ulong`.
Misma regla que la de 32 bits (`uint`), con búsqueda recursiva de la operación.
- Corpus120: retorno 96 → **99/120**. Holdout34: retorno 26 → **27/40**.
- Idénticos, tipos y specs sin cambio; suite 24F sin fallos nuevos.

## Vigesimoprimera tanda (20:52 UTC, hora 4): suma neutra al signo y comparación sin signo

Verdad Ghidra (c056, c110): `cmp rdx,0x3fff; ja` con `param_2 + param_3` en el
cuerpo da `ulong param_3`. La rama aritmética de `_ghidra_usage_types` devolvía
`long` antes de mirar la comparación sin signo. Ahora una variable con comparación
sin signo y sin comparación con signo se tipa `ulong` aunque aparezca en una suma
(solo funciones normales).
- Corpus120: tipos 102 → **104/179**, firmas 61 → **63/120**. Retorno 99 y exactos 9 sin cambio.
- Holdout34: sin cambio (tipos 29/63, firmas 19/40). Specs s30–s33 sin regresión; suite 24F sin fallos nuevos.

### Investigado y NO aceptado en esta hora
- Pistas `long *` para pointee de 64 bits (`*p + k`, `lVar = *p`, `*p <`): mejoran c081/c086/c107 pero
  rompen c047, c097, c105 (Ghidra `undefined8 *`) y c059 (Ghidra `ulong *`). Con la pista `lVar` sola
  no cambia nada. No hay regla fiable con 8 casos; revertido. Pendiente: modelar el consumidor real.
- `if (0)` espurio (c067/c019): la condición constante viene del estado de ruta (rax tras `syscall`
  se conserva como constante). Ghidra en c067 sí resuelve a la rama `else` (`return 100`), pero el
  `if (0)` se emite desde `printc.py` a partir de bloques estructurados y no desde texto; plegar la
  rama en el render de texto no tuvo efecto. Pendiente: plegar en la construcción de bloques.
  c019 es distinto: Ghidra toma la rama `then`, mini la `else`; el problema de fondo es `rax` tras syscall.

### Vigesimosegunda (20:54 UTC): `nombre >>` (desplazamiento lógico) → `ulong`
Verdad Ghidra (c045): `param_1 >> lVar1` tipa `ulong param_1`. Regla acotada a funciones normales.
Corpus120 tipos 104→105/179 (firmas 63 sin cambio). Holdout34 sin cambio. Specs sin regresión; suite 24F sin nuevos.

### Vigesimotercera (20:57 UTC): processEntry CALL_SAMPLE — `return` ya no se pierde por su propia definición

Captura viva (`live_run.py x86_64` del blob CALL_SAMPLE de test_clangdoc.py):
`undefined8 processEntry entry(undefined8 param_1,undefined8 param_2,int param_3);`
con `uVar1 = FUN_00001020(param_3 + 10); if ((int)uVar1 != 0) uVar1 = 0x2a; return uVar1;`.
Mini daba `void processEntry` porque la línea `phi_rax_loc_101A = phi(...)` (la propia
definición del valor devuelto) contaba como uso. Ahora, en processEntry, una asignación cuyo
LHS es un identificador simple igual al valor devuelto no cuenta como uso (un store a memoria
`*p = *p` sí cuenta, como antes: Ghidra da `void` en `*param_1 = *param_1; return;`).
- Mini CALL_SAMPLE: `void` → `undefined8`. s30_sig 68/69 y s30_reg_entry 63/97 sin cambio
  (un intento sin la restricción a identificadores bajó s30_sig a 67/69; revertido).
- Corpus120 y holdout34 sin cambio. Suite 24F sin nuevos.

#### Diferencias restantes de CALL_SAMPLE como processEntry (no tocadas)
1. `int unaff_retaddr` aparece como 2.º argumento de `FUN_1020(...)`. Ghidra pasa solo `param_3 + 10`:
   el argumento de rsi nunca se escribe. `_call_argument_values` (ssa.py:1419) toma los 6 registros ABI
   y el valor de rsi resuelve al mismo nombre que el registro de retorno falso.
   Ver `_input_register_name` (decompiler.py ~1700) y el consumidor de argumentos de llamada.
2. `long param_3` frente a `int param_3`: `param_3 + 10` debe tipar `int` (suma con operando 32 bits).
3. Nombre de la llamada `FUN_1020` frente a `FUN_00001020` (formato de dirección de la llamada).
4. `call_result_100C`/`phi_rax_loc_101A` en lugar de `uVar1` (nombrado de locales de retorno).

### Vigesimocuarta (20:59 UTC): processEntry — parámetro de pila tipado con el ancho de su lectura
CALL_SAMPLE como processEntry: mini `long param_3` → **`int param_3`** (igual que Ghidra vivo). La
lectura `mov eax,[rbp+0x10]` es de 32 bits; `_input_variable_bits` ignoraba el ancho guardado en
`_stack_input_widths` para el nombre formal `param_N`. Solo processEntry.
Specs s30–s33 sin cambio; corpus120 y holdout34 sin cambio; suite 24F sin nuevos.
Pendiente en CALL_SAMPLE: `int unaff_retaddr` como 2.º argumento de `FUN_1020(...)` y nombre `FUN_1020`.

### Vigesimoquinta (21:03 UTC): `push` de registro callee-saved no es argumento de llamada
Verdad viva (CALL_SAMPLE): processEntry `FUN_00001020(param_3 + 10)` (un argumento) y función
normal `live_fn.py x86_64`: `uVar1 = FUN_00001030(in_stack_00000008 + 10);` (un argumento).
Mini añadía el `push rbp` de la prólogo (valor `unaff_retaddr` / `in_RBP`) como 2.º argumento
por la ruta de "argumentos en el área saliente" (x64). Ahora esa ruta corta en un guardado de
registro callee-saved. Solo afecta a llamadas con esos valores en esa ruta.
- Test re-fijado a verdad viva: `test_printc.py::test_artifacts_expose_statements_terminators_and_calls`
  pasa de 2 a 1 argumento (cita `live_fn.py` en el comentario).
- processEntry CALL_SAMPLE: ya sin `unaff_retaddr` en la llamada; sin `int unaff_retaddr;`.
- Specs s30–s33 y corpus120/holdout34 sin cambio; suite 24F sin nuevos.
Pendiente: nombre `FUN_1020` (Ghidra `FUN_00001020`; sin evidencia en corpus, pero los tests
mezclan 4/6/8 dígitos; requiere re-fijado con captura viva); `if (...) { }` vacío y `phi` en
CALL_SAMPLE (Ghidra: `uVar1 = 0x2a;`).

### Vigesimosexta (21:07 UTC): parámetro sin uso en función normal → `undefinedN` (DESCARTADO, revertido)
Probado: parámetros sin uso de funciones normales con `undefined<ancho de lectura>` en vez de `uint64_t`.
- Corpus120 tipos 105 → **111/179**, firmas 63 → 64; holdout34 tipos 29 → **31/63**. Specs s30–s33 sin cambio.
- Pero 3 tests fallan (fijan `uint64_t` para parámetros de registro de funciones normales):
  `test_clangdoc.py:305` (CALL_SAMPLE), `test_minighidra.py:1214` (`uint32_t` thiscall),
  `test_printc.py:634` (`uint64_t param_1,`).
- No hay captura VIVA para esa convención (`live_run.py` solo hace processEntry; `live_fn.py` carga
  con convención de pila), así que no se re-fijan los tests. **Revertido**; suite 24F (base).
- Para desbloquear: captura viva de funciones normales con parámetros de registro (p. ej. un
  processEntry que llame a la función de prueba, o un driver de `live_fn` con convención SysV).

### Validación fuera de muestra de esta hora (21:13 UTC): `s33_pool_rest37.json`
Pool `corpus_holdout34.json` (200): 109 solapan con corpus120 y 54 con holdout34, así que solo quedan
**37 casos realmente nuevos**. Oráculo VIVO (`live_fn_batch.py`, Ghidra 12.2, sin embeber en el repo
salvo el campo `ghidra` del spec; el texto vivo sin el prototipo previo).
- Motor de inicio de hora (`ee967775`) → motor actual:
  - exactos 0 → 0/37
  - retorno 17 → **22/37**
  - nº de parámetros 35 → 35/37
  - tipos de parámetro 32 → **33/54**
  - firmas completas 17 → 17/37
- Las reglas de tipo de esta hora (`ulong` por comparación sin signo, `ulong` por desplazamiento,
  retorno sin uso) se confirman fuera de muestra sin degradar nada.

### Intento descartado (21:15 UTC): pointee de 32 bits `int`/`uint` por `iVar`/`uVar`
En el pool de 37 (ya visto, no es muestra limpia) el 4× `int *` vs `undefined4 *` (c096, c114, c179, c193)
no se resuelve con `iVar = *p`: mini nombra el local `pcode_load_32_*` (de la carga LOCK/CMPXCHG) y
Ghidra lo tipa `int` por la comparación `1 == valor`. Una regla por nombre sería un ajuste a un caso.
Sin efecto en corpus120, holdout34 ni pool37; **revertido**. Pendiente: tipar la carga por su uso en
comparaciones con constante (propagación de tipo de Ghidra), no por el nombre del local.

#### Causas de los fallos de nº de parámetros en pool37 (21:16 UTC)
- c177 (`s_finitel.o:finitel`, `mov eax,[rsp+0x10]`): el oráculo `live_fn.py` declara `fn(void)` y muestra
  la lectura de pila como `in_stack_00000010`; mini modela el ABI de registros y numera esa ranura como
  `param_8` tras seis registros. Sesgo de medición del oráculo para funciones que leen pila; no se corrige
  el motor por esto.
- c129 (`mpn2ldbl.o:__mpn_construct_long_double`, resultado en st(0) con `fld tbyte`): Ghidra imprime
  `void fn(void) { return; }` porque el valor de retorno es x87 y `rax` queda muerto; mini devuelve `rax`
  como `long` y mantiene el parámetro de `rdi`. Limitación de retorno x87 (no modelada).

### Vigesimoséptima (21:17 UTC): retorno `bool` de phi de constantes 0/1 con una comparación
Verdad Ghidra (c096, pool37): `bool fn(int *param_1) { bool bVar1; bVar1 = true; if (param_1 != 0)
bVar1 = (*param_1 == 0); return bVar1; }`. La regla `bool` solo cubría un retorno que fuera directamente
una comparación; ahora también un phi cuyas entradas son 0/1 y al menos una comparación (solo funciones
normales; `_bool_phi_return`).
- pool37 (ya visto al mirar errores, NO muestra limpia): retorno 22 → **24/37**.
- corpus120 y holdout34: retorno sin cambio (99/120 y 27/40). Specs s30–s33 sin cambio; suite 24F.
Pendiente del pool37 (no tocado): `undefined4/undefined8` (Ghidra) vs `int` (mini) en retornos con
`? 0 : 0x10` y `uVar2 = 0xffffffff`; retornos x87 (`fld` a st0 → `void` en Ghidra).

### Vigesimoctava (21:18 UTC): retorno de un ternario de constantes → `undefined8`
Verdad Ghidra (c193, c114): `return cond ? 0 : 0x10;` no tiene tipo propio (`undefined8`), igual que el
phi de constantes. Se extiende la regla de retorno constante a `select` de dos brazos constantes (no bool).
- pool37 (ya visto): retorno 24 → **26/37**. corpus120 y holdout34 sin cambio. Specs s30–s33 sin cambio; suite 24F.

### Vigesimonovena (21:20 UTC): retorno que es una carga directa → `undefinedN`
Verdad Ghidra (c185, c188): `return *(undefined4 *)(...)` sin operación es `undefined4 fn(...)`.
Solo funciones normales; carga de 8/16/32/64 bits.
- corpus120 retorno 99 → **100/120**; holdout34 27 → **28/40**; pool37 (visto) 26 → **29/37**.
- Tipos y firmas sin cambio; specs s30–s33 sin cambio; suite 24F sin nuevos.

## Validación con muestra NUEVA de la hora (21:26 UTC): `s33_fresh40.json`
Muestra seed 77 de `corpus_build.py` sobre `corpus/objs` (364 válidas), descartando cualquier hex ya usado
en corpus120, holdout34, pool37 o el pool de 200. 40 casos nuevos, oráculo VIVO (`live_fn_batch.py`).
Nunca se usaron para ajustar reglas ni para mirar errores.
- Motor de inicio de hora (`ee967775`) → motor actual:
  - exactos 2 → 2/40
  - retorno 27 → **29/40**
  - nº de parámetros 37 → 37/40
  - tipos de parámetro 48 → 48/62 (sin cambio)
  - firmas completas 31 → 31/40 (sin cambio)
- Conclusión honesta: las mejoras de retorno se confirman fuera de muestra; las de tipos de parámetro
  de esta hora (`ulong`/`long` por comparación y desplazamiento, `int` por suma) mejoran corpus120 pero
  NO se confirman en esta muestra nueva. Sobreajuste parcial a corpus120 en tipos.

### Diagnóstico muestra nueva (21:27 UTC), sin cambio de código
- Errores de tipo de parámetro en s33_fresh40: dispersos (`int`→`long` c225 x2; `uint`→`ulong` c011; `int *`→`uint *` c168; `byte *`→`undefined1 *` c200; `int`/`undefined1`→`uint64_t` c255/c268). Los `uint64_t` son el bloqueo documentado de tests.
- Errores de retorno en s33_fresh40 (agrupados): `void`→`long` x3 (c086, c164, c256); `undefined1`→`undefined8` x2 (c008, c120); `int`→`undefined8` x2 (c248, c251); el resto dispersos.
- c164 (`syscall`-free, escritura en `%fs:`): `_drop_entry_return_used_elsewhere` SÍ elimina el retorno en el cuerpo intermedio (verificado: `return *(undefined8 *)(fs_base + 0x2f8);` → `return;`), pero la firma final vuelve a `long`. Pendiente: localizar en `decompile()` (~1090–1135) por qué la firma se recalcula desde el retorno original. NO aplicado.

### CORRECCIÓN (21:28 UTC) al diagnóstico anterior
- El diagnóstico de c164 («la firma final vuelve a `long`») era FALSO: se leyó un `.cmp.txt` obsoleto.
  Al medir `ee967775` para la comparación sobrescribí `s33_fresh40.mini.txt/.cmp.txt` y no los regeneré con HEAD.
  Regenerado con HEAD: c164 = `void fn(long param_1)`, coincide con Ghidra.
- Cifras válidas de HEAD sobre s33_fresh40 (regeneradas): exactos 2/40; retorno 29/40 (11 fallos); nº params 37/40;
  tipos 48/62; firmas 31/40.
- Fallos de retorno vigentes (11): c008, c120 (`undefined1`→`undefined8`); c026 (`short`→`uint`); c086 (`void`→`long`);
  c090 (`uint`→`int`); c094 (`undefined1`→`int`); c248, c251 (`int`→`undefined8`); c263 (`long`→`undefined8`);
  c268 (`undefined1`→`long`); c285 (`ulong`→`int`).
- Lección de método: tras medir otra versión, regenerar siempre los artefactos con HEAD antes de leer diagnósticos.

### Hora 5 (inicio 21:40:58 UTC), primera regla (21:43 UTC)
Constante de 32 bits en un `return` no tipa el retorno si otro `return` de 32 bits ya lo tipó (`int`/`uint`):
Ghidra une los tipos de los retornos. Caso: c248 (`return -1` + `return a - b`) → `int fn(...)`.
- corpus120 retorno 100 → **101/120**; holdout34 28 → **29/40**; pool37 29 (sin cambio); fresh40 29 → **31/40**.
- Tipos y firmas sin cambio; specs s30–s33 sin regresión; suite 24F = línea base.
- Medición regenerada con HEAD tras el cambio (ver lección de 21:28).

### Hora 5, 21:46 UTC: la comprobación del registro alto de retorno no ensancha la entrada
Causa (verificada con trazas, no supuesta): al retornar, `decompile` comprueba si `rdx` (registro alto de retorno)
fue escrito llamando a `_initial_register('rdx')` SIN ancho. Ese default (64) registra `in_RDX`/`param_3` a 64 bits
aunque la función solo use `edx`, así que `int param_3` pasaba a `long param_3` (h006; mínimo `cmp edx,0x3b; ...; mov eax,-1; ret`).
Corrección: comparar con `state.registers.get(rdx)` (sin escritura = sin entrada), sin efecto secundario.
- corpus120 tipos 105 → **106/179**; holdout34 tipos 29 → **31/63**, firmas 19 → **20/40**; fresh40 sin cambio (48/62); pool37 sin cambio.
- Retorno sin cambio. Specs s30–s33 sin regresión. Suite 24F = línea base.

### Hora 5, 21:48 UTC: consultas internas sin ancho no registran el parámetro
Generaliza la corrección anterior: `_initial_register(family)` sin ancho (4 llamadas internas) registraba
`param_N` a 64 bits. Ahora solo las lecturas con ancho explícito ensanchan `param_N`.
- corpus120 tipos 106 → **109/179**, firmas 63 → **65/120**; holdout34 tipos 31 → **32/63**, firmas 20/40;
  pool37 tipos 33 → **35/54**, firmas 17 → **18/37**; fresh40 sin cambio (48/62, 31/40).
- Retorno sin cambio. Specs s30–s33 sin regresión. Suite 24F = línea base.

### Hora 5, 21:50 UTC: desplazamiento lógico gana a la igualdad en la signedness
Causa (c065, `int fn(uint param_1)` con `param_1 != 0` y `param_1 >> iVar1`): la regla de comparación trataba
`!= 0` como señal de signo y `int` ganaba antes que el desplazamiento lógico. La igualdad es neutra al signo.
Cambio: si la variable se desplaza con `>>` lógico y no aparece en `<`/`>`, es `uint`/`ulong` (funciones normales).
- corpus120 tipos 109 → **110/179**; holdout34, pool37, fresh40 y specs sin cambio. Suite 24F = línea base.

### Hora 5, 21:51 UTC: `lea r32, [r64+disp]` lee el registro base a 32 bits
Causa (h015: `lea eax,[rdi+9]; and; add; ret` → Ghidra `int fn(int param_1)`): `lea` leía la base a 64 bits
y ensanchaba `param_1` a `long`. Ghidra lee la mitad del ancho del destino.
Cambio acotado: destino de 32 bits, base r(a-d,si,di,r8-r15) sin índice, segmento ni rsp/rbp/rip.
- corpus120 sin cambio (110/179); holdout34 tipos 32 → **33/63**, firmas 20 → **21/40**;
  fresh40 tipos 48 → **49/62**, firmas 31 → **32/40** (nota: c225/h015 se miraron durante el diagnóstico);
  pool37 sin cambio. Specs y suite sin regresión (24F = línea base).

### Hora 5, 21:54 UTC: puntero usado como base de acceso de bytes → `undefined1 *`
Causa (c072/c092, memmove con `rep movsb`): el puntero se compara sin signo (`<=`) y mini lo hacía `ulong`;
Ghidra lo tipa `undefined1 *` porque se accede como bytes. Regla antes de las de suma/comparación, solo funciones normales.
Evidencia: 3 casos en todos los conjuntos (c072, c092, c268), los 3 `undefined1 *` en Ghidra; sin contraejemplos. Muestra pequeña.
- corpus120 tipos 110 → **112/179**; fresh40 49 → **50/62** (ya mirada); resto sin cambio. Specs y suite sin regresión.

## Hora 5 (21:40–22:40 UTC): cierre intermedio y MUESTRA LIMPIA v78 (22:01 UTC)

### Muestra limpia v78 (`s33_v78_valid.json`, 18 casos)
Muestra seed 78 con `corpus_build` ampliado a tamaño ≤180 bytes (la original, ≤96, ya estaba agotada por las
muestras anteriores: 364 hojas en total). 40 casos sin solape con ningún conjunto previo; oráculo vivo.
Excluidos por error del oráculo (NO medidos, 22 de 40):
- 13: `OSError: File name too long` (el lote usa el hex como nombre de archivo ELF; falla > ~127 bytes).
- 9: `AttributeError: Java slot is null` (causa no investigada).
Lista en `s33_v78_excluded.json`. Muestra final: **18 casos válidos**: pequeña; cifras indicativas.

### Regresión encontrada y revertida
- 2e7c486c (consultas internas sin ancho no ensanchan `param_N`): en corpus/holdout/pool subía tipos
  (+3/+1/+2), pero en la muestra limpia v78 bajaba 16 → 10. REVERTIDO. Se mantiene solo la corrección
  del registro alto de retorno (2693e99e), que no altera v78.
- Regla de `lea` de 32 bits (164fc51b): neutra en v78 (con y sin ella 10/16 según versión); se mantiene por h015.

### Cifras de HEAD (22:00 UTC) frente al inicio de hora (005b9ccb)
- corpus120: retorno 101/120 (inicio 99); tipos 109/179 (inicio 105); firmas 63/120 (inicio 63)
- holdout34: retorno 29/40 (inicio 27); tipos 32/63 (inicio 29); firmas 21/40 (inicio 19)
- pool_rest37 (visto): retorno 29/37 (inicio 26); tipos 33/54 (inicio 33)
- fresh40 (seed 77, ya mirada): retorno 31/40 (inicio 29); tipos 49/62 (inicio 48)
- v78 limpia (18): retorno 9/18; tipos 16/35 (inicio 16)  ← sin regresión
- Specs s30–s33 sin regresión; suite 24F = línea base.

### Muestra limpia v78 ampliada (22:04 UTC): 31 casos válidos
El nombre del ELF de fixture se acorta por hash cuando el hex es > 120 caracteres (`live_fn.py`, fuera del repo).
Los 13 casos «File name too long» se reejecutaron con Ghidra vivo y ahora son válidos.
Quedan 9 excluidos por `AttributeError: Java slot is null` (error del oráculo, no investigado).
- `s33_v78_valid.json`: **31 casos válidos** (de 40 muestreados, sin solape con ningún conjunto previo).
- Inicio de hora (`005b9ccb`) → HEAD (`9e64f6ce`+):
  - retorno **16 → 18/31** (mejora)
  - tipos de parámetro 27/70 → 27/70 (sin cambio)
  - firmas 5/31 → 5/31 (sin cambio)
  - nº de parámetros 30/31 → 30/31
- Esta es la medida fuera de muestra más sólida de la hora. Los tipos de parámetro NO mejoran en ella: las
  mejoras de tipos de corpus120/holdout/fresh40 de esta hora son en parte sobreajuste a conjuntos ya mirados.

### CIERRE hora 5 (22:06 UTC): muestra limpia v78 COMPLETA, 40/40 válidos (supera la cifra de 31)
Los 9 «Java slot is null» de la ronda anterior eran TRANSITORIOS: al reejecutarlos con Ghidra vivo
todos resultaron válidos (no era un sesgo de familia `wcfuncs_l.o`; esa hipótesis queda descartada).
Los 13 «File name too long» se resolvieron con el nombre por hash en `live_fn.py`.
Resultado sobre los 40 casos (`s33_v78_valid.json`, `s33_v78_excluded.json` vacío):
- Inicio de hora (`005b9ccb`) → HEAD (`46e03f0b`):
  - retorno **16 → 18/40**
  - tipos de parámetro 36/88 → 36/88 (sin cambio)
  - firmas 5/40 → 5/40 (sin cambio)
  - nº de parámetros 39/40 → 39/40
- Medida fuera de muestra: sin regresión en nada; mejora solo en retorno.
- Las cifras de «31 válidos» de 22:04 quedan superadas por esta.

### 22:09 UTC: desreferencia directa seguida de suma marca puntero
Causa (v78 v06, `*(undefined8 *)param_2 + x` más `*(undefined8 *)(param_2 + 0x68)`): la comprobación
`has_direct_deref` no contaba `*(T *)name` cuando el valor se sumaba después; el parámetro caía a `long`.
Cambio: alternativa exacta `*(T *)name` (sin paréntesis ni desplazamiento), solo funciones normales.
- corpus120 tipos 109 → **110/179**, firmas 63 → **64/120**; holdout34 tipos 32 → **33/63**; pool37 tipos 33 → **34/54**;
  v78 (40 limpios) sin cambio 36/88 (el parámetro pasa a `undefined8 *`; Ghidra usa `long *`, problema de nombre
  ya documentado); fresh40 sin cambio. Specs s30–s33 sin regresión. Suite 24F = línea base.

### Pendiente abierto (22:10 UTC): lecturas internas sin ancho registran 64 bits en ambos sentidos
- `_initial_register(family)` sin ancho (llamadas internas) ensancha `param_N` a 64 bits.
  - Si se quita (2e7c486c): v78 16 → 10 (v16, v18, v22, v24, v30, v35 pasan a `uint` y Ghidra dice `ulong`).
  - Si se mantiene: v78 `uint param_2` con `param_2 >> 6` (v03, v13, v15, v23) sale `ulong` y Ghidra dice `uint`.
- La evidencia limpia cuenta en ambos sentidos: no hay una regla simple que separe los casos. NO cambiado.
  Pendiente: distinguir lecturas internas que son de 64 bits reales (ver sus consumidores) de las que no.
- Pendiente (nombre): `long *` (Ghidra) vs `undefined8 *` (mini) en 26 casos de v78. Ya documentado como bloqueado.

### Límite de población (22:11 UTC): pool de hojas agotado
- `corpus_build` con tamaño ≤300 bytes: 435 hojas elegibles en total, **todas ya usadas** en muestras anteriores
  (corpus120, holdout34, pool37, fresh40, seed77, v78). Con ≤200 bytes el pool también estaba agotado (v78).
- Para seguir validando fuera de muestra hace falta ampliar la población: funciones con `call` resueltas
  o más objetos (no solo `libc.a` de `corpus/objs`). No se ha hecho.
- Estado al cierre de hora 5: HEAD `7bd6c436`; muestra limpia v78 (40) es la referencia más fiable.

### Muestra libm (22:16 UTC): población nueva, 40 casos válidos
- Fuente nueva: `libm-2.36.a` (`libm.a` es un script de enlace). 141 hojas ≤300 bytes, sin solape; 40 muestreadas.
  Oráculo vivo (`live_fn_batch.py`), 40/40 válidos.
- Inicio de hora (`005b9ccb`) y HEAD dan EXACTAMENTE lo mismo: retorno 20/40, nº params 31/40, tipos 12/29,
  firmas 21/40, exactos 0/40.
- Lectura honesta: en una población distinta (matemáticas, SSE, x87) las mejoras de la hora no se transfieren:
  ni mejora ni regresión, pero el motor sigue lejos del original en esta población.
- Archivo: `s33_libm40.json` (con `ghidra` y `stub: true`).

### Diagnóstico libm (22:18 UTC), sin cambio de código
Errores de retorno en libm40 (20 de 40): `void` (Ghidra) vs `uint`/`int` (mini) x6; `long` vs `int` x4;
`ulong` vs `int` x3; `bool` vs `uint` x2; `undefined4` vs `void` x2; `double`/`float` vs `int`/`void` x3.
Errores de tipo de parámetro (15): `ulong *` vs `undefined8 *` x5; `undefined4` vs `__m128` x2; `float *`/`double`/`uint` vs xmm x4.
Causa de fondo: x86-64 libm usa x87 (`fld`/`fstp`) y SSE escalar para parámetros y retornos `double`/`float`.
Mini deja restos `long double phi_x87_st1_loc_...` y tipa `double` como `int`.
PRIORIDAD para la siguiente hora: modelar retorno en xmm0 (`double`/`float`) y parámetros SSE escalares; luego x87.

## 06:48 UTC (2026-12-26) — reproducción en entorno nuevo

- `.venv` recreado (`pip install -e mini_ghidra_py`). Ghidra 12.2 reconstruido desde `ghidra_12.2_PUBLIC_20261016.7z.*` a `/home/user/ghidra_dist/extract` (fuera del repo); oráculo vivo `live_fn.py` operativo.
- Entorno (no versionado): `chmod +x` a binarios `os/linux_x86_64`; `javac` stub en el runtime de jdk4py porque el launcher lo exige; `live_probe_fn.py` y `proj/` recreados en `/home/user/ghidra_diff`.
- Reproducción de métricas con HEAD `fee7058d`: `s33_corpus120` → retorno 101/120, tipos 110/179, firmas 64/120 (idéntico). `s33_v78_valid` → retorno 18/40, nº params 39/40, tipos 36/88, firmas 5/40 (idéntico).
- Revalidación de v78 contra el oráculo vivo (40 casos, re-ejecutados): las métricas con la salida viva normalizada (quitando el prefijo `firma; `) coinciden con la referencia guardada.
- `s33_v79_40.json` estaba vacío (`{}`): no generado. Pendiente.

## 17:20 UTC (2026-12-26) — hora de trabajo: retorno xmm0 para hojas sin llamadores

- Muestra nueva `s33_v79_40.json`: libm-2.36.a, ≤300 bytes, seed 79, excluyendo hex ya usados en s33. El pool de hojas que pasa `leaf_ok` se agota en **25 casos únicos** (no 40): se documenta n=25. Validada contra el oráculo vivo (25/25 con salida). Campo `stub: true`, `symbol: fn` (layout del oráculo; sin esto mini trata la función como entrada ELF y añade `processEntry`, falso fallo de retorno).
- Línea base HEAD `b49998a5` en v79: retorno 8/25, nº params 23/25, tipos 7/29, firmas 10/25.
- Cambio (`decompiler.py`, retorno xmm0): cuando `_callers_use_register_before_write` devuelve `None` (sin llamadores conocidos) se acepta xmm0 solo si el ancho es 32/64 y rax no fue escrito. Sin esta última guarda, dos tests SSE (`scalar_sse_double_conversion`, `sse_integer_float_conversions`) fallan.
- Versión descartada: aceptar `None` para cualquier ancho → v79 +4, pero libm 20→17, v78 18→14, corpus120 101→94 (regresión neta).
- Resultado final vs HEAD: v79 8→11/25; libm40 20→21/40; v78 18→18/40; corpus120 101→102/120; holdout34, pool37, fresh40 sin cambio (29, 29, 31). Specs: s30_sig 68/69, s31_ret 24/25, s32 7/10, 12/12, 10/10, 5/5, s30_reg_entry 95/97 (iguales).
- Suite: 24 fallidos / 626 pasados, mismo conjunto de fallos que HEAD en este entorno.
- Pendiente: x87 (`long double`) y retornos `undefined1 [16]`; no tocados.

## 17:25 UTC (2026-12-26) — prueba fuera de muestra (v80, n=21)

- Muestra `s33_v80_fresh21.json`: objetos de libmvec, libpthread, libdl, librt, libresolv, libutil, libcrypt, libtirpc, libanl, libnsl, libc_nonshared (no usados en s33 ni v79); ≤300 bytes, `leaf_ok`. Solo 21 de 571 pasan el filtro. Validada contra el oráculo vivo (21/21).
- Resultado HEAD = commit `07eafa1c`: retorno 12/21, nº params 20/21 — idéntico a HEAD previo al cambio xmm0. Sin regresión, sin mejora: la muestra no contiene retornos `double`/`float`.
- Fallos restantes de retorno: `bool` vs `undefined8` (4: xdrmem_*, xdrrec; el valor de retorno no es un phi de 0/1 con comparación, requiere flujo de datos), `ushort`/`uint`, `void` vs `uint`/`int`.
- Probado y descartado: retorno `undefined1` para retornos de 8 bits con valor variable: sin efecto en v79/libm/v78/corpus120 (revertido).

## 17:30 UTC (2026-12-26) — censo de fallos de retorno y regla ushort/uint

- Censo de fallos de retorno en todas las muestras s33: los mayores pares son `uint`→`ushort` (16), `ulong`→`int` (8), `void`→`uint` (8), `void`→`undefined8` (8).
- Hallazgo de muestra: `s33_v78_valid` tiene 31 hex distintos de 40 y **16 casos de `wcfuncs_l.o`** (`__isw*_l`, aliases de locale con cuerpos casi idénticos; el oráculo da el mismo texto, no es contaminación). Sesgo de familia: tamaño efectivo de v78 ≈ 24. Las mejoras medidas en v78 deben leerse con esto.
- Causa del `ushort`: la regla `and` con operando de 16 bits (línea ~5732) se aplicaba en la rama `else` de una función cuya otra rama ya fijaba `uint`. Ghidra unifica en `uint`.
- Cambio: no fijar `ushort` si un retorno anterior ya fijó `uint/int/ulong/long`.
- Resultado vs HEAD `5c9c5db0`: v78 **18→34/40** (todo en la familia wcfuncs: fuera de ella 18/24 antes y después); sin cambio en v79 (11/25), libm40 (21/40), v80 (12/21), corpus120 (102/120), holdout34 (29/40), pool37 (29/37), fresh40 (31/40). Sin regresiones en ninguna muestra.
- Suite: 24 fallidos / 626 pasados, mismo conjunto que HEAD. Specs s31_ret 24/25, s32 7/10, 12/12, 10/10, 5/5, s30_reg_entry 95/97: iguales.

## 17:33 UTC (2026-12-26) — retorno void en funciones x87 que solo leen in_RAX

- Censo: 28 casos con Ghidra `void` y mini no-void; 12 con `in_RAX` en el retorno de mini. Son funciones libm de redondeo x87 (`nearbyintl`, `truncl`, `ceill`, `roundf`…) cuyas escrituras parciales de `ax` (tras `fnstsw`) no llegan al retorno.
- Cambio (`decompiler.py`): en un `ret` con valor de rax, si el árbol contiene `in_RAX`/`in_EAX` y la función usa alguna instrucción x87 (`f*`), se emite `return;` (void).
- Resultado vs HEAD `e614ca04`: libm40 21→26/40; v79 11→13/25; holdout34 29→30/40. Sin cambio en v78 (34/40), v80 (12/21), corpus120 (102/120), pool37 (29/37), fresh40 (31/40). Sin regresiones.
- Caveat: la mejora libm procede de una sola familia de funciones de redondeo x87 (s_trunc/s_ceil/s_round*); la regla es estructural (x87 + in_RAX), pero conviene una muestra fuera de familia.
- Suite: 24 fallidos / 626 pasados, mismo conjunto. Specs s30_sig 68/69, s31_ret 24/25, s32 iguales, s30_reg_entry 95/97.

## 17:40 UTC (2026-12-26) — prueba fuera de familia (v81, gcc, n=40)

- Muestra `s33_v81_gcc40.json`: objetos de libgcc, libgcc_eh, libquadmath, libatomic, libbacktrace (no usados en s33 ni v79/v80). ≤300 bytes, `leaf_ok`, excluidos hex ya usados. Validada contra el oráculo vivo (40/40 con salida, layout stub/fn).
- Resultado: `c3d2e441` = `e614ca04` = `5c9c5db0`: retorno **25/40**, exacto 9/40, nº params 33/40, tipos 23/70, firmas 13/40. Ninguno de los tres cambios de la hora mueve esta muestra.
- Fallos de retorno (15): operaciones atómicas (bucles `lock cmpxchg` con retorno por phi de bucle: excluido en el histórico; `fetch_or/xor/and`, `cas` → `bool`), `undefined1 [16]` (int128: 4), `void` vs valor de rax. Los de bucle CAS no son reglas baratas.
- Lectura general: las mejoras de la hora sobre v78 (familia wcfuncs) y libm (x87 redondeo) no se transfieren a libgcc/atómicas; el error real en población nueva está en retornos de bucle y de 128 bits.

## 17:50 UTC (2026-12-26) — retorno void si la función nunca escribe rax

- Regla: en un `ret` con valor de rax (sin llamada), si ninguna instrucción de la función escribe la familia de rax (ni explícita ni implícita: call, mul/div, cmpxchg, xchg, xadd, pop…), el retorno es void. Se añade como cláusula a la regla x87.
- Resultado: total de retornos 302→303/403 (libm40 26→27/40; el resto igual, incl. v81 gcc 25/40). Suite 24/626 idéntica. Specs s31/s30/s32 iguales.
- Censo global de retornos (9 muestras, 403 casos): 303 OK. Clases principales de fallo: ulong/uint→int (signo), void→undefined8/long, undefined1[16] (128 bits).

## 17:54 UTC (2026-12-26) — uint por bitops dentro de un ternario

- Regla existente de `uint` (bitops and/or/xor/lshr en el nivel superior del retorno) ahora también mira las ramas de un `select` (ternario). Ej.: `inet_netof` (`cond ? (x>>8) : (x>>16)`) → `uint`.
- Resultado: total 303→304/403 (v79 13→14/25). Resto igual. Suite 24/626 idéntica. Specs s30/s31/s32 iguales.
- Probado y descartado: aceptar par `rdx` sin llamadores (`is not False` en el ramo de 128 bits): regresión 303→191 (`rdx` se escribe en muchas funciones que no son de 128 bits). Revertido.
- Investigado sin regla: `bool` por `phi` con `and` de flag 1-bit y datos (xdrmem_*, v11): depende de flags, no es regla barata.

## 18:06 UTC (2026-12-26) — prueba fuera de muestra v82 (gcc, n=60) y pares rdx:rax

- Muestra `s33_v82_gcc60.json`: 60 hojas nuevas de libgcc/libquadmath/libatomic/libbacktrace (no solapan s33 ni v81). Validada contra el oráculo vivo (60/60).
- **Resultado clave: v82 da ret 27/60 tanto con el código de `5c9c5db0` (inicio de sesión) como con el actual.** Las mejoras de la sesión no se transfieren a una población nueva.
- Fallos principales en v82: `undefined1 [16]` vs `long`/`ulong` (8 casos: pares rdx:rax copiados de entradas, p. ej. `mov rax,rdi; mov rdx,rsi; ret`), `uint`/`void`, `ushort`/`int`, `byte`/`int`.
- Probados y revertidos (todos regresan o no mueven nada):
  - par rdx:rax sin llamadores si la función usa adc/sbb/shld/shrd/mul: total 304→298.
  - par rdx:rax sin llamadores si ambos registros son copias de entradas: total 304→125 (demasiado amplio).
  - ternario con rama de 64 bits → `ulong`: sin efecto.

## 18:11 UTC (2026-12-26) — atómicos (`lock`) por ancho del operando: descartado

- Regla probada: en funciones con `lock`, retorno de 32 bits con operando `lock` de 8/16 bits → `undefined1/undefined2`. Mide v82 27→25 y v81 25→24. Revertida.
- Causa: los atómicos no se pueden tipar por ancho. Ghidra da `int`, `uint`, `void`, `ulong`, `byte`, `char`, `undefined1` según la operación (`fetch_*` vs `*_fetch`, `store` sin retorno, `cas` → bool) y la signedness. Con la muestra de 60 casos la regla correcta necesita modelar la operación del `lock`, no su ancho.
- Helper de detección: en capstone el prefijo aparece en el mnemónico (`lock cmpxchg`), no en `op_str`.

## 18:12 UTC (2026-12-26) — uint no se sobrescribe por int en rutas multi-retorno

- Regla: la rama genérica de 32 bits (`int`) no sobrescribe un `uint` ya fijado por otra ruta de retorno de la misma función (inet_netof: `uint` por bitops + `return param_1;`).
- Resultado: total 304→305/403. fresh40 31→32/40; el resto igual (v82 27/60 sin cambio). Suite 24/626 idéntica. Specs iguales.

## 18:15 UTC (2026-12-26) — balance de la sesión (censo de retornos, 10 muestras, 463 casos)

- Inicio de sesión (`b49998a5`): 300/463. Actual (`4b6f2bd3`): 332/463 (+32).
- Desglose del +32: v78 +16 (familia wcfuncs_l), libm40 +7, v79 +6, corpus120 +1, holdout34 +1, fresh40 +1.
- Poblaciones nuevas fuera de muestra (v80 n=21, v81 gcc n=40, v82 gcc n=60): **0** de mejora.
- Lectura: las mejoras son reales en las familias donde se diagnosticaron, pero no se transfieren a objetos nuevos. Para generalizar hay que medir en poblaciones nuevas antes de fijar cada regla.

## 18:21 UTC (2026-12-26) — validación ciega v83 (gcc, n=40, sin ajuste)

- Muestra `s33_v83_gcc40b.json`: 40 hojas de libgcc/libquadmath/libatomic/libbacktrace no usadas en ninguna muestra previa (de 142 disponibles). Validada contra Ghidra 12.2 vivo (40/40).
- Resultado: retorno **19/40** en el inicio de sesión (`b49998a5`) y en HEAD (`6b3a0727`). Cero transferencia de las mejoras de la sesión.
- Pool restante de gcc: 102 hojas sin usar (para futuras validaciones).

## 18:22 UTC (2026-12-26) — caracterización de retornos de 128 bits (sin regla)

- Señal medida en 11 muestras (503 funciones): cuando el último escrito a `rdx` es `mov rdx, <reg>` → 17/26 son `undefined1 [16]` (65 %). Sin esa señal → 8/477.
- Descartado como regla: 9 de 26 no son de 128 bits, y la señal no dice el tipo base (`long`/`ulong`/`undefined8`). Falta un criterio de par `rdx:rax` que sí sea preciso (ver experimentos previos: 125–298 regresiones).
- Próximo paso sugerido: validar la señal en pool nuevo de gcc (102 hojas sin usar) antes de tocar `decompiler.py`.

## 18:36 UTC (2026-12-26) — retorno `undefined1 [16]` por señal rdx (regla acotada)

- Regla: si el tipo inferido es `long` o `ulong`, no hay signature declarada, y la última escritura a `rdx` (sin `call` intermedio) es `mov rdx, <reg>` → `undefined1 [16]` (`_function_last_rdx_is_reg_copy`).
- Medición (censo 12 muestras, 543 retornos), HEAD → regla: 377 → 394 (+17). Ninguna muestra empeora.
  - v81_gcc40 25→27, v82_gcc60 27→34, v83_gcc40b 19→25, v84_gcc40c 26→28, fresh40 32→32, libm40 27→27, v80_fresh21 12→12.
- Honestidad sobre la generalización: la señal se derivó de datos que incluyen v82 y v83, así que solo **v84 es ciega** (+2, sin pérdidas). Las ganancias grandes de v82/v83 son en parte dentro de muestra.
- Variante con `undefined8` en el tipo de origen: descartada. Causó -2 en libm40 (`setpayloadsig`) y su saldo neto es ~0.
- Suite 24/626 idéntica (sin fallos nuevos). Specs s30/s31/s32 idénticas.
- Pendiente: validar con pool nuevo de gcc (quedan ~92 hojas del pool de 142) antes de considerar la regla estable.

## 18:42 UTC (2026-12-26) — validación ciega v85 y mapa de errores

- v85 (gcc, n=40, hojas nuevas del pool sobrante, sin ajuste): retorno 24/40 sin la regla rdx, **25/40 con ella**. Sin pérdidas.
- Blind combinado v84+v85 (80 casos, regla de 531e9ae1): ~27 fallos de retorno. Principales: `undefined1 [16]`→`long` (5; la señal rdx no los cubre), `ulong`→`int` (3), `long`→`void` (3), `undefined4`→`int` (2), `ulong`→`void` (2).
- Próximo paso: el caso `undefined1 [16]`→`long` sin señal rdx y los `ulong`→`int`, con validación en pool nuevo.

## 19:00 UTC (2026-12-26) — soporte multicore

- `tools/mini_spec_run.py`: nuevo `--jobs N` (por defecto, núcleos disponibles; `--jobs 1` en serie). Salida y artefactos idénticos en ambos modos (verificado byte a byte). libm40: 5.6 s → 2.8 s.
- Censo completo (12 muestras): 70 s → 38.6 s, mismo resultado (394/543).
- Oráculo Ghidra (`live_fn_batch.py --jobs N`, con directorio de proyecto por worker): sin mejora práctica (4 casos: 32 s serie vs 30.6 s con 2 workers). Cada JVM ya usa ~1.5 núcleos y el coste dominante es el arranque de Ghidra por función. Para acelerar el oráculo haría falta agrupar varias funciones en una sola sesión headless.
- Artefactos `s33_*.mini.txt`/`.cmp.txt` regenerados con el código actual (regla rdx incluida). Los comprometidos antes eran de la versión sin regla.
- Suite 24/626 idéntica.
- **Oráculo agrupado (`tools/live_fn_multi.py` + `tools/live_probe_batch.py`)**: una sola sesión headless de Ghidra 12.2 por arquitectura para todo el lote (en vez de una JVM por función). v85 (40 casos): 31 s frente a ~6 min; resultados 40/40 idénticos al oráculo por función. Este sí es el multicore útil del oráculo.

## 19:22 UTC (2026-12-26) — multicore del censo

- `tools/census_s33.py`: muestras en paralelo (`CENSUS_JOBS`, por defecto 2), cada una con `mini_spec_run --jobs 1`. Resultado idéntico: 394/543.
- Tiempo: 38 s → 36 s. Uso de CPU ~1.9 de 2 núcleos: el flujo ya está limitado por CPU. Más mejora requeriría más núcleos o caché de resultados por hash de código (no implementada).
- Para el oráculo, el multicore útil es el agrupado (`live_fn_multi.py`, ver entrada anterior).

## 19:27 UTC (2026-12-26) — profiling y optimización

Perfil (cProfile, libm40, 40 casos) antes de optimizar: 7.3 s. Lo más caro era `pypcode.Context.__init__` (2.27 s, 57 ms por caso): cada `Sleigh` creaba un contexto SLEIGH nuevo.

- **Optimizado (commit de sleigh.py)**: caché de contexto pypcode y del mapa de registros por lenguaje (`_CONTEXT_CACHE`, `_REGISTER_CACHE`, lock compartido). El único estado mutable es `TMode` (ARM), que se fija antes de cada traducción; comprobado con ARM/Thumb intercalados, AArch64 BE y x86: traducciones idénticas.
  - libm40 en tiempo real: 4.7 s → 2.2 s. Censo: 38 s → 12 s. Resultado 394/543 idéntico; artefactos `.mini.txt` sin cambios; suite 24/626 con los mismos fallos.
- **Probado y descartado**: caché del índice use-def en `paramid._walk_forward` (identidad de ops). Más lento en tiempo real (2.04 s frente a 1.96 s): la comparación en Python cuesta lo que se ahorra. Revertido.
- **Restante**: el coste está repartido en análisis real (SSA `_rename`, `paramid.from_ssa`, `_walk_forward`), sin un único punto caliente.

## Sesión s34 (2026-12-27) — retorno dedicado, xadd y signo CAS

Ventana con hora bash verificada: inicio 17:54:23 UTC (epoch 1798394067).
Línea base reproducida en entorno nuevo: suite 24F/626P, censo 394/543.

- Regla portada (ver `PORTING_NOTES.md` sesión 21): copia dedicada final
  al registro de retorno (`mov/movzx` sin lecturas posteriores, o
  `lock xadd` con solo writes aritméticos) conserva el retorno aunque la
  expresión reaparezca en el cuerpo; tipado del load CAS por la operación
  del bucle; `bitnot` → unsigned; guarda `cmpxchg` exacto (no
  `cmpxchg16b`) en la señal rdx de 128 bits. Todo con probes vivos.
- Censo retorno: **394 → 417/543** (+23, sin regresión por muestra).
  Suite: 24F con los mismos fallos + 6 tests nuevos.
- Blind v86 (`s33_v86_blind40.json`, 40, semilla 86, libstdc++/sanitizers/
  gomp/gcov…): 23/40 retorno en HEAD y en s34, salidas idénticas; 0 casos
  atómicos en la población.
- Blind v87 (`s33_v87_libc20.json`, 20, libc ≤300B semilla 87): 13/20 en
  ambos, idéntico.
- Blind atómica v88 (`s33_v88_atomic7.json`, 7, sesgada a cmpxchg/xadd):
  0/7 → 2/7 (`bool` de `omp_test_lock` vía `movzx` tras `sete`).
- Re-verificado en vivo: FunctionStartPatterns 10/10; cuerpo ARM
  `a64_load_store` idéntico.
- Nota de entorno: `s32_holdout2` da 3/6 con HEAD y con s34 en este
  entorno (artefacto comprometido decía 4/6): deriva preexistente.

### s34 ronda 2 (misma sesión)

- Par rdx:rax vivo-a-la-salida (`_function_rdx_pair_liveout`) sustituye
  a la señal estrecha `mov rdx,<reg>`; `div` mata el par; copia pelada
  desde registro intacto → `undefined8/4`; cociente `div` → unsigned.
  Todo con probes vivos (Keystone) y condición «fuente intacta» medida
  en censo (sin ella: −2 netos; con ella: +3).
- Censo retorno: **417 → 425/543**. Suite: 24F/635P.
- Blind v89 (`s33_v89_blind20.json`, 20, semilla 89): 12/20 en pre-s34
  y en s34 (sin casos de los patrones nuevos en la población).
- Sondas sintéticas x86: 60/63 tipos correctos; `a_movret` cerrado.
