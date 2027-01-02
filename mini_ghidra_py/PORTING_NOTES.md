# Notas de portado desde el source de Ghidra

## Port de este incremento: identificación de inicios de función x86

Se revisaron estas implementaciones y datos del repositorio:

- `Ghidra/Features/BytePatterns/src/main/java/ghidra/app/analyzers/FunctionStartAnalyzer.java`
- `Ghidra/Processors/x86/data/patterns/x86gcc_patterns.xml`
- `Ghidra/Processors/x86/data/patterns/x86-64gcc_patterns.xml`
- `Ghidra/Processors/x86/data/patterns/x86win_patterns.xml`

`FunctionStartAnalyzer` usa patrones de bytes, restricciones de código precedente/posterior y, por defecto, limita la búsqueda a bloques ejecutables. `function_starts.py` traslada esa idea a una tabla reducida de prólogos GCC/Windows comunes: el prólogo debe coincidir en una dirección de instrucción decodificada, estar en una sección ejecutable y cumplir un límite de flujo previo (inicio de sección, `ret`, salto incondicional, relleno o trap). También se trasladó el caso Windows `sub esp, imm8` después de un límite, exigiendo al menos dos instrucciones válidas para reducir falsos positivos. Las firmas genéricas de `sub rsp, ...` mantienen un requisito mayor de código alcanzable. Los candidatos aceptados aparecen en `patterns` y como origen de función en `functions`.

No se copió el motor de patrones de Ghidra: **no** se implementan `PatternDecisionTree`, el lenguaje completo de máscaras XML, los contextos de registros, las restricciones `after=...`, la gestión de bookmarks ni el `PseudoDisassembler` de Ghidra. La tabla Python es una selección explícita, no una traducción exhaustiva de los XML.

## Thunks y resolución de PLT

Este incremento también revisa `Ghidra/Features/Base/src/main/java/ghidra/app/cmd/function/CreateThunkFunctionCmd.java` (`getThunkedAddr`, `getSimpleFlow`) y `Ghidra/Features/Base/src/main/java/ghidra/app/plugin/core/function/FunctionAnalyzer.java`. Se reconocen saltos incondicionales directos con prólogo NOP/ENDBR opcional, y stubs ELF PLT que saltan por una ranura GOT. Para ELF se usa el orden de `pltgot_relocations` de LIEF y se valida el tamaño/stride de `.plt` o `.plt.sec` antes de crear nombres de stub; los layouts no habituales se ignoran.

El detector no emula el chequeo p-code de hasta ocho instrucciones ni el análisis de registros/efectos laterales de Ghidra. Tampoco resuelve thunks calculados por registros ni toda la variedad de referencias indirectas. La consola los muestra con `thunks`; el grafo del caller y las referencias pueden resolver los nombres PLT y las llamadas importadas no-return.

## Inicios de función Mach-O

Este subconjunto se basa en `Ghidra/Features/Base/src/main/java/ghidra/app/plugin/core/analysis/MachoFunctionStartsAnalyzer.java` y `Ghidra/Features/Base/src/main/java/ghidra/app/util/bin/format/macho/commands/FunctionStartsCommand.java`. Se leen los offsets ULEB128 de `LC_FUNCTION_STARTS` mediante LIEF, se suman a la dirección virtual del segmento `__TEXT` y se consideran después de recuperar las funciones evidentes, siguiendo la prioridad tardía de Ghidra. Solo se añaden como semillas si apuntan a una instrucción decodificada en bytes ejecutables, no son traps y todavía no pertenecen a un cuerpo recuperado. `info`, `functions` y `export-json` permiten ver los resultados.

Ghidra advierte que la lista puede contener falsos inicios; el port no replica `PseudoDisassembler.isValidSubroutine`, bookmarks ni el análisis de dyld caches divididas. Se limita a los comandos que LIEF exponga para la slice Mach-O elegida por el cargador (en binarios universales se prefiere x86-64); un punto que decodifica como instrucción aún puede ser un falso positivo.

## Inicios x64 de PE desde `.pdata`

Este subconjunto se basa en `Ghidra/Features/Base/src/main/java/ghidra/app/util/bin/format/pe/ExceptionDataDirectory.java` y `ImageRuntimeFunctionEntries_X86.java` (la tabla de 12 bytes `RUNTIME_FUNCTION` usada por PE x64). Se usan las entradas `exception_functions` de LIEF cuando están disponibles; si no, se lee el directorio EXCEPTION_TABLE desde las secciones PE y se decodifican las triples little-endian de `.pdata`. Se suman las RVA a la image base y se crean semillas en `BeginAddress`, salvo entradas encadenadas (`UNW_FLAG_CHAININFO`), rangos malformados o RVAs nulos. Se preservan los rangos en JSON y el origen se ve en `functions`.

El port solo aplica a PE x86-64 y no implementa las tablas de excepción de ARM/CHPE. Las funciones solo se crean si el inicio cae en código ejecutable decodificado.

## Metadatos x64 `UNWIND_INFO`

Siguiendo `Ghidra/Features/Base/src/main/java/ghidra/app/util/bin/format/pe/PEx64UnwindInfo.java`, se decodifican versión/flags, tamaño del prólogo, registro de marco, slots de `UNWIND_CODE` y RVA del handler cuando existe. Se reconocen los códigos habituales de push, asignación de pila, establecimiento de frame y guardado de registros; de ellos se estima `stack_allocation_bytes` y se exponen los registros guardados junto con las operaciones. El resultado se adjunta a cada función PE x64 y se exporta en JSON; `functions` muestra la asignación estimada cuando se puede calcular.

No se ejecuta el algoritmo de unwinding ni se interpreta el lenguaje de los exception handlers o los payloads de chained unwind. Los códigos desconocidos/insuficientes dejan la estimación de pila como desconocida; la cifra no reemplaza el análisis formal del stack frame de Ghidra.

## Callbacks TLS de PE

El port se basa en `Ghidra/Features/Base/src/main/java/ghidra/app/util/bin/format/pe/TLSDataDirectory.java` y `TLSDirectory.java`. Se toman de LIEF las direcciones de `TLS.callbacks` (con normalización VA/RVA), se limita la lectura a 20 como en Ghidra y se añaden como semillas con nombres `tls_callback_N`; solo se recuperan si caen en instrucciones de secciones ejecutables. `info` y `export-json` exponen la lista.

No se marcan el array de punteros ni `_tls_index`, ni se recrean bookmarks/referencias de datos. La validez final de cada callback depende del filtro de código ejecutable del analizador.

## Llamadas `call` al fall-through

`Ghidra/Features/Base/src/main/java/ghidra/app/plugin/core/function/FunctionAnalyzer.java` omite como inicio de función un destino de llamada que coincide con la instrucción fall-through. El port hace lo mismo para patrones x86 `call $+5` usados para obtener la dirección de retorno en thunks PC-relativos; mantiene el xref de llamada, pero no crea una función ficticia en el byte siguiente.

## Funciones conocidas que no retornan

El siguiente port está basado en `Ghidra/Features/Base/src/main/java/ghidra/app/plugin/core/analysis/NoReturnFunctionAnalyzer.java`, `NonReturningFunctionNames.java` y `Ghidra/Features/Base/data/noReturnFunctionConstraints.xml`. Se incluyen las listas de nombres ELF, PE, Mach-O, Go y Rust de `Ghidra/Features/Base/data/*FunctionsThatDoNotReturn` en `minighidra/data/noreturn/`.

Se reproduce el filtrado por nombre exacto/prefijo con `*`, el descarte de `_` iniciales y la selección de listas por formato. Como MiniGhidraPy no detecta de forma fiable el compilador, añade los nombres Go/Rust a las listas del formato correspondiente; esto puede marcar una coincidencia que Ghidra solo consideraría para ese compilador. Los nombres de símbolos con versión ELF y sufijo `@plt` se normalizan antes de comparar.

Las funciones reconocidas quedan marcadas `no_return`; si una llamada directa o indirecta apunta a una de ellas, el recuperador corta el flujo del llamador en esa instrucción, evitando incorporar el fall-through inalcanzable. La consola lo muestra con `noreturn`. No se portan bookmarks, namespaces, reparación de flujos ni importación de funciones externas.

## Inferencia heurística de no-return

Este incremento traslada un subconjunto de `Ghidra/Features/Base/src/main/java/ghidra/app/plugin/core/analysis/FindNoReturnFunctionsAnalyzer.java`. Se agrupan llamadas por destino y se consideran indicios un inicio de función, una instrucción no decodificada o un trap en la cadena de fall-through. Ghidra comprueba explícitamente `INT3` para x86; este port también trata `ud2` y `hlt` como traps. El recorrido Python está limitado a 256 instrucciones para evitar escaneos descontrolados. De forma predeterminada hacen falta tres sitios de llamada con indicios para marcar el destino; el umbral se puede ajustar con `Analyzer(image, noreturn_evidence_threshold=N)`.

Después, la propiedad se propaga conservadoramente a wrappers cuyos caminos terminales recuperados llaman o saltan únicamente a funciones no-return. La propagación iterativa resuelve cadenas de wrappers y, al finalizar, se reconstruyen los cuerpos una vez para cortar el flujo de sus callers.

No se reproduce el modelo de referencias/listing de Ghidra: la asociación de destinos depende de las referencias que Capstone/LIEF permitan resolver y de los inicios de función ya recuperados. Quedan fuera `callfixup`, referencias inconsistentes a datos/código, bookmarks, creación/reparación de instrucciones y cuerpos exactos del CFG de Ghidra. La prueba de wrappers usa el CFG heurístico de MiniGhidraPy; no debe tomarse como garantía formal de que todos los caminos de ejecución terminan.

## Referencias de operandos escalares

Este port parcial se basa en `Ghidra/Features/Base/src/main/java/ghidra/app/plugin/core/analysis/ScalarOperandAnalyzer.java`. Para formatos no ELF con una base distinta de cero, se consideran referencias escalares los inmediatos no-control-flow que apuntan a una sección mapeada, ignorando valores pequeños y constantes centinela. Se agregan como xrefs `scalar`; también aparecen en el desensamblado y en `export-json`. No se crean funciones a partir de esos datos.

A diferencia de Ghidra, no se consultan relocalizaciones para validar escalares, no se resuelven espacios de direcciones alternativos ni se analizan tablas de salto/subrutinas. Para limitar falsos positivos, los destinos ejecutables solo se conservan si ya son un inicio de función o tienen símbolo; los destinos de secciones no ejecutables se conservan directamente.

## Tablas de punteros y saltos indirectos

Este subconjunto se basa en `OperandReferenceAnalyzer.getAddressTable` y `AddressTable.getEntry`. Si una instrucción referencia una dirección de una sección no ejecutable, se comprueba si allí empieza una secuencia de al menos tres punteros absolutos consecutivos (tamaño 4 u 8 bytes según x86/x86-64) que resuelven a instrucciones decodificadas de secciones ejecutables. Se registran los destinos con xrefs `table`; `tables` y `export-json` muestran las tablas. También se conserva la base de una dirección indexada sin registro base, como `jmp [eax*4 + tabla]`. Si un `jmp` indirecto referencia exactamente una tabla reconocida, sus destinos se enlazan como sucesores del CFG, se marcan con xrefs `switch` y se recuperan esos bloques.

Es una aproximación: solo se examinan direcciones ya referenciadas, se limita cada secuencia a 512 entradas y no se interpretan relocalizaciones, tablas de saltos relativas, entradas con ajustes ni información de tipo. No se enlazan tablas a llamadas indirectas y las referencias a la tabla no crean funciones automáticamente.

## Purga de pila en retornos x86

A partir de `Ghidra/Features/Base/src/main/java/ghidra/app/cmd/function/FunctionPurgeAnalysisCmd.java`, se infiere `stack_purge_size` desde las instrucciones de retorno alcanzables: `ret` equivale a cero y `ret imm16` usa el inmediato. Solo se publica un valor si todos los retornos decodificados coinciden; la consola y `export-json` lo exponen. El valor conserva el indicio directo de limpieza por el callee; por sí solo no determina la convención, aunque el resolvedor ABI posterior lo combina con decoración y evidencia de los callsites.

No se implementa el análisis de referencias a la pila, la creación de stack frame, el modelo de parámetros ni la selección de convenciones near/far de Ghidra. Un valor cero tampoco distingue por sí solo entre cdecl y otras convenciones, y los retornos no recuperados o contradictorios quedan sin valor.

## Recuperación del cuerpo de función

Como referencia de flujo se consultaron `Ghidra/Features/Base/src/main/java/ghidra/app/cmd/function/CreateFunctionCmd.java` y su uso de `FollowFlow`. El análisis Python sigue el flujo condicional/directo interno y el fall-through, se detiene en retornos/saltos terminales y no sigue destinos de llamadas. Evita incluir inicios ya conocidos para reducir solapamientos.

Esto reproduce la idea general de `getFunctionBody`, pero no el modelo de memoria/listing, las referencias indirectas, la resolución de thunks, la reconciliación de cuerpos solapados ni la búsqueda hacia atrás de `findFunctionEntry`.

## Referencias de código

Las firmas viven en `minighidra/function_starts.py`; el análisis no-return en `minighidra/noreturn.py` y `analysis.py`; las tablas/CFG de saltos en `analysis.py`; la resolución de thunks PLT en `image.py` y `analysis.py`; las listas de nombres están en `minighidra/data/noreturn/`. La CLI ofrece `patterns`, `thunks`, `tables` y `noreturn`; `export-json` incluye indicios `no_return_evidence`, tablas y destinos computados.

## Convenciones de llamada y firmas x86/x86-64

El subconjunto ABI está en `minighidra/abi.py` y se conecta al pseudocódigo en `minighidra/decompiler.py`. Se contrastó con los Cspec locales `Ghidra/Processors/x86/data/languages/x86win.cspec`, `x86gcc.cspec`, `x86-64-win.cspec` y `x86-64-gcc.cspec`:

- PE x86 usa por defecto `__stdcall`; ELF/raw x86, `__cdecl`. También se modelan `__fastcall` (ECX, EDX y luego pila), `__thiscall` de Windows (ECX como `this` oculto en la expresión de llamada, pero conservado como primer parámetro formal), y `__regparm1/2/3` de GCC (EAX, EDX, ECX y luego pila). Se reconoce la decoración MSVC habitual y se infieren casos sin decoración con lecturas de registros de entrada, escrituras recientes en los callsites y limpieza observada de pila (`ret imm16` frente a `add/lea esp` o `pop`).
- PE x64 usa el perfil `__fastcall` posicional de Windows: RCX/RDX/R8/R9, alternados por posición con XMM0–XMM3 para argumentos flotantes, shadow space de 32 bytes y argumentos apilados desde el offset 40 relativo al RSP de entrada. Los métodos MSVC decorados pueden usar el mismo perfil con `this` oculto en RCX.
- El Cspec x86-64 GCC de Ghidra llama `__stdcall` a su modelo SysV AMD64: XMM0–XMM7 para valores flotantes, RDI/RSI/RDX/RCX/R8/R9 para enteros, después pila; retornos enteros en RAX/RDX y flotantes en XMM0/XMM1. El perfil Python se etiqueta `sysv_amd64` para distinguirlo del ABI PE.
- Los perfiles describen registros de argumento, pila, retorno, caller-/callee-saved y limpieza. Las llamadas directas consumen el perfil del destino; los argumentos `this` ocultos no se imprimen como argumento explícito. El decompilador conserva las ubicaciones de retorno EAX/EDX:EAX, RAX/RDX, ST0 y XMM0 en las rutas implementadas.

Tras decompilar una función, `Function.calling_convention` y `Function.signature` exponen el modelo inferido; `FunctionSignature` incluye tipo de retorno y parámetros con los tipos heurísticos recuperados del cuerpo. `export-json` serializa esos campos cuando ya se calculó la firma. Los tipos no observables se dejan como enteros del ancho de arquitectura. La eliminación de un retorno escalar para declarar `void` y la inferencia de resultados anchos/vectoriales dependen de evidencia de los callers; con xrefs irresolubles o flujo ambiguo no se descarta el valor observado.

### Motor de tipos/prototipos y ubicaciones ABI (2026-10-22)

La ampliación se basó en el código de tipos y prototipos local, además de los Cspec anteriores:

- `Ghidra/Features/Decompiler/src/decompile/cpp/type.hh` y `type.cc`: clases `Datatype`, `TypeBase`, `TypePointer`, `TypeArray`, `TypeEnum`, `TypeStruct` y `TypeFactory`, con la representación de metatipos, tamaños, campos, offsets y alineación.
- `Ghidra/Features/Decompiler/src/decompile/cpp/fspec.hh` y `fspec.cc`: `ParamEntry`, `ParamListStandard`, `ParamListStandardOut`, `ParamListMerged`, `PrototypePieces`, `ProtoModel`/`ProtoModelMerged` y `FuncProto`. En particular, `join_dual_class`, la regla `hidden_return`, la asignación de `rethidden` y los atributos `dotdotdot`/`firstVarArgSlot` sirven de referencia para la colocación y los prototipos variádicos.
- `Ghidra/Features/Decompiler/src/decompile/cpp/paramid.hh` y `paramid.cc`: referencia para descubrir y puntuar parámetros mediante recorridos de flujo/heritage. El recorrido `ParamMeasure` de entradas y salidas, sus rangos por opcode/slot, el límite de profundidad y la exclusión de backedges en phis se portan al adaptador SSA Python. La asociación de nombres de parámetros de pila y ciertos argumentos/call-spec todavía requiere el grafo reducido; no se porta aquí la recuperación completa de prototipos/`ParamActive` ni el resto de `HighFunction`.

La portación Python se divide entre `minighidra/typesys.py` (`TypeKind`, `CType`, `CField`, `TypeDatabase` y `StorageLocation`) y `minighidra/prototype.py` (`PrototypeResolver`, `PrototypeLayout`). La base registra los tipos escalares C dependientes de x86/PE/ELF, punteros, typedefs, arrays, enums, vectores, structs y unions con layouts y offsets explícitos; admite etiquetas agregadas incompletas para referencias recursivas y tipos de función/punteros a función. El resolvedor mantiene por separado el tipo C y su almacenamiento ABI: piezas de registro con `value_offset`, ubicaciones de pila, paso indirecto y ubicaciones ocultas.

Las reglas trasladadas de los Cspecs cubren:

- **SysV AMD64**: clases INTEGER/SSE/SSEUP recursivas para structs/unions/arrays, unión de clases, rechazo a memoria de miembros desalineados y agregados grandes, reparto independiente de bancos GP/SSE y retorno en RAX/RDX o XMM0/XMM1. Los retornos MEMORY introducen el puntero `sret` en RDI y desplazan los argumentos.
- **Windows x64**: los cuatro grupos posicionales RCX/XMM0–R9/XMM3, shadow space y slots de pila desde RSP+40; agregados que no caben en 1/2/4/8 bytes se pasan indirectamente, y los retornos no elegibles usan puntero oculto. Para `__thiscall`, el `this` marcado `implicit=True` va antes del puntero oculto, tal como `thisbeforeretpointer`; para argumentos variádicos flotantes se modela la copia al GPR paralelo.
- **x86**: pila y registros enteros cdecl/stdcall/fastcall/thiscall/regparm, retorno escalar/EDX:EAX, layouts de agregados de hasta un registro en pentries de registros y los retornos ocultos declarados por los Cspecs GCC. Los argumentos `...` aplican promociones C y se colocan después de los fijos.
- **Variádicas**: `TypeDatabase.promote_vararg` convierte `float` a `double`, aplica promociones enteras y decae arrays a punteros. `PrototypeLayout` puede recibir los tipos concretos de los argumentos variables; en SysV calcula el número de XMM usados para `%al` y en Windows x64 duplica los flotantes en el registro entero posicional correspondiente.

`Analyzer.type_database` permite registrar agregados. `Analyzer.set_prototype(function_o_direccion, FunctionSignature(...))` verifica que los tipos estén definidos, selecciona o recibe el perfil ABI, resuelve y fija (`locked=True`) la firma. Las firmas resueltas incluyen el tipo de retorno/argumentos, piezas de almacenamiento, `variadic`, `hidden_return`, la ubicación de sret, los registros de retorno y el origen del prototipo; `export-json` los serializa. El decompilador honra una firma fijada en la declaración de la función y, en llamadas a destinos con prototipo fijado, ordena los argumentos fijos por las ubicaciones, reconstruye literales compuestos para algunos agregados en registros y no presenta el sret oculto como argumento fuente. Arrays y funciones como parámetros decaen a punteros.

`Analyzer.infer_prototype(function_o_direccion)` expone el siguiente nivel: si no hay una firma fijada, devuelve una firma candidata desbloqueada y anotada con confianza/evidencia; si ya está fijada, la devuelve sin cambios. La implementación etiqueta un parámetro cuando un valor ABI inicial de registro o pila llega, a través de la propagación simbólica, a una lectura de instrucción; por ello no cuenta un registro de argumento que se haya sobrescrito antes de usarse. Las escrituras recientes a registros y las escrituras `push`/stores a slots salientes `[esp/rsp+disp]` en una ventana acotada pueden corroborar callsites. Para los stores se convierte el desplazamiento a coordenadas del SP de la llamada; el recorrido se detiene ante ramas, prólogos de frame o modificaciones del SP no modeladas. Los huecos posicionales anteriores al último índice leído se conservan como placeholders de baja confianza, y reciben confianza moderada solo si se observa que callsites escriben la ubicación correspondiente; esto no prueba que sea un argumento fuente. No se infieren formales nunca leídos fuera de esos huecos. El puntaje describe evidencia de presencia/ubicación, no una probabilidad calibrada ni certeza del tipo C. La puntuación global cae cuando se mezclan bancos GP/SSE SysV porque los registros por sí solos no revelan el orden fuente.

### Medición ParamID y estados de trial

`minighidra/paramid.py` sigue `paramid.hh/.cc` para `ParamMeasure` y `fspec.hh/.cc` para `ParamTrial`/`ParamActive`:

- `PcodeLikeGraph.from_ssa` conserva una operación por `SSAOperation`, enlaza valores por ID, phis, slices y sinks ABI. El suplemento simbólico nombra fuentes de pila y aporta argumentos/call-spec que no están en el p-code SLEIGH sin prototipo.
- El forward walk aplica los roles por opcode/slot de Ghidra, recorre phis fuera de backedges y limita profundidad a diez; el backward walk clasifica valores de retorno. `LOAD`/`STORE` puntúan como lecturas directas, mientras que `INDIRECT` es rank 6. Los userops `ROUND*` mantienen el filtrado por lanes, una extensión para no marcar bytes preservados como argumentos escalares.
- `ParamTrialFlag` usa los bits de `fspec.hh`; se portan las transiciones de banderas, `markUnref`, el killed-by-call heurístico para storage no-stack, el comparator de entrada/grupo/dirección y la comparación por posición fija. `ParamEntry` implementa metadatos de clase, grupos, rangos, alineación, joins, overlaps y slots; `ParamTrialEntry` se conserva como alias de compatibilidad. `StorageLocation.register_offset` conserva subrangos como los lanes SSEUP de `xmm0`, de modo que split/overlap no confundan dos lanes del mismo registro.
- `ParamActive` porta slots y re-registro, solapamiento de rangos, mapeo de slots de CALL con placeholder, contadores/flags de control, sort, `deleteUnusedTrials`, endian-aware shrink, split/join de rangos y renumeración. Se valida el tamaño al unir; split/join se rechazan mientras el placeholder siga sin resolver. `selected` y el índice por nombre son extensiones Python; el indexado `get_trial_for_input_varnode` sigue el ajuste de target/placeholder de Ghidra.
- `analyze(justproto=True, input_names=...)` requiere nombres formales explícitos y mide solo esos storage, incluido sret oculto. `ParamIDAnalysis` construye trials de entrada y `output_active` para registros ABI observados en return-sites; `fillin_param_list(output=True)` ejecuta el fill-in de la lista de salida. No reconstruye el tipo/objeto de retorno completo desde esos registros ni convierte la memoria sret en un trial de salida. Esta resolución no se activa automáticamente en todas las rutas del decompilador.
- El port inicial de `ParamListStandard`/`ParamListStandardOut`/`ParamListRegister`/`ParamListMerged`, asignación/justificación de `ParamEntry`, `buildTrialMap`, reglas y scoring de modelos se añadió en la sección del 2026-10-23 más abajo. Eso no traslada el flujo iterativo completo de `heritage`, todos los veredictos de trials ni todo `FuncProto::resolveModel`; no se afirma paridad total con la recuperación de prototipos ni con el decompilador completo.
- Validación histórica de esta ampliación de ParamID (2026-10-22): suite completa **154/154**, Ruff acotado (`E4,E7,E9,F,I`), `compileall` y `git diff --check`; incluye tests x86/x86-64, lanes SSEUP, flags, slots/placeholders, shrink, split/join, orden y compacción.

El DAG reducido histórico reutiliza expresiones simbólicas y no equivale al p-code de Ghidra: representa un subconjunto de operaciones, cargas/stores y llamadas, y sigue siendo suplemento para ciertos callsites y argumentos de pila. El adaptador SSA primario sí conserva los IDs de todos los `PcodeOp` ya traducidos y los efectos SSA de registro/memoria que produce `SSAHeriage`; no añade guards de aliasing, stack-join, call-spec completo, espacios de memoria por rangos ni tipos de varnode que el SSA actual no modele. El fallback simbólico continúa proyectando al DAG reducido solo sus lecturas/escrituras soportadas. Por tanto, el rank mejora la identificación de fuentes y sus usos, pero no resuelve por sí mismo el orden completo de parámetros, las piezas agregadas ni los prototipos no usados.

Esto **no** porta la máquina completa de Ghidra. El contenedor puede enlazar slots de una firma candidata e incluir placeholders inactivos; no implementa `ParamListStandard.assignMap`, `buildTrialMap`, la agregación de `ParamListMerged`, la correspondencia real con `ParamEntry`, selección/resolución dinámica de modelos, `ProtoModel::resolveModel`, ni el flujo completo de `heritage`/propagación de tipos. Aunque los rangos tienen operaciones split/join/shrink y ordenamiento, no se ejecutan las validaciones de modelo, grupos/exclusiones ni los passes que determinan el veredicto final de cada trial. `used` solo se establece para candidatos activos/seleccionados con storage. No se importan DWARF/PDB, bitfields, metadatos C++ ni layouts de todos los compiladores. La inferencia automática de parámetros y tipos sigue siendo heurística: no recupera formales nunca usados fuera de huecos corroborados, y un binario por sí solo no determina los tipos fuente ni el orden de `...`. En una llamada variádica sin tipos concretos, los argumentos adicionales siguen aproximándose desde registros/escrituras de máquina, y los cuerpos con retornos agregados no siempre se reconstruyen como objetos C aunque el ABI sret sí quede registrado. Es un motor tipado explícito para el subconjunto x86/x86-64 indicado, no paridad íntegra ni una copia de Ghidra.

## Traducción real SLEIGH/p-code por instrucción

`minighidra/sleigh.py` adapta `pypcode` a las instrucciones recuperadas por MiniGhidraPy. La traducción nativa usa los language IDs `x86:LE:32:default` y `x86:LE:64:default`; los `.sla` empaquetados en `minighidra/data/sleigh/` se compilaron desde este checkout de Ghidra 12.3 DEV (`Ghidra/Processors/x86/data/languages/x86.slaspec` y `x86-64.slaspec`) con el compilador local `Ghidra/Features/Decompiler/src/decompile/cpp/sleigh_opt`. Los `.pspec` proceden del mismo directorio y configuran el contexto de la traducción. El pequeño archivo `data/sleigh/README.txt` documenta la regeneración. Se eligió guardar los `.sla` generados (menos de 1 MB en total) para no requerir un compilador C++ ni el árbol Ghidra durante la instalación.

`SleighTranslator.translate_instruction` copia para cada op el opcode SLEIGH, secuencia, dirección, entradas y salida; cada varnode conserva `space`, `offset`, tamaño en bytes y su representación. `SleighInstruction` contiene también longitud real desde `IMARK` y errores localizados. `SleighTranslator.registers` copia los nombres/offsets/tamaños de los alias de registro expuestos por pypcode, sin llamar a `Varnode.getRegisterName()`; el SSA usa esos metadatos para modelar también registros ABI de retorno no nombrados por un op de la función. `SemanticDecompiler.sleigh_instructions` expone las traducciones y `PcodeLikeGraph.instruction_flows` enlaza `sleigh_ops`/`sleigh_error` con cada instrucción. Estos datos no se confunden con los ops del grafo reducido ni detienen la decompilación si una instrucción no puede traducirse. `pypcode` sigue siendo el backend nativo real de SLEIGH; el adaptador, la copia de varnodes y su integración en el analizador son Python.

La traducción se conecta al renderer mediante un intérprete conservador para un subconjunto de p-code entero/booleano y float single/double (incluidos `SQRT`, comparaciones, aritmética básica, truncación y conversiones), registros y aliases de lanes XMM, flags, cargas/stores y ramificaciones internas. `BRANCH`/`CBRANCH` siguen offsets relativos a la operación actual y aceptan el destino `ram` que coincide con el PC siguiente de la instrucción; separan caminos simbólicos con límites de caminos y pasos; se probaron los bucles p-code de `BSF`/`BSR` en x86 y x86-64. Los caminos que no se pueden acotar o requieren opcodes/efectos no representables se rechazan sin aplicar efectos parciales y conservan la ruta `unsupported`; las cargas p-code se capturan en temporales y los stores de memoria se proyectan como escrituras condicionales solo tras completar todas las rutas; también se reconocen los stores por salida directa a varnode RAM, incluidos `LOCK CMPXCHG qword ptr [rip+disp]` y su forwarding/merge posterior. La memoria abstracta de pila conserva stores superpuestos mediante intervalos little-endian y recompone loads parciales y merges de caminos por segmento; para RAM, se reenvían valores por intervalos solo con direcciones absolutas demostrables. Stores por punteros no resueltos invalidan RAM y la pila abstracta por posible aliasing; las llamadas invalidan RAM y los locales cuyo puntero haya escapado. Los userops `LOCK`/`UNLOCK` de las specs locales se preservan alrededor de los RMW atómicos lineales y ramificados probados (`ADD`, `OR`, `CMPXCHG`, `XCHG`); se modelan también `ROUNDPS`/`ROUNDSS`/`ROUNDPD`/`ROUNDSD` para modos inmediatos constantes 0–3. El modo MXCSR (bit 2) y los demás `CALLOTHER` siguen rechazándose. El estado simbólico generado alimenta la propagación y los resúmenes reducidos; por separado, las traducciones SLEIGH completas entran al núcleo SSA y al adaptador primario de `ParamIDAnalysis`. Este pipeline Python sigue siendo parcial frente al SSA/heritage y al recorrido de `ParamIDAnalysis` de Ghidra. El pseudocódigo continúa siendo la salida experimental de `decompiler.py`: se consume semántica real en los subconjuntos implementados, pero no se afirma paridad global.

## Núcleo SSA/heritage p-code en Python (2026-10-22)

La primera implementación independiente del heritage vive en `minighidra/ssa.py`; se integra en `SemanticDecompiler.ssa_function` y se puede obtener sin renderizar C con `Analyzer.ssa(function_o_direccion)`. Se contrastó directamente con el código local de Ghidra:

- `Ghidra/Features/Decompiler/src/decompile/cpp/heritage.cc/.hh`: `buildADT`, `calcMultiequals`, `renameRecurse`, `placeMultiequals` y la secuencia de pases `heritage()`.
- `Ghidra/Features/Decompiler/src/decompile/cpp/block.cc`: construcción de dominadores/árbol de dominadores.
- `Ghidra/Features/Decompiler/src/decompile/cpp/sleigh.cc` y `emulate.cc`: interpretación de destinos `ram` absolutos frente a offsets `const` de ramas p-code relativos a la operación actual.

El port implementa el flujo central de SSA: construye bloques de micro-CFG por secuencias p-code y parte en `BRANCH`/`CBRANCH`/`RETURN`; enlaza los destinos p-code internos y los destinos `ram` recuperados, y trata las llamadas SLEIGH como llamadas que vuelven al caller en vez de saltos intraprocedurales, salvo llamadas conocidas `no-return`; los `call $+5` conservan el push de PC y no reciben clobbers ABI falsos. Calcula RPO, dominadores inmediatos y fronteras; recopila usos/defs, resuelve vivacidad iterativa, coloca `phi` por fronteras iteradas con poda por liveness y renombra siguiendo el árbol de dominadores. Cada byte de registro/varnode se versiona independientemente (los `unique` quedan acotados a su instrucción), por lo que las porciones solapadas de registros participan en el mismo SSA. Las uniones incluyen valores entrantes por arista, incluidos live-ins de las raíces.

La memoria indirecta `LOAD`/`STORE`, los varnodes `ram` directos, las llamadas y los `CALLOTHER` desconocidos actualizan un token SSA global conservador; los RMW de SLEIGH y los stores directos no se omiten. Para las llamadas, el perfil ABI aporta los registros caller-saved y de retorno; se crean definiciones `call_clobber`/`call_return`, se clobberean flags observados y se restablece el valor de SP anterior al `CALL` p-code tras modelar el push del PC de retorno de SLEIGH. `SSAFunction.valid` valida referencias, entradas de phi, snapshots de retorno y dominancia def-use; `complete` registra errores de traducción y ramas p-code internas/dinámicas no resueltas. `return_sites` expone los valores SSA observados en los registros ABI candidatos a retorno en cada `RETURN`. Los registros y temporales son exactos por rango de byte; las lecturas/escrituras de memoria no reciben forwarding de valores desde la memoria SSA.

La implementación no equivale todavía a todo `Heritage`: Ghidra divide el heritage por address space/rangos, refina `Varnode` solapados, aplica guards y pases iterativos específicos para inputs, calls, LOAD/STORE, returns y stack space, y coordina eso con `Funcdata`, tipos y acciones posteriores. Aquí la memoria usa deliberadamente un único token alias-conservador; faltan guards de rango/espacio, stack joins, resolución completa de call-spec/argumentos de pila, refinamiento de aliasing, dead-code/indirect-op passes y propagación de tipos/varnodes de `HighFunction`. `ParamIDAnalysis` ya consume el p-code SSA para registros, operaciones, phis y snapshots de llamadas/retornos, pero el decompiler sigue imprimiendo desde su propagador simbólico previo y conserva el grafo reducido como suplemento. Por ello es progreso validado en los pipelines SSA/ParamID, no paridad total con Ghidra.

Las regresiones cubren diamantes x86/x86-64, poda de merges muertos, ramas internas SLEIGH de `BSF`, loops con valores llevados, alias parcial `AL`, phi de memoria, continuidad/efectos ABI de llamadas directas, snapshots de argumentos de registro en callsites, resultados de llamada que llegan a registros de retorno, snapshots ABI en `RETURN`, `call $+5`, terminación `no-return` y CFG incompleto ante `BRANCHIND` no resuelto. Las 13 regresiones SSA se ejecutan con `python -m unittest discover -s tests -p 'test_ssa.py' -v` desde `mini_ghidra_py/`; la suite completa actual pasó 132/132, junto con `compileall`, Ruff acotado y `git diff --check`. Como referencia histórica, el escaneo de dos PE locales anterior a esta integración encontró `llio_amd64.dll` x64 (222/222 SSA válidas, 212 CFG completos, 60.186 ops) y `WinHelloCPP.exe` x86 (282/282 válidas, 273 CFG completos, 70.547 ops), sin ejecutar los archivos. La validación actual del PE base64 adjunto queda registrada en la sección siguiente.

## Integración de ParamID con SSA y validación del PE adjunto (2026-10-22)

`SemanticDecompiler._parameter_specs` ya no instancia `ParamIDAnalysis` sobre el DAG reducido: para una SSA validada construye `PcodeLikeGraph.from_ssa` y usa ese adaptador como grafo primario. Se conservan enlaces por ID para todas las `SSAOperation` y se añaden phis, propagación por slices, sinks ABI de retorno y snapshots de registros de argumento en callsites. `SSAOperation.call_argument_values` se resuelve a partir de los registros del perfil ABI y se incluye en el cálculo de vivacidad/validación; los valores definidos dentro de la función pueden llegar a sinks `SUBFUNCTION_PARAMETER`. `SUBPIECE` limita la dependencia a los bytes realmente seleccionados y los userops SLEIGH `ROUNDSS`/`ROUNDSD`/`ROUNDPS`/`ROUNDPD` mantienen la relación por lane, evitando contar como parámetro un lane preservado que luego no se consume. Los sinks de retorno se limitan a la clase/tamaño que seleccionó el tipo de retorno inferido y no cuentan registros de entrada intactos como resultados.

El grafo reducido y la propiedad histórica `SemanticDecompiler.paramid_graph` se mantienen para compatibilidad; `SemanticDecompiler.paramid_ssa_graph` expone el primario. El suplemento conserva evidencia de call-spec y argumentos salientes, y permite nombrar fuentes de parámetros apilados a partir de sus cargas SSA. El ranking aplica los roles por slot de `paramid.cc`; el renderer todavía utiliza su propagación simbólica propia y no ejecuta el pipeline completo de recuperación de prototipos de Ghidra.

El adjunto se decodificó estrictamente desde base64 a `/tmp/1tracker_x64.exe` y se inspeccionó solo estáticamente; **no se ejecutó** ni se añadió al repositorio. LIEF lo identifica como PE32+ AMD64, con image base `0x140000000`, entry point `0x14011195c`, 1.696.256 bytes y SHA-256 `f3ea1d10856daef6f538c0e1c195507205494acb99b6bcc184e813b661a13a75`. El índice estático recuperó 352.341 instrucciones, 2.896 funciones y 76.918 xrefs en el ejecutable.

| Función | Instrucciones | Errores SLEIGH | SSA ops / ParamID ops | Phis | Snapshots de llamada | Parámetros activos |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `FUN_1400D9790` (`0x1400D9790`) | 165 | 0 | 712 / 712 | 370 | 9 | 3 |
| `FUN_1400FE0E0` (`0x1400FE0E0`) | 192 | 0 | 758 / 758 | 58 | 0 | 1 |

En ambas funciones, la SSA fue válida y completa, y el recuento de operaciones del adaptador ParamID coincidió exactamente con el de la SSA. La rueda actual se construyó e instaló en un target temporal (`mini_ghidra_py-0.1.0-py3-none-any.whl`, SHA-256 `ccd8105bff4e96f13f67add75255bcb6fbdef9a26d27ac9c4bc6f6e73f8632ac`); un smoke test con un binario sintético confirmó `SSA.valid`, `ParamIDAnalysis.uses_ssa_pcode` y la igualdad de operaciones desde la instalación. Estas son validaciones estáticas, no una afirmación de cobertura completa del PE ni de paridad global con Ghidra.

## Cierre del port de mediciones ParamID (2026-10-22)

Se contrastó la ruta Python con `paramid.cc` y se cerraron sus brechas de medición:

- El forward walk clasifica `BRANCH`/`BRANCHIND` input 0 y `CBRANCH` inputs 0–1 como lectura directa; `CALL`/`CALLIND` input 0 como target directo y argumentos como `SUBFNPARAM`; `CALLOTHER` directo; `RETURN` como retorno de esta función; `INDIRECT` como indirecto; los demás inputs como lectura directa.
- Las phis se recorren solo por entradas no-loop. El límite coincide con `MAXDEPTH=10`. `LOAD`/`STORE` son direct reads en el rank upstream; el rank `INDIRECT` se reserva para `CPUI_INDIRECT`. Slices de byte, restauraciones SSA y passthroughs de lane se normalizan como alias sintéticos para que no alteren el ranking.
- Se portó el walk backward de salida: inputs/no-defs -> parámetro de esta función; `CALLOTHER`, `RETURN`, `INDIRECT` y `MULTIEQUAL` usan sus reglas específicas; otros writes se comparan con un forward walk que ignora la definición inversa y el sink de retorno. Los ranks direction-aware quedan en `ParamMeasurement.rank_label`.
- `ParamIDAnalysis.analyze(justproto=True, input_names=...)` filtra por los formales fijados; el modo inferido mide todas las fuentes ABI/pila descubiertas. Los registros de retorno se normalizan por alias (`EAX`/`RAX`) y se publican en `output_measurements`. `used` se marca solo tras resolver storage, en trials activos y seleccionados.

Se añadieron regresiones de roles de slots de llamada/memoria, `INDIRECT`, phis SSA con backedges, análisis inverso de retorno, contrato `justproto`, puntero sret oculto y parámetros de pila x86 CDECL, x64 SysV y Windows x64. Validación actual: suite completa **146/146**, Ruff acotado (`E4,E7,E9,F,I`), `compileall` y `git diff --check`. La rueda se construyó e instaló en target temporal (`mini_ghidra_py-0.1.0-py3-none-any.whl`, SHA-256 `15cffa612e2655041fe978a42a5bd2a333a64af05266175a4f126370e7c63ea1`); el smoke test instalado comprobó el import público de `ParamDirection`, el rank SSA del puntero sret oculto y el trial activo/usado. En el PE x64, ambas funciones de referencia conservaron SSA válida/completa: 712 y 758 `SSAOperation` p-code ops, respectivamente, cada una representada en el adaptador y ampliada con aliases/sinks; los grafos ParamID contienen 4423 y 3545 operaciones en total, miden una salida cada uno y mantienen 3/1 parámetros activos. Todas las comprobaciones del PE fueron estáticas; el archivo **nunca se ejecutó**. Esto valida los casos cubiertos, pero no completa `ParamListStandard`/`ParamActive` de Ghidra, todas las combinaciones de userops/prototipos ni el resto del decompilador, y no constituye paridad total.

## Primer prototipo de pseudocódigo semántico

El prototipo vive en `minighidra/decompiler.py` y se conecta desde `Analyzer.pseudocode`. Se revisaron en este checkout:

- `Ghidra/Features/Decompiler/src/main/java/ghidra/app/decompiler/DecompInterface.java`: el decompilador Java envía la solicitud a un proceso persistente, comprueba el resultado y recibe el árbol/markup y el C. MiniGhidraPy aún no invoca ese proceso: mantiene el requisito de una implementación Python.
- `Ghidra/Features/Decompiler/src/decompile/cpp/coreaction.cc`: `ActionDatabase::universalAction` muestra las fases de heritage, limpieza de código muerto, recuperación de tipos, recuperación de bloques y merges de varnodes.
- `Ghidra/Features/Decompiler/src/decompile/cpp/heritage.cc` y `op.hh`: referencia del modelo de variables/p-code SSA y de los merges de valores en uniones del CFG.
- `Ghidra/Features/Decompiler/src/decompile/cpp/blockaction.cc` / `blockaction.hh`: `ActionBlockStructure`, `CollapseStructure::ruleBlockIf`/`ruleBlockIfElse`, `ruleBlockWhileDo`/`ruleBlockDoWhile` y clases de bloques estructurados (`BlockIf`, `BlockIfElse`, `BlockWhileDo`, etc.); se usan como referencia de un primer pase conservador, no como port completo de `CollapseStructure`.
- `Ghidra/Features/Decompiler/src/decompile/cpp/opcodes.hh` y `printc.cc`: referencia para operadores enteros y su impresión como expresiones C.

La implementación Python vuelve a decodificar cada instrucción con Capstone en detalle y traduce un subconjunto explícito a expresiones simbólicas. Propaga registros de propósito general, MMX de 64 bits, XMM de 128 bits, pila y una pila x87 abstracta por el CFG; crea `phi(...)` en uniones y pliega constantes. Modela, entre otras, operaciones aritméticas/lógicas, flags y condiciones comunes, `ADC`/`SBB`, `MUL`/`IMUL`/`DIV`/`IDIV` implícitos, transferencias x87 de comparación a `SAHF`, movimientos x87; un subconjunto MMX; y movimientos SSE, operaciones empaquetadas de enteros (`PUNPCKLDQ`, `PSHUFD`, `PCMPEQD`, `PMINSD`/`PMAXSD`, shifts y lógica) y conversiones/operaciones escalares SSE de punto flotante. También modela `MOVS`/`STOS`/`LODS`/`CMPS`/`SCAS` con prefijos `REP*`, el contador y los punteros, y el sentido conocido de DF; si el resultado de un bucle de comparación depende de datos desconocidos, lo conserva simbólico. `CPUID` deja sus salidas desconocidas en vez de reutilizar valores obsoletos. En x86/x86-64 aplica perfiles ABI parciales de `abi.py` para localizar parámetros, retornos y registros volátiles/preservados; en x86 también recupera los slots de pila relativos a la entrada y los argumentos apilados recientes. La selección de convención y el cálculo de aridad siguen siendo heurísticos, tal como se detalla en la sección ABI. La eliminación experimental de un retorno `EAX`/`RAX` para declarar `void` solo se aplica cuando los sitios de llamada recuperados comprueban que se sobrescribe antes de leerse; una lectura previa cuenta como retorno usado. Si hay xrefs irresolubles o flujo ambiguo, no se descarta el valor observado. En PE x64, los cuatro slots de home/shadow space (`[rsp+8]` a `[rsp+0x20]` relativos al RSP de entrada) se nombran `home_slot_1` a `home_slot_4`, no como parámetros formales; los argumentos realmente pasados en pila empiezan en `param_5`. Los `call $+5` se modelan como captura de la dirección de retorno; un `jmp` terminal a otra función ya recuperada se representa como tail-call con prototipo/argumentos desconocidos. Después de estas rutas especializadas, un intérprete simbólico consume para otras instrucciones las secuencias SLEIGH compatibles: ops enteros/booleanos y un subconjunto `FLOAT_*` de 32/64 bits (comparaciones, aritmética básica, raíz cuadrada, truncación y conversiones), registros generales, XMM y sus aliases de lanes, temporales `unique` con subrangos solapados, flags, `LOAD`/`STORE`, varnodes RAM absolutos y ramificaciones internas acotadas. En `CALLOTHER`, preserva los marcadores locales `LOCK`/`UNLOCK` y reconoce los ids empaquetados `0xE7`–`0xEA` para `ROUNDPS`/`ROUNDSS`/`ROUNDPD`/`ROUNDSD`, con control inmediato constante distinto de MXCSR; estos ids no se generalizan a otros lenguajes o assets. El fallback conserva temporales p-code por instrucción y resuelve varnodes `unique` con subrangos solapados, además de respetar alias de registros y proyecta accesos a pila en el estado simbólico, conservando stores superpuestos por bytes y recomponiendo lecturas parciales; la memoria RAM conocida solo persiste para intervalos absolutos y se invalida ante aliasing potencial; el análisis de caminos internos implementado cubre `BSF`/`BSR`, operaciones y selecciones float escalares como `MINSS` (con branch al fin de instrucción), captura cargas en temporales y proyecta stores de memoria como escrituras condicionales en secuencias ramificadas. Los demás opcodes o semánticas no soportadas permanecen en la frontera explícita `unsupported`.

Para las instrucciones x86 se contrastó la semántica Python con `Ghidra/Processors/x86/data/languages/ia.sinc` y `lockable.sinc`: allí `CPUID` advierte explícitamente que los valores no son correctos y expone sus efectos; las construcciones `lockx`/`unlock` delimitan los userops `LOCK()`/`UNLOCK()`; las macros `rep`/`repe`/`repne` definen el manejo de CX/ECX/RCX, y las reglas de `MOVS*`, `CMPS*`, `SCAS*`, `MOVD`, `MOVQ`, `PUNPCKLDQ`, MMX y SSE (incluidas conversiones escalares) muestran los resultados trasladados a registros/memoria. Para contrastar ABI se revisaron `Ghidra/Processors/x86/data/languages/x86win.cspec`, `x86gcc.cspec` y `x86-64-win.cspec`, que describen ubicaciones de parámetros, registros de retorno y limpieza de pila para modelos concretos. El levantamiento simbólico que imprime el pseudocódigo conserva reglas Python explícitas para una parte de ese repertorio; no debe confundirse con el traductor SLEIGH por instrucción ni con un clasificador completo de prototipos.

El paralelismo con Ghidra es arquitectónico, no una copia del algoritmo: el p-code SLEIGH real se genera por instrucción con pypcode, `ParamIDAnalysis` recorre el adaptador de todas las operaciones de la SSA construida y el fallback del renderer consume un subconjunto de ops enteros, flags, memoria y ramificaciones acotadas. El grafo reducido sigue aportando suplementos para callsites/stack, pero la inferencia ParamID ya no se limita a ese DAG. Flags o efectos que no se puedan determinar quedan simbólicos; salvo los bucles internos de `BSF`/`BSR`, el store condicional de `CMPXCHG` y los marcadores `LOCK`/`UNLOCK` para RMW p-code validados, las demás ramificaciones internas p-code, el aliasing general y SSA de memoria (solo se reenvían intervalos de pila y RAM absoluta con invalidación conservadora), AVX/YMM solo parcial y numerosas instrucciones/estados de máquina aún no se modelan. Aunque se añadieron los casos implícitos `MUL`/`IMUL`/`DIV`/`IDIV`, las formas y tamaños no cubiertos se conservan como aproximaciones o valores desconocidos. Los merges que el pase no puede materializar siguen apareciendo como expresiones `phi(...)` aproximadas, no como variables high-level equivalentes a `HighVariable` de Ghidra; tampoco se recuperan tipos, prototipos, estructuras, variables globales ni nombres equivalentes a `HighFunction`. Hay un pase inicial de estructuración de condiciones sencillas y un caso acotado de `do/while` de un solo bloque, pero no se estructuran loops generales ni se implementa el algoritmo completo de `CollapseStructure`. Por ello el resultado es experimental y no promete pseudocódigo idéntico ni semántica completa para binarios arbitrarios.

### Estructuración conservadora de flujo de control

Las referencias principales son `CollapseStructure::ruleBlockIfElse` y `ruleBlockDoWhile` en `Ghidra/Features/Decompiler/src/decompile/cpp/blockaction.cc`. Para `if`/`if-else`, Ghidra exige una condición binaria, salidas de decisión no marcadas como `goto`, brazos con entrada única y una salida cada uno, y un destino común; `ruleBlockIf` aporta el caso de una cláusula con salida al bloque que sigue. El pase Python en `_structure_control_flow` aplica un subconjunto conservador: ramas directas a bloques recuperados, brazos privados de un bloque y un join verificable, o dos ramas privadas terminales de retorno/trap/no-return.

Para `do/while`, solo reconoce una basic block condicional con una arista a sí misma y una salida local hacia delante, un máximo de un predecesor de entrada adicional y sin `goto` incrustado en las sentencias del cuerpo. Mueve las sentencias anteriores a la condición a `do { ... } while (...)`; los `phi` de loop se conservan como expresiones internas y no se convierten en variables de iteración. No está portado `ruleBlockWhileDo` (cabecera y cuerpo separados). Los bucles multi-bloque, `break`/`continue`, switch/saltos calculados, brazos compartidos, regiones irreducibles y aristas ambiguas conservan el etiquetado y los `goto` previos.

En un diamante con dos predecesores exactos, el pase asocia las entradas `phi` con el orden de predecesores, las convierte en asignaciones a la variable de merge dentro del `if`/`else` y elimina el `phi(...)` del join. Para dos brazos terminales, mueve sus sentencias de retorno/trap al `if`/`else`. Es un primer paso de impresión de alto nivel, no una reimplementación del `ActionBlockStructure`: faltan `while`/`for`, secuencias arbitrarias de bloques, `switch`, break/continue, regiones irreducibles y simplificación general de expresiones/variables. Las regresiones comprueban el `if` con un solo brazo, retornos condicionales x86/x86-64, materialización de `phi`, el `do/while` de bloque único y el fallback de `goto` para loops multi-bloque. En la validación del 2026-10-23, la suite completa pasó **184/184**; también pasaron Ruff acotado a `decompiler.py` y las pruebas de decompilación/SLEIGH, `compileall` y `git diff --check`.

La comparación estática con la sesión Ghidrathon adjunta de `gxscc.exe` sirvió para priorizar MMX, x87 y cadenas repetidas. Tras estas implementaciones, `FUN_411F60` (293 instrucciones), `FUN_412340` (527), `FUN_401910` (759) y las otras seis funciones revisadas de GXSCC generan pseudocódigo sin instrucciones marcadas `unsupported`. Al contrastar `FUN_40A150`, MiniGhidraPy ahora recupera tres parámetros de pila y un retorno `void`, coincidiendo con la aridad y el tipo de retorno mostrados por Ghidra (`void FUN_0040a150(undefined4 param_1,int param_2,int param_3)`). La tipificación Python sigue siendo uniforme y aproximada (`uint32_t`) y el cuerpo no es equivalente: mantiene bloques/gotos y expresiones `phi`. Las diez variables `phi_pending_push_*` de esa salida tienen una asignación `phi(...)` y un uso posterior como argumentos; no quedan pendientes sin resolver. La evidencia estática clasifica `FUN_40B7C0` y `FUN_40B1F0` como `__thiscall` con purgas de 28 y 8 bytes; el `this` de ECX se conserva en la firma formal, pero no aparece como argumento explícito. Así, la llamada recuperada a `FUN_40B7C0` emite siete argumentos, igual que la salida Ghidra de referencia. En el PE x64 adjunto `1tracker_x64.exe`, cuatro rutinas representativas de 165–325 instrucciones (`FUN_1400D9790`, `FUN_1400FE0E0`, `FUN_1401092B0` y `FUN_1400FA850`) tampoco dejan instrucciones marcadas `unsupported` tras cubrir conversiones y operaciones SSE. Estos resultados son evidencia estática acotada, no paridad global ni validación de equivalencia semántica. Ambos PE se inspeccionaron solo estáticamente y no se ejecutaron.

Se añadieron regresiones para plegado de constantes, parámetros de pila x86, slots home PE x64, comparaciones/ramas, uniones con `phi`, argumentos/retornos de llamadas —incluida la eliminación conservadora de un retorno no observado—, thunks `call`-next, tail-calls, `ADC`/`SBB`, multiplicación/división implícitas, x87, `CPUID`, MMX, movimientos/shifts SSE, conversión SSE escalar y `REP MOVSD` con DF. El bloque ABI y prototipos cubre defaults PE/ELF, fastcall, thiscall, GCC regparm3, grupos y argumentos float Windows x64, retornos EDX:EAX/ST0/XMM0, layouts de tipos, structs/unions mixtos, sret, promociones y ubicaciones variádicas, llamadas a agregados con prototipo fijado y serialización JSON. La validación posterior de inferencia/ParamID añade regresiones de `push` x86, stores `[rsp+disp]` en Windows x64, corroboración moderada de un hueco posicional no leído, rechazo de evidencia tras un cambio de SP no modelado, ranks de lectura/llamada/retorno/uso indirecto, límites de profundidad, defs/uses por instrucción, `LOAD`/`STORE`, llamadas directas/indirectas con argumentos y resultado, acceso a argumentos en pila, selección de trials independiente de `active`/`used` y un flujo real `MULTIEQUAL`→retorno. La suite anterior terminó con 104/104 pruebas; seis regresiones iniciales de SLEIGH (x86/x86-64, operaciones `INT_ADD`/`LOAD`, varnodes, errores localizados e integración por instrucción) la llevaron a 110/110. El intérprete simbólico añadió regresiones de fallback para `BSWAP` x86/x64, `XADD`, `SHLD`, flags de `ROL`, `BTS` con `LOAD`/`STORE` de pila, escrituras mediante varnodes RAM absolutos, ramificaciones internas `BSF`/`BSR` en x86/x64 (constantes y entradas simbólicas), cargas de memoria capturadas en temporales, stores condicionales de `CMPXCHG`, marcadores atómicos `LOCK`/`UNLOCK` en `ADD`/`OR`/`CMPXCHG`/`XCHG` de 32/64 bits, incluido `CMPXCHG` x64 RIP-relative con varnodes RAM directos, lectura capturada y forwarding/merge posterior, y lecturas/escrituras parciales solapadas de pila con merges de CFG, forwarding de RAM absoluta a través de instrucciones, merges e invalidación conservadora por stores dinámicos/llamadas y casos `REP` con contador cero/desconocido; el fallback añade `FLOAT_SQRT`/`FLOAT_ADD`/`FLOAT_MULT`/`FLOAT_TRUNC`/`FLOAT_FLOAT2FLOAT`, `CVTPS2PD`/`CVTTPS2DQ` con unique subrangos, `MINSS` con ramas taken/fallthrough y userops `ROUNDPS`/`ROUNDSS`/`ROUNDPD`/`ROUNDSD` con modos 0–3, usando aliases XMM en x86/x86-64, fuentes RAM directas, packed multilanes, cero negativo con signo y una ruta CFG de `ROUNDPS`; en esa validación histórica, la suite completa pasó con 117/117. También pasaron `compileall`, Ruff acotado a `decompiler.py` y `test_sleigh.py`, y `git diff --check`. La rueda de esa iteración se construyó (`mini_ghidra_py-0.1.0-py3-none-any.whl`, SHA-256 `e9c2eb9b1a0ac66b42fb2dfebc5bdc59c792b46f814c627eb25858aed4d141ea`), se instaló en un target temporal y pasó 32/32 smoke tests estáticos del paquete instalado: reenvío e invalidación de RAM y pila, merges CFG con `phi`, instrucciones atómicas incluida `CMPXCHG` RIP-relative con snapshot/forwarding, `FLOAT_*`/`ROUND*`/`MINSS`/`ADDPS`/`MULPS`/`CVTPS2PD`/`CVTTPS2DQ`, fuentes `ROUND*` en RAM, varios lanes packed, cero con signo y `ROUNDPS` sobre CFG bifurcado, aliases XMM y subrangos `unique`. Como comprobación estática previa del PE x64 adjunto, `FUN_1400D9790` (165 instrucciones) de `1tracker_x64.exe` generó pseudocódigo sin marcadores `unsupported_` y un candidato de tres parámetros con confianza 0.65; el ejecutable no se lanzó. No hay intérprete Python 3.10 en el entorno para ejecutarlo directamente; se revisaron las APIs/sintaxis usadas frente al mínimo declarado (3.10). El chequeo Ruff amplio de `model.py`, `analysis.py`, `cli.py` y `gui.py` sigue mostrando avisos preexistentes; no se reformatearon masivamente.

## Port inicial de `ParamEntry` / `ParamList` y resolución de modelos (2026-10-23)

Se contrastaron las fuentes C++ del checkout:

- `Ghidra/Features/Decompiler/src/decompile/cpp/fspec.hh` y `fspec.cc`: `ParamEntry`, `ParamList`, `ParamListStandard`, `ParamListStandardOut`, `ParamListRegister`, `ParamListRegisterOut`, `ParamListMerged`, `buildTrialMap`, `forceNoUse`, `forceInactiveChain`, join/split y selección de modelo.
- `Ghidra/Features/Decompiler/src/decompile/cpp/modelrules.hh` y `modelrules.cc`: acciones de regla de almacenamiento, en particular `GotoStack`, `ConvertToPointer`, `HiddenReturnAssign` y `MultiSlotDualAssign`.
- Los Cspec x86 del mismo checkout: `Ghidra/Processors/x86/data/languages/x86gcc.cspec`, `x86win.cspec`, `x86-64-gcc.cspec` y `x86-64-win.cspec`.

El port implementa `ParamEntry` (clases de almacenamiento, rangos de tamaño, alineación/justificación endian-aware, slots, stack inverso, grupos, exclusiones, overlaps, joins y extensión de valores pequeños) y las listas standard/register y sus variantes de salida. `ParamListStandard.from_cspec` parsea las reglas y recursos anteriores; `build_trial_map` asocia trials, crea trials no referenciados para grupos/slots intermedios ausentes y corre los pases de exclusión, `force_no_use` y cadenas inactivas. Se portaron también los checks de contención, join/split, rangos, recursos y asignación explícita de argumentos/retornos. `ParamIDAnalysis.fillin_param_list` conecta los trials medidos de entrada y los candidatos de retorno observados con las listas input/output. `PrototypeModel.from_cspec` y `assign_signature` asignan firmas fijas, incluyendo el orden del parámetro implícito `this`, retorno join y puntero sret; `ProtoModelMerged.from_cspec`/`select_model` y `ScoreProtoModel` implementan la carga/selección de candidatos mediante los grupos de slots y el scoring de Ghidra.

### Diferencias y límites verificables

- La cobertura Cspec se ha validado contra los cuatro archivos x86 indicados; no es un decoder general de todo `fspec` ni de cada formato/arquitectura Cspec. Reglas XML desconocidas quedan visibles en `unsupported_rules`, en vez de darse por implementadas.
- `PrimitiveExtractor` está portado sobre el subconjunto de `CType`: expande primitivas, arrays y estructuras, calcula refinamientos comunes de unions y conserva `getSize`/`getAlignSize` para tipos agregados; informa de elementos unknown, desalineación y holes. `join_dual_class` clasifica primitivas por tile, consume recursos en una copia del estado y hace spill opcional a stack; la justificación/endian-aware de las piezas sigue `justifyPieces`. Las ubicaciones Python registran `value_offset` en orden lógico y no construyen el `JoinRecord` interno de `Architecture::joinPieces`. La elegibilidad dual replica el chequeo C++ de extracción válida, lista no vacía y ausencia de holes; los flags unknown/aligned se conservan, pero no se rechazan por sí solos en `MultiSlotDualAssign`. `constructFloatExtensionAddress` ahora crea un `JoinRecord` de una pieza física con tamaño lógico menor, y `get_equivalent_piece` mapea offsets join-space a la pieza real; el parser Cspec también conserva `extension="float"`. No se asigna un offset de join-space del `Architecture` ni se portan los pases `Heritage::floatExtensionRead/Write` que materializan `FLOAT_FLOAT2FLOAT`. Sigue sin cubrir todo el universo de metatipos/layouts de Ghidra ni validar las precondiciones de cada acción al decodificar el Cspec.
- `GotoStack`, `ConvertToPointer` y `HiddenReturnAssign` se portan para los modelos locales; `HiddenReturnAssign` reconoce `strategy="normalparam"`/`"special"` y `voidlock`. No están implementadas todas las demás acciones, modificadores y callbacks de usuario, los efectos variádicos ni todos los efectos diferidos (`autoKilledByCall`) de los modelos C++.
- `ParamListMerged` conserva la unión de recursos para consulta y selecciona un modelo concreto por scoring; no es una implementación completa de todos los flujos de `FuncProto::resolveModel` ni de los estados parciales del decompilador.
- La integración ParamID rellena listas de entrada y de salida: `output_active` se construye con los registros ABI observados en return-sites y `fillin_param_list(output=True)` ejecuta `ParamListStandardOut`. Esto no reconstruye el tipo agregado de retorno a partir de registros ni crea un trial de salida para la memoria sret; una firma tipada fijada sí resuelve esos casos mediante `PrototypeModel.assign_signature`. No se portan aquí los pases posteriores que deciden definitivamente el veredicto de todos los trials, la recuperación de tipos desde DWARF/PDB ni el resto del pipeline `Action` de Ghidra.

Se añadieron `tests/test_paramlist.py` para fixtures directos y casos Cspec de x86 cdecl, SysV AMD64 y Windows x64, incluidos retorno EDX:EAX, dual-class, stack spill, holes, sret, grupos/exclusiones, fill-in de trials parciales de salida, `build_trial_map` y selección/scoring de un modelo merged. Las nuevas regresiones verifican extracción de arrays/estructuras, alineación, refinamiento de unions, detección de overlaps inválidos, consumo dual-class transaccional con rollback/spill y `JoinRecord` de precisión flotante con su parsing Cspec. La carga sintáctica de todos los `<prototype>` de los cuatro Cspec indicados funciona. En la validación del 2026-10-23: suite completa **180/180**, Ruff acotado a `paramid.py`, `paramlist.py`, `prototype.py`, `typesys.py`, `__init__.py`, `test_paramid.py` y `test_paramlist.py`, `compileall` y `git diff --check` más escaneo de whitespace pasaron. Esta sección describe cobertura parcial comprobable: **no afirma paridad total con Ghidra**. Cualquier binario adjunto continúa siendo solo para análisis estático; no se ejecutó.

## SplitDatatype, alias SSA y emisor C basado en AST (2026-10-25)

Se revisaron `type.hh/.cc`, `op.hh`, `coreaction.cc`, `merge.cc` y `printc.cc` del decompiler C++ de este checkout. El port Python conecta `TypeDatabase` con vistas parciales de agregados y componentes/holes; `SplitDatatype` usa ese mapa para reemplazar COPY de ancho completo y LOAD/STORE agregados por piezas tipadas y accesos de campo, cuidando endianess, desplazamientos constantes, cadenas COPY en LOAD y reconstrucción con PIECE. `RuleSplitCopy`, `RuleSplitLoad` y `RuleSplitStore` delegan en esa implementación; el decompiler también ejecuta un pase acotado `SplitDatatype.apply_to_graph` sobre el grafo ParamID antes de los merges de alias. La aplicación rechaza casos ambiguos o sin tipos/punteros agregados demostrables.

`ActionShadowVar` convierte phis idénticos del mismo bloque SSA (y al inicio de bloque cuando existe esa ubicación) en COPY alias. `Merge` asigna high variables y hace fusiones COPY solo cuando son del mismo ancho, no constantes y la última lectura conocida de la fuente es ese COPY; también une entradas/output de MULTIEQUAL de tamaños compatibles. `ActionCopyMarker`, según la separación de responsabilidades observada en C++, **no fusiona**: marca COPY/PIECE/SUBPIECE internos y copias de padding. El decompiler prepara primero los merges explícitos y luego aplica la marca y `ActionNameVars`, que propaga nombres preferentes de parámetros/stack a los valores del high variable del grafo ParamID expuesto. Esa metadata todavía no renombra de extremo a extremo todas las variables del renderer simbólico. Esta cobertura no implementa el análisis completo de covers, intersección de liveness, join-space, interferencias ni administración de símbolos de `Merge` de Ghidra.

`c_ast.py` ya modela una unidad ordenada con declaraciones globales, typedefs, definiciones/forward declarations de `struct`/`union`/`enum`, prototipos y definiciones de función, además de comentarios y declaraciones externas raw para extensiones no reconocidas. `CGlobalDeclaration`, `CTypedefDeclaration`, `CTypeDeclaration` y `CFunctionPrototype` hacen explícitas esas categorías; `parse_c_translation_unit` estructura el subconjunto soportado y `CEmitter` conserva el orden de sus items. Los declarators usan capas recursivas identificador-hacia-fuera para combinar punteros, arrays y funciones (incluidos function pointers, arrays de function pointers y punteros a arrays), con parámetros variádicos, qualifiers y bit-fields en las formas cubiertas. Las definiciones de función conservan además el declarator completo, incluidos retornos que son punteros a función; no se aplanan como si el nombre de la función fuese un declarator independiente. Las listas de inicializadores son recursivas y admiten cadenas mixtas de designadores de campo/array, tanto en declaraciones como en compound literals; las formas no cubiertas se preservan como raw.

`parse_c_statements` sigue siendo un parser Pratt conservador para el subconjunto generado: operadores C con precedencia/asociatividad, casts comunes, literales enteros/float, llamadas, indexación, miembros, ternarios, asignaciones, condiciones, compound literals simples (incluidos tipos `struct`/`union` anónimos y typedef-names), casos vacíos de switch, ramas/loops anidados dentro de casos, y las tres cláusulas de `for` (también admite cuerpos de una sola sentencia en `if`/`while`/`for`). El renderer semántico construye la unidad AST para funciones normales y thunks y convierte declaraciones locales y parámetros al AST; `SemanticDecompiler.decompile_ast()` expone esa unidad sin emitir C, mientras que `decompile()` delega en `CEmitter(expression_mode="rpn")`; el lowering de `_Expr` cubre cargas tipadas, direcciones y stack pointers, conversiones enteras, concat/extract/insert, operaciones binarias/unarias, conversiones/funciones/condiciones x87, builtins p-code de bits/paridad, valores agregados/bitcasts y el subconjunto SIMD/MMX ya implementado (operaciones por lanes, shifts, shuffle, conversiones float/entero, min/max y desplazamientos de bytes). Por ejemplo, `FSCALE` conserva `left * exp2l(truncl(right))`. Se mantienen fallbacks raw para extensiones, sintaxis/declarators no cubiertos y casts con typedefs no identificables; el AST no sustituye todavía de extremo a extremo todas las cadenas del renderer. Esto amplía la unidad C, pero no constituye un parser general ni una implementación completa de `printc.cc`; los nombres/markers del grafo ParamID tampoco renombran todas las variables del renderer simbólico.

Las regresiones AST prueban lowering de cargas, extract/concat, bitcasts, valores agregados, expresiones SIMD/MMX, `FSCALE`, condiciones x87 y `BSR`, parámetros/function pointers, tipos C estructurados (primitivos, typedef-name, tags, `_Atomic` y declarators abstractos), bit-fields, inicializadores anidados/designadores de array, strings/caracteres/concatenación de literales, `sizeof`/`_Alignof`, compound literals, unidades con globals/tipos/typedefs/prototipos/funciones, cabeceras de `for`, parser/emisor y compatibilidad del pseudocódigo con cargas agregadas tipadas. `unittest discover -s tests -q` pasó **234/234** pruebas; se validaron unidades emitidas con `cc -std=c11 -Wall -Wextra -Werror -fsyntax-only`, incluyendo typedef/function pointer, prototipo y definición de función que devuelve un callback, bit-fields, tipos, globales, inicializadores designados, literales concatenados, `sizeof` de array/function pointer y `_Alignof`. También pasaron `compileall`, `git diff --check` y los checks de newline/whitespace en los ficheros nuevos o editados. `ActionDatabase.universal_action()` todavía puede quedar bloqueado por reglas/opcodes Python ajenos a este incremento (`RuleIndirectConcat`/`TypeOpSubpiece`), así que los pases nuevos se conectan directamente y no se afirma que el pipeline universal esté completo.

### Continuación del AST C: specifiers de tipo y expresiones (2026-10-25)

El tipo de una declaración ya no es solo un nombre opaco: `CTypeName` modela specifiers primitivos, referencias a typedef, referencias/definiciones inline `struct`/`union`/`enum`, qualifiers, `_Atomic` y declarators abstractos (puntero, array y función). La representación tipada se adjunta a declaraciones, parámetros, prototipos, funciones, casts y compound literals; `CEmitter` sigue aceptando strings legacy y conserva `CRawTypeSpecifier` cuando no puede clasificar un spelling sin adivinar. El parser Pratt ahora produce nodos para literales carácter/string (preservando prefijos/spelling y concatenación adyacente), `sizeof` sobre expresiones o type-names y `_Alignof` sobre tipos. Como no existe una tabla de typedefs vinculada al parser, `sizeof(identificador)` ambiguo se interpreta conservadoramente como expresión; un cast con typedef desconocido sigue raw. En este checkout `PrintC`/`PrintLanguage` (`printc.hh/.cc`) emiten tokens desde el grafo p-code mediante un stack RPN; no ofrecen una jerarquía de AST de fuente que se pueda copiar literalmente, así que esta IR Python aproxima esa superficie sintáctica. En esta etapa el comportamiento de impresión seguía incompleto; el port RPN parcial añadido después se detalla en «Pila RPN de PrintLanguage/PrintC».

### Declarators de función y control anidado (2026-10-25)

Se contrastaron `PrintC::pushTypeStart/pushTypeEnd`, `emitPrototypeOutput/emitPrototypeInputs` y `emitBlockSwitch`/los emisores de bloques de control. `CFunction` conserva ahora el declarator entero del encabezado, no solo el identificador y parámetros planos; esto estructura definiciones que devuelven punteros a función (`int (*make_callback(...))(...)`) con el mismo modelo de capas identificador-hacia-fuera que ya se usa para prototipos. El parser de bloques comparte el reconocimiento de controles estructurados con el parser de `switch`, por lo que los cuerpos de `case` ya pueden contener `if/else`, `while`, `for`, `do/while` y `switch` anidados; reconoce asimismo controles con/sin espacio antes del paréntesis y cuerpos de una sentencia en `if`/`while`/`for`. El soporte conserva fallbacks raw si el cuerpo no corresponde al subconjunto. Una unidad C11 con función callback-return, `switch`, `if/else`, `while` y `for` anidados compiló con `-Wall -Wextra -Werror -fsyntax-only`; `unittest` dirigido de `test_c_ast` pasó **31/31** en esta ronda.

### Pila RPN de PrintLanguage/PrintC (2026-10-25)

Se portó el mecanismo de tokens de `printlanguage.hh/.cc`: `OpToken` conserva forma, spellings, aridad por stages, precedencia, asociatividad y espaciado; `ReversePolish` mantiene el operador activo, stage recorrido y decisión de paréntesis. `RpnTokenStack` implementa `push_operator`, `push_atom`, `emit_operator`, la resolución de precedencia/asociatividad de `parentheses()` y el cierre incremental de operadores multietapa; `PrintLanguageRpn.recurse()` vacía los nodos pendientes en orden LIFO. Los tokens C para aritmética, comparación, bitwise, lógica, asignación, coma, acceso a miembros, llamada, índice, prefijos y cast mapean las tablas `OpToken` de `printc.cc`; el ternario tiene un token multietapa adicional porque el AST Python sí modela `?:`. `CEmitter(expression_mode="rpn")` usa este backend; `SemanticDecompiler.decompile()` ya lo selecciona, mientras que el modo `direct` queda disponible como alternativa de compatibilidad.

Se añadió además una ruta que sigue directamente el grafo SSA hasta `SSAOperation.pcode` y sus `SleighVarnode`: `emit_ssa_value`, `emit_ssa_operand` y `emit_ssa_operation` recorren definiciones, reúnen slices SSA y despachan operaciones de aritmética/comparación entera, booleanos, float, casts/extensiones, `PTRADD`/`PTRSUB`, `PIECE`/`SUBPIECE`, `LOAD`/`STORE`, llamadas y userops comunes. `CEmitter.emit_pcode_value/operand/operation` expone ese backend; `SemanticDecompiler.emit_pcode_value/operand/operation` lo delega con la resolución de símbolos del analizador. `emit_pcode_listing` itera todas las operaciones SLEIGH de la función (incluidas las que no están en el SSA alcanzable) y produce una traza op por op, sin expandir de nuevo las definiciones en cada línea. `PcodeSymbolResolver` resuelve nombres ABI/paramétricos, registros, direcciones de funciones y globals conocidos, y temporales unique; los tokens conservan coordenadas de operación y los operandos su Varnode de origen en `PcodeTokenMetadata`. `emit_html()` serializa el stream con clases semánticas para operadores, variables, funciones, tipos, campos, literales y fallbacks.

La compatibilidad no equivale a paridad completa: la ruta directa presenta expresiones/operaciones individuales sobre el SSA, no sustituye aún todo el renderer de una función ni todas las reglas de `PrintC::op*`, `pushVn`/resolución de símbolos parciales, anotaciones/markup del `Emit` C++ o wrapping/line-break. Un opcode no cubierto se conserva como `pcode_<opcode>(...)` con sus operandos y referencias: esto evita perderlo, pero **no** reproduce su semántica/fallback específico de Ghidra. Los fallbacks raw de C y las limitaciones de tipos/aliasing siguen vigentes; no se afirma paridad total. Las pruebas validan el modo AST/RPN, la caminata p-code, resolución de nombres y markup; la suite completa pasó **244/244**, `compileall` y una compilación C11 del `INT_ADD` emitido directamente desde p-code con `-Wall -Wextra -Werror -fsyntax-only`.

## Port del motor de impresión: `Emit`, `PrintLanguage` y `PrintC` (2026-10-25)

Se contrastaron estas fuentes C++ del checkout:

- `Ghidra/Features/Decompiler/src/decompile/cpp/prettyprint.hh` y `prettyprint.cc`: en esta revisión de Ghidra el antiguo `emit.hh`/`emit.cc` vive aquí. Se revisaron `Emit`, `EmitMarkup`, `EmitNoMarkup`, `EmitPrettyPrint`, `TokenSplit`, `circularqueue`, `PendPrint`, los enumerados `syntax_highlight`/`brace_style`/`printclass`/`tag_type` y el algoritmo de pretty printing de Derek C. Oppen (`scan`, `advanceleft`, `overflow`, `print`, `checkstart`/`checkstring`/`checkend`/`checkbreak`, `flush`, `expand`).
- `Ghidra/Features/Decompiler/src/decompile/cpp/printlanguage.hh` y `printlanguage.cc`: `OpToken`, `PrintLanguage`, `Atom`, `ReversePolish`, `NodePending`, la pila RPN (`pushOp`, `pushAtom`, `pushVn`, `pushVnExplicit`, `pushSymbolDetail`, `parentheses`, `emitOp`, `emitAtom`, `recurse`, `opBinary`, `opUnary`), los modificadores (`force_hex`…`pending_brace`), `emitLineComment`, `setCommentDelimeter`, `setIntegerFormat`, `mostNaturalBase`, `formatBinary`, `unnamedField` y `unicodeNeedsEscape`/`escapeCharacterData`.
- `Ghidra/Features/Decompiler/src/decompile/cpp/printc.hh` y `printc.cc`: la tabla completa de `OpToken` de C (precedencias, asociatividad, `stage`, `spacing`, `bump` y pares `negate`), `docFunction`, `emitFunctionDeclaration`, `emitPrototypeOutput`/`emitPrototypeInputs`, `pushPrototypeInputs`, `emitLocalVarDecls`, `emitVarDecl`, `emitStatement`, `emitExpression`, `emitInplaceOp`, `emitGotoStatement`, `emitLabel*`, todos los `emitBlock*` (basic/graph/copy/goto/ls/condition/if/while/do/infloop/switch), `emitForLoop`, `emitSwitchCase`, `emitComment*`, `PendingBrace`, `buildTypeStack`, `pushTypeStart`/`pushTypeEnd`, `pushType`, `push_integer`, `push_float`, `pushCharConstant`, `pushEnumConstant`, `pushPtrCharConstant`, `pushPtrCodeConstant`, `pushConstant`, `pushSymbol`, `pushUnnamedLocation`, `pushPartialSymbol`, `pushMismatchSymbol`, `getSymbolHighlight`, `printUnicode`, `printCharHexEscape`, `genericTypeName`, `genericFunctionName`, `emitStructDefinition`/`emitEnumDefinition`/`emitTypeDefinition`/`docTypeDefinitions` y los `op*` de expresión (`opCopy`, `opLoad`, `opStore`, `opBranch`, `opCbranch`, `opBranchind`, `opCall`, `opCallind`, `opCallother`, `opReturn`, `opIntZext`, `opIntSext`, `opBoolNegate`, `opSubpiece`, `opPtradd`, `opPtrsub`, `opFunc`, `opTypeCast`, `opHiddenFunc`).
- Soporte de markup: `marshal.hh`/`marshal.cc` (`XmlEncode`, `ElementId`, `AttributeId`), `xml.hh`/`xml.cc` (`xml_escape`, `a_v`, `a_v_i`, `a_v_u`, `a_v_b`), `database.hh` (categorías de `Symbol` y formatos `force_hex`/`force_dec`/`force_oct`/`force_bin`/`force_char`), `block.hh` (`f_goto_goto`, `f_break_goto`, `f_continue_goto`), `translate.cc` (`assignShortcut`) y `space.cc`/`address.cc` (`printRaw`).

El resultado son cuatro módulos nuevos. `minighidra/emit.py` porta la jerarquía `Emit` completa: `EmitMarkup` escribe los mismos elementos y atributos que Ghidra (`<clang_document>`, `<function>`, `<block blockref>`, `<funcproto>`, `<return_type varref>`, `<vardecl symref>`, `<statement opref>`, `<variable>`, `<op>`, `<funcname>`, `<type id>`, `<field name/off>`, `<bitfield>`, `<comment space/off>`, `<label>`, `<value>`, `<syntax open/close>`, `<break indent>`) con los identificadores numéricos de `marshal.cc` y el escapado de `xml_escape`; `EmitNoMarkup` vuelca los tokens sin markup; `EmitPrettyPrint` reproduce el algoritmo de Oppen con `TokenSplit`, las dos `circularqueue` (scanqueue/tokqueue), `expand`, `overflow`, `advanceleft`, `scan` y las reglas de whitespace, incluido el relleno de comentarios y el tamaño máximo de línea. `minighidra/printlanguage.py` porta `OpToken`, la pila RPN, los modificadores, `Atom`, `emitLineComment` (con anotaciones `{@…}` y division por palabras), `mostNaturalBase`, `formatBinary` y `unicodeNeedsEscape`. `minighidra/printc.py` porta la tabla de tokens de C y todo el recorrido `docFunction` → prototipo → declaraciones locales → `emitBlock*` → sentencias, con `PendingBrace` para la sintaxis `else if`, los pares `negate`, el aviso `DISPLAY WARNING: Type casts are NOT being printed`, estilos de comentario `c`/`cplusplus`, formatos enteros `hex`/`dec`/`best`, estilos de llave y `emitTypeDefinition` para structs/unions/enums. `minighidra/printdoc.py` es el puente que resuelve símbolos y tipos: `TypeResolver` mapea el registro C del analizador a `PrintType` con metatipo Ghidra (`ptr`, `array`, `struct`, `union`, `enum`, `code`, …) e id de marshaling, `SymbolTable` resuelve parámetros (con sus ubicaciones ABI y `param_color`), locales, globales (`global_color`) y anónimos, y `DocumentBuilder` convierte el AST en `PrintExpr`/`PrintStatement`/`PrintTerminator`/`PrintableFunction`.

La emisión directa de una función completa se expone como `Analyzer.print_function(funcion, markup=…, flat=…, max_line_size=…, indent_increment=…, integer_format=…, comment_style=…, casts=…, brace=…, labels=…)` y en consola como `emit <direccion|nombre> [--markup] [--flat] [--width N] [--indent N] [--no-casts] [--hex|--dec|--best] [--comments c|cplusplus] [--brace …] [--labels goto|join|none] [--no-convention] [--output archivo]`.

### Cambio de diseño: el backend normal sigue usando el AST

Ghidra imprime desde `Funcdata`: `Varnode` implícitos/explícitos, `PcodeOp`, `HighVariable`, `Symbol`/`Scope` y `TypeFactory`. MiniGhidraPy **no** sustituye su backend: `SemanticDecompiler` continúa propagando valores y construyendo su AST `_Expr`, y `pseudo`/`export-pseudo` siguen renderizando texto por la vía anterior, sin cambios de salida. El motor de impresión se alimenta de ese AST mediante captura estructural aditiva en `decompiler.py`: `decompile_artifacts()` devuelve `DecompileArtifacts` con la firma resuelta, declaraciones locales tipadas, sentencias por bloque básico (`StatementRecord` con la dirección de instrucción que hace de `PcodeOp::getTime`), terminadores estructurados (`TerminatorRecord`: condición `_Expr`, destino de rama, fall-through, casos de switch, tail call), llamadas con sus argumentos `_Expr` (`CallRecord`), el grafo colapsado de `block.py`/`collapse.py` y un catálogo texto→`_Expr` construido dentro de `_render`. `printdoc.py` reasocia cada sentencia con su `_Expr` usando ese catálogo; cuando el texto no coincide exactamente con un render registrado, la sentencia se conserva como token `<syntax>` opaco en lugar de perderse.

### Diferencias y límites verificables

- `pushVn`/`recurse` operan sobre nodos `PrintExpr` normalizados, no sobre `Varnode`; `push_ast_node` hace el papel de `TypeOp::push` y despacha por `kind`. No hay distinción implied/explicit ni `HighVariable`: todo nodo con `kind` se imprime como expresión.
- Los `op*` de Ghidra ligados a opcodes p-code se sustituyen por el despacho del AST. Cubren `var`, `const`, `fp_const`, `op` (23 operadores binarios), `unary`, `zext`/`sext`/`trunc`, `load`/`typed_load`, `address` (pila, símbolo global, cadena, puntero a función), `stack_pointer`, `extract`, `segment_address`, `select` y `phi`. El resto de kinds del backend (x87, MMX/SSE por lanes, `concat`/`insert`, `pcode_builtin`, agregados, condiciones x87) se emite como texto opaco del renderer existente: conserva la salida, pero sin markup por token ni resolución de tipos interna. *(Parcialmente superado en el incremento siguiente: x87/`concat`/condiciones x87 pasan a nodos reales y el texto opaco restante se tokeniza.)*
- `CastStrategyC` es deliberadamente mínimo: los casts salen de los anchos/signos del AST (comparaciones `slt`/`ult` con cast explícito, extensiones encadenadas `(uint64_t)(uint32_t)x`, cargas `*(uint32_t *)ptr`), no de la propagación de tipos de Ghidra. `isExtensionCastImplied` siempre responde `False`, así que `option_hide_exts` no oculta extensiones; `pushEquate` devuelve `False` porque no hay `EquateSymbol`.
- No hay árbol de `Scope`/namespaces, ni `SymbolEntry`/`DynamicEntry`, ni bitfields: `pushSymbolScope`/`emitSymbolScope` solo distinguen ámbito global/local, `emitScopeVarDecls` se reduce a las declaraciones locales recuperadas y `tagBitField`/`pushPartialSymbol` operan sobre structs/arrays del registro C sin resolución de unions.
- `emitForLoop` y la sintaxis de overflow de `BlockWhileDo` no se portan: el `collapse.py` local no produce `getInitializeOp`/`getIterateOp` ni marca `f_whiledo_overflow`. Los bucles se imprimen como `while`/`do-while`. Las condiciones de bucle e `if` aplican el equivalente a `isFallthruTrue`/`isBooleanFlip`: si el estructurador colgó el cuerpo de la arista de fall-through, se niega el token (`>=`→`<`) o se imprime `!`. *(Superado en el incremento siguiente: `emitForLoop` sí está portado y detecta la variable de bucle sobre los `phi` del AST.)*
- `phi(...)` y el ternario `a ? b : c` son extensiones conscientes de la tabla de tokens (Ghidra elimina MULTIEQUAL en heritage y estructura las selecciones con `CondExe`): `phi` se imprime con `function_call` y el ternario con dos tokens nuevos (`?` precedencia 17, `:` precedencia 16 y asociativo) para respetar la asociatividad por la derecha de C.
- El `CommentSorter` es mínimo: solo coloca los comentarios de proyecto por dirección (`comment <addr> <texto>`) y la cabecera de aviso del backend. No hay `Comment::warning`, comentarios de instrucciones de Ghidra, `header_unplaced` ni `option_unplaced` efectiva.
- Las etiquetas usan la convención de Ghidra (`code_r0x00401050`, o la etiqueta de proyecto si existe) en lugar del `loc_401050` del texto del backend; `labels=goto` (por defecto) solo etiqueta los bloques que un `goto` impreso referencia, descubierto con una pasada previa de sondeo porque el `collapse` local no marca `f_unstructured_targ`. Los enteros siguen `mostNaturalBase` de Ghidra, no `_format_integer` del backend (por ejemplo `10` donde el backend escribe `0xa`).
- Los parámetros implícitos y el puntero sret oculto no se imprimen en el prototipo, igual que el pseudocódigo existente; sí existen como símbolos resolubles.
- `PackedEncode` (marshaling binario) no está portado: `set_packed_output(True)` lanza `EmitError`. Solo se genera XML sin comprimir. *(Superado en el incremento siguiente: `marshal.py` porta `PackedEncode`/`PackedDecode`/`XmlDecode`.)*
- La estructuración heredada del port parcial de `collapse.py` sigue siendo conservadora; como extensión defensiva, `emit_uncovered_blocks` imprime al final en forma plana cualquier bloque básico que la estructura no cubrió, para no perder código silenciosamente. También se corrigió un fallo preexistente en `block.py:new_block_if`, que asumía `body.out_edges[0]` y abortaba con `IndexError` en funciones cuyo cuerpo de `if` termina en `ret` (visible con `pseudo` y con `emit` en binarios `-O2`); la corrección es defensiva y no cambia el resultado cuando la arista de salida existe.

### Validación

Se añadieron `tests/test_emit.py` (27 casos: `xml_escape`, formatos de `XmlEncoder`, `EmitNoMarkup`, elementos/atributos de `EmitMarkup`, `CircularQueue`, despacho y ids de `TokenSplit`, `PendPrint`, estilos de llave, indentación, salto de línea por grupos, relleno de comentarios, `flush` y conmutación de markup) y `tests/test_printc.py` (31 casos: `mostNaturalBase`, `formatBinary`, `unicodeNeedsEscape`, paridad de la tabla de `OpToken` con `printc.cc` y pares `negate`, formatos enteros/flotantes, declaradores de puntero/array/puntero-a-array, definición de struct, precedencia y asociatividad, casts de comparaciones con signo, `negatetoken`, extensiones, cargas tipadas, `address_of`, ternarios anidados, emisión de función completa, vocabulario XML, modo plano, negación de condiciones de bucle, opciones del emisor, prototipos declarados, artefactos del backend y el comando `emit` de consola). En la validación del 2026-10-25: suite completa **243/243** (185 previas + 58 nuevas), `pyflakes` limpio en `emit.py`, `printlanguage.py`, `printc.py`, `printdoc.py`, `analysis.py`, `cli.py` y los dos ficheros de tests nuevos, y un barrido estático de 37 funciones (ELF x86-64 `-no-pie` compilados localmente con `gcc -O0` y `-O2`, más imágenes crudas x86-64 y x86 de 32 bits) emitiendo cada una en modo texto y en modo markup con validación de XML bien formado: 74 emisiones sin excepciones. La salida textual de `pseudo` se comparó función a función contra `HEAD` ejecutando el paquete original y el modificado sobre los mismos binarios: 35 de 36 funciones dan texto idéntico (SHA-256 por función) y la restante (`loop_sum` en el binario `-O2`) pasa de `IndexError` a pseudocódigo completo, que es exactamente el fallo preexistente corregido en `block.py`. Esta sección describe cobertura parcial comprobable: **no afirma paridad total con Ghidra** ni equivalencia semántica del pseudocódigo. Los binarios usados se generaron y analizaron localmente solo de forma estática.

## Port de marshaling (`PackedEncode`/`PackedDecode`), documento *Clang*, bucles `for` y reducción de tokens opacos (2026-10-25)

Segundo incremento sobre el motor de impresión. Se contrastaron estas fuentes del checkout:

- `Ghidra/Features/Decompiler/src/decompile/cpp/marshal.hh` y `marshal.cc`: `Encoder`/`Decoder` abstractos, `XmlEncode`, `XmlDecode`, `PackedEncode` y `PackedDecode` completos (cabeceras de elemento/atributo, byte de extensión, `lencode`, datos de 7 bits por byte, cadenas UTF-8 con prefijo de longitud, `Position`/`rewind_attributes`), los registros `ElementId::find`/`AttributeId::find` con sus ids numéricos, `ELEM_UNKNOWN`=292 y `ATTRIB_UNKNOWN`=161, y las tablas de espacios (`assignShortcut`, tipos especiales `stack`/`join`/`fspec`/`iop`).
- `Ghidra/Features/Decompiler/src/decompile/cpp/metatype.hh` (enumerado `type_metatype` 0..17 y sus nombres) y `opcodes.hh` (`CPUI_COPY`=1 … `CPUI_MAX`=75, `get_opname`/`get_opcode`).
- `Ghidra/Features/Decompiler/src/decompile/cpp/prettyprint.cc`: `EmitMarkup::setOutputStream` (construye `PackedEncode` cuando ` Emit::setPackedOutput` está activo) y `EmitPrettyPrint::setMarkup`.
- `Ghidra/Features/Decompiler/src/decompile/cpp/printc.cc` (`emitForLoop`, `emitBlockWhileDo`, `opFunc`, tabla `opFloat*`/`opPiece`) y `block.hh`/`block.cc`: `BlockWhileDo::findLoopVariable`, `findInitializer`, `testTerminal`, `testIterateForm`, `finalTransform` y `finalizePrinting`, más `FlowBlock::frontLeaf`.
- Lado Java, que en esta revisión de Ghidra sustituye al antiguo `clang.hh`: `ghidra/app/decompiler/ClangToken.java`, `ClangTokenGroup.java`, `ClangMarkup.java` (`buildClangTree`), `ClangLine.java`, `ClangBreak.java`, `ClangSyntaxToken.java`, `ClangVariableToken.java`, `ClangCommentToken.java`, `PrettyPrinter.java` (`INDENT_STRING`, `getLines`, `getSignature`) y `component/DecompilerUtils.java` (`toLines`, `consumeCommentTokens`).

El resultado son dos módulos nuevos y cambios acotados en los existentes:

- `minighidra/marshal.py`: `Encoder`/`Decoder`, `XmlEncoder` (alias `XmlEncode`, movido aquí desde `emit.py` y reexportado por compatibilidad), `XmlDecode`, `PackedFormat`, `PackedEncoder` (alias `PackedEncode`), `PackedDecode`, `ElementId`/`AttributeId` con todos los `ELEM_*`/`ATTRIB_*` y sus funciones de búsqueda, `TypeMetatype` con `metatype_to_string`/`string_to_metatype`, `OpCode` con `get_opname`/`get_opcode`, `xml_escape`, `xml_read_bool`, `space_name_of`/`space_index_of`, `is_formal_stack_space` e `iter_elements`.
- `minighidra/clangdoc.py`: el árbol de consumidor (`ClangNode`, `ClangTokenGroup` y sus subclaves `ClangBlock`/`ClangFunction`/`ClangStatement`/`ClangReturnType`/`ClangVariableDecl`/`ClangFuncProto`, `ClangToken` y sus subclases de sintaxis/variable/operador/tipo/nombre de función/comentario/etiqueta/campo/bitfield/case, `ClangBreak`, `ClangLine`), `build_clang_tree` (acepta texto XML, bytes `PackedEncode` o un `Decoder`), `to_lines` con `consumeCommentTokens`, `DecompiledFunction`, `ClangPrettyPrinter` y `ClangDocument` (`parse`, `lines`, `spans`, `text`, `signature`).
- `emit.py`: `XmlEncoder` pasa a reexportarse desde `marshal`, `EmitMarkup` engancha el codec (`_attach_encoder`, `set_packed_output`, `get_packed_bytes`), `Emit.get_packed_bytes` y `EmitPrettyPrint.packed` se re-aplican tras `set_markup`.
- `printc.py`: `analyze_for_loops`/`set_analyze_for_loops`, `ForLoopForm`, `_for_loop_form` (port de `finalTransform`), `emit_for_loop` (orden de emisión de Ghidra: etiqueta, comentarios, `for`, `(`, `comma_separate` con inicialización, `;`, condición, `;`, incremento, `)`, llave e indentación, cuerpo sin ramas) y `emit_deferred_statements`; aplazamiento de los `phi` de cabecera con `_PhiDefer`; tokens de punto flotante (`fadd`…`fge`) en la tabla binaria; despacho `func`→`op_func`; segmentación del texto opaco (`_split_opaque`, `_opaque_segments`, `_opaque_highlight`, `opaque_join`).
- `printdoc.py`: modelado real de `fp_load`/`fp_int_load`, `fp_cast`, `fp_from_int`, `fp_to_int`, `fp_nan`, `fp_unary`, `fp_op`, `fp_compare`, `fp_func` y `fp_condition` (tablas `_FP_BINARY_OPS`, `_FP_COMPARISONS`, `_FP_UNARY_FUNCTIONS`, `_FP_BINARY_FUNCTIONS`, `_FP_CONDITION_FORMS`), árbol cast+shift+or para `concat`, e índice `_by_value` de respaldo en `opaque_text`.
- `analysis.py` (`print_function(..., for_loops=…, packed=…)` y `clang_document()`), `cli.py` (`emit --packed`, `emit --no-for-loops`, volcado hexadecimal cuando no hay `--output`) y `gui.py` (pestaña **Impresión (PrintC)** con texto, markup, tokens coloreados y volcado binario, más las utilidades puras `render_print_view`, `highlight_tag`, `hex_dump`, `packed_report` y `document_report`).

### Diferencias y límites verificables

- El codec por defecto del markup sigue siendo XML. En Ghidra `EmitMarkup::setOutputStream` construye siempre un `PackedEncode` y el XML sale de `XmlEncode` solo cuando se pide; aquí `markup=True` escribe XML y `packed=True` activa el binario. Cuando el flujo de salida es textual, los bytes binarios se acumulan en el propio encoder (`get_packed_bytes()`) en vez de escribirse en el stream.
- No hay `AddrSpaceManager`: los espacios se marshalean por nombre con la tabla fija `SPACE_INDEX` (`const`, `unique`, `ram`, `register`) y los códigos especiales de Ghidra para `stack`/`join`/`fspec`/`iop`. Los `Decoder` devuelven el *nombre* del espacio, no un puntero `AddrSpace`.
- `PackedDecode` mantiene el flujo en un único búfer en lugar de la lista enlazada de trozos de 1024 bytes de Ghidra; la semántica de `Position` (inicio del elemento abierto, siguiente atributo, fin de atributos) se conserva, igual que `rewind_attributes`.
- `clangdoc.py` no tiene `PcodeFactory` ni `DataTypeManager`: las referencias (`varref`/`opref`/`symref`/`blockref`) se resuelven con un `ClangReferenceResolver` opcional y, si no se aporta, se conservan como enteros en el token. `ClangVariableDecl` tolera un `symref` ausente (Java fallaría), `ClangBlock` guarda `blockref` (Java usa un grupo simple), `<function>` puede aparecer como hijo directo de `<clang_document>` y no se resuelven tipos en `ClangBitFieldToken`. `NameTransformer` se reduce a un callable.
- No hay pase de heritage, así que `MULTIEQUAL` sigue imprimiéndose como `phi(...)`. La detección de bucles `for` trabaja sobre las sentencias `phi` del AST en vez de sobre los `PcodeOp` `loopDef`/`iterateOp` de `BlockWhileDo`: se exige cabecera con terminador `cbranch`, bloque final cuyo único sucesor sea la cabecera, un `phi` de dos entradas cuyo destino lea la condición y una entrada de iteración que mencione la variable (`testIterateForm`). Sólo ese `phi` se reparte entre inicialización e incremento; los demás `phi` de la cabecera se aplazan y se imprimen como primeras sentencias del cuerpo. No se portan `f_whiledo_overflow`, `break`/`continue` ni la normalización de variables de iteración. *(Superado después: `f_whiledo_overflow` sí está portado vía `statement_complexity`/`prune_dead_ops`, y `break` vía `scope_break`.)*
- Las operaciones x87 se imprimen con nombres libm (`sqrtl`, `nearbyintl`, `atan2l`, `fmodl`, `remainderl`, `fabsl`) y las condiciones con `isnan`/`isunordered`, no con los nombres p-code que usaría `opFunc` de Ghidra.
- Siguen siendo texto opaco (ahora segmentado en átomos `<syntax>` unidos por un `OpToken` asociativo, con color y puntos de ajuste, y texto idéntico byte a byte): las expansiones SIMD/MMX por lanes, el bit-punning con uniones (`simd_float`, `fp_to_bits`), `simd_convert_fp`, `parity` y los agregados. `insert`/`pcode_builtin` y demás kinds no escalares no modelados conservan el mismo camino.
- En las muestras de prueba el censo de nodos opacos baja de 22 a 14 y el de kinds distintos de 8 a 2; los nodos restantes aparecen más veces porque antes quedaban ocultos dentro del blob de su padre.

### Validación

Se añadieron `tests/test_marshal.py` (49 casos: ids y registros, `TypeMetatype`, `OpCode`, `xml_escape`/`xml_read_bool`, `XmlEncoder`/`XmlDecode`, formato byte a byte de `PackedEncoder` —cabeceras, byte de extensión, códigos de longitud, enteros negativos, cadenas, rechazo de NUL—, `PackedDecode`, `iter_elements` y espacios) y `tests/test_clangdoc.py` (25 casos: árbol desde XML y desde bytes, tokens y colores, `to_lines`, `consumeCommentTokens`, `ClangPrettyPrinter`, firma, `ClangDocument.spans/text/signature`); `tests/test_printc.py` crece hasta 53 casos (bucles `for`, aplazamiento de `phi`, tokens flotantes, `op_func`, segmentación opaca) y `tests/test_emit.py` sustituye los casos de `set_packed_output` por comprobaciones reales del codec; `tests/test_gui.py` (14 casos) ejercita las utilidades puras de la pestaña nueva sin Tk. En la validación del 2026-10-25: suite completa **354/354**, `pyflakes` limpio en `marshal.py`, `clangdoc.py`, `emit.py`, `printc.py`, `printdoc.py`, `analysis.py`, `cli.py`, `gui.py`, `__init__.py` y los tests nuevos/tocados. Ida y vuelta de markup sobre 25 funciones de dos binarios ELF x86-64 (12 y 13) (`gcc -O0 -no-pie`, uno entero y uno de punto flotante/x87): el árbol decodificado desde `PackedEncode` es idéntico al decodificado desde XML en todos los casos, y el binario ocupa el 25-30 % del XML. Un barrido de emisión (texto y markup, ancho 400, con y sin bucles `for`) no produce excepciones ni cambios no intencionados, `ClangDocument.text()` coincide con `print_function()` para todos los anchos probados y la salida de `pseudo` es idéntica byte a byte a la de `HEAD` función a función. Esta sección describe cobertura parcial comprobable: **no afirma paridad total con Ghidra**. Los binarios se generaron y analizaron localmente solo de forma estática.

## Resolución de la fusión con `master` (2026-10-25)

Esta rama se cortó de `master` en `042f485a` (PR #51). Después `master` incorporó el PR #53 (motor de impresión `Emit`/`PrintLanguage`/`PrintC`), de modo que al fusionar `master` aquí aparecieron cinco conflictos: `minighidra/printlanguage.py` (add/add), `minighidra/decompiler.py`, `minighidra/__init__.py`, `README.md` y `PORTING_NOTES.md`. Criterios aplicados, de forma que no se pierda trabajo de ninguno de los dos lados:

- **`minighidra/printlanguage.py` (add/add)**: ambos lados portaban la pila RPN de `printlanguage.hh/.cc` con diseños incompatibles y el mismo nombre de fichero. Se conserva la versión de `master` (el port fiel de `PrintLanguage`: `OpToken`, `Atom`, `ReversePolish`, `NodePending`, `Comment`, `PrintLanguageCapability`, del que dependen `emit.py`, `printc.py` y `printdoc.py`) y el backend RPN de esta rama se traslada **sin cambios de contenido** a `minighidra/printlanguage_rpn.py`. Se reajustan sus importadores: `c_ast.py` (importación `TYPE_CHECKING` y la importación diferida de `PrintLanguageRpn`), `decompiler.py` (`PcodeSymbolResolver`) y los tests, que pasan de `tests/test_printlanguage.py` a `tests/test_printlanguage_rpn.py`.
- **Colisión de nombres**: `OpToken` y `ReversePolish` existen en los dos módulos con semánticas distintas. El paquete exporta el `OpToken` de `master` (`minighidra.OpToken`); el de esta rama sigue disponible como `minighidra.printlanguage_rpn.OpToken`. `__init__.py` queda como la unión de ambas listas de exportación (107 nombres, sin duplicados), con el bloque RPN apuntando al módulo renombrado.
- **`decompiler.py`**: se conserva el pipeline de esta rama (`decompile()` devuelve texto emitiendo el AST con `CEmitter`, `decompile_ast()` devuelve `CTranslationUnit`, `_render()` baja a nodos C con `_render_legacy()` de respaldo, `_decompile_thunk()` devuelve `CTranslationUnit`) y se re-aplican los enganches aditivos que `master` necesita para la impresora: el registro de artefactos en la ruta normal (`_artifact_return_type`, `_artifact_parameters`, `_artifact_parameter_declarations`, `_artifact_local_declarations`, `_structured_body`) y en la de thunks (`_artifact_is_thunk`), el método `decompile_artifacts()` —que sigue obteniendo el texto de `decompile()`, cuya firma `-> str` esta rama respeta— y la indexación del texto renderizado en `_render_catalog` dentro de `_render()`. Se añade `_render_expression()` como alias de `_render_legacy()` para los consumidores que venían de `master`.
- **`README.md`/`PORTING_NOTES.md`**: unión de las secciones de ambos lados; los dos textos describen motores distintos que ahora conviven (el AST C tipado alimenta el pseudocódigo del backend y `decompile_artifacts()` alimenta el motor `Emit`/`PrintC`).

### Validación de la fusión

Suite completa **302/302** en el árbol fusionado (243 de `master`, 58 de los tres módulos de tests nuevos de esta rama y 1 caso adicional en `test_ssa.py`). `pyflakes` no produce ningún aviso en los ficheros resueltos a mano (`decompiler.py`, `__init__.py`, `c_ast.py`, `printlanguage.py`, `printlanguage_rpn.py`, `printc.py`, `printdoc.py`, `emit.py`, `test_printlanguage_rpn.py`) y el total de avisos del paquete baja de 200 a 196; los tres avisos que aparecen en `condexe.py` son importaciones sin usar preexistentes que antes quedaban enmascaradas por el `IndentationError` que esta rama corrige en ese fichero. Comprobación de integración extremo a extremo sobre un ELF x86-64 `gcc -O0 -no-pie` (`sum_range`, `count_down`, `branchy`, `main`): la salida de `emit` en modo texto y en modo markup XML es **idéntica byte a byte** a la de `master`, es decir, la fusión no cambia lo que imprime el motor de Ghidra, mientras que `pseudo` sigue usando el emisor por AST/RPN de esta rama. No se afirma paridad total con Ghidra.

## Unión de las dos ramas de impresión: `arena/b20ec962-ghidra` (#52) y `arena/306f73e7-ghidra` (#54) (2026-10-25)

Las dos ramas abiertas sobre el motor de impresión se han unificado para que **ambas contengan las características de la otra** y ninguna vuelva a estar en conflicto, se fusione primero la que se fusione. Contenido de la unión:

- Del lado #52: el AST C tipado (`c_ast.py`), `datatype_split.py` (`SplitDatatype`/`SplitPiece`), el backend RPN propio en `printlanguage_rpn.py` (`PrintLanguageRpn`, `RpnTokenStack`, `PcodeSymbolResolver`), la emisión directa de p-code, los cambios en `merge.py`/`rule.py`/`typesys.py`/`condexe.py`/`action_*` y el pipeline `decompile()` → `CEmitter.emit(decompile_ast())`.
- Del lado #54: `marshal.py` (`XmlEncoder`/`XmlDecode`/`PackedEncoder`/`PackedDecode`, ids, `OpCode`, `TypeMetatype`), `clangdoc.py` (documento *Clang* de la GUI), la pestaña **Impresión (PrintC)** de `gui.py`, los bucles `for` y el aplazamiento de `phi` en `printc.py`, el modelado x87/`concat` de `printdoc.py` y la segmentación de tokens opacos.

Conflictos de la unión y su resolución, todos por acumulación (no se descarta nada):

- `minighidra/__init__.py`: unión de las dos listas de importación y de exportación (**155 nombres**, sin duplicados). `OpToken`/`ReversePolish` existen en `printlanguage.py` (port fiel de Ghidra, usado por `emit`/`printc`/`printdoc`) y en `printlanguage_rpn.py` (backend de #52); el paquete exporta los primeros y los segundos quedan en su módulo.
- `README.md`: los dos párrafos reescritos por cada rama se fusionan conservando el texto de #54 (marshaling, documento *Clang*, bucles `for`, tokens opacos) y reincorporando las frases de #52 sobre su renderer RPN/AST y la ruta directa por operación/valor.
- `PORTING_NOTES.md`: se conservan las secciones de ambas ramas.
- El resto (`decompiler.py`, `emit.py`, `printc.py`, `printdoc.py`, `analysis.py`, `cli.py`, `gui.py`, `c_ast.py`, `printlanguage_rpn.py`, tests) se autofusionó: #52 no toca los ficheros de la impresora y #54 no toca `decompiler.py`, cuyos enganches para la impresora (`decompile_artifacts()`, registro de artefactos, `_render_catalog` dentro de `_render()`, alias `_render_expression()`) ya se habían re-aplicado al resolver #52 contra `master`.

### Validación de la unión

Suite completa **413/413** (302 del árbol de #52 + 111 de #54) sin ningún caso nuevo fallando. `pyflakes` limpio en `__init__.py`, `marshal.py`, `clangdoc.py`, `emit.py`, `printc.py`, `printdoc.py`, `decompiler.py`, `c_ast.py`, `printlanguage_rpn.py` y `action_name.py`; el paquete importa y las 155 exportaciones resuelven. Comprobación extremo a extremo sobre un ELF x86-64 `gcc -O0 -no-pie`: `pseudo` sigue saliendo por el emisor AST/RPN de #52 y `emit` por el motor de Ghidra de #54 —`sum_range` imprime `for (phi… = 0; (uint64_t)phi… < (uint64_t)param_1; phi… = phi… + 1) { … }` con los `phi` restantes aplazados al cuerpo—, `emit --packed` genera 2539 bytes `PackedEncode`, `ClangDocument.text()` coincide con `print_function()`, la firma recuperada es `uint64_t sum_range(uint64_t param_1);` y las utilidades puras de la pestaña GUI (`highlight_tag`, `hex_dump`, `packed_report`, `document_report`) producen su informe. No se afirma paridad total con Ghidra.

## Port fiel del motor de estructuración de CFG: `FlowBlock`/`BlockGraph`, `TraceDAG` y `CollapseStructure` (2026-10-26)

Motivo: siete funciones del binario de referencia colgaban el decompiler (`0x402710`, `0x403B70`, `0x409AD0`, `0x40CE20`, `0x4035A0`, `0x40D3E0`, `0x401910`) y un fuzzador de CFG aleatorios reproducía **179 cuelgues de 300 casos** (RSS 240 MB), con un caso mínimo de 4 bloques y aristas `0→1, 0→2, 1→2, 2→3, 3→0`. La causa raíz no era el renderer sino la estructuración: el port anterior reconectaba las aristas a mano en los constructores `new_block_*` y **perdía las etiquetas por arista** (`f_goto_edge`, `f_back_edge`, `f_loop_exit_edge`, `f_irreducible`), y nunca ejecutaba `findSpanningTree`/`findIrreducible`/`calcLoop`, de modo que `labelLoops` no encontraba bucles y `selectGoto` volvía a marcar el mismo bloque para siempre. Ghidra no pierde etiquetas porque `newBlock*` → `identifyInternal` → `selfIdentify` → `replaceOutEdge`/`replaceInEdge` copian `.label` y después `dedup()` las combina.

Fuentes del checkout contrastadas línea a línea:

- `Ghidra/Features/Decompiler/src/decompile/cpp/block.hh` (982 L) y `block.cc` (3846 L): mutadores de aristas 77-243, `swapEdges`:222, `negateCondition`:298, `setGotoBranch`:309, `setDefaultSwitch`:322, `dominates`:390, `restrictedByConditional`:410, `dedup`:450-560, `findCommonBlock`:745/802, `findCondition`:846, `addBlock`:871, `forceOutputNum`:893, `selfIdentify`:908, `identifyInternal`:953, `clearEdgeFlags`:979, `createVirtualRoot`:1001, `findSpanningTree`:1022, `findIrreducible`:1160, `forceFalseEdge`:1217, operaciones de aristas 1444-1560, `newBlock*`:1664-1943, `buildCopy`:1943, `calcForwardDominator`:1972, `calcLoop`, `structureLoops`:2212 y `BlockBasic::isComplex`:2417.
- `blockaction.hh` (363 L) y `blockaction.cc` (2375 L): `FloatingEdge::getCurrentEdge`:27, `LoopBody` (`extendToContainer`:46, `update`:94, `findBase`:119, `extend`:150, `findExit`:182, `orderTails`:245, `labelExitEdges`:270, `labelContainments`:327, `emitLikelyEdges`:364, `set/clearExitMarks`:416/430, `mergeIdenticalHeads`:446, `compare_ends`:473, `compare_head`:489, `find`:1021, `clearMarks`:1039), `TraceDAG` (`createTraces`:499, `markPath`:509, `distance`:524, `getPathStart`:541, constructores de `BranchPoint`/`BlockTrace`:555-615, `BadEdgeScore`:617-648, `removeTrace`:656, `processExitConflict`:694, `selectBadEdge`:730, `insertActive`:786, `removeActive`:798, `checkOpen`:810, `openBranch`:839, `checkRetirement`:866, `retireBranch`:900, `clearVisitCount`:940, `initialize`:967, `pushBranches`:983) y `CollapseStructure` (`onlyReachableFromRoot`:1052, `markExitsAsGotos`:1083, `clipExtraRoots`:1108, `labelLoops`:1126, `orderLoopBodies`:1148, `updateLoopBody`:1193, `selectGoto`:1260, reglas `Cat`:1284, `Or`:1318, `ProperIf`:1376, `IfElse`:1413, `Goto`:1446, `IfNoExit`:1470, `WhileDo`:1526, `DoWhile`:1563, `InfLoop`:1589, `checkSwitchSkips`:1608, `Switch`:1657, `CaseFallthru`:1737, `collapseInternal`:1774, `collapseConditions`:1858 y `collapseAll`:1881), más la secuencia del conductor en `funcdata_block.cc:723` (`structureReset` → `structureLoops(rootlist)` → `calcForwardDominator(rootlist)` → `ActionBlockStructure::apply` → `installSwitchDefaults()` → `buildCopy`).

Resultado: `minighidra/block.py`, `minighidra/tracedag.py` y `minighidra/collapse.py` reescritos como port fiel, con las clases `FlowBlock`/`BlockBasic`/`BlockCopy`/`_BlockContainer`/`BlockList`/`BlockGoto`/`BlockMultiGoto`/`BlockCondition`/`BlockIf`/`BlockIfElse`/`BlockIfGoto`/`BlockIfNoExit`/`BlockWhileDo`/`BlockDoWhile`/`BlockInfLoop`/`BlockSwitch`/`BlockGraph`, las banderas de bloque y de arista con los mismos valores numéricos de Ghidra, `FloatingEdge`/`BlockTrace`/`BranchPoint`/`BadEdgeScore`/`TraceDAG` y `LoopBody`/`CollapseStructure`. `blockaction.py` (`ActionBlockStructure`) y `action_controlflow.py` (`_swap_edges`) consumen la API nueva.

### Diferencias y límites verificables

- **`f_switch_out` se sintetiza.** En Ghidra la marca el análisis de `JumpTable`/`BRANCHIND`; aquí no existe ese pase, así que `build_copy` marca el bloque cuando el terminador tiene `computed_targets` (equivalente a `BRANCHIND`) **o** cuando `size_out() > 2`. Un bloque básico con más de dos sucesores no existe en el CFG de Ghidra, y sin la marca las reglas `Switch`/`InfLoop`/`Cat` no pueden aplicarse: con la heurística anterior (sólo bloques sin raíz) 264 de 300 CFG aleatorios fallaban.
- **Aristas paralelas.** `_build_copy_raw` deduplica sucesores repetidos por identidad de bloque; el CFG de Ghidra no admite aristas paralelas y duplicarlas rompía `dedup`/`identifyInternal`.
- **Presupuesto de iteraciones en `pushBranches` (desviación añadida a propósito).** Ghidra no lo necesita porque confía en que el subgrafo de aristas «loop DAG» (las que no son `f_back_edge|f_irreducible|f_loop_exit_edge|f_goto_edge`) es acíclico. Al colapsar nodos, una arista de vuelta puede quedar *dentro* de un bloque y desaparecer de la frontera, de modo que en grafos irreducibles aparece un ciclo de aristas DAG y el trazo rebota entre dos bloques para siempre (`openBranch` → `checkRetirement` → `openBranch` …), creciendo `branchlist` sin límite. El port acota las iteraciones con `push_budget(graph)` = `4096 + 256·(bloques+aristas)` y lanza `StructureError`. En código real se miden ~2 iteraciones por bloque+arista, así que el margen es de más de 100×; los dos CFG patológicos del fuzzador (9 y 16 bloques, irreducibles) pasan de colgar a fallar en milisegundos. Ghidra, con esas mismas entradas, entraría en el mismo bucle o dereferenciaría `destnode == NULL` en `checkOpen`/`removeTrace`.
- **Guardas defensivas donde Ghidra dereferenciaría un puntero nulo:** `check_open` y `remove_trace` devuelven `False`/ignoran cuando `destnode is None` (tras `retireBranch` con `exitblock == NULL`); `remove_active` busca el trazo si el índice se desincronizó. Ninguna cambia el comportamiento en grafos válidos.
- **Presupuesto en `collapseAll`** (`_budget` = `4096 + 64·(bloques+aristas)` pasos) como red adicional; Ghidra no tiene ninguno.
- **Orden de sucesores.** `analysis.py` genera los sucesores de un salto condicional como `(objetivo, caída)`; `_ordered_successors` los normaliza a `[caída, objetivo]` para que `out[0]` sea la rama falsa y `out[1]` la verdadera, como exige `getFalseOut()`/`getTrueOut()` de Ghidra. El renderer no debe «corregir» ese orden.
- **`StructureError` no aborta la decompilación.** `_structure_control_flow` captura `StructureError`/`RecursionError` y emite el cuerpo plano por la ruta existente de `labels="goto"` (no por el backend AST), marcando `_structure_fallback = "structure-error"`; `ActionBlockStructure` hace lo propio. Es la red de seguridad para CFG no estructurables (inalcanzables, irreducibles o con varias raíces), donde Ghidra lanza `LowlevelError("Could not finish collapsing block structure")`.
- **Los bloques estructurados no heredan de `BlockGraph`.** `printc.emit_block` prueba `isinstance(bl, BlockGraph)` antes que las clases estructuradas, así que `_BlockContainer` hereda de `FlowBlock` y concentra `force_output_num`, `force_false_edge`, `add_block`, `self_identify`, `get_size`, `get_block` y `get_front_leaf`. Los nombres de `block_type` se conservan (`basic`, `list`, `if`, `ifelse`, `ifgoto`, `ifnoexit`, `condition`, `whiledo`, `dowhile`, `infloop`, `switch`, `goto`, `multigoto`, `graph`, `plain`).
- **Renderer del pseudocódigo.** Se eliminaron el detector `_has_unstructured()` y la caída plana `"unstructured-edges"`: ahora se renderizan de verdad `BlockDoWhile`, `BlockSwitch`, `BlockCondition` y la familia `goto`. `render_block` prueba `BlockIfElse` antes que `BlockIf`; `extract_condition` conserva las sentencias no decisivas y sólo elimina la **última** línea `if (…) goto …;`; `negate_text` emite `!( … )` cuando hay un `||`/`&&`/`?` a profundidad 0 (negación **no mínima**, desviación documentada) y elimina un `!( … )` exterior equivalente para que nunca aparezca `!!x`.
- **`printc.emit_block` propaga `boolean_flip` a todos los emisores** (antes sólo a `emit_block_basic`, de modo que la polaridad calculada se descartaba); `_sub_blocks` cubre la familia `goto`, `emit_block_multi_goto` delega en `emit_block_graph` y las etiquetas se calculan con `front_leaf(target)`.
- **`ActionFinalStructure` está portado** (blockaction.cc:2195): `order_blocks` (sort por `compareFinalOrder`, block.cc:718: entrada primero, `return` al final, el resto por índice de rpostorder — `last_op` adjunta la última instrucción del bloque plano), `scope_break` (familia completa: `BlockGraph` pasa el índice del hermano siguiente como `curexit`; `BlockGoto`/`BlockIfGoto` convierten en `break` el goto al `curloopexit`, block.cc:2928/3236; los bucles abren ámbito nuevo — `WhileDo`/`DoWhile`/`InfLoop` pasan su `curexit` como `curloopexit` de los hijos; `BlockSwitch` trata los casos con `curexit,curexit`), `mark_unstructured` (recursivo + `markCopyBlock` sólo para gotos reales con `gotoPrints`, block.cc:2918/3251/3726) y `mark_label_bump_up(false)`. El printer emite `break;`/`continue;`/`goto` según `gototype` (`emitGotoStatement`, printc.cc:2393). Falta `finalizePrinting` (block.cc:3680: etiquetas numéricas de casos y orden por `label` — requiere un `JumpTable` por caso; los casos conservan el orden de aristas). `gotoPrints`/`nextFlowAfter` SÍ están portados (block.cc:2943/1343-3762: la familia completa — `BlockGraph` sigue al hermano siguiente, `BlockGoto` al destino, `BlockWhileDo` vuelve a la condición, `BlockSwitch` avanza al caso siguiente en fallthru) y `emitBlockGoto` (printc.cc:2909) omite el goto cuando es el siguiente bloque en flujo. Verificado end-to-end: 28 funciones de GXSCC con `break;` (p.ej. `FUN_401910`). `installSwitchDefaults()` también está portado (`switch_default_position` + `_install_switch_defaults` + `addCase` con `isdefault`; ver tests/test_install_switch_defaults.py). **`f_whiledo_overflow` está portado** (`block.cc:2417`/`blockaction.cc:1553`/`printc.cc:3169`): `statement_complexity` transcribe `BlockBasic::isComplex` (cuenta de sentencias con `maxref=2`, marcadores `MULTIEQUAL`/`INDIRECT`; desviación documentada: sin el bit `addr-tied` se aplica el análisis de descendientes), `prune_dead_ops` emula la etapa `ActionDeadCode` (coreaction.cc:3753) que la capa SSA de mini no ejecuta — sin ella los helpers crudos del SLEIGH (`POPCOUNT`, `INT_SBORROW`, `IMARK`) disparan la cuenta — y el printer emite la forma `while (true) { condbody; if (¬cond) break; body; }` (verificado: 18 funciones de GXSCC). Sigue sin portarse `ruleBlockOr` (comentado también en Ghidra); `f_continue_goto` no se marca en Ghidra (sólo `f_break_goto`).

### Optimizaciones aplicadas (P1, P3 y `function_at` del informe verificado)

- **P1 — `Section.end`/`data_end` precalculados y `section_at` con búsqueda binaria.** `Section` es un dataclass congelado: los extremos se calculan una vez en `__post_init__` (vía `object.__setattr__`, sin afectar a `eq`/`hash`) y `BinaryImage.section_at` usa un índice perezoso por modo (`orden`, `arranques`, `máximos prefijo`, `finales`) con `bisect_right` y poda hacia atrás por máximo prefijo. Devuelve **la misma sección** que el recorrido lineal (la primera en el orden de `self.sections` que contiene la dirección). En el perfil del informe este camino era `section_at` 385.927 llamadas → `Section.contains` 1.489.693 → `Section.end`/`max` ~1,45 M.
- **P3 — banderas de `Instruction` precalculadas.** `__post_init__` normaliza el mnemónico y guarda `_next_address`, `_is_call`, `_is_jump`, `_is_return`, `_is_trap` y `_is_conditional_jump`; las propiedades devuelven el valor cacheado. Elimina las 1.544.700 llamadas a `.lower()` medidas.
- **`function_at` por intervalo.** Índice perezoso de funciones ordenadas por dirección con finales y máximos prefijo; el fallo exacto sigue siendo O(1) por diccionario y el caso interior es binario. Con funciones solapadas se elige ahora **la de menor luz** (la más específica) en lugar de la primera en orden de descubrimiento, que no era determinista en presencia de solapes (el informe medía 2.922 pares solapados y 1.527 funciones solapadas).

Medición en el mismo banco de pruebas (`/bin/bash`, ELF x86-64 real, 2.434 funciones, mismo proceso y mismo harness antes/después):

| métrica | antes | después | mejora |
| --- | --- | --- | --- |
| `Analyzer(image)` (análisis completo) | 7,432 s | 6,637 s | −10,7 % |
| `section_at` (20.000 llamadas) | 3,35 µs/llamada | 0,29 µs/llamada | 11,6× |
| `function_at` interior (2.000 llamadas) | 837,73 µs/llamada | 9,25 µs/llamada | 90,6× |
| decompilar 25 funciones | 44,4 ms/función | 1,8 ms/función | 24,6× |

### Validación

Suite completa **432/432** (413 previos + 19 nuevos) y `pyflakes` limpio en `block.py`, `tracedag.py`, `collapse.py`, `blockaction.py`, `action_controlflow.py`, `printc.py`, `decompiler.py`, `model.py`, `image.py`, `analysis.py` y `tests/test_collapse.py`. `tests/test_collapse.py` (nuevo, 19 casos, 0,29 s) fija los invariantes de `build_copy` (rama falsa = caída, deduplicación de aristas paralelas, `f_switch_out`, etiquetado de aristas de vuelta), la semántica de `swapEdges`/`newBlockCondition`/`getFrontLeaf`/`setGotoBranch`, un diamante que colapsa a `list[ifelse, unión]` con la polaridad de Ghidra, un bucle que colapsa a nodo de bucle, un switch que agrupa sus casos, los 12 CFG que antes colgaban (incluido el mínimo de 4 bloques) y los 2 CFG patológicos que deben fallar rápido con `StructureError`; todo bajo un vigilante `SIGALRM` para que una regresión se reporte como fallo en vez de bloquear la suite, más tres comprobaciones de polaridad sobre blobs x86-64 (la sentencia de la rama tomada queda **dentro** del `if`, la condición de bucle se niega cuando el cuerpo es la caída y un bucle irreducible de dos entradas termina).

Fuzzador de CFG aleatorios reconstruidos por la vía de producción (`build_copy` → `structureLoops` → `calcForwardDominator` → `clearVisitCount` → `CollapseStructure.collapseAll`): **300/300 casos correctos, 0 cuelgues** sobre la semilla que antes producía 179 cuelgues, y sobre 1.000 casos con semilla nueva **993 correctos, 7 `StructureError` y 0 cuelgues**; los 7 fallos son grafos legítimamente no estructurables (bloques inalcanzables, irreducibles o con varias raíces) donde Ghidra también lanza excepción, y **0 fallos en grafos limpios** (clasificación hecha reconstruyendo el grafo desde cero para no confundir un grafo ya reestructurado por un intento anterior).

Extremo a extremo sobre dos ELF x86-64 `gcc -O0`/`-O1` (`e2e/sample.c`, 12 funciones × {`pseudo`, `emit`} × 2 binarios = 48 ejecuciones): **48/48 sin ningún timeout en 29,7-31,4 s**, frente a **40 correctos / 8 timeouts y 268 s** del estado anterior. Contra esa referencia: 16 salidas idénticas, 24 cambiadas y **8 arregladas** (las que antes colgaban: `f_breakcont` y `f_multi_exit` en `pseudo` y `emit`, en los dos binarios), 0 rotas. Los 24 cambios son correcciones de polaridad y de estructura comprobadas una a una contra el fuente C (`f_if` imprime `if ((int32_t)(uint32_t)param_1 > (int32_t)0xa)` donde antes imprimía `<= 0xa`; `f_loop_call`, `f_dowhile`, `f_nested`, `f_compound` y `f_switch` análogos). La referencia de calidad previa imprimía en `f_compound.emit` los bloques **después** del `return`.

Equivalencia de las optimizaciones comprobada contra la implementación de referencia (recorrido lineal y fórmulas originales) sobre `e2e/sample`, `e2e/sample_o1` y `/bin/ls`: `section_at` en 11.300 direcciones × 2 modos con **0 discrepancias**, banderas de `Instruction` en 14.310 instrucciones con **0 discrepancias**, y `function_at` en 5.700 direcciones con 205 cambios de elección (sólo donde hay funciones solapadas), todos con la función elegida conteniendo la dirección y con luz menor o igual que la anterior. La salida extremo a extremo de las 48 ejecuciones es **idéntica byte a byte** antes y después de las optimizaciones.

Como en el resto del proyecto: sólo análisis estático, el binario analizado no se ejecuta nunca y su hash no cambia, no quedan procesos vivos y **no se afirma paridad total con Ghidra**.

## Dos defectos encontrados al verificar contra un binario real: GXSCC.exe (2026-10-26)

Verificación con `GXSCC.exe` (PE x86-32, 1,77 MB, 94.768 instrucciones, 1.715 funciones) contra la documentación de ingeniería inversa del propio programa (bundle Ghidrathon de 12 documentos y `mapa_funciones_GXSCC.csv`). La comparación sacó dos defectos reales, ambos corregidos aquí.

- **`IndexError` del renderizador sobre un `BlockCondition` interno.** `_structure_control_flow` calculaba la entrada de la rama verdadera con `front_addr(b.get_true_out() if b.size_out() else None)`. `FlowBlock.get_true_out()` devuelve `out_edges[1]`, y un nodo que la maquinaria de colapso vuelve *interno* puede quedarse con una sola arista de salida (`copyIn` más `BlockIfGoto`, que elimina la arista de goto); el `if b.size_out()` sólo descartaba el caso de **cero** aristas. Ahora se exige `size_out() > 1` y en caso contrario `true_entry = None`, con lo que la polaridad la decide el `needs_negation` del padre. Reproducción real: `FUN_401910`, `FUN_4035A0`, `FUN_40CE20`, `FUN_40D3E0` y `FUN_411F60` de GXSCC.exe (las cinco pasaban de `IndexError` a pseudocódigo correcto); el único punto de llamada afectado era el renderizador, `printc.py` no usa `get_true_out()`. `tests/test_collapse.py::TestInternalConditionEdges` fija el contrato: con una arista de salida `get_true_out()` lanza `IndexError` y la forma protegida devuelve `None`.
- **`_prune_dead_phis` era cuadrático y no terminaba en funciones grandes.** El barrido construía `re.match(rf"^\s*{re.escape(name)}\s*=\s*phi\(", line)` **por cada nombre `phi` y por cada línea del cuerpo**, de modo que el coste era O(líneas × phis) con recompilación/sondeo de la caché de `re` en cada iteración. En `FUN_4139E0` (1.592 instrucciones, ~3.700 líneas de cuerpo, decenas de phis) no terminaba ni en 90 s. Se sustituyó por dos patrones precompilados a nivel de módulo (`_PHI_DEFINITION` captura el nombre definido, `_PHI_REFERENCE` localiza cualquier uso) y una sola pasada por línea con pertenencia a un conjunto: **12,29 s** para esa función, y el volcado completo de 32 funciones pasó de 602 s (540 s en seis tiempos muertos) a **134 s**. La salida de todas las funciones que ya la producían es **idéntica byte a byte** antes y después (comprobado con `diff -rq`); sólo cambian las tres que comparten código con `FUN_4139E0`.

Desviaciones frente a Ghidra observadas en la misma verificación (preexistentes, no introducidas por estas correcciones, y documentadas para no repetirlas como sospecha):

- **Sin CSE ni reducción de fuerza.** Las cadenas `lea`/`shl`/`sub` que el compilador usa para multiplicar (por ejemplo ×69069 en la siembra MT19937) se expanden literalmente en el pseudocódigo; Ghidra las reconoce y las contrae. El desensamblado sí coincide instrucción a instrucción con la documentación.
- **Vías MMX/SSE por carril.** Las máscaras de templado MT19937 aparecen duplicadas por carril (`0x9d2c56809d2c5680`) y las operaciones se expanden por componente; semánticamente correcto, mucho más verboso que Ghidra.
- **Barrido lineal sin resincronización.** `_disassemble_sections` recorre la sección con Capstone de corrido: tras un `ret` sigue decodificando datos/alineación y puede perder el límite de instrucciones de una función a la que sólo se llega por `call` indirecta o por vtable (en GXSCC, `0x4058A0` queda sin desensamblar y `0x401070` —entrada de vtable, ranura 20 de la tabla en `0x443760`, que MiniGhidraPy sí detecta— no se promueve a función). Ghidra sigue el flujo y reinicia en los destinos referenciados.
- **Fusión excesiva de funciones.** Algunas funciones recuperadas absorben código ajeno (`FUN_401500`: 23 instrucciones con luz `0x401500..0x40EEC4`; `FUN_409960`: 5 instrucciones hasta `0x411EBE`), lo que deja direcciones documentadas "dentro de otra función". El código está desensamblado; falla el límite.
- **CRT estático sin identificar.** Las funciones de tiempo de ejecución enlazadas estáticamente (VC6) siguen apareciendo como `FUN_xxxxxx`: no hay emparejamiento de firmas (equivalente a Ghidra FID).

Como en el resto del proyecto: sólo análisis estático, el binario analizado no se ejecuta nunca y su hash no cambia, no quedan procesos vivos y **no se afirma paridad total con Ghidra**.

## Barrido lineal con resincronización por flujo y fronteras de función (2026-10-26)

La verificación contra GXSCC.exe dejó tres defectos de recuperación que comparten causa raíz: `_disassemble_sections` barre la sección de corrido con Capstone y nada vuelve a cuadrar el desensamblado ni a crear funciones donde sólo hay punteros o saltos de cola. Se corrigen con cinco reglas nuevas en `analysis.py`, todas inspiradas en analizadores concretos de Ghidra y todas **dirigidas**: cuando no hay nada que corregir no tocan nada.

1. **`_resync_flow_boundaries`** — desensambla **siguiendo el flujo** desde cada destino de `call` directo que el barrido no alcanzó como inicio de instrucción: borra la instrucción desalineada que lo cubre y vuelve a decodificar hasta re-sincronizar con código ya alineado (o con un `ret`). Es el equivalente de `DisassembleCommand` de Ghidra reiniciando en los destinos conocidos. En GXSCC.exe corrige 9 fronteras, entre ellas `0x4058A0` (`SynthModeToggleFeedback`, 58 instrucciones recuperadas; antes ni siquiera estaba desensamblada porque la basura `add byte ptr [eax+0x56909090], dl` de `0x40589B` se comía su `push esi`). En `/bin/bash` no hay ninguna frontera desalineada (23.415 destinos de flujo) y el método devuelve 0 **sin modificar el mapa de instrucciones**.
   - **Desviación deliberada:** sólo se re-sincroniza en destinos de `call`, no de `jmp`. Saltar a mitad de una instrucción es un modismo x86 legítimo (trucos de alineación, `jmp $+5` para saltarse un inmediato, parcheo en caliente) y el propio banco de pruebas lo usa (`GOTO_SAMPLE` en `tests/test_clangdoc.py`); hacerlo ahí destruía código válido. Ghidra sí desensambla en los destinos de salto.
2. **`_promote_boundary_jump_targets`** — un `jmp` **incondicional** cuyo destino empieza justo tras un `ret`/trampa es un salto de cola a *otra* función: el destino se promueve a semilla (`after-return jump target`) en vez de absorberse. Los saltos **condicionales** sólo se aceptan con dos guardas: que el destino no pertenezca ya a una función y que su primera instrucción no sea `call`/`ret`/`jmp`. Sin esas guardas la regla partía bucles (en GXSCC.exe pasaba de 46 a 454 semillas y creaba 77 funciones que empiezan por `call`, un prólogo imposible).
3. **`_detect_thunk` acepta thunks ajustadores de `this`** — además de `nop`/`endbr`, se admite un prefijo acotado (8 instrucciones, como la comprobación de Ghidra) de `mov`/`lea`/`xor`/`movzx`/`movsx` **con destino en registro** antes del único `jmp` incondicional directo. Es la forma que genera VC6: `mov ecx, <global>` + `jmp <impl>`. `_promote_thunk_targets` promueve además el destino a función (`thunk target`), sin lo cual el thunk se quedaba con todo el cuerpo del destino.
4. **`_promote_pointer_table_targets`** — equivalente conservador del análisis de vtable/RTTI: los destinos de tablas de punteros (sin `jump_sources`, que ésas las enlaza `_resolve_computed_jumps`) que son inicio de instrucción, viven en sección ejecutable y no pertenecen ya a otra función se promueven a semilla (`pointer table`). Recupera `0x401070` (`InitInstance`), que está en la ranura 20 —offset `0x50`— de la tabla de `0x443760` y sólo se invoca por `call [vtable+N]`.
5. **`_promote_data_pointer_targets`** — equivalente del `PointerReferenceAnalyzer`: un puntero suelto de datos a código también es una entrada de función, con las mismas tres guardas. Los mapas de mensajes de MFC **no** son corridas de punteros consecutivos, así que `_discover_address_tables` no los reconoce; esta regla recupera `0x4051F0` (`Skin_OnLButtonDblClk`, cuya única referencia es el puntero en `0x443A24`).

**Orden del pipeline.** Las promociones van *después* de `_record_scalar_reference_xrefs` (cuando ya están reunidas todas las semillas) y las de punteros *después* de `_resolve_computed_jumps` (para poder excluir las tablas de salto); cada promoción que añade semillas reejecuta `_recover_functions`. Ponerlas antes dejaba thunks sin destino promovido, porque las semillas `scalar` aún no existían.

### Medición

| | GXSCC.exe | `/bin/bash` |
| --- | --- | --- |
| funciones recuperadas | 1.715 → **2.586** | 2.434 → **2.722** (0 perdidas) |
| thunks | 11 → **357** | 248 → **336** |
| instrucciones | 94.768 → 94.774 | 193.628 → **193.628** |
| xrefs | — | 74.671 → **74.671** |
| fronteras resincronizadas | 9 | **0** |
| análisis | 4,35 → 5,33 s | 8,65 → 10,50 s (+21 %) |

Equivalencia en `/bin/bash` (misma muestra determinista de 80 funciones con símbolo, antes y después con `git stash`): **80/80 pseudocódigos idénticos byte a byte**, 2.412 de 2.434 cuerpos idénticos y los 22 restantes con `nuevo ⊆ anterior` (sólo se encogen: 16 quedan reducidos a thunk de ≤4 instrucciones), 0 funciones perdidas.

Contra la documentación de GXSCC: mapa de 37 funciones **33/37 → 37/37 exactas** (0 anidadas, 0 ausentes); de las 66 direcciones `FUN_` del bundle **59 → 63** son inicio de función; volcado de 32 funciones documentadas **31/32 → 32/32** y de 134 s a 69 s. Las funciones nuevas llevan dentro la evidencia documentada: `FUN_414084` la tabla de batería `0x41512C`, `FUN_4058A0` cuatro escrituras a `0x4C6ABC`, `FUN_40EE90` la vtable OPLL `0x444F28` y el bucle `phi(5`, `FUN_401070` la cadena `GXSCC SHARED MEMORY V101` en `0x450168`, `FUN_4051F0` dos escrituras a `0x4C6ABC`.

### Desviaciones y ruido conocido

- **El renderizado de thunks no cambia**: sigue siendo la forma preexistente `void f(void) { goto <destino>; }` con el comentario `/* Tail thunk; … */`, que **no** muestra el reenvío de argumentos. Al clasificar ahora más funciones como thunks (248 → 336 en `/bin/bash`), ese renderizado se ve más a menudo; la vía normal de llamada de cola sí imprime `return destino(/* argumentos reenviados, firma desconocida */)`. `tests/test_minighidra.py::test_direct_jump_thunk_has_a_separate_body` fija la forma actual, así que no se ha tocado.
- **Ruido esperable de las promociones por puntero:** en GXSCC.exe 50 de las 721 semillas nuevas (`data pointer`/`pointer table`) empiezan por `call`/`ret`/`jmp`. Los `ret` son stubs vacíos de vtable y los `jmp` thunks encadenados (legítimos); los que empiezan por `call` son punteros de datos que apuntan a mitad de una función. Ghidra produce el mismo ruido con su `PointerReferenceAnalyzer`. La guarda `no pertenece ya a otra función` impide que trunquen funciones bien recuperadas.
- **Validación de calidad de las promociones** en `/bin/bash` (oráculo de prólogos): las 221 semillas por tabla de punteros empiezan **todas** por `push`, y ninguna de las 282 promovidas empieza por `call`/`ret`/`jmp`.
- Siguen sin promoverse destinos de salto **condicional** a mitad de función (`0x414A43` en GXSCC, 18 saltos internos, precedido por `fld`): son etiquetas internas, y la documentación las trata como funciones por descomposición lógica, no por frontera de CFG.

Suite completa **441/441 OK** (434 previos + 7 nuevos en `tests/test_minighidra.py::FlowResyncAndBoundaryTests`: resincronización de un `call` tragado por una instrucción larga, barrido ya alineado que no se toca, salto de cola tras `ret` que crea función propia, salto condicional que **no** parte la función, thunk ajustador de `this` que promueve su destino, prefijo que escribe memoria que **no** es thunk, y puntero de datos a código huérfano que crea función). `pyflakes` limpio en `analysis.py` y en los tests.

Como en el resto del proyecto: sólo análisis estático, el binario analizado no se ejecuta nunca y su hash no cambia, no quedan procesos vivos y **no se afirma paridad total con Ghidra**.
## Validación contra la salida real de Ghidra: listado Ghidrathon de GXSCC.exe (2026-10-26)

Hasta ahora todas las validaciones del puerto eran internas (tests, equivalencia A/B, documentación *derivada*). Se ha conseguido un oráculo externo: `Raw Asemmbly parts 1 to 8 GXSCC_Recreation.txt` (5.429.283 B), un volcado de Ghidrathon con el desensamblado que imprimió Ghidra línea a línea sobre `GXSCC.exe`, más la función contenedora de cada dirección anotada como `-> FUN_xxxxxxxx`. Copia local: `/home/user/gxscc/GXSCC_RawAssembly.txt`; arneses `diff_asm.py` y `diag_*.py` en `/home/user/gxscc/` (fuera del repositorio, como el resto de artefactos de GXSCC).

Contenido del oráculo: 13 sub-documentos, 851 secciones `=== ASM a-b ===` (389 rangos distintos, 207.395 bytes), 1.323 directivas `D(a,b)`/`XR(a)`, 25.275 direcciones con instrucción. Hay que descartar cuatro tipos de línea que no son instrucciones: volcados de bytes del operando (`0x00414C50: -41 -10 -5 4C`), volcados en línea tras `|`, etiquetas de datos (`PTR_RegDeleteValueA_0044300c`) y las líneas `XR()`.

### Desensamblado: 25.211 de 25.214 idénticos

| medida | resultado |
| --- | --- |
| direcciones del listado presentes en la misma dirección | **25.214 / 25.275 (99,76 %)** |
| las 61 restantes | todas **datos** (`None`, palabras sueltas, vtables `0x444F30`/`0x445438`, cadenas Shift-JIS). Ninguna dirección de código sin decodificar |
| texto idéntico en crudo | 5.142 (20,39 %) |
| texto idéntico tras normalizar formato | **25.211 (99,99 %)** |
| mismo mnemotécnico | 25.211 (99,99 %) |
| direcciones listadas 2+ veces | 4.002 → sólo 13 difieren tras normalizar |

El 20,39 % "en crudo" es formato, no contenido: `JZ`/`JE`, `dword ptr` que Ghidra omite a veces, hexadecimales con ceros y en minúscula, inmediatos de un dígito en decimal (Capstone) frente a hex (`ADD ESP,0x4`), registros FPU (`FSTP ST0`/`FXCH`/`FADDP` frente a `fstp st(0)`/`fxch st(1)`/`faddp st(1)`), instrucciones de cadena (`MOVSD.REP ES:EDI,ESI` frente a `rep movsd …`), escala 1 y desplazamiento nulo explícitos (`[EDX + EDI*0x1 + 0xffffff7c]` frente a `[edx + ebp - 0x84]`) y la anotación `-> FUN_x`.

Quedan **3 diferencias reales**:

- `0x41D2E6` y `0x41D6E5`: bytes `9B D9 7D FE`. Ghidra fusiona el prefijo `WAIT` en la instrucción FPU siguiente (`FSTCW word ptr [EBP + -0x2]`); Capstone emite `wait` y `fstcw` por separado. Mismos bytes, distinta tokenización.
- `0x40D994`: los bytes son `E2 D8 40 00`, el puntero `0x0040D8E2` de una tabla. Ghidra lo mantiene como dato (`None -> ?`); el **barrido lineal lo decodifica como `loop 0x40d96e`**. Artefacto real del barrido sin seguimiento de flujo, único en todo el oráculo.

### Fronteras de función: 83,7 % de acuerdo, 93,9 % de funciones recuperadas

Criterio de contención: el *span* `[inicio, fin]`, el mismo de `function_at()` y el de Ghidra.

| comparación | resultado |
| --- | --- |
| misma función contenedora | **1.064 / 1.271 (83,7 %)** — 82,3 % si se exige pertenencia al flujo |
| sin función en MiniGhidraPy | 133 (10,5 %); en 110 la función de Ghidra **sí existe** pero su cuerpo es más corto |
| función contenedora distinta | 74 (5,8 %); en 24 la función existe (extensión/solape) |
| inicios de función citados por Ghidra | 230 → **216 recuperados (93,9 %)** |
| líneas `XR()` | 17 coincidencias exactas, 5 `ORFANO` en acuerdo, 1 `ORFANO` donde se creó función (`0x40EAE0`), 1 ausente |

Los 14 inicios que faltan se clasifican con evidencia:

- **5 funclets SEH de VC6** (`0x40ACEF`, `0x4169FF`, `0x41A108`, `0x41A170`, `0x42F381`): la entrada elegida es 3–8 bytes **anterior** a la de Ghidra y es exactamente la dirección que el propio código nombra (`mov eax,0x41a105; ret`). Ghidra arranca en el `mov/or dword ptr [ebp-4],…` siguiente. Desensamblado idéntico; sólo difiere la frontera.
- **7 copias internas del bloque de voz SCC** (`0x4141A3`, `0x414395`, `0x4144DF`, `0x4146BB`, `0x414892`, `0x414BBA`, `0x414C50`), todas con el mismo `mov edi,0x4cfbf0; mov ecx,0x20; mov esi,0x4510d8; rep movsd`, más `0x405354`: **cero llamadas, cero saltos y cero punteros** que las nombren (se buscó el dword little-endian en las cuatro secciones: ninguna aparición). Se mantienen dentro de `FUN_414084`/`FUN_405310`.
- **1 fallo real**: `FUN_00402a04` (23 líneas anotadas), alcanzada sólo por un `je` desde código ya huérfano.

El oráculo no es un artefacto del script: sólo el 26,5 % de los inicios `FUN_` citados coincide con un arranque de rango `D(a,b)`, y 266 de los 327 arranques de rango nunca se citan como función.

### Desviación nueva documentada: cuerpos truncados por llamadas no retornantes

Es la causa principal del 16 % de desacuerdo de fronteras y **no está corregida**.

| medida | valor |
| --- | --- |
| instrucciones fuera del span de toda función | **17.374 / 94.774 (18,33 %)** |
| instrucciones no alcanzadas por el flujo de ninguna función | 19.698 (20,78 %) |
| llamadas a funciones marcadas *no retornantes* | 696 (661 seguidas de código huérfano) |
| huérfanas explicadas por esos cortes | **15.008 (76,2 %)** |

Mecanismo: VC6 coloca el bloque de `throw` **inmediatamente antes** de la función a la que pertenece, así que el *fall-through* de la llamada no retornante es la entrada real de una función. El seguimiento de flujo cierra el cuerpo en la llamada y esa entrada nunca se siembra:

```
0x0042E275  mov eax, 0x4428ed     <- FUN_42E275 (2 instrucciones)
0x0042E27A  call 0x41e748         <- _CxxThrowException (154 llamadas), no retorna
0x0042E27F  sub esp, 0x74         <- prólogo real: 341 instrucciones huérfanas
```

Ghidra anota `0x42E2F7`…`0x42E61D` como dentro de `FUN_0042e275`.

Auditoría de las 383 marcas *no retornantes*: 380 coherentes (ningún `ret` en el cuerpo); 2 con `ret`: `0x41E748` (correcta de todos modos) y **`0x41EA1C`** (24 instrucciones, termina en `ret 8`, 12 llamadas → **falso positivo**). Ambas se generaron con la evidencia `function entry at call fall-through`, que es justo la regla que la disposición de VC6 rompe.

Corrección propuesta en su día y **aplicada en la sección siguiente** (con la validación completa repetida): sembrar función en el *fall-through* de una llamada no retornante cuando está decodificado y no pertenece a nadie —la misma forma que la regla C2 de "salto tras `ret`"— y endurecer la inferencia *no-return* para descartar candidatas cuyo cuerpo termina en `ret`.

Como en el resto del proyecto: sólo análisis estático, el binario no se ejecuta nunca y su hash no cambia (`1eeeecf6…4992f7a` verificado antes y después), no quedan procesos vivos y **no se afirma paridad total con Ghidra**.

## Llamadas no retornantes: auditoría, revalidación y promoción del *fall-through* (2026-10-26)

Aplica la corrección que la sección anterior dejaba propuesta. Tres mecanismos en
`minighidra/analysis.py`, iterados hasta punto fijo, todos medidos contra el
listado real de Ghidra para GXSCC.exe y contra `/bin/bash`:

1. **`_discard_returning_noreturns()`** — descarta marcas *inferidas* cuyo cuerpo
   recuperado contiene un `ret`, pero **sólo** cuando toda su evidencia es el
   indicador ambiguo `function entry at call fall-through`. El catálogo de nombres
   conocidos (`ExitProcess`, `abort`…) no se audita: una importación no tiene
   cuerpo en la imagen.
2. **`_revalidate_wrapper_marks()`** — exige a las marcas de la regla de
   propagación por *wrappers* que sigan cumpliendo el predicado que las generó
   (`_function_paths_only_call_no_return`), que ya devuelve `False` ante un `ret`
   o una trampa alcanzables.
3. **`_promote_noreturn_fallthroughs()`** — siembra función en el *fall-through*
   de una llamada no retornante cuando está decodificado, no es una trampa, no
   empieza por `call`/`ret`/`jmp` y no pertenece a ninguna función (ni por flujo
   ni por span). Es la misma forma que la regla C2 de "salto tras `ret`". Se
   ejecuta después de `_infer_no_return_functions()`, con el conjunto de marcas
   estable, y relanza `_recover_functions()` si siembra algo.

Las dos primeras se iteran en `_infer_no_return_functions()` (máximo 8 rondas)
hasta que ninguna regla cambia de opinión.

### Tres decisiones de diseño que impuso la medición

- **La auditoría por cuerpo no puede hacerse durante la inferencia.** Los cuerpos
  se recuperan *antes* de marcar, de modo que el recorrido atraviesa la llamada y
  absorbe el `ret` de la función vecina: aplicada dentro de
  `_infer_no_return_from_call_sites`, la regla descartaba **383 → 2** marcas en
  cascada. Con las marcas ya puestas, 380 de 383 cuerpos no tienen `ret`.
- **El `ret` del cuerpo no veta la evidencia fuerte.** Los tres tests existentes
  de inferencia dinámica usan un objetivo cuyo cuerpo es un `ret` desnudo con tres
  trampas `INT3` tras las llamadas, y allí la marca es correcta. La auditoría sólo
  deshace el empate cuando la evidencia es *únicamente* la ambigua; una trampa, el
  fin del código decodificado o la propagación por wrappers siguen ganando
  (`test_strong_evidence_survives_a_returning_body`). Ghidra también agrega
  evidencia en vez de descartarla.
- **Descartar una marca obliga a revalidar las demás: punto fijo.** Al desmarcar
  `_CxxThrowException` el flujo atraviesa sus 154 llamadas y los cuerpos de quien
  la llamaba crecen hasta un `ret`; esas marcas quedaron obsoletas. Medido: **104
  de 381** marcas inferidas tenían un `ret` alcanzable desde la entrada, las 104
  generadas por la regla de *wrappers*, y **102 terminaban en `ret`**. Sin
  revalidar, esas marcas obsoletas no eran inocuas: sembraban **286 funciones
  espurias** que partían cuerpos que Ghidra mantiene enteros, y el acuerdo de
  función contenedora bajaba de 91,2 % a 89,1 %. Con el punto fijo no queda ninguna
  marca que incumpla su propia regla.

En GXSCC.exe la cascada es total y correcta: las 381 marcas inferidas colgaban
todas, transitivamente, de los dos falsos positivos (`0x41E748` y `0x41EA1C`), así
que al desmarcarlos sólo sobreviven **2**: `ExitProcess` (`0x443174`, catálogo) y
`0x41E681` (wrappers, que sí satisface su predicado). En `/bin/bash`, en cambio,
la inferencia cuelga de importaciones reales del catálogo y sobrevive: 60 → 58
marcas y **503** funciones nuevas por la regla 3.

El filtro de prólogo plausible (no sembrar un *fall-through* que empiece por
`call`/`ret`/`jmp`) **no cambia ninguna cifra del oráculo** y evita 17 funciones
con entrada inverosímil; se mantiene por coherencia con la regla C2.

### Medición en GXSCC.exe (mismo oráculo en los tres estados)

La herramienta versionada `tools/diff_asm.py` enriqueció además el oráculo: ahora
también lee las líneas indentadas `0xADDR (FUN_x): …`, `0xADDR in FUN_x: …`,
`0xADDR (?): …` y `0xADDR (in FUN_x)`, que son sitios de referencia con su función
contenedora. Las direcciones anotadas pasan de 1.271 a **1.484** y los inicios de
función citados por Ghidra de 230 a **281**. Ese crecimiento es del *oráculo*, no
del código: los inicios recuperados son 265/281 (94,3 %) antes y después de la
corrección (con el analizador antiguo la cifra equivalente era 216/230).

| métrica | base (`0d01f071`) | sin punto fijo | **final** |
| --- | --- | --- | --- |
| funciones recuperadas | 2.586 | 2.872 | **2.586** |
| thunks | 357 | 359 | **357** |
| instrucciones decodificadas | 94.774 | 94.774 | **94.774** |
| marcas no retornantes | 383 | 381 | **2** |
| marcas que incumplen su propia regla | 2 | 104 | **0** |
| semillas `noreturn fall-through` | — | 286 | **0** |
| instrucciones fuera del span de toda función | 17.374 (18,33 %) | 4.299 (4,54 %) | **4.231 (4,46 %)** |
| huérfanas tras una llamada no retornante | 15.008 (76,2 %) | 44 (1,0 %) | **0 (0,0 %)** |
| función contenedora igual (span) | 1.241/1.484 (83,6 %) | 1.322 (89,1 %) | **1.354 (91,2 %)** |
| función contenedora igual (pertenencia) | 1.221 (82,3 %) | 1.286 (86,7 %) | **1.346 (90,7 %)** |
| direcciones anotadas **sin** función (span / pertenencia) | 145 / 157 | 0 / 28 | **0 / 0** |
| direcciones anotadas en función distinta | 98 | 162 | **130** |
| inicios citados por Ghidra recuperados | 265/281 (94,3 %) | 265/281 | **265/281** |
| líneas `XR()` coincidentes | 22/24 | 17/24 | **17/24** |
| texto idéntico tras normalizar | 25.893/25.896 (99,99 %) | igual | **igual** |

El desensamblado no cambia en absoluto: las 3 diferencias residuales siguen siendo
las mismas (`0x41D2E6`/`0x41D6E5`, donde Ghidra fusiona `WAIT` en `FSTCW`, y
`0x40D994`, datos barridos como código).

Efecto sobre los dos casos que motivaron la corrección: `FUN_42E275` pasa de **2 a
343** instrucciones (Ghidra anota `0x42E2F7`…`0x42E61D` dentro de `FUN_0042e275`) y
`FUN_413560` de **9 a 87**. Acuerdo con la documentación de ingeniería inversa,
**sin cambio en los tres estados**: 37/37 direcciones del
`mapa_funciones_GXSCC.csv` son inicios exactos y 63/66 referencias `FUN_` del
bundle son función propia (las mismas 3 interiores: `0x405311`, `0x405354`,
`0x414A43`). Las 37 producen pseudocódigo (23,1 s).

### Equivalencia A/B en `/bin/bash` (muestra fijada a símbolos)

| métrica | base (`0d01f071`) | final |
| --- | --- | --- |
| instrucciones / xrefs | 193.628 / 74.671 | **193.628 / 74.671** |
| funciones | 2.722 | **3.225** (+503) |
| funciones perdidas | — | **0** |
| cuerpos idénticos / reducidos / crecidos / reordenados | — | **2.713 / 2 / 7 / 0** |
| thunks | 336 | 365 |
| marcas no retornantes | 60 | **58** |
| pseudocódigo de la muestra (80 símbolos) | — | **0 cambiados** |
| análisis | 10,75 s | 11,33 s (+5,4 %) |

Las 503 funciones nuevas coinciden una a una con las 503 semillas
`noreturn fall-through`; ningún otro origen de semillas cambia. Los 7 cuerpos que
crecen son funciones cuyo flujo ahora atraviesa una llamada que antes se daba por
no retornante.

### Desviaciones y límites nuevos (ninguno oculto)

- **5 líneas `XR()` que Ghidra marca `ORFANO` ahora discrepan** (`0x402A32`,
  `0x402C60`, `0x40EB4A`, `0x4135F8`, `0x413637`): MiniGhidraPy las incluye en una
  función (`0x4029E0`, `0x40EAE0`, `0x413560`) donde Ghidra no la tiene. Antes
  coincidían porque ninguno de los dos tenía función ahí. Las líneas `XR()`
  coincidentes bajan de 22/24 a 17/24.
- `0x402A04` **sigue sin ser inicio propio**: pasa de no tener función a caer
  dentro de `0x4029E0` (382 instrucciones). Ghidra lo anota como `FUN_00402a04`; su
  única referencia entrante es un `je` desde código huérfano.
- Las direcciones anotadas que caen en una función **distinta** suben de 98 a 130:
  hay más direcciones con función, no siempre la misma que Ghidra.
- Los 16 inicios citados que faltan siguen siendo los mismos tipos: 5 funclets SEH
  de VC6 (nuestra entrada es 3–8 bytes anterior, justo la que el código nombra con
  `mov eax,<addr>; ret`), 8 copias de inicialización de voz SCC sin ninguna xref y
  sin ninguna aparición del dword en toda la imagen, y 3 casos más (`0x402A04`,
  `0x405354`, `0x405440`).
- **La regla 3 no aporta nada en GXSCC.exe** (0 semillas): tras la auditoría sólo
  quedan 2 marcas y sus *fall-through* son trampas o código ya poseído. Sí aporta
  503 funciones en `/bin/bash`. Se mantiene porque es correcta en principio, tiene
  test propio y se ejerce en ELF.
- **Limitación del catálogo de nombres:** `TerminateProcess` (`0x443310`) y
  `TerminateThread` (`0x443218`) están presentes en la IAT y **no** se marcan como
  no retornantes; el catálogo del puerto sólo reconoce `ExitProcess`. Ghidra las
  incluye en su lista. Pendiente, fuera del alcance de esta corrección.

### Herramienta versionada

`tools/diff_asm.py` es la versión reproducible del arnés de validación: no depende
de rutas absolutas, filtra volcados de bytes, etiquetas de datos, líneas `XR()` y
de evidencia, aplica las normalizaciones de `canonizar()` y emite siete informes
(listado, cobertura, identidad de texto, función contenedora, inicios citados,
código fuera de función, rangos `D()`). Uso:

```
python tools/diff_asm.py LISTADO.txt BINARIO [--residual SALIDA.txt]
```

### Validación

- Suite completa actual: **482 tests OK y 287 subtests OK** (incluye 3
  regresiones de `FlowResyncAndBoundaryTests`, 37 pruebas ARM32/AArch64 y la
  selección APK/XAPK, además de los subtests ELF/PE little/big-endian).
- `pyflakes` sin avisos en `analysis.py`, `arm_backend.py`, `cli.py`, `sleigh.py`,
  `image.py` y los tests ARM.
- Sólo análisis estático: GXSCC.exe no se ejecuta nunca, su hash no cambia
  (`1eeeecf6…4992f7a`, verificado antes y después), no quedan procesos vivos y
  **no se afirma paridad total con Ghidra**.

## Inicio de portado ARM32/AArch64

La primera capa para ARM está en `minighidra/arm_backend.py`; el alcance se deriva de:

- `Ghidra/Processors/ARM/data/languages/ARM.cspec` y los perfiles de lenguaje ARM/Thumb.
- `Ghidra/Processors/ARM/data/patterns/ARM_LE_patterns.xml` (prólogos ARM y Thumb).
- `Ghidra/Processors/AARCH64/data/languages/AARCH64.cspec`.
- `Ghidra/Processors/AARCH64/data/patterns/AARCH64_LE_patterns.xml`.
- Las especificaciones SLEIGH `ARM`/`AARCH64` expuestas por pypcode para traducción de instrucciones a p-code.

`BinaryImage` detecta `EM_ARM`/ARMNT y AArch64/ARM64 en ELF/PE y acepta volcados crudos `arm`, `arm_be`, `arm_thumb`, `arm_thumb_be`, `aarch64` y `aarch64_be`. El decodificador usa Capstone; para ARM32 cambia a Thumb cuando el ELF aporta símbolos `$t`/`$a` o el puntero de entrada/símbolo de función conserva el bit bajo, y omite rangos ELF `$d` identificados como datos. El flujo sigue llamadas, saltos directos e indirectos recuperados, retorna en `BX LR`/`RET`/`POP {...,pc}` y genera bloques, xrefs y semillas desde entrypoint, símbolos y llamadas. Se ampliaron los patrones conservadores de Ghidra: ARM `push`/`stmdb`, `str lr,[sp,#-imm]!` y `sub sp` seguido de guardado de `lr`; AArch64 `stp`/guardado de `x30`, `sub sp`+`stp`, `PACIASP`/`PACIBSP` y `BTI`. Se reconocen thunks ARM de salto directo y stubs AArch64 ELF `adrp; ldr; add; br` que resuelven a una ranura de importación conocida. No se interpreta la gramática XML completa ni se aplica pseudodesensamblado por contexto.

La recuperación de saltos de tabla comprende tablas absolutas ARM32 `ldr pc,[pc,rN,lsl #2]`, literales `ldr pc,[pc,#imm]`, tablas relativas Thumb `tbb`/`tbh`, tablas inline acotadas de callfixups Thumb-1 GNU (`uqi/sqi/shi/uhi/si`) y formas AArch64 acotadas `adrp; add; ldr/ldrsw; [add]; br`. Para TBB/TBH, callfixups Thumb-1 y AArch64 se requiere un `cmp` cercano y una rama condicional de guarda; se validan sección, tamaño, alineación y destinos ejecutables antes de crear `AddressTable`, xrefs y aristas CFG. Los callfixups se limitan a las tablas inline con índice `r0`; `switch8_r3`, bounds basados en flujo complejo y la evaluación general de p-code del Cspec siguen pendientes. En AArch64 se aceptan punteros absolutos de 64 bits o desplazamientos relativos signados de 32 bits. Quedan fuera las tablas sin límites recuperables, otros patrones de `bx`/`br`, el seguimiento general de registros y las tablas con relocaciones que no estén resueltas por el cargador.

`SleighTranslator(bits, "arm")` y `SleighTranslator(bits, "aarch64")` exponen p-code nativo; `thumb=True` selecciona el contexto Thumb. Para AArch64 big-endian el wrapper normaliza el orden de bytes de la palabra de instrucción requerida por el decoder pypcode usado aquí, manteniendo los accesos de datos big-endian en el lenguaje. `Analyzer.ssa()` construye ahora SSA/heritage también para ARM/Thumb/AArch64, usando los perfiles AAPCS para clobbers, argumentos, retornos y valores de retorno implícitos; la consola lo expone como `ssa <función>`. La ruta no se integra todavía con `SemanticDecompiler` ni `PrintC`, y una rama p-code indirecta no recuperada puede dejar el resultado SSA marcado incompleto. Se añadió `ArmPrototypeResolver` como port parcial y separado: acepta prototipos declarados y distribuye escalares enteros/floats sencillos, valores partidos, algunos agregados y retornos ocultos según AAPCS32/AAPCS64; no infiere parámetros desde instrucciones, detecta hard/soft-float desde `e_flags` ELF ARM (si faltan flags, usa el perfil hard-float por defecto; para volcados crudos permite indicar `arm_float_abi`), clasifica HFAs float/double básicos en ARM32 y HFA/HVA de hasta cuatro primitivas en AArch64 (arrays/structs y unions simples con alternativas compatibles, sin huecos irregulares), rechaza ARM32 HVA y prototipos variádicos, y rechaza agregados AArch64 con campos desalineados. No implementa todas las reglas de agregado ni el Cspec engine completo. SSA agrupa aliases ARM `sN`/`dN`/`qN` (y AArch64 `vN`) para efectos de llamadas; el modelo de registros preservados no expresa preservación parcial de lanes SIMD, por lo que la calificación de `v8`–`v15` es aproximada. En PE ARMNT se recuperan seeds de `.pdata` para entradas packed con longitud declarada; no se decodifica xdata, unwind ARM64 ni unwind completo de ARM/Thumb. COFF y funciones excepcionales permanecen pendientes. La ausencia de símbolos de mapeo `$a`/`$t` puede hacer que regiones ARM/Thumb mezcladas se interpreten en modo ARM; se prefiere esa limitación explícita a intentar adivinar el modo sin evidencia.

La regresión `tests/test_arm.py` cubre ELF sintéticos ARM32/AArch64 little- y big-endian, Thumb, tablas absolutas y relativas, thunks, patrones de prólogo y SSA/heritage con phis de retorno y argumentos de llamada. `tools/arm_abi_soak.py` amplía el control de layouts con prototipos aleatorios reproducibles en cinco perfiles, incluidos HFAs anidados y arrays; no es un oráculo ABI ni sustituye validación frente a firmware real. La cobertura tampoco constituye equivalencia de recuperación con Ghidra.

### Auditoría del alcance ARM/AArch64 frente al módulo fuente de Ghidra

Inventario del módulo `Ghidra/Processors/ARM` y `Ghidra/Processors/AARCH64` (20-12-2026). «Todo lo que falta» no es un conjunto finito que pueda portarse literalmente: los `.slaspec` describen miles de instrucciones y Ghidra conecta esos procesadores con análisis genéricos compartidos, importadores de debug y decompilador C++. Este cuadro delimita las familias concretas revisadas y evita confundir decodificación delegada con port directo:

| Fuente original | Estado en MiniGhidra | Pendiente verificable |
|---|---|---|
| `data/languages/*.slaspec`, `*.sinc` (ARM4–ARM8, Thumb, Neon, CDE; AArch64, Apple Silicon, Neon, SVE, PAC) | Traducción p-code delegada a los lenguajes que distribuye `pypcode`; `SleighTranslator` expone opcodes y varnodes. No hay copia/port local de los procesadores SLEIGH. | Fijar y auditar versión/cobertura de `pypcode`; probar por arquitectura/extensión y contextos. MiniGhidra no traduce directamente sus `.slaspec` locales ni garantiza paridad de instrucciones SVE/CDE/Apple/PAC. |
| `data/languages/*.cspec` | Layout explícito parcial: AAPCS32 hard/softfp y AAPCS64 con escalares, ciertos agregados/HFA/HVA. Se portó el tamaño de tipos LLP64 de `AARCH64_win.cspec` para PE ARM64 (`long` 4, `wchar_t` 2, `long double` 16/alineación 16) y se recuperan tablas para cinco callfixups Thumb-1 GNU con índice `r0`. | Aún sin perfiles de llamadas de `ARM_win.cspec`, `ARM_apcs.cspec`, `ARM_v45.cspec`, `AARCH64_win.cspec`, `AARCH64_apple.cspec`, `AARCH64_ilp32.cspec` y `AARCH64_golang.cspec`; faltan reglas completas de varargs, agregados, bitfields/organización y motor general de callfixups. |
| `data/languages/*.pspec`, `*.ldefs`, `*.opinion` | Selección de arquitectura/endian/Thumb desde ELF/PE, símbolos `$a/$t/$d` y bit Thumb de punteros; algunos alias y contextos se normalizan. | No se importa la gramática de processor-spec: context registers/modos, resets, compiladores por toolchain, opciones PAC/Apple/Windows, registros definidos por lenguajes y preferencias de opinión no están completos. Sin símbolos `$a/$t`, no se reconstruyen mezclas ARM/Thumb. |
| `data/patterns/ARM_{LE,BE}_patterns.xml`, `ARM_switch_patterns.xml`, `AARCH64_LE_patterns.xml`, `AARCH64_win_patterns.xml` | Heurísticas propias de prólogos, tablas y thunks; patrones conservadores no cargados desde XML. Reconoce los cinco helpers Thumb-1 `__gnu_thumb1_case_{si,uqi,sqi,shi,uhi}` y las secuencias exactas de `__security_{push,pop}_cookie` de AArch64 Windows. | Resto de pre/post-patterns y restricciones/contexto; helpers `switch8` ARM/Thumb; endian BE; equivalencia completa de los patrones de inicio de función. Las firmas PE de security cookie se verifican como secuencia desensamblada, no con el motor de máscaras XML. |
| `data/patterns/patternconstraints.xml`, `prepatternconstraints.xml` | No hay intérprete XML de patrones. Los inicios se basan en seeds, símbolos, saltos y heurísticas de prólogo. | Restricciones de alignment/validcode/contiguous/defined/data/ptr, `possiblefuncstart`, límites de código y pseudo-desensamblado contextual. |
| `data/languages/*dwarf`, `ARMneon.dwarf`, registros y manuales | Algunas ubicaciones de registros SLEIGH se exponen y se agrupan aliases SIMD para efectos SSA. | Importación DWARF/PDB, registros por versión/mode y nombres/bitfields de debug; no portadas descripciones de registro, manuales `.idx` ni generación de documentación. |
| `AARCH64/data/aarch64-pltThunks.xml` y callfixups Cspec ARM/AArch64 (`chkstk`, security cookies, `setISAMode`, helpers de switch) | Reconocimiento limitado de PLT/GOT AArch64; se detectan los patrones Windows de security-cookie y se portan cinco callfixups Thumb-1 de tabla inline con índice `r0`. | No se cargan catálogos XML de PLT ni se aplican fixups generales de p-code (`chkstk`, `setISAMode`, `switch8_r3`, etc.); no se reproduce todo efecto lateral de llamadas sin cuerpo visible. |
| Integración de cargador/analyzers de Ghidra y excepción/unwind por plataforma | LIEF carga ELF ARM y miembros nativos APK/XAPK, y soporta PE ARMNT/ARM64 de forma básica. Se recuperan seeds desde entradas PE ARMNT packed de `.pdata` aplicando el campo FunctionLength de `ImageRuntimeFunctionEntries_ARM.java`. | No se decodifica xdata ni unwind ARM64; tampoco se portaron los analyzers Java, COFF ARM, relocaciones completas, Mach-O ARM ni metadatos completos de excepciones/desenrollado. |
| Núcleo de análisis/decompilación compartido (no reside sólo en `Processors/ARM`) | CFG/xrefs/tablas limitadas y SSA/heritage p-code utilizables para ARM. | No se ha adaptado a ARM la inferencia automática de parámetros/tipos ni `SemanticDecompiler`/`PrintC`; no hay emulación/análisis dinámico, llamadas indirectas generales, propagación general de constantes en registros ni paridad de funciones/no-return con todos los analyzers de Ghidra. |

El inventario muestra por qué no es correcto anunciar un port ARM completo ni declarar exhaustivo el listado: hay integración de framework fuera de esos directorios y numerosas reglas condicionales del procesador. En esta iteración se portaron las firmas de los cinco helpers Thumb-1 y las dos secuencias de security-cookie AArch64 Windows, además del tamaño/alineación LLP64 de `long double` para PE ARM64. Las firmas de helpers se validan con regresiones sintéticas en `tests/test_arm.py`; no equivalen a un intérprete de los patrones ni de los callfixups XML.

### Prueba estática con muestras reales aportadas

No se ejecutaron los programas ni se copiaron binarios al repositorio. Las entradas llegaron como texto Base64 con contenedor 7z.

- **ICM para Raspberry Pi OS:** `ICM` es ELF32 ARM little-endian, EABI5 con VFP/hard-float; 15.295.236 bytes, `.text` de 10.653.008 bytes, 8 segmentos y 30 secciones. `BinaryImage.load` lo reconoce y selecciona `arm`/hard-float. El análisis completo con `Analyzer` fue terminado por el entorno (`Killed`) después de unos 109 s, antes de producir resultados: la escalabilidad del recorrido sobre `.text` grande queda pendiente; no se afirma una causa de memoria sin evidencia del sistema.
- El API y CLI aceptan rangos virtuales semiabiertos, repetibles: `Analyzer(..., analysis_ranges=[(inicio, fin), ...])` y `--range INICIO:FIN`. Se intersectan con código ejecutable; rangos fuera del ejecutable y límites invertidos se rechazan. Se comprobó análisis en ventanas independientes y combinadas. En el ICM real, dos ventanas de 256 KiB procesaron 65.288 y 64.650 instrucciones; juntas, 129.938 instrucciones/1.046 funciones/41 tablas en 5,9 s. SLEIGH tradujo 510/512 instrucciones muestreadas; las dos fallas corresponden a palabras interpretadas como instrucciones (`0x53e650` y `0x553520`), por lo que no se afirma que toda instrucción de un barrido lineal represente código.
- La recuperación conservadora en las cuatro ventanas ICM de 256 KiB (offsets 0, 2, 5 y 8 MiB) detectó 5, 9, 5 y 36 tablas absolutas ARM32 `ldr pc,[pc,rN,lsl #2]`, respectivamente (55 en total). Se añadieron regresiones sintéticas para literales `ldr pc`, TBB/TBH y tablas AArch64 absolutas/relativas en `.rodata`; estas formas sintéticas verifican destinos, xrefs, datos excluidos del código y aristas CFG. Una extensión posterior resuelve destinos constantes acotados en ARM32 (`ldr reg,[pc,#imm]; bx/mov pc,reg`) y AArch64 (`adr; br` o `adrp; add; br`), promueve los destinos de saltos de cola a seeds de función y limita correctamente el thunk al salto terminal; las pruebas cubren funciones destino y xrefs. En una reejecución estática de las dos ventanas ICM citadas se observaron 5 tablas/824 funciones y 36 tablas/210 funciones, respectivamente; esos totales pueden variar con la promoción de seeds y no se deben interpretar como recuperación completa. La muestra ICM examinada no contiene un caso TBB/TBH detectado en esas ventanas.
- **Juego Android Engine Sim 1.2.0:** `BinaryImage` selecciona una biblioteca `.so` ELF dentro de APK o XAPK, incluidos splits anidados; si hay varias exige `--member`. La selección de `libappmodules.so` encontró `config.arm64_v8a.apk!lib/arm64-v8a/libappmodules.so`: 64.373 instrucciones, 1.160 funciones, 26.171 xrefs, cuatro thunks de salto directo y ninguna tabla AArch64 que cumpla el patrón acotado implementado. En 64 funciones reales de hasta 64 instrucciones, SSA produjo 64 resultados válidos; 63 completos y uno parcial por rama indirecta no resuelta en `0x62ac0`, con 5.050 operaciones p-code y 609 phis. El APK base contiene DEX y `assets/index.android.bundle`; analizar DEX/Hermes aún queda fuera. Se limita cada miembro descomprimido a 128 MiB y no se extraen ficheros al disco.
- En dos ventanas ICM de 256 KiB, 32 funciones por ventana produjeron SSA válido; 31/32 y 32/32 fueron completos (una rama indirecta ARM no resuelta en `0x226e8`). Quedaron 555 `bx` indirectos en la ventana de 8 MiB y 375 `br xN` en `libappmodules.so` sin destino recuperado. El siguiente frente ARM prioritario es ampliar la resolución de flujo indirecto y la inferencia automática de argumentos/tipos, y luego integrar SSA en un pseudodecompilador semántico.

Hashes SHA-256 para identificar las muestras sin almacenarlas aquí: ICM `eebc289f6350940a5772bbc1071946589abd3f9ee5186a156e2217996332785d`; XAPK `6631d8e5eeea3a1f7efef44e80f387f77969e2ed8a9ddf9044eebd4ba3392776`; `libappmodules.so` `edf10da8d304fd072515f7081668a67c3212d584b0bb9e12ff7595bd56bd1c15`.

## Flujo indirecto ARM por ventana de flujo acotada (2026-12-20)

`_recover_arm_register_branches` (`minighidra/arm_backend.py`) se generaliza de
la pareja def-uso inmediata a una **ventana de flujo recto** de hasta 8
instrucciones (`_CONSTANT_FLOW_WINDOW`), el mismo espíritu que el
`getSimpleFlow` acotado de `CreateThunkFunctionCmd`. El recorrido hacia atrás
se detiene en cualquier barrera de control (salto, llamada, retorno, trampa) o
en la definición más reciente del registro, con lo que una redefinición intermedia
veta la resolución. Se resuelven ahora:

- ARM32: `ldr reg,[pc,#imm]` con hueco, parejas `movw`/`movt` (el `movt` busca
  su `movw` con el mismo recorrido), `mov reg,#imm` y `mov pc,reg`; llamaas
  indirectas `blx reg` con destino constante.
- AArch64: literales `ldr xN/wN, =addr` con hueco, `adr`, `adrp`+`add` (ya no
  adyacentes), `mov reg,#imm`, y llamadas `blr xN`.

Los saltos resueltos conservan la contabilidad histórica (`branch_target` +
`computed_targets` + xref `computed jump`, tabla de un literal con xref
`table`). Las **llamadas** resueltas reciben `branch_target` y una xref `call`
normal (para que la corroboración de callsites y el grafo de llamadas las vean)
y siembran la función destino con origen `indirect call`; deliberadamente **no**
se marca `computed_targets`, porque en `_recover_functions` ese campo sobre una
llamada significa *dispatch* (callfixup de tablas Thumb-1: los destinos se
fusionan en el cuerpo del caller y el walk termina) y usarlo aquí truncaría el
cuerpo tras la llamada. La validación mantiene ambas semánticas separadas.

`_classify_arm_thunk` y `_promote_arm_tail_branch_targets` amplían sus prefijos
de dirección (`_THUNK_PREFIX_MNEMONICS`) con `mov`/`movs`/`movw`/`movt`/`movz`,
de modo que `movw/movt; bx` clasifica como thunk de cola y su destino se
promueve a función igual que el caso `ldr; bx` preexistente. Los bits Thumb de
puntero (bit 0) y las alineaciones (`%2` Thumb, `%4` ARM/AArch64) se validan
como en el resto del backend; `wN` mata a `xN` en AArch64 y los alias
(`ip`/`lr`/`fp`) se normalizan.

No se porta el seguimiento general de registros de Ghidra: una secuencia
productora de constantes no contemplada, un valor cargado desde memoria no
literal o un registro vivo a través de un `phi` siguen sin resolverse. Las
regresiones (`test_windowed_constant_register_branches_and_calls_resolve`,
`test_constant_flow_windows_stop_at_barriers_and_redefinitions`) fijan el
comportamiento de hueco, veto por redefinición, veto por barrera, `wN`→`xN`,
llamadas `blx`/`blr` con seed y continuación del fall-through del caller.

## Inferencia automática de argumentos/retorno AAPCS (2026-12-20)

`minighidra/arm_infer.py` implementa `infer_arm_signature`, enganchado a
`Analyzer.infer_prototype` para ARM32/Thumb/AArch64 (little y big endian).
`pseudocode` y `print_function` siguen fuera de alcance y lo declaran. El
contrato es el mismo que la inferencia x86: un `FunctionSignature`
**desbloqueado** con `confidence`/`evidence` por parámetro y
`inference_confidence`/`inference_evidence` global; `set_prototype` sigue siendo
la vía para fijar una firma autoritativa (una firma `locked` se devuelve sin
tocar). La colocación de piezas la resuelve `ArmPrototypeResolver` (AAPCS32
hard/softfp y AAPCS64), de modo que las firmas candidatas llevan `locations`
ABI reales.

Fuentes de evidencia, todas medibles en la SSA p-code de `Analyzer.ssa()`:

- **Registros de argumento leídos**: los valores `input` (bytes leídos antes de
  escritos) que llegan a operaciones reales o a snapshots de argumentos de
  llamada cuentan como lectura del slot AAPCS correspondiente (`r0`-`r3`,
  `x0`-`x7`, y el banco vectorial `s0`-`s15`/`d0`-`d7` o `v0`-`v7`). Los
  snapshots de retorno (`implicit_return_uses`) se excluyen explícitamente: no
  prueban una lectura fuente (sin ese filtro, funciones que no tocan VFP
  inventaban parámetros `d0`).
- **Argumentos en pila**: operaciones `LOAD` cuya dirección se rastrea hasta
  `sp_de_entrada + K` con `K >= 0` mediante `COPY`/`INT_ADD`/`INT_SUB` de
  constantes (trazador `_StackTracer`, profundidad 8). `K < 0` es local. Las
  cargas solapadas se fusionan por intervalos; el offset y el ancho quedan en
  la evidencia (`ssa-stack-load:sp+0xK`, `stack-slot-width:N`). Si existen
  argumentos de pila, los slots de registro no leídos se conservan como huecos
  posicionales (los argumentos de pila AAPCS vienen tras agotar el banco de
  registro), salvo en softfp donde los floats apilan desde el primer parámetro
  (evidencia `softfp-stack-slot-order-approximated`).
- **Retorno**: los `RETURN` de la SSA muestran las familias de registros de
  retorno con valores definidos por la función (no `input`). El registro primario
  (`r0`/`x0`) definido da retorno entero (`uint32_t`/`uint64_t`); `r1`/`x1`
  también definido da `uint64_t` en AAPCS32 (pareja r0:r1 de `long long`) o
  evidencia `wide-return-approximated` en AAPCS64; si solo el banco vectorial
  está definido, `float`/`double` según los bytes semánticos escritos (los
  `COPY` de constante que extienden lanes altos en AArch64 no cuentan para el
  ancho). Sin escritura observada: `void`.
- **Callsites**: las llamadas recuperadas que escriben el registro candidato
  antes de la llamada lo corroboran (`callsite-register-write:N/M`, sube la
  confianza) o suplen un hueco posicional sin lectura
  (`callsite-supplies-unread-positional-slot`). Se comparan rangos de registro
  (alias `wN`/`sN`/`dN`/`qN` incluidos), no nombres exactos.

Diferencias y límites verificables: no se infieren agregados por valor, sret
oculto (un sret se verá como parámetro de puntero + retorno entero), ni
variádicos; el orden relativo de los bancos entero y vectorial no se deduce de
las lecturas (evidencia `aapcs-bank-order-ambiguous` con confianza capada a
0.55, como el caso SysV GP/SSE de x86); los accesos relativos a frame pointer
(`x29`/`r11`) no se resuelven; los huecos posicionales nunca prueban que no
existan formales adicionales. Esto **no** porta `ParamActive` ni
`FuncProto::resolveModel`; es el mismo contrato heurístico desbloqueado que la
inferencia x86, con evidencia auditable por slot.

### Validación

Suite completa **487/487** (482 previas + 5 nuevas en `tests/test_arm.py`:
flujos indirectos por ventana, vetos por barrera/redefinición, inferencia
ARM32 con pila y retorno ancho, AArch64 con huecos/bancos/float/double y
corroboración de callsites más firma `locked` intacta). `pyflakes` limpio en
`arm_infer.py`, `arm_backend.py`, `analysis.py` y `tests/test_arm.py`;
`compileall` y `git diff --check` pasan. Como en el resto del proyecto: solo
análisis estático y **no se afirma paridad total con Ghidra**.

## Pseudocódigo experimental ARM desde la SSA p-code (2026-12-20)

`minighidra/arm_decompiler.py` implementa `decompile_arm`, enrutado desde
`Analyzer.pseudocode` para ARM32/Thumb/AArch64. Es la **primera pasada**
semántica, deliberadamente distinta del motor x86: en lugar del
levantamiento simbólico de `SemanticDecompiler`, proyecta la SSA p-code real
de `Analyzer.ssa` como pseudocódigo C-like: una sentencia por operación
(`vN = a + b`, `vN = *(uint32_t *)addr`, `*(T *)addr = v`), phis explícitos en
la cabecera de cada bloque, terminadores `if (...) goto`, `goto`, `goto *reg`
y `return`, cabecera de función con el prototipo candidato de
`infer_arm_signature` (o el `locked` fijado vía `set_prototype`), etiquetas
`code_bN` en orden RPO y comentarios `// 0xADDR: mnemónico` por instrucción.

Los nombres siguen la evidencia ABI: los valores de entrada que caen en
spans de parámetros se llaman `param_N`/`float_param_N`, el stack de entrada
`entry_sp`, el resto de registros leídos `<reg>_in` (p. ej. `lr_in`, `cy_in`)
y los temporales `vN`. Los operandos byte a byte de una misma fuente se
colapsan en el nombre completo (`param_1`, `v27`, `x0`) o en segmentos
`v27[2:4]`; las llamadas se renderizan con sus snapshots de argumento
(`call FUN_x@addr(param_1=v0, ...)`) y sus registros de retorno
(`(x0, x1) = call ...`). Los opcodes sin puerta C propia quedan explícitos
como `pcode_<op>(...)` en lugar de inventar semántica.

Límites de esta primera pasada (no es `PrintC` ni `HighFunction`): no hay
propagación de tipos más allá de las firmas, ni CSE ni plegado de
expresiones triviales (el ruido de flags de `cmp`/`add` de SLEIGH se ve tal
cual), ni recuperación de lazos estructurados (el grafo plano se emite con
etiquetas y `goto`), ni `struct`/agregados/variádicos; los phi se emiten por
byte cuando el heritage de registros es por byte; `print_function` sigue
declarando `NotImplementedError` para ARM. El objetivo es que el flujo
semántico del grafo p-code sea auditable por humano, con la misma
advertencia del proyecto: **no se afirma paridad con Ghidra**.

### Validación

Suite completa **489/489** (2 regresiones nuevas: renderizado de
`ldr/add/bx` con pila y parámetros, diamante `if` con phi, llamadas
`bl`/`ret` AArch64 con argumentos y retornos). `pyflakes` limpio en
`arm_decompiler.py`, `arm_infer.py`, `analysis.py` y `tests/test_arm.py`;
`compileall` y `git diff --check` pasan.

## Callfixup switch8_r3 / __ARM_common_switch8 (2026-12-20)

Se completa `ARM_switch_patterns.xml` y el callfixup `switch8_r3` de
`ARM.cspec`/`ARM_v45.cspec`:

- `arm_backend._discover_arm_switch8_helpers` nombra por firma de bytes los
  cuerpos de helper: los tres formas armcc de `__ARM_common_switch8`
  (Thumb-1 que salva `r4,r5`, Thumb-1 que salva `r0-r3`, y Thumb-2 con
  `ite lo`) y las cuatro variantes ARM de `switch8_r3` del XML (dos
  ordenamientos de las cargas condicionales por dos colas `add ip/bx ip` y
  `add lr/bx lr`). Un byte comodín absorbe el desplazamiento de la rama
  local `bhs/bcs`. El gate de identidad es el nombre o el cuerpo: los
  helpers se descubren aunque el binario esté strippado.
- `arm_backend._recover_switch8_callfixups` porta la semántica del callfixup
  (contrastada con la documentación real de armcc y con el p-code de Ghidra):
  el conteo `N` está en el byte previo a la tabla en línea, las `N+1`
  entradas son bytes sin signo (la última es el caso por defecto con
  `r3` acotado a `N`) y el destino es `lr + 2 * entrada`. Para llamadas
  Thumb `lr` lleva el bit de modo: el byte de conteo cae en la dirección de
  retorno y las entradas detrás; la lectura literal del p-code
  (`lr-1`, entradas en `lr`) cubre llamadas ARM. A diferencia de los
  helpers `__gnu_thumb1_case_*`, la comprobación de límites vive dentro del
  helper, así que no se exige `cmp` en el caller: la puerta es la identidad
  del helper más la validación completa de la tabla (entradas dentro de la
  misma sección ejecutable y todos los destinos decodificados), lo que
  rechaza tablas que apuntan dentro de sí mismas. Los destinos se registran
  como `computed_targets` del call + xrefs `computed jump`/`table`
  fusionando los casos en el CFG del caller, igual que los callfixups
  existentes. Quedan fuera los hermanos `__ARM_common_switch16/32` (medias
  palabras/palabras, documentados por ARM) y el resto de nombres de
  `ARM_win.cspec`/`ARM_apcs.cspec` sin cuerpo equivalente.

### Validación

Suite completa **493/493** (3 regresiones nuevas: nombrado de los 7 cuerpos,
recuperación de tabla armcc Thumb extremo a extremo con rechazo de tablas
inválidas, y la disposición literal p-code para callers ARM). `pyflakes`
limpio; `compileall` y `git diff --check` pasan. Sin afirmar paridad con
Ghidra.

## Patrones de inicio de función restantes: sub sp hoja y punteros (2026-12-20)

Dos mecanismos más de los XML de patrones de Ghidra:

- **Prólogo hoja AArch64**: `AARCH64_LE_patterns.xml` admite `sub sp, sp, #imm`
  como postpattern sin guardado de `x30` (las funciones hoja no escriben el
  link register). `_discover_arm_prologues` lo siembra con confianza `medium`
  y run mínimo de 3 instrucciones, manteniendo el filtro de predecesor
  terminal como sustituto de los prepatterns del XML.
- **`funcstart after="ptr"`**: `arm_backend._discover_pointer_function_starts`
  recorre palabras alineadas en memoria no escribible (`.rodata` y pools de
  literales dentro del código, como exige el XML) y siembra el destino cuando
  empieza un prólogo reconocido, con el bit Thumb del puntero verificado
  contra el modo decodificado y una xref `data pointer`. El gate de prólogo es
  deliberadamente más estrecho que el `validcode` de Ghidra (aproximación
  documentada); el escaneo es de palabras de 32 bits (un puntero AArch64 se
  ve por su mitad baja) con prefiltro de rangos ejecutables para no penalizar
  imágenes grandes.

### Validación

Suite completa **495/495** (2 regresiones nuevas: prólogo hoja `sub sp` y
arranque por puntero con rechazo de destinos sin prólogo). `pyflakes`
limpio; `compileall` pasan. Sin afirmar paridad con Ghidra.

## Convención arm_win32 desde ARM_win.cspec (2026-12-20)

Perfil de la convención por defecto de Windows sobre ARM32 (PE/ARMNT):

- `ARM_WIN32` en `arm_abi.py`: enteros r0-r3, banco VFP s0-s15 como banco de
  flotantes independiente (enteros y flotantes avanzan por bancos separados,
  igual que AAPCS32), retorno entero r0 (r1 para 64 bits) y de flotantes s0/s1,
  callee-saved r4-r11 + d8-d15, cleanup `caller`.
- `default_calling_convention` selecciona `arm_win32` para imágenes PE de 32
  bits (los ELF siguen AAPCS con el float ABI del loader); `arm_calling_convention`
  acepta los alias `arm_win32`/`win32`/`windows_arm`. `__stdcall` sigue
  mapeando a aapcs como hasta ahora (retrocompatibilidad de `set_prototype`).
- `ArmPrototypeResolver` acepta la convención y detecta hard-float por la
  presencia del banco vectorial (ya no por el nombre exacto `aapcs`).
- No portado: la regla de variádicos de Windows (los flotantes pasan a la
  pila/enteros y el resolvedor sigue rechazando variádicos) y el perfil
  Windows ARM64 (`AARCH64_win.cspec`).

### Validación

Suite completa **496/496** (regresión nueva: alias de convención, selección
PE, resolución float→s0 / entero→r0 / retorno s0). `pyflakes` limpio;
`compileall` pasan. Sin afirmar paridad con Ghidra.

## Convención arm64_win desde AARCH64_win.cspec (2026-12-20)

Perfil de Windows sobre ARM64, complemento del `arm_win32` anterior:

- `ARM64_WIN` en `arm_abi.py`: igual que aapcs64 pero con el espacio
  *home/shadow* de 32 bytes — `stack_argument_offset=0x20`, de modo que el
  primer argumento en pila vive en `sp+0x20`. Los ocho primeros argumentos
  enteros siguen en x0-x7 y los flotantes/HFA en v0-v7.
- `arm_calling_convention` acepta los alias `arm64_win`/`win64_arm`/
  `aarch64_win`/`windows_arm64`; `default_calling_convention` lo usa en
  imágenes PE de 64 bits (los ELF mantienen aapcs64).
- `ArmPrototypeResolver` respeta `stack_argument_offset` en los layout
  arm32/aarch64 (0 para AAPCS, 0x20 para arm64_win).
- No portado: la semántica completa de variádicos ni el output modeling
  laxo del cspec (x0-x7 como salidas; se usa x0/x1 como hace el ABI real).

### Validación

Suite completa **497/497** (regresión nueva: alias, selección PE y layout con
shadow space x8=0x20/x9=0x28 conservando AAPCS64 en 0). `pyflakes` limpio;
`compileall` pasan. Sin afirmar paridad con Ghidra.

## Combos de prólogo ARM32 de ARM_LE_patterns.xml (2026-12-20)

Ampliación de `_discover_arm_prologues` y `_starts_stack_prologue` con las
formas compuestas del `patternpairs` de 32 bits de `ARM_LE_patterns.xml`:

- `push/stmdb ... lr; <instr>?; sub sp,sp,#imm` — la reserva de pila puede
  ir después del guardado de lr, con hasta una instrucción intermedia
  (postpatterns L62-63); siembra con confianza alta.
- `push/stmdb sp!,{r4...}` **sin** lr seguido de `str lr,[sp,#..]` — el link
  register se salva en dos instrucciones (L67); siembra con confianza alta y
  también cuenta como prólogo para `funcstart after="ptr"`.
- El gate de predecesor terminal y el run mínimo de 4 instrucciones se
  mantienen; el caso `push {r4,r5}` suelto sigue sin siembrar.

### Validación

Suite completa **498/498** (regresión nueva que cubre las tres formas, el
caso negativo y el arranque por puntero). `pyflakes` limpio; `compileall`
pasan. Sin afirmar paridad con Ghidra.

- **`cpy ip,sp; stmdb sp!,{...,lr}`** (L71/L159): el preludio de marco que
  mueve `sp` a `ip` antes del `stmdb` también cuenta como prólogo (confianza
  alta) y como destino válido de `funcstart after="ptr"`.
- **Combos Thumb invertidos** (`sub sp,#imm ; push {r4,lr}`, postpatterns
  L31-34): los operandos `sub sp, #imm` de un solo operando (Thumb) ya
  cuentan como reserva de pila en los pares y en el companion, vía
  `_ARM_STACK_SUB_OPERANDS`.
- **Formas wide Thumb-2**: los mnemónicos `push.w`/`sub.w`/`str.w` se
  normalizan con `_arm_mnemonic` en los checks de combos (un `push.w {r4,r5}`
  + `push.w lr` ahora siembra como companion). Los prepatterns terminales del
  XML (`ldmia sp!,{pc}`, `ldr pc,[sp],#8`, `mov pc,lr`, `pop {pc}`) ya se
  reconocían con la clasificación de instrucciones existente (verificado).
- **Fillers tras el terminal** (prepatterns `pop, filler` / `bxlr, filler` /
  `cpy r0,r0`): el filtro de predecesor terminal ahora acepta hasta dos
  instrucciones filler (`nop`, `mov r0,r0`, `movs r0,r0`, `mov r8,r8`)
  después del terminal antes del prólogo.

Los mismos combos están verificados en big-endian (`arm_be`, gemela
`ARM_BE_patterns.xml`) y las formas wide Thumb-2 (`push.w`).

## Arranque de funciones desde .ARM.exidx (ELF unwind, 2026-12-20)

`arm_backend._discover_arm_exidx_functions` porta la siembra de funciones
que Ghidra hace desde el índice de unwind ARM (EHABI):

- Cada entrada de 8 bytes de `.ARM.exidx` es un puntero PREL31 (offset
  signed de 31 bits relativo a la propia entrada) al inicio de la función,
  más una palabra de tabla de excepciones (modelo compacto inline con bit 31,
  `EXIDX_CANTUNWIND` == 1, o puntero PREL31 a `.ARM.extab`).
- El destino se siembra como `FUN_XXXX` con origen `ARM.exidx unwind` cuando
  cae en código ejecutable ya decodificado (`_add_seed`), con xref `unwind`
  desde la entrada del índice. Las entradas que apuntan a memoria no
  ejecutable o sin decodificar quedan inertes. El orden de bytes sigue
  `_arm_big_endian` (verificado LE y BE).
- No portado: el descifrado de los opcodes de unwind compactos
  (asignación de pila, callee-saved) ni `.ARM.extab` — pendiente junto con
  el modelado de metadata de unwind comparable a `pe_unwind_info`.

### Validación

Suite completa **499/499** (regresión nueva: dos entradas válidas LE+BE,
dos inválidas rechazadas, xrefs `unwind`). `pyflakes` limpio. Sin afirmar
paridad con Ghidra.

## Corrección de la regla de tabla de __gnu_thumb1_case_si (2026-12-20)

Discrepancia detectada entre el cuerpo de libgcc y el p-code de `ARM.cspec`:

- El runtime de `__gnu_thumb1_case_si` (libgcc `lib1funcs.S`) hace
  `target = tabla + palabra`, con `tabla = (LR+2) & ~3`: las entradas de
  4 bytes son offsets **relativos a la propia tabla** ("compact PIC switch
  tables", confirmado en el comentario del fuente de GCC).
- El callfixup `switch32_si_r0` del cspec modela `target = LR + 4·palabra`
  (entradas relativas a la dirección de retorno).
- `_recover_thumb_switch_callfixups` ahora prueba **primero la regla del
  cuerpo** (dominante en binarios GCC reales) y acepta la del cspec como
  fallback cuando la otra no valida para toda la tabla; las entradas de
  1/2 bytes (uqi/sqi/shi/uhi) no cambian porque ambas reglas coinciden.

### Validación

Suite completa **500/500** (regresión nueva con ambos formatos de tabla y
un caso de rechazo). `pyflakes` limpio. Sin afirmar paridad con Ghidra.

## callotherfixup setISAMode → NOP (2026-12-20)

`ARM.cspec` define `<callotherfixup targetop="setISAMode">` con cuerpo
`r0 = r0` (NOP, copia incidental): el CALLOTHER que las instrucciones
`blx`/`bx`/`pop {pc}` de ARM32 emiten para cambiar el modo ISA no tiene
efecto de datos. En el port:

- El userop `setISAMode` (id 62 en el sla ARM de pypcode) se elimina de los
  bloques p-code en `SSAHeritage` (`nop_userops`), por lo que no contamina
  el pseudocódigo (`callother();` desaparece) ni marca clobber de memoria.
- `SleighTranslator.nop_userops` expone el conjunto por arquitectura
  (solo ARM32; AArch64 no emite setISAMode y el sla usa los ids para otras
  cosas). El conjunto `_KNOWN_PURE_USEROPS` de x86 queda intacto.
- El filtrado se hace al construir los `_PcodeBlock` conservando los índices
  crudos del p-code (los offsets de rama relativos siguen cuadrando).

### Validación

Suite completa **501/501** (regresión nueva: pseudocódigo de `blx r3` y
`pop {r4,pc}` sin `callother`, con la llamada indirecta intacta). `pyflakes`
limpio. Sin afirmar paridad con Ghidra.

## Decodificación del modelo compacto de unwind (2026-12-20)

Continuación del arranque por `.ARM.exidx`: la segunda palabra de cada
entrada puede llevar el modelo compacto inline (bit 31 = 1, opcode bytes en
los bits 23-0). `arm_backend._decode_arm_compact_unwind` porta la semántica
del intérprete de libgcc (`pr-support.c`, `__gnu_unwind_execute`):

- `0x00-0x3f`/`0x40-0x7f`: ajustes `vsp ± (imm6<<2)+4` (asignación de pila);
  `0x80 xx`: pop r4-r15 bajo máscara (o `0x8000` = refuse to unwind);
  `0x90-0x9f`: `vsp = r[n]`; `0xa0-0xaf`: pop r4-r[4+n] (+lr);
  `0xb1`: pop r0-r3 bajo máscara; `0xb2`: `vsp += 0x204 + uleb128<<2`;
  `0xb0`/fin implícito; pops VFP de un byte (d8-d8+n). Cualquier otra forma
  marca la decodificación como incompleta (conservador).
- El resultado (`ARMUnwindInfo`: bytes de asignación, registros salvados,
  opcodes compactos, complete) se adjunta a `Function.arm_unwind_info` como
  metadata, análoga a `pe_unwind_info`. No portado: `.ARM.extab` (punteros
  PREL31 de la segunda palabra) ni el uso de la metadata en la inferencia.

### Validación

Suite completa **502/502** (regresión nueva: decodificador puro + integración
en la función; `EXIDX_CANTUNWIND` → None). `pyflakes` limpio. Sin afirmar
paridad con Ghidra.

## Prototipos fijos de helpers de runtime ARM (2026-12-20)

`arm_infer._known_arm_helper_signature` reconoce por nombre (ignorando
guiones bajos iniciales) los helpers de runtime más habituales y devuelve un
prototipo fijo con `source="known-helper"` (confianza 0.9), evitando la
inferencia fantasma sobre cuerpos mínimos:

- `__chkstk` / `__alloca_probe*` (sondas de pila MSVC): `(size_t) -> size_t`.
- `__aeabi_memcpy`/`memmove`/`memset` (3 args) y `__aeabi_memclr*` (2 args):
  los punteros se aproximan como enteros del ancho de puntero (documentado).
- `__aeabi_uidiv` / `__aeabi_idiv`.

Los nombres no reconocidos siguen el camino de inferencia por evidencia.

### Validación

Suite completa **503/503** (regresión nueva: ARM32 + AArch64, con las
localizaciones r0/x0 resueltas y el fallback a `inferred`). `pyflakes`
limpio. Sin afirmar paridad con Ghidra.

## Prototipos variádicos ARM (2026-12-20)

`ArmPrototypeResolver` ya no rechaza `variadic=True`:

- **AAPCS32 / aapcs_softfp / aapcs64**: los argumentos nombrados de una
  función variádica se asignan exactamente igual que en una no variádica
  (AAPCS32 §5.4 / AAPCS64 §6.4: la convención es uniforme).
- **arm_win32**: `ARM_win.cspec` — las llamadas variádicas descartan el
  banco de flotantes por completo; flotantes y HFA viajan en el banco
  entero/pila (equivale al perfil softfp para la llamada).
- **arm64_win**: sigue sin implementar a propósito (la regla de variádicos
  de Windows ARM64 queda pendiente de confirmación) y lanza
  `NotImplementedError` explícito.

### Validación

Suite completa **504/504** (regresión nueva con los cuatro casos; el test
antiguo que esperaba el rechazo global se actualiza al nuevo contrato).
`pyflakes` limpio. Sin afirmar paridad con Ghidra.

- **Familias soft-float EABI** añadidas a la tabla de helpers: conversiones
  (`aeabi_f2d/d2f/f2iz/f2uiz/d2iz/d2uiz/i2f/ui2f/i2d/ui2d`) y
  aritmética/comparaciones (`aeabi_fadd..fdiv`, `dadd..ddiv`, `frsub/drsub`,
  `fcmpeq..fcmple`, `dcmpeq..dcmple`) con sus formas fijas.

- **Límite de tabla por registro** (`cmp rX, rN` + `movs rN, #imm`/`mov`):
  `_arm_switch_entry_count` acepta límites movidos a registro cuando el
  inmediato no cabe en el campo de `cmp` (505/505 OK).

- **Helpers aritméticos de libgcc/compiler-rt** añadidos:
  `__divsi3/__modsi3/__udivsi3/__umodsi3/__mulsi3/__ashlsi3/__ashrsi3/
  __lshrsi3/__negsi2` (32-bit) y `__divdi3/__moddi3/__udivdi3/__umoddi3/
  __muldi3` (64-bit), frecuentes en Thumb-1 sin división por hardware.

- **`add ip,sp` (prólogo)**: DESCARTADO tras verificar `ARM_LE_patterns.xml`
  L71/L159 — Ghidra solo usa `cpy ip,sp` = `0x0dc0a0e1`, ya soportado.

## Estado porting ARM (sesión 3, 2026-12-20)

Cobertura actual (todo con pruebas): descubrimiento de funciones (semillas
exidx/case_si, pointers, thunks), prologos ARM/Thumb, tablas de salto
`ldr pc`/`tbb`/`tbh` (con límites por inmediato o por registro) y
`switch8/case_*`, SSA AAPCS32/softfp/AAPCS64, inferencia de firmas
(variadic, helpers de runtime EABI + libgcc), unwind EHABI (`.ARM.exidx`
+ modelo compacto, CLI `unwind`, marcadores `EHABI_*`), ABI arm_win32/
arm64_win (variadic), PE ARMNT/ARM64, Mach-O ARM.
Pendientes mayores: motor de bitfields completo (tracing de
`bitfield.cc`), más profundidad PE/Mach-O (personality/LSDA),
prólogues raros y formas compuestas de switch según aparezcan.

- **Familias restantes del unwind compacto** (fuente: libgcc
  `pr-support.c` vía api.github.com): `0xb3` fldmx D[b>>4]..,
  `0xb4/0xb5` PAC (`pac`/`pac-sp`), `0xb6-0xb7` FPA obsoleto →
  incompleto, `0xc0-0xc5` iWMMXt wR10.., `0xc6` wD, `0xc7` wCGR
  (máscara), `0xc8` VFPv3 D16.. vldm, `0xc9` fldmd D[..]; spares
  `0xca-0xcf/0xd8-0xff` → incompletos. Campo de conteo = `(byte&0xf)+1`.

- **`.ARM.extab` (tablas extendidas)**: `_decode_arm_extab_unwind` portado
  de `__gnu_unwind_pr_common` (`libgcc/unwind-arm-common.inc`) — header
  `_Unwind_EHT_Header`: bit31=1 → personalidad estándar en bits 27-24;
  índice 0 = 3 bytes de opcodes inline; índices 1/2 = 2 bytes + N
  (bits 23-16) palabras de continuación × 3 bytes (bits 31-8). bit31=0
  → PREL31 a personalidad custom (layout opaco, sin decodificar).
  Wiring: exidx content word2 bit31=0 y ≠1 → `_arm_prel31(entry+4, w)`;
  xref kind `"extab"`; stash compartido (`_arm_unwind_by_address`).
  El intérprete se refactorizó a `_decode_arm_unwind_bytes` (reutilizado
  por compacto y extab).

- **arm64_win variadic (CONFIRMADO e implementado)**: fuente LLVM
  `llvm/lib/Target/AArch64/AArch64CallingConvention.td`
  `CC_AArch64_Win64_VarArg` — "Vararg functions on windows pass floats in
  integer registers": floats bit-convertidos (f16→i16, f32→i32, f64→i64);
  TODAS las args (nombradas incluidas) en slots de 8 bytes x0-x7/stack
  (stack desde `stack_argument_offset=0x20`); composite con estraddle
  (primeros 8 bytes en x7, resto en stack) y >16 bytes por referencia.
  `ArmPrototypeResolver._layout_aarch64_win_variadic` lo implementa; el
  `NotImplementedError` anterior se eliminó.

- **Descriptores de excepción `.ARM.extab` (EHT16/EHT32)**: portados del
  bucle `while (*data)` de `__gnu_unwind_pr_common` — registros EHT16
  (personality 1: word = length|offset halves, orden según endian) y
  EHT32 (personality 2: dos words length/offset); tipos por bits 0 de
  los campos: 0=cleanup (+lp PREL31), 1=catch (+lp con flag bit31
  `is_reference` + 1 word RTTI), 2=spec (word conteo bit31 = lp opcional
  + N words RTTI), 3=inválido; terminador word 0. Modelo
  `ARMLandingPad(kind, start, end, landing_pad, is_reference, typeinfo)`
  en `ARMUnwindInfo.landing_pads` (rangos absolutos = fnstart+offset).

- **Helpers de seguridad MSVC** (`AARCH64_win.cspec` callfixups):
  `__security_check_cookie(cookie)` (word)->void,
  `__security_push_cookie`/`__security_pop_cookie` (sp ±16, sin args,
  0 parámetros) y `__report_gsfailure`/`__report_rangecheckfailure`/
  `__report_securityfailure` (void, noreturn).

- Notas de fuentes (para futuro trabajo): `_Unwind_decode_typeinfo_ptr`
  (`unwind-arm.h`) decodifica words RTTI según el SO — Linux/NetBSD/
  FreeBSD/fuchsia: PC-relativo **indirecto** (word + dirección de la
  word → slot GOT → RTTI); Symbian/uClinux: puntero absoluto; resto:
  PC-relativo directo. `__gnu_unwind_24bit` (personalidades ≥3) es un
  stub que siempre falla — el `None` actual es fiel. El word de conteo
  de "spec" lleva bit31 = landing pad opcional tras la lista RTTI.

- **Soft-float libgcc (nombres base `__xxxF3/F2`)** añadidos a helpers:
  `__addsf3/__subsf3/__mulsf3/__divsf3` y df, `__extendsfdf2/
  __truncdfsf2`, `__fixsfsi/__fixdfsi/__fixuns{s,d}fsi`,
  `__float{si,unssi}{sf,idf}`, y comparadores `__{eq,lt,le,gt,ge,ne,
  unord}{sf,df}2` -> int32_t (Linux ARM softfp, además de la familia
  `__aeabi_*`).

- **Límite de tabla AArch64 por registro** (`cmp xN, xM` + `mov/movz xM,
  #imm`) en `_aarch64_switch_entry_count`, espejo del cambio ARM32;
  semántica de guardas conservada (b.hi/b.gt -> max+1, b.hs/b.ge -> max).

- **Límite de tabla ARM32 desde literal pool** (`ldr rN, [pc, #X]`):
  `_arm_switch_entry_count` acepta el límite cargado desde un literal
  (vía `memory_references` + `read_word`), común en tablas shi/uhi
  con más casos del que cabe en el inmediato de `cmp`.

- **Límites `movw`/`movt` (ARM32) y `movz`/`movk` (AArch64)**: las
  cadenas de dos instrucciones se acumulan (mitad alta) al buscar el
  límite en registro; `movw` aceptado como base (inmediatos de 16 bits
  en una instrucción, útil para bounds 256-511).

## Estado porting ARM (sesión 4, 2026-12-20)

Nueva cobertura hoy: **unwind EHABI completo** — familias iWMMXt/VFPv3/
PAC del modelo compacto (0xb3-0xb5, 0xc0-0xc9), tablas extendidas
`.ARM.extab` (personalidades 0/1/2 con stream de opcodes multi-palabra),
descriptores de excepción EHT16/EHT32 (cleanup/catch/spec con landing
pads, is_reference y RTTI) en modelo `ARMLandingPad`, CLI `unwind` con
landing pads y marcador `EHABI_LP`; **arm64_win variadic confirmado e
implementado** (CC_AArch64_Win64_VarArg); helpers MSVC de seguridad y
familia soft-float libgcc base; límites de tabla por registro/literal
pool/movw-movt/movz-movk en ARM32 y AArch64.
Pendientes: `_Unwind_decode_typeinfo_ptr` (RTTI por SO, ver notas),
bitfields/`after="defined"`, calidad de pseudocódigo.

- **Operadores de bits libgcc** añadidos: `__clzsi2/__ctzsi2/__ffssi2/
  __paritysi2/__popcountsi2` (u32->i32), variantes di2 (u64->i32),
  `__bswapsi2/__bswapdi2`, `__absvsi2/__negvsi2`.

- **Runtime C++ (`__cxa_*`) y `__assert_fail`**: `__cxa_throw` (3 punteros,
  noreturn), `__cxa_rethrow`, `__cxa_pure_virtual`, `__cxa_begin_catch`
  -> puntero, `__cxa_end_catch`, `__cxa_allocate_exception(size)`,
  `__cxa_free_exception` y refcount, `__assert_fail` (4 args).

- **FIX orden `__aeabi_memset`** (RTABI IHI0043): `(dest, n, c)` — n
  antes que c, al revés que el memset ISO. `__aeabi_memcpy/memmove`
  mantienen `(dest, src, n)`.

- **Builtins atómicos `__sync_*`** (ARM sin LDXR/STXR):
  `__sync_fetch_and_{add,sub,or,and,xor}_4/_8`,
  `__sync_lock_test_and_set_4/_8`, `__sync_{val,bool}_compare_and_swap_4/_8`
  y `__sync_synchronize`; más `__cxa_atexit`/`__cxa_finalize`.

- **HVA/agregados vectoriales AAPCS32 IMPLEMENTADOS** (fuente:
  `ARM-software/abi-aa/aapcs32/aapcs32.rst`): los CPRC de VFP incluyen
  vectores de 64/128 bits y agregados homogéneos de vectores de 1-4
  elementos; los agregados de vectores son homogéneos por **tamaño**
  (aunque el formato interno difiera); 64-bit → registro D, 128-bit →
  registro Q (alineación a par D = múltiplo de 4 de cursor); vector
  solitario = HVA de un miembro; softfp/variadic → estándar base
  (r0-r3,64-bit en 2 regs, 128-bit en 4); returns VFP desde d0/q0.

- **Sesión 5 (2026-12-20)**: HVA/agregados vectoriales AAPCS32 (D/Q,
  homogeneidad por tamaño, softfp core, returns d0/q0); RTTI del extab
  (`_Unwind_decode_typeinfo_ptr`: indirecto pc-rel con fallback directo,
  `typeinfo_addresses`); PE ARMNT `.xdata` (header, epilogs, opcodes,
  handler) + rangos desde xdata; PE ARM64 `.xdata` (opcodes A64, epilogs
  10b, handler) + entradas de 12B; el parser x64 UNWIND_INFO quedó
  restringido a x86_64; Mach-O `__TEXT,__unwind_info` compact-unwind
  (dos niveles, comprimido/regular, LSDA, modos ARM64); patrones de
  función `after="defined"` + `validcode` (firmas ARM/Thumb/A64 desde
  ARM_LE_patterns.xml y AARCH64_LE_patterns.xml, gating por familia de
  arquitectura, tokens con máscara de bit/nibble).

## Estado porting ARM (sesión 5, 2026-12-20)

Duración real 19:57:05→21:2x UTC (>1 h). Commits: `95aa243f` (HVA
AAPCS32), `0666573b` (RTTI extab), `d948fc98` (PE ARMNT .xdata),
`f27ebe59` (PE ARM64 .xdata), `241bb556` (Mach-O compact unwind),
`b03d067d` (patrones after="defined"), `b483a350` (agregados
base->field en pseudo) + esta nota. Suite 522/522.

Cobertura de la tabla de faltantes: (1) HVA/agregados vectoriales
AAPCS32 COMPLETO; (2) `_Unwind_decode_typeinfo_ptr` COMPLETO; (3) PE
ARMNT/ARM64 + Mach-O con profundidad nueva (xdata completo ambos,
compact unwind); (4) bitfields SIN motor de tracing (pendiente mayor),
agregados con jerarquía `->`/`.` en LOAD/STORE; (5) `after="defined"`
COMPLETO para patrones + overlays s/d/q verificados y fijados en test;
(6) prólogues raros/helpers exóticos/switch compuestos: sin apariciones
nuevas esta sesión.

Rutas de fuentes: aapcs32.rst (abi-aa), wine-mirror `ntdll/unwind.c`
(formatos xdata ARM32/ARM64), libunwind `UnwindCursor.hpp` +
`compact_unwind_encoding.h` (compact unwind), `ARM_LE_patterns.xml` y
`AARCH64_LE_patterns.xml` de este repo (patrones), `bitfield.cc` de
este repo (pendiente).

## Sesión 5 (continuación): acotados extra hasta la hora

- `_arm_switch_entry_count`/`_aarch64_switch_entry_count`: resolución
  transitive del registro límite del `cmp rX, rN` siguiendo cadenas de
  copia `mov rN, rM` (hasta 3 saltos) además de `movs/mov/movw(+movt)`,
  `movz/movk` y `ldr` de literal pool.
- `typesys`: `CField.bit_size`/`bit_offset` + `CType.has_bitfields()` +
  `structure(..., bit_size=)` — huellas del pipeline de bitfields de
  `bitfield.cc` (el motor de reglas continúa como stub acotado).
- Helpers `__aeabi_uidivmod`/`idivmod` (par r0:r1 como entero de dos
  words, convención de `clzdi2`) y `__aeabi_ldivmod`/`uldivmod` (r0-r3
  como entero de 128 bits).

## Sesión 6: patrones de función (gates completos) y thunks

- **Engine `function_starts.py`**: gates de `FunctionStartAnalyzer.checkAfterName`
  portados: `after="defined"` (instrucción o dato definido), `after="data"`
  (solo dato definido — `_DataIndex` = `getDefinedDataContaining`, con items
  derivados de literal-pool vía `ldr` refs + `known_data` explícito),
  `after="ptr"` (`pureDataReferencesOnly`: puntero puro `pointer_targets`
  sin refs de flujo/lectura) y `after="function"` (prepatterns del par:
  forma de fin de función = return o salto incondicional). Bypass de inicio
  de bloque tal cual el Java (`block.getStart().equals(addr) → true`).
- **Firmas nuevas (12+5+18 = 35)**: 3 `after="data"` (str lr;sub etc.),
  7 Thumb raros (push;movs/mov/ldr×2/ldr;sub, push r7;add r7,sp,
  push.w {rlist,lr !pc !sp} validcode=20), 2 A64 sólidos
  (stp x29,x30;mov x29,sp / pacibsp;sub sp), 5 thunks (ARM adr/ldr pc,
  Thumb ×2 pop {pc}, A64 adrp/br ±bti), 2 ARM `<any>[;x2];stmdb` after="ptr",
  16 Thumb "loosened" after="function" (incluidas formas invertidas y
  push.w lr). Total tabla ARM: 42 firmas.
- **Thunks**: flag `thunk` en firma/candidato; `_classify_arm_veneer`
  resuelve el destino de los veneers con literal (Thumb pop {pc} directo y
  vía GOT con `import_slots`; ARM adr r12/ldr pc con slot calculado de los
  inmediatos). Divergencia documentada: el thunk A64 del XML exige
  `validcode="function"` (solo re-marcar funciones existentes); el port
  dispara también en inicios nuevos.
- **Helpers RTABI**: `__aeabi_lmul`, `__aeabi_llsl/llsr/lasr`.
- **Pendientes**: patrones BE (`ARM_BE_patterns.xml`, requiere variantes de
  orden de bytes por palabra); thunks `cpy ip,sp; stmdb` del XML no llevan
  `funcstart` (solo `codeboundary`, no crea funciones); port completo de
  `bitfield.cc` sigue fuera de alcance.

## Sesión 6 (continuación): switch compuesto, thunks y rellenos

- `_arm_switch_entry_count`/`_aarch64_switch_entry_count`: formas compuestas
  `add/sub rN, rM, #imm` (sesgo acumulado en la cadena transitiva) y, en
  A64, límite por literal pool (`ldr wN, =imm` vía `read_word`).
- `_recover_functions` (arm_backend): promueve `thunk_target` a semilla
  ("thunk target", ronda extra acotada); `_classify_arm_veneer` limpia el
  bit Thumb de los destinos. Test end-to-end patrón→semilla→veneer→destino.
- Gate `after="function"`: tolera hasta 2 rellenos/nops entre la forma de
  fin y el candidato (prepatterns `bxlr,nop` / `pop,filler` del par).
- Helpers `__aeabi_uread/uwrite 8/16/32` (acceso desalineado RTABI).

## Sesión 6 (cierre): patrones A64 tras fn, solid, Itanium

- 7 postpatterns A64 del par ("tras fn"): stp x29,x30 / x30 / x,x / d,d,
  sub sp, pacibsp, bti — gate `after="function"` acepta también `brk`
  (`is_trap`) como forma de fin (prepatterns ret/retab/b/brk).
- Flag `solid` (los `<funcstart>` del XML: thunks y after="ptr") →
  `confidence="alta"` aunque lleven validcode.
- Helpers Itanium: `__gxx_personality_v0`, `_Unwind_Resume`,
  `_Unwind_Resume_or_Rethrow`, `cxa_deleted_virtual/get_globals(_fast)`,
  soft-float unarios `fneg/fabs/dneg/dabs`.
- Docstring de `function_starts.py`: tabla semántica de los cuatro gates
  `after=` y divergencias (tipado de refs approx, par sin function
  manager, BE sin portar).

### Validación smoke (pipeline de thunks, verificado en CLI)

    python3 -m minighidra.cli veneer.bin --raw-arch arm_thumb --base 0x1000 -c "functions"
    # 0x1000  entry [THUNK -> 0x100c]   (entry point)
    # 0x100c  FUN_100C                   (thunk target)

`raw_arch` del CLI: {arm, arm_be, arm_thumb, arm_thumb_be, aarch64,
aarch64_be, x86, x86_64} ("thumb" no es valor válido del CLI aunque
`BinaryImage.load` lo acepte).

## Sesión 7: patrones BE, marca '*' y capa por compilador

- Infra `endian` en firmas + filtro por `image.architecture.endswith("_be")`;
  19 firmas de `ARM_BE_patterns.xml` (batch 1) + 28 de los pares BE
  (ARM32 `funcstart validcode=3` solid + Thumb validcode=4). Los tokens
  hex de 8 chars del XML son 4 BYTES (no 1): `0xe.......` = instrucción.
- Gap LE cerrado: 11 postpatterns del par ARM32 ("arm (tras fn)").
- `AARCH64_win_patterns.xml`: `__security_push/pop_cookie` (label fijo).
- Capa por compilador x86: `x86win_patterns.xml` (23: `__alloca_probe*`,
  `__EH_epilog3`, `__SEH_epilog4`, `__break`, `__security_check_cookie`),
  `x86gcc` (11), `x86delphi` (10), `x86-64gcc` (29). Sin filtro de
  compilador (divergencia documentada).
- Flag `function_only` (validcode="function"): solo etiqueta en arranques
  conocidos; corrigió sembrado sobre padding INT3 (test Mach-O).
- `mark_offset` (marcador `*` del XML = markOffset de Ghidra): prefijo
  nop/int3/ret como contexto, candidato en la marca. Alineación laxa
  para x86 (los XML terminan a mitad de instrucción sin `<align>`).

## Notas de fidelidad (validadas)

- Las descripciones de patrones son shorthand: SIEMPRE verificar el
  nombre exacto en `_SIGNATURES` antes de escribir un test (un test
  apuntó a un patrón inexistente y hubo que reconstruirlo contra la
  spec real `b5 .0 1c 00......` con gate `after="defined"`).
- `_SIGNATURES` = 250 firmas; `_ARM_SIGNATURES`/`_ARM_BE_SIGNATURES`
  completos según tablas; suite 536/536 (pyflakes + git diff --check OK).
- Gates A64 LE `possiblefuncstart` (sin solid) verificados fieles contra
  AARCH64_LE_patterns.xml (L21).
- Call-sites ARM32 del switch pasan `read_word` endian-aware (los tres).

## Inventario final de patterns (sesión 7)

- ARM: LE (28 bloques) + BE (26) + switch (8) portados según tablas;
  A64: LE (9) + win (2) portados.
- x86: todos los XML de patterns portados (win/win64/gcc/delphi/prepatterns),
  incluido `x86-16_default_patterns.xml` desde la sesión 8 (con soporte de
  cargador CS_MODE_16 y --raw-arch x86_16).
- Sin cubrir por diseño (documentado arriba): scope de compilador
  (`patternconstraints.xml`), scope de sección (".plt"), noreturn,
  validcode=20/8/7/5 tails, pairs BE strong, `codeboundary after=ptr`.

## Sesión 8: x86-16, noreturn, pares BE strong, scopes

- `x86-16_default_patterns.xml` portado (5 firmas, after="function") +
  soporte de cargador: CS_MODE_16, --raw-arch x86_16, TypeDatabase 16b.
- `noreturn` del XML: campo en firma/candidato + marcado al sembrar
  (__CxxThrowException@8) + catálogo de nombres para labels de patrón.
- Pares BE strong: `thumb (BE, tras fn)` fiel a `<funcstart validcode="3">`
  (solid=True, validcode=3); dedupe prefiere funcstart sólido sobre
  possiblefuncstart (como Ghidra).
- Fidelidad validcode=10: gemelo sólido `arm: stmdb (solido)` (LE L120-124),
  stmdb BE marcado sólido (es <funcstart>), 2 standalone sub-rsp
  after="defined" validcode=10 (x86-64gcc).
- Grupo 2 x86-64gcc: 9 variantes after="defined" (validcode=5 en los
  pares push).
- **Scope de compilador (patternconstraints.xml)**: campo `compiler`
  con los ids de Ghidra (windows/borlanddelphi/gcc), 117 firmas
  etiquetadas; motor filtra por `compiler_hint`; analyzer detecta el
  scope por símbolos/imports fuertes (inconcluso = sin filtro).
- **Scope de sección**: campo `section_pattern` (PLT → .plt).
- Pendiente: entradas legacy tempranas ("x86-64: frame pointer", etc.)
  sin scope de compilador (elegibles siempre) — atribución por archivo
  de origen no registrada en el porte inicial.
- Cerrado: las 35 entradas legacy ("x86: ...", "x86-64: ...") quedan
  con scope gcc (su archivo de origen); x86-16 = default (elegible
  siempre). Cero firmas x86 sin scope.
- Inventario 8: los XML de patterns de x86/ARM/AARCH64 quedan portados
  por completo (157 x86 + 63 ARM + 47 ARM-BE = 267 firmas). Ghidra
  trae además patterns de otros procesadores (68000, AVR8, Hexagon,
  MIPS, PPC, RISC-V, SPARC, SuperH, V850, xtensa, tricore, ...):
  fuera del alcance — el cargador solo admite x86/ARM/AARCH64.

Ver tambien: DIFFERENTIAL.md (primera pasada vs Ghidra Java 12.2, 2026-12-20).

### Etiquetas numéricas de switch (`case N:`) + maquinaria de recuperación — DONE (sesión 16, `case_labels`+`recover_input_*`)

**Decisión de alcance**: las etiquetas de caso son las POSICIONES en la
tabla de saltos — la normalización de mini (JumpBasic) es identidad (el
traceo del slice sigue sólo el cálculo de dirección), que es el caso que
Ghidra resuelve con `backup2Switch` sobre un camino trivial. El wiring
completo de `backup2Switch` para normalización NO identidad queda pendiente
documentado; su maquinaria (`recover_input_unary/binary` +
`backup2_switch`) está portada y testeada como gancho (opbehavior.cc:152-
488 + jumptable.cc:472).

Componentes (block.cc:3680, block.hh:973, printc.cc:3281):

- `BlockSwitch.case_labels` (metadato `CaseOrder.label` por caso, tuplas
  multi-etiqueta) rellenado por `new_block_switch` desde el mapa
  `switch_label_by_target` que `_install_switch_defaults` adjunta
  (posición en la tabla → bloque CONTIENDE del destino, como
  `flow.target()->getParent()` de JumpTable::switchOver); el mapa se busca
  en el subárbol del bloque de switch (puede quedar envuelto en el colapso).
- `finalize_printing` (FlowBlock no-op, recursivo en contenedores;
  BlockSwitch ordena casos estable por (primera etiqueta, depth=0) = la
  mitad `CaseOrder::compare` de block.hh:973 — `depth` es 0 sin cadenas de
  fallthru; el sort se llama en ActionFinalStructure después de
  `order_blocks`).
- Printer: una línea `case N:` por etiqueta + `default:` para el caso
  default (emitSwitchCase, printc.cc:3281); sin etiquetas → fallback
  `case 0xADDR:` (grafo manual sin tabla).
- Maquinaria jumptable.py: `EvaluationError`, `calc_mask`, `uintb_negate`,
  `recover_input_unary` (COPY/INT_ZEXT/INT_SEXT/INT_2COMP/INT_NEGATE),
  `recover_input_binary` (INT_ADD/INT_SUB/INT_LEFT/INT_RIGHT/INT_SRIGHT con
  la validación de bits de IntSright `count==sa+1`), `NormInput`/`NormStep`
  y `backup2_switch` (camina la cadena al revés invirtiendo cada op).

Tests: `TestRecoverMachinery` (3: inversiones unarias/binarias + errores,
backup2_switch) y `TestFinalizePrintingSort` (orden por etiqueta) en
test_install_switch_defaults.py (14 en el fichero). 588 OK.

Notas: el flag de default (`is_default_branch` → `default:`) es de la
versión previa (installSwitchDefaults, `04d642f1`). `BlockMultiGoto` ahora
inicializa `gototype` (marcado de gotos lo requería).

### castStandard: casts redundantes eliminados (tipeado uniforme, parte 1) — DONE

`CastStrategyC::castStandard` (cast.cc:300-388) portado a
`printc.CastStrategyC.cast_standard` y conectado en `op_type_cast`/
`push_type_cast` (PrintC::opTypecast): entre enteros del MISMO tamaño,
int↔uint no lleva cast salvo `care_uint_int`. La bandera por contexto sale
de `TypeOp*::getInputCast` (typeop.cc:944-1128): Less/Sless family →
`(true, ...)`, Equal/NotEqual → `(false,false)`, resto → `(false,true)`
— en mini `_care_uint_int` mira si el padre es una comparación
(`ult/ule/ugt/uge/slt/sle/sgt/sge`).

Excepciones con `force_cast`/`force=True` (semántica de extensión, no
pasan por castStandard): los casts internos de zext/sext (`(int64_t)
(int32_t)a`) y los del árbol de concat en printdoc (el `(uint32_t)low`
fuerza la extensión de ceros antes del OR). Re-fixtura (verdad Ghidra:
`curtype == reqtype` → NULL): `uge` con operandos ya uint32 imprime
`a >= b` sin casts (test_signed_and_unsigned_comparisons...).

RESTO de ruido: el renderer f-string opaco de decompiler.py (expresiones
no normalizadas, mmx, etc.) escribe sus casts con `{_unsigned_type(...)}`
a mano — no pasa por la estrategia. 1640 `(uint32_t)` en 300 funciones
GXSCC vienen de ahí (FUN_401910: 480). Barrido pendiente.

### castStandard en la ruta C AST (comparaciones/zext/concat) — DONE

La ruta `SemanticDecompiler.decompile` (CEmitter + c_ast) aplica ahora la
misma regla `castStandard` (cast.cc:300) que la ruta PrintC del incremento
anterior, con el tipo efectivo del IR (variables/cargas imprimen `uintN_t`
— verificado: 2434 declaraciones, todas sin signo):

- `_comparison_operand_ast` en los 8 ops de comparación
  (TypeOp*::getInputCast, typeop.cc:944-1128, care_uint_int=true): unsigned
  + mismo ancho → sin cast (var/load/const/ops uintN>=32); firmado → cast
  salvo literales no negativos (< 2^(n-1) y < 2^31).
- zext: cast interno redundante eliminado cuando el operando ya imprime
  uintM (`_operand_is_unsigned`); se mantiene para ops estrechas (la
  truncación antes de ensanchar es semántica: `(uint32_t)(uint8_t)(a-b)`).
  zext/trunc al mismo ancho = identidad → sin cast.
- concat: el cast de la parte baja pasa por `_comparison_operand_ast`
  (misma regla de extensión cero; sext queda con cast: la conversión C a
  64 bits sign-extiende).
- `_UNSIGNED_SAFE_BINARY_OPS` (add/sub/mul/imul/udiv/sdiv/urem/srem/and/
  or/xor/shl/lshr/ashr) con width>=32: uintN no promociona a int.

Medida GXSCC (300 funciones): `(uint32_t)` 1640 → 737; los restantes son
casts de extensión legítimos (isZextCast de Ghidra los imprime igual:
`(uint32_t)*(uint8_t *)p`). Tests: test_expression_casts.py (11);
test_collapse re-fixturado 2 asserts (literales sin cast — verdad Ghidra).

### JumpBasic: normalización no identidad + buildLabels — DONE (wiring de case_labels pendiente)

`JumpBasic` (jumptable.py) ahora porta la semántica de Ghidra para
normalización no identidad (jumptable.cc:1477/1504/1549):

- `build_addresses`: la emulación SIEMBRA `norm_vn` y ejecuta sólo el
  cálculo de dirección — la op que define `norm_vn` (la normalización) se
  excluye del camino (antes se re-ejecutaba y pisaba la semilla).
- `normalization_steps` (= findUnnormalized): camina hacia abajo desde
  `norm_vn` recolectando pasos invertibles (`_RECOVERABLE` = la tabla de
  recover) como `NormStep` en orden switchvn→normalvn; un paso no
  invertible corta la cadena (switchvn = punto de corte).
- `labels()` (= buildLabels): `backup2_switch` por posición de tabla;
  `None` = `NO_LABEL` de Ghidra (EvaluationError o cadena no invertible).

Tests: test_jumptable_model.py (6: semilla no pisada, identidad, SUB
simple, cadena de dos pasos, corte no invertible, fallo → None).

PENDIENTE (wiring): `case_labels` sigue usando posiciones de tabla en
`_install_switch_defaults`; conectar `JumpBasic.labels()` cuando el modelo
de normalización esté disponible para la fuente de salto (el gancho
`backup2_switch` de la sesión anterior es el mecanismo).

### Wiring de case_labels al modelo JumpBasic — DONE

- `JumpTable.build_addresses` rellena `label` emparejado por
  `JumpBasic.built_indices` (la emulación puede saltar casos).
- `ActionSwitchNorm` (blockaction.py) registra
  `analyzer._switch_label_by_target[branchind_addr] = {destino: [labels]}`
  cuando el modelo recupera la tabla (None = NO_LABEL se descarta).
- `_install_switch_defaults` prefiere esas etiquetas (mapeadas al bloque
  contenedor del destino) y cae a posiciones de tabla si no hay modelo
  (normalización identidad — verificado en GXSCC: `case 0:`/`case 1:`).

Tests: test_jumptable_model.py 8 (2 de wiring: alineación dirección↔etiqueta
y consumidor con etiquetas del modelo). 607 OK.

### eq/ne: cast por cambio de tamaño — DONE

`TypeOpEqual/NotEqual::getInputCast` (typeop.cc:944/1008,
`castStandard(...,false,false)`): en la ruta C AST, eq/ne ahora castea el
operando más estrecho cuando los anchos difieren (mismo tamaño int↔uint
sigue sin cast — `care_uint_int=false`). Tests: 2 en test_expression_casts
(13 en el fichero). 609 OK.

### Nota para el siguiente incremento: findGuard vs. normalización INT_ADD

`JumpBasic._trace_path` trata INT_ADD/INT_MULT como cálculo de dirección y
camina a través, así que para `switch(x+5)` con guardia sobre `x+5` el
`norm_vn` queda en `x` y `_find_guard` (comparaciones sobre `norm_vn`) no
encuentra la guarda → el modelo falla y las etiquetas caen a posiciones
(incorrectas para esa forma). El arreglo fiel es el orden de Ghidra
(findUnnormalized parte del varnode de la GUARDA y camina hacia abajo por
ADD/SUB/ZEXT/SEXT hasta switchvn): primero localizar la comparación de
límites entre los usos de la cadena, luego separar normalización de
cálculo de dirección desde ahí. No inventar heurísticas.

Regresión verificada tras los cambios de jumptable/blockaction:
GXSCC 1912 funciones, ICM 25,759 (557.4s) — recuentos exactos.

# Puerto de PrintC a ARM32/AArch64 (sesión 19, 2026-12-22)

`minighidra/arm_print.py` + `analysis.py::print_function` (session 19).
Ghidra's printing engine (`printdoc.py` / `printc.py`, ported earlier in this
series) is architecture-neutral: it consumes `DecompileArtifacts` — statement
lines with `/* 0xADDR */` prefixes, terminator records, call records and an
`_Expr`/render-catalog bridge.  The x86 front-end produced those artifacts
inside `decompiler.py::_render`.  This port adds the ARM32/AArch64 front-end
(`ArmArtifactsBuilder`) that builds the same artifacts from the SLEIGH p-code
SSA (`arm_decompiler._ArmRenderer` naming, `arm_infer` AAPCS prototypes), so
`Analyzer.print_function` now dispatches:

- `arm`, `arm_be`, `arm_thumb`, `arm_thumb_be`, `aarch64`, `aarch64_be` →
  `ArmArtifactsBuilder` → PrintC.
- other arches → original `_render` pipeline.
- no SSA (unsupported decode) → `NotImplementedError` (unchanged).

## Design decisions (all Ghidra-faithful)

1. **Flat one-deep expression model.**  The heritage is byte-granular, so
   recursive expression trees blow up exponentially in the RPN emitter.
   Statements are one p-code op each; operands are `var` references
   (`_value_ref`), with `extract`/`concat` only for slice/piece operands.
   Ghidra's `-no-decompile` printer (`PrintC::push`) has the same flat shape.

2. **`COPY` aliasing.**  A `COPY` whose source is a plain variable is not
   printed; its output name resolves to the source (`_alias`).  Multi-byte
   copies whose byte run folds to a single var (register moves, `mov x1, x0`)
   alias the same way — the statements disappear entirely.

3. **Byte-run folding (`_folded_pieces`).**  The heritage splits register and
   memory values into byte values.  When the pieces of a `PIECE`/composite
   are:
   - slices of one source covering its full width → the source var;
   - a contiguous low-byte run of one source → `extract(source, 0, n*8)`
     (prints as a narrowing cast, `(uint32_t)v234`);
   - the input bytes of one register (`x29_in` runs, `param_1` runs) → the
     register/parameter var;
   the reassembly is algebraically the identity and folds away.

4. **Branch-condition condensation.**  A boolean value defined by a compare
   (`INT_EQUAL` …), possibly through a single-use `COPY` chain (the `cmp`
   flag lowering inserts `COPY NZCV`), consumed only by one `CBRANCH`, is
   merged into the branch condition (`if (v27 == 0) goto …`) exactly like
   Ghidra's `merge.CompareIntoBranch`; the defining statements are dropped.

5. **Dead-code elimination.**  Pure ops (`COPY`/`INT_*`/`SUBPIECE`/`PIECE`/
   `MULTIEQUAL`/…) whose outputs no surviving statement, phi, terminator or
   condensed condition needs are dropped — the `cmp` fan-out (carry, borrow,
   sign flags) disappears from the print like Ghidra's dead-code pass.

6. **Machine-block grouping.**  The p-code CFG splits machine blocks at
   internal ops (`ret` = `COPY`+`RETURN`; `b.eq` = `CBRANCH`+`BRANCH`
   siblings).  Blocks are grouped by `machine_block_start`; the terminator is
   the first real terminator in the group; fallthrough walks internal
   siblings; a branch to its own group start prints as fallthrough (no
   self-goto).  Labels stay `loc_<HEX>` inside the function, `code_<fmt>` for
   external/fixed addresses — the canonical PrintC naming (`code_r0x00401000`
   is asserted by the x86 tests; it is not a defect).

7. **Returns.**  `RETURN` prints `return <val>;` from the first return-site
   register value (or bare `return;`), plus a terminator record with empty
   text so the structurer follows the x86 `_RETURN_RE` convention.

## Verified against the AArch64 APK corpus

`libappmodules.so` 0x8f298 (`_ZdlPv` dtor loop): 260 lines; the body maps
1:1 onto Ghidra's C (frame spills of `x29_in`…`x19_in`, `param_1[1]` byte
load condensed into `if ((uint32_t)v234 == 0)`, `*param_1` / `**param_1`
loads, the tail `return;`).  0x581a0 (tagged-pointer loops): 383 lines with
the same correspondence.  From the first unfiltered attempt (1390 lines of
concat towers) to the current print the reduction is ~4–5x, and the surviving
statements track Ghidra's C statement-for-statement in the linear regions.

## Known gaps (documented, not invented away)

1. **Whole-register phi grouping.**  The heritage merges register writes at
   byte granularity, so a join of `x0` prints as an 8-entry byte-phi run
   (`v26 = phi(v251,v289); …`) and the return reassembles the phi bytes as a
   concat tower.  Semantically correct; Ghidra's full-varnode heritage prints
   one `x0 = phi(a, b)`.  Fix = whole-register phi reconstruction in the
   artifacts front-end (group aligned byte-phi runs by `SSALocation` span,
   fold incoming runs).  Tests pin the current behavior explicitly.

2. **Load+extend merging.**  `ldrb` + `zext` prints two statements
   (`v233 = *(uint8_t *)v224; v234 = (uint64_t)(uint8_t)v233;`) where Ghidra
   folds the cast into the load (`(char)param_1[1]`).

3. **Constant propagation of `- 0` frame/compare chains** (`v8 = 0;
   v27 = param_1 - v8;` instead of `param_1`) — engine-level rule, applies
   to x86 too.

4. **Store texts** fall to the DocumentBuilder raw kind; the raw path strips
   the trailing `;` before PrintC appends its own (fixed here as a shared
   cosmetic fix in `printdoc.py::_statement`).

## Tests

`tests/test_arm_print.py` (5 fixtures: mov/ret prototype + no self-goto,
condensed compare branch + flag DCE + byte-phi gap pinned, stack store of
`param_1`, ARM32 through the same engine, multi-byte copy aliasing).
`tests/test_arm.py::test_arm_semantic_decompiler_boundaries_are_explicit`
re-fixtured from the old `NotImplementedError` gate to the ported behavior.
Full suite: 614 tests green.

## Segunda pasada PrintC: ActionMarkImplied + phi de registro completo (sesión 20, 2026-12-22)

Continuación del puerto de impresión C para ARM y x86. Cuatro piezas, todas
trasladadas del source de Ghidra (sin heurísticas nuevas):

1. **`ActionMarkImplied` (coreaction.cc:3544) para el modelo plano ARM.**
   Los temporales cuya expresión definitoria puede propagarse a todos sus
   puntos de lectura se imprimen inline (como `PrintLanguage::recurse` hace
   con los varnodes `isImplied()`); el resto queda como local con nombre.
   Calibrado contra la verdad de Ghidra del APK: los puros multi-uso SÍ se
   propagan (`param_1 + 2U` aparece dos veces en el dump), los LOAD
   multi-uso o que cruzan calls/stores se quedan como locales (`plVar2`,
   `lVar3`), y los LOAD de un solo uso sin call/store intermedio se
   inlinean. En SSA la prueba `inflateTest` es trivial (valores
   inmutables); los LOAD replican `checkImpliedCover`. El recuento de usos
   se normaliza a la raíz de cada valor (la heritage parte todo en bytes:
   los usos llegan como slices). Tope de 16 nodos por expresión expandida
   (punto fijo decreciente) para no alimentar árboles monstruo al emisor
   RPN.

2. **Phi de registro completo (`_collect_phi_groups`).** La heritage une
   `x0` por bytes (ocho `MULTIEQUAL`); un run completo de phis de bytes que
   cubre un registro se imprime como UN `name = phi(...);` y la
   reensambladura de sus bytes pliega a esa variable (los bytes sueltos
   renderizan como `extract` del grupo). Los runs entrantes se pliegan con
   las mismas reglas (slices de una fuente / bytes de entrada / grupos).

3. **Constructores plegadores compartidos.** `_operation_expr` usa ahora
   `_binary`/`_unary`/`_extract`/`_concat`/`_zero_extend`/`_sign_extend` de
   `decompiler.py` (las mismas reglas de plegado del ejecutor x86):
   `x - 0` → `x`, `trunc(zext(x))` → resize, constantes plegadas. Y
   `RulePropagateCopy` generalizado: cualquier definición cuyo resultado
   renderice como var simple se convierte en alias (sin statement).

4. **x86: temporales `pcode_load` duplicados.** El ejecutor recto
   materializaba un temporal por cada op LOAD en modo collect; `bts`
   (test + writeback) y afines cargan la misma dirección dos veces y
   imprimían dos temporales idénticos. Clave de memo `(dirección, tamaño)`
   por instrucción con invalidación en STORE — el mismo patrón de
   `snapshot_key` que el ejecutor por caminos ya usaba (3 funciones de
   GXSCC: `pcode_load_8_*_4`/`_7` colapsan en uno).

Correcciones de fidelidad encontradas por el camino: `_UNARY_OPS` invertía
`INT_NEGATE` (bitnot) con `INT_2COMP` (neg); el STORE ARM imprimía
`*(T *)addr = v` sin paréntesis (precedencia rota con `addr - 8`; x86 usa
`*(T *)(addr)`); la ruta truncante de `_folded_pieces` construía `extract`
crudas sin plegar.

Resultados: fixtures `mov x0,#1; ret` → `return 1;`; el condicional →
`if (param_1 == 0) goto …; v0 = phi(param_1,1); return v0;` (sin torre de
concat, sin filas de phi por byte); `libappmodules.so` 0x8f298 baja de 260
a 136 líneas emparejando declaración por declaración con el C de Ghidra
(spills inline, `v253 = *(uint64_t *)param_1; v280 = *(uint64_t *)v253;`
como los `plVar2`/`lVar3` del dump). GXSCC x86 (1912 funciones) escaneado
completo: sin `flag_of`, sin `pcode_builtin`, sin `;;`; único patrón
degradado los `pcode_load` duplicados (ya corregido). Suite: 615 tests.

Huecos restantes (para la siguiente pasada): indexado de símbolo parcial
(Ghidra imprime `param_1[1]` donde nosotros `*(uint8_t *)(param_1 + 8)` =
`pushPartialSymbol`), cast firmado de comparación de byte (`(char)… == '\0'`
vía `getInputCast`), phi de registro en bucles con runs entrantes mixtos
(solo se agrupan runs completos), y fusionar el cast del LOAD+extend en uno
solo.

# Sesión 21 (s34, 2026-12-27): copia dedicada al registro de retorno, xadd y signo CAS

Ventana verificada con `date` de bash: inicio 17:54:23 UTC, reproducción de
línea base en este entorno (venv nuevo, capstone 5.0.9, pypcode 3.3.3,
Ghidra 12.2 extraído de los `.7z` del repo a `/home/user/ghidra_dist`):
suite 24F/626P y censo s33 394/543, idénticos a las sesiones previas.

## El mecanismo: `_drop_entry_return_used_elsewhere` confundía uso con consumo

La caída a `void` de una función normal (no `processEntry`) se disparaba
cuando el texto del valor devuelto reaparecía en el RHS de otra sentencia.
Experimento A (desactivarla fuera de processEntry): 394→392 neto
(+13 en atómicos gcc, −15 en corpus/holdout/pool/fresh/v78/v80): el uso
no es el criterio. Probes vivos (oráculo agrupado, layout stub/fn) fijan
el criterio temporal real de Ghidra:

- `mov rax,rdx; ret` → devuelve (`undefined8`); `mov rax,rdx; add rax,1; ret`
  → devuelve (`long`).
- `mov rax,rdx; mov [rdi],rax; ret` → `void`; `mov rax,[rdi]; add rax,1;
  mov [rdi],rax; ret` → `void`. Lo que anula el retorno es **leer** el
  registro de retorno tras la copia final, no que el valor se use antes.

## Cambios (`decompiler.py`)

1. `_return_register_dedicated_final_copy()`: el último write a la familia
   de retorno antes de un `ret` es `mov/movabs/movzx/movsx` desde un
   registro (subregistro de la misma familia admitido para movzx/movsx:
   `sete al; movzx eax,al` de libgomp) y ninguna instrucción posterior
   hasta el `ret` lee la familia como fuente (store, push, test/cmp,
   salto por registro, llamada), admitiendo writes aritméticos a la
   familia (`add rax,1` transforma, no consume). Variante `lock xadd
   [mem], fam` (write implícito del valor viejo) con solo writes
   aritméticos posteriores: vivos `xadd32→int`, `xadd32+add→int`,
   `xadd64→long`.
2. Tipado del retorno-load en bucle CAS dedicado:
   `_atomic_cmpxchg_signedness()` (mnemónico exacto `cmpxchg`, no
   `cmpxchg16b`): operación and/or/xor/not/shr → `ulong/uint`;
   add/sub/lea/neg/sar → `long/int`. Vivos: fetch-add por cmpxchg
   (`lea rcx,[rdx+rsi]`) → `long`; CAS con `or` → `ulong`.
3. `bitnot` suelto → unsigned en ambos anchos (vivos: `not eax; ret` →
   `uint`, `not rax; ret` → `ulong`, `~(a&b)` → `uint`).
4. Guarda de la señal rdx de 128 bits: un `lock cmpxchg` escalar dejaba
   `mov rdx,rax` como último write a rdx y la señal de `[16]` pisaba el
   tipado CAS; corregido a mnemónico exacto para no romper el CAS de
   128 bits (`lock cmpxchg16b`, par rdx:rax, sigue `[16]`).

## Medidas

- Censo s33 (12 muestras, 543): retorno **394→417** (+23; v81 27→31,
  v82 34→42, v83 25→32, v84 28→32; ninguna muestra regresa).
- Suite: 24F/626P → 24F/632P (6 tests nuevos `DedicatedReturnCopyTests`
  en `test_sleigh.py`, mismo conjunto de fallos baseline).
- Specs s30–s33: IDENTICOS sin cambios en ninguna muestra salvo
  `s32_holdout2` (4→3), preexistente en este entorno: la copia baseline
  (HEAD sin s34) también da 3/6 aquí (deriva capstone/pypcode).
- Blind v86 (40, libstdc++/supc++/ubsan/asan/gomp/itm/lsan/tsan/gcov/
  BrokenLocale, semilla 86, sin solape): retorno 23/40 y nº params 11/40
  **idénticos** en HEAD y s34; sin ningún caso cmpxchg/xadd/not en la
  población (0/40 por grep de mnemónicos): ni daño ni evidencia de
  transferencia.
- Blind v87 (20, libc.a ≤300B semilla 87, lo que quedaba del pool tras
  excluir 579 hex usados): 13/20 en ambos motores, salidas idénticas.
- Blind atómica v88 (7, muestreo sesgado a cmpxchg/xadd sin solape):
  HEAD 0/7 → s34 2/7 (`omp_test_lock` x2: `bool` con `movzx`); el resto
  son anchos de 8 bits (`byte`/`undefined4`/`[16]`) ya conocidos.
- Soak AAPCS (`tools/arm_abi_soak.py`, 900 s, semilla 674404, en
  background durante la sesión): **374.864 layouts comprobados, exit 0**,
  sin fallos.
- Re-verificado en vivo: diferencial de FunctionStartPatterns 10/10
  fixtures (tabla de DIFFERENTIAL.md); impresión ARM `a64_load_store`
  cuerpo mini ≡ cuerpo Ghidra. Oráculo ARM establecido en este entorno
  (`AARCH64:LE:64:v8A`, cspec `default`): los probes `ldrb` difieren en
  nomenclatura (`entry_sp` vs `in_stack_00000000`), no tocado.

5. Retorno por `movzx` desde 8/16 bits → `undefined1/2` (vivos:
   `movzx eax/rax,dil; ret`, `movzx eax,di; ret`; `movsx` no entra).
   Neutro en el censo (417) y en la suite; se mantiene por verdad viva
   directa (8/8 probes) en la misma familia de tipado por valor.

Descartado con datos (sin cambio): retorno phi de bucle → void
(14 nonvoid selfref vs 1 void; 75 vs 12 en plain-phi: no separa).
Los 19 probes sintéticos x86 quedan 18 OK (solo difiere el tipo de la
copia pelada `mov rax,rdx; ret`: mini `long`, Ghidra `undefined8`).

## Sesión 21 (continuación s34): par rdx:rax vivo-a-la-salida, copia pelada y cociente unsigned

Segunda ronda de la misma sesión, con sondas vivas nuevas (Keystone para
ensamblar; la primera tanda con hex a mano salió con varios encodings
erróneos y se rehizo):

- **Par 128 bits**: la señal estrecha de s33 («último write a rdx es
  `mov rdx,<reg>`») se sustituye por `_function_rdx_pair_liveout`: último
  write explícito a la familia rdx (cualquier mnemónico: `movabs imm`,
  `mov edx,5`, loads, `or/adc/btr/lea`) o `mul/imul` de un operando, sin
  lectura de la familia después ni `call` intermedio; `div/idiv` mata el
  par. Vivos: `mov rax,rdi; movabs rdx,imm; ret` → `[16]`,
  `mov rax,rdi; mul rsi; ret` → `[16]` (incluso con `mov rax,rcx`
  posterior), `mov rdx,rsi; add rax,rdx; ret` → `long`,
  `xor edx,edx; div rcx; ret` → `ulong`.
- **Copia pelada**: `mov rax,<reg>; ret` con la fuente sin reescribir
  antes en el cuerpo → `undefined8` (32 bits: `undefined4`), incluidos
  `add rsi,1` o `cmp rax,0` posteriores (no consumen). Sin la condición
  «fuente intacta» la rama restaba 2 netos en el censo (v78 −3): se
  midió, se refinó, y quedó +3. De paso cierra el caso sonda histórico
  `a_movret` (`4889d0c3`: mini `long` → `undefined8` ≡ vivo).
- **Cociente**: op `div/udiv` → `ulong/uint` (si el dividendo no es el
  `in_RAX` inicial); `idiv/sdiv` sigue signed.
- **Incidente de proceso**: dos ediciones en paralelo sobre
  `decompiler.py` entrelazaron el fichero (corrupción en 4 zonas ajenas
  a los anchors). Detectado por `py_compile` antes de ejecutar nada;
  restaurado desde HEAD y reaplicado en secuencial. Lección: nunca dos
  escrituras simultáneas al mismo fichero.
- Medidas: censo retorno **417 → 425/543** (sobre round-1; +31 neto
  desde el baseline 394 de la sesión). Suite 24F/635P (+2 tests
  `DedicatedReturnCopyTests`; la expectativa de
  `test_..._edx_eax_wide_return` pasa a `undefined1 [16]` acorde a la
  verdad viva). Sondas sintéticas x86 vivas: 60/63 tipos OK (restos:
  `div` con rax sin inicializar y dos encodings enrevesados de la
  primera tanda). Blind v89 nueva (20, libstdc++/sanitizers semilla 89,
  603 hex excluidos): 12/20 idéntico en pre-s34 y en s34 — la población
  no contiene los patrones; ni daño ni transferencia medida ahí.
- Descartado con datos (sin cambio): x87 con valor derivado de rax →
  void (m34/c129 de s33): la sonda `mov rax,[rdi]; fld [rdi]; ret` →
  `undefined8` vivo muestra que el `fld` final por sí solo no anula; el
  mecanismo de m34 (valor rax→stack→fild) queda sin regla por estrecho.

### Sesión 21 (tercera ronda s34): `push` consume, `div` 32 bits es par

- `_final_copy_consumed`: un `push` de la familia de retorno tras la
  copia final fuerza `void` aunque el texto no reaparezca (vivo:
  `mov rax,rsi; push rax; add rsp,8; ret` → `void`; `test rax,rax` tras
  la copia conserva `undefined8`). Forzar también store/call/salto en
  el escaneo lineal restaba 2 en v83 (copia dentro de bucle CAS con
  store posterior lineal): medido, revertido a solo `push`.
- `div/idiv` de 32 bits → `undefined1 [16]` (par edx:eax, vivo x3);
  a 64 bits cociente `ulong`/`long` como en la ronda 2.
- Censo neutro (425/543) en ambas: las muestras no contienen los
  patrones; se conservan por verdad viva directa a coste cero medido.
  Suite 24F/637P (+2 tests). Sondas sintéticas: 68/72 tipos OK; restos
  documentados: `cdq; ret` (`void` vivo, patológico), `div` constante
  plegada y dos encodings enrevesados de la primera tanda.

### Sesión 21 (hora ARM, PrintC AArch64): loads `undefinedN`, slots
### `in_stack_*`, resolución de pointee y extensión implícita

- Causa raíz: `print_function` ARM re-renderiza desde `render_catalog`
  (`DocumentBuilder`), ignorando las reescrituras de texto de
  `arm_print`. Fix en el conversor (`printdoc.ExpressionConverter`):
  flag `undefined_loads` (solo arcos ARM): LOAD pelado con cast
  `undefinedN`, subíndice `param_1[1]` para puntero tipado (ptradd) y
  tipo del pointee declarado cuando la dirección ya es `var` puntero
  de ese ancho (`*param_1` sin cast, espejo en `printc.op_load` y en
  el texto de STORE de `arm_print`).
- Slots de stack de entrada: tabla `(offset,ancho) -> in_stack_*` en
  el builder (tracer multi-byte que sigue `slice.source` y COPY/
  INT_ADD/INT_SUB con constante; la SSA ARM es por bytes `composite`),
  campo `stack_slots` en `DecompileArtifacts`, declaraciones locales
  nuevas, espejo `opaque` en el conversor y en AAPCS64
  `stack_specs=[]` (en AAPCS64 leer `[sp,#off]` a la entrada es local,
  no parámetro; elimina 9 parámetros fantasma en `stack_store_load`).
- Firma (`arm_infer`): parámetro usado solo por STOREs se recorta al
  ancho del store (`strb` → `undefined1 param_2`); resolución del
  pointee por uso del load (comparación → signo del ancho `char`/
  `short`; aritmética con sext → signo; con zext → `byte`/`ushort`;
  64 bits → `long`; solo retorno/store → `undefinedN`; destino de
  STORE directo → `undefinedN *`); builtins `byte`/`uchar` en typesys.
- Extensión implícita (`cast.cc::isExtensionCastImplied`): el
  conversor desenvuelve cadenas zext/sext/trunc sobre LOAD alimentando
  ops binarios con constante o variable explícita del mismo metatipo
  (sin cast); constante comparada con load `char` se tipa `char` y
  printc la imprime `'\0'`/`'\x05'`.
- Medidas (verdad viva Ghidra 12.2, 38 sondas Keystone en
  `armbatch`/`armbatch2`/`armbatch3`): batch1 4/6 exactos, batch2
  17/20 exactos (sig 19/20), batch3 11/12 exactos (sig 11/12).
  Suite mini: conjunto de fallos idéntico al HEAD padre (23F/643P;
  el 24F/637P previo cambió por conteo de subtests, no por esta hora).
- Segunda pasada (misma hora): `op_comparison` sin suelo de 32 bits
  para operandos tipados y equivalencia tamaño/signo (batch3 11/12:
  solo queda `ldrb_lt0`, que el vivo pliega a constante); tipo
  declarado del slot `in_stack_*` resuelto por uso de sus cargas
  (comparación/sext → `char`, zext+aritmética → `byte`; paseo con
  expansión de slices, porque los consumidores referencian los slices
  por bytes del valor intermedio) y declaración del slot desde la
  tabla de accesos (la ruta de texto solo nombra el slot en LOAD
  directo; el conversor lo renderiza en todo acceso).
- Restos abiertos documentados (sin regla por estrecho): `loop_sum`
  (estructuración `for`), `fp_local` (offsets negativos tras ajustar
  `sp` → `unaff_x30`), `stack_store_load`/`strb_ret` (plegado
  store→load y eliminación de store muerto: el vivo devuelve el
  parámetro y hasta elimina el parámetro si su único uso es el store
  muerto), `ldrsb_ret` de stack (inferencia de retorno: el sext a
  64 bits es `long` vivo, el mini lo trata como filler zext y devuelve
  `undefined1` sin el cast `(long)`).

### Sesión 21 (hora ARM 2, s34): retorno sext, slots de frame, plegado
### store→load y parámetro muerto

- Retorno sext (`arm_infer._infer_return_type`): un `INT_SEXT` en la
  cadena de retorno ya no es filler de ensanchado: el ancho de salida
  del sext fija el tipo firmado del retorno con evidencia
  `return-value-sext` (`ldrsb x0,[x0]; ret` → `long fn(char
  *param_1) { return (long)*param_1; }`; `sxth` → `int`). Si todo
  byte leído alimenta un único sext, el parámetro se estrecha al
  ancho de entrada (`sxtb x0,w0` → `char param_1`). `_strip_redundant_
  casts` del builder solo desnuda zext; `printdoc` deletrea
  `(long)`/`(int)`/`(ulong)`/`(uint)` en arcos ARM y `printc._extension_
  cast` emite un único cast externo (acotado a `arm*`/`aarch64*`).
  `load_only` ya no pisa a un valor tipado de otro registro.
- Slots de frame (`arm_print`): identidad por offset neto desde el SP
  de entrada (tracer que sigue `sub sp,sp,#k`/`add` y devuelve signo
  y flag «ajustado»). Neto < 0 → `local_<hex |neto|>`; neto ≥ 0 →
  `in_stack_<hex8>`; si el STORE ajustado guarda un registro de
  entrada no-parámetro (rastreado con letra por ancho: `x30`/`w19`),
  el slot se nombra `unaff_<reg>` y el store no se imprime. El slot
  de frame agrupa por offset exacto (sin campo `._4_4_` ni ensanche
  a 8). Tipo por uso también en frame y a 64 bits en entrada
  (aritmética directa → firmado). Solo se declara el slot con carga
  viva (viveza que sigue COPYs/slices y excluye el snapshot RETURN:
  el restore `ldp x29,x30` no declara `unaff_x29`). Espejos con
  constantes firmadas en builder, conversor y `printdoc`.
- Plegado store→load: un LOAD de slot cuyo STORE alcanzante (orden
  plano hacia atrás, sin llamadas/saltos ni stores solapantes) llegó
  al mismo (offset, ancho) vale el operando del store; el store
  plegado no se imprime y el slot totalmente plegado no se declara
  (los `unaff_*` no se pliegan: se leen como la variable salvada).
  En `arm_infer` (espejo SSA) los usos a través del slot tipan el
  parámetro (consumo numérico directo → firmado del ancho leído,
  recortado por el ancho del store) y un parámetro cuyo único uso
  es un store a un slot sin cargas vivas no se declara
  (`str x0,[sp,#8]; ret` → `void fn(void)`; la viveza de la carga
  cuenta el snapshot RETURN solo para el registro de retorno x0).
- Medidas (verdad viva Ghidra 12.2, 63 sondas en `armbatch/2/3/4/5`):
  batch1 6/6, batch2 19/20 (solo `loop_sum`, estructuración de
  bucles con phis), batch3 11/12 (solo `ldrb_lt0`, que el vivo pliega
  a constante), batch4 15/15, batch5 10/10. Suite mini: fallos
  idénticos a la base válida (23F/645P/288 subtests).
- Plegado entre anchos (batch6, 6/6): mismo offset con store más
  ancho que la carga pliega truncando (`str x0; ldr w0` →
  `undefined4 param_1` passthrough, con el `INT_ZEXT` w→x como
  transparente); store más estrecho único pliega ensanchando y el
  retorno se estrecha al ancho del store (`str w0; ldr x0` →
  `undefined4 fn(undefined4 param_1) { return param_1; }`, evidencia
  `return-value-stored-load`). El plegado no atraviesa punteros de
  parámetro (`str x0,[x1,#-8]; ldr x0,[x1,#-8]` imprime ambos accesos).
  Total acumulado: 69/73 sondas exactas (quedan `loop_sum` y
  `ldrb_lt0`).
-batch7 (direccionamiento por registro y pares): 5/5. `ldp` con
  offset encadena direcciones `(x+c1)+c2` que el builder reasocia a
  `x+(c1+c2)`; la regla 8 del loneDescend desciende a través de
  ADD/SUB de un solo uso (sin sufijo `U` en offsets de `ldp`, con `U`
  intacto en `a64_compare_hi`); el cast de un LOAD cuyo valor alimenta
  solo aritmética genérica/comparación con signo (vía COPY/ZEXT) se
  tipa con signo (`*(int *)(param_1 + 0x10)`), propagación del
  consumidor como en `DataTypeAnalysis`. Total: 74/78 exactas.
-batch8 (división, csel, float): `madd` exacto ya. Restos
  documentados: (1) `csel`/división con guarda — la semántica SLEIGH
  expande a CBRANCH+phi de merge y el builder imprime el phi con los
  entrantes mal resueltos (`phi(param_1,param_1)`, `phi(param_1,0)`)
  sin estructurar el `if` que Ghidra imprime (`if (p2 != 0) { p1 =
  p3; }`, división guardada con `iVar1 = 0; if (...) {...}`).
  Diagnóstico: el SSA ya trae mal el entrante — en `csel_eq` el phi
  del bloque de merge toma del predecessor destino los bytes
  snapshot de x0 previos a la rama (42..49) en vez del resultado del
  COPY local de la rama (77..84), y simétrico en el otro predecessor;
  el builder solo refleja el SSA. Causa probable: semántica SLEIGH
  de csel con temporales o la construcción de phis de
  `ssa.py` para ramas internas a la semántica (infraestructura
  compartida con x86: no tocar sin regresión del censo 425/543);
  (2)
  cuerpo float: firma exacta (`float param_1/param_2` secuencial,
  ops `FLOAT_*` en `_BINARY_OPS`) pero el cuerpo nombra `z0_in` y el
  snapshot de retorno no colapsa a la expresión float
  (`v8 = ...; return x0_in;` vs `return param_1 + param_2;`).
  `cbz_early` de la sonda era un artefacto (salto a relleno) y se
  descarta. Total acumulado: 73/79 sondas útiles exactas (fallan
  `loop_sum`, `ldrb_lt0`, `csel_eq`, `sdiv_w`, `udiv_w` y el cuerpo
  de `fadd_s`).
-hora ARM 3 (censo real + fix CFG + phis de diamante): corpus de 47
  funciones C compiladas freestanding a AArch64 (`evidence/arm/`,
  zig cc, build reproducible en `build_corpus.py`, verdad viva
  Ghidra 12.2 en `corpus_live.json`, comparador `arm_census.py`).
  Baseline honesto: exactas 3/47, firma 20/47, cuerpo 4/47. La causa
  raíz del (1) de batch8 quedó pinpointada: el pcode SLEIGH crudo de
  `csel` es correcto; el bug estaba en `ssa.py._add_continuations`:
  el fallthrough de un micro-bloque que no es el último segmento de
  su instrucción saltaba a la siguiente instrucción en vez de al
  segmento siguiente, perdiendo el join `x0 = temp` y el phi del
  temporal `unique` compartido (mismo patrón en guardas de
  división). Fix mínimo en el fallthrough intra-instrucción +
  grupos phi también para el espacio `unique` en `arm_print`.
  Suite completa idéntica a base tras tocar `ssa.py`.
  Sobre el diamante ya correcto, `_diamond_phi_lines` estructura
  los phis de 2 entrantes como `v = default; if (cond) { v =
  rama; }` (csel, guardas de sdiv/udiv, clamp/nested_if), con la
  polaridad por fallthrough y negación RuleBoolNegate; las
  condiciones de CBRANCH internos ahora se condensan.
  Retorno float: exige producción FP real alcanzable sin cruzar
  phis de bucle (`memcpy_fwd`/`memset_fwd` ya `void`), con
  evidencia por entrantes-input y por cadena FLOAT_* en phis.
  Tipado a través de phis: `_output_has_semantic_use` sigue
  aristas inversas de phi y `_value_is_unsigned` busca el
  productor más cercano tras slices/phis con COPY/ZEXT/SEXT
  transparentes (`sdivf` dividendo `int`, `udivf` retorno `uint`,
  `signum` retorno `ulong`, `popcnt` retorno `int`).
  Globales con símbolo ELF se imprimen por nombre
  (`ext_counter`, `_symbolize_globals`); `glob_get` exacto.
  Cierre de la hora: exactas 4/47, firma 27/47, cuerpo 5/47;
  batches 1–8 sin regresiones (73/79); suite idéntica a base.
  Pendiente documentado: bucles (phis de bucle crudos, sin
  nombrado de acumuladores ni `for`), cuerpo float NEON
  (snapshots `z0_in`/`x0_in`), llamadas (parámetros fantasma en
  `call_ext`/`call_fp`/`tail_wrap`), tipado de atómicas
  (`atomic_add`/`atomic_cas`/`memset_fwd` ancho del valor),
  `divconst`/`bitmask`/`clz2` (ancho de parámetro por uso),
  retorno de `early_ret` (`undefined8` desde LOAD) y el `;` tras
  `}` de los if diamante (viene de `c_ast`, compartido).
### Sesión 21 (hora ARM 4, s34): familia float completa y censo 10/47
Cinco incrementos sobre la hora 3:
(1) Retorno float/double desde el snapshot `arm_vec0` truncado a
4/8 bytes (antes `return x0_in`); `param_by_byte` resuelve los
alias `vN`->`qN/dN/sN/zN` del registro SLEIGH acotando por
`location.size` (los inputs vectoriales se llaman `param_N` sin
casts) y fold de un solo uso `vN = EXPR; return vN;` ->
`return EXPR;` en `block_lines`. `fadd_s` exacto.
(2) Fold float de segundo orden consciente de precedencias
(sustituye `vN` de un solo uso dentro del `return`, reiniciando
el escaneo tras cada pliegue) y remapeo del par `fmadd`: pypcode
expande el FMA como MULT+ADD con los operandos desplazados
respecto a la SLEIGH de Ghidra (cuyo FLOAT_FMA imprime
`Ra + Rm * Rn`); `_fmadd_sibling` reconoce el par exigiendo uso
exclusivo del MULT y suprime su statement. `fmuladdf` exacto.
(3) Conversiones FP como casts explícitos: `FLOAT_FLOAT2FLOAT`/
`FLOAT_INT2FLOAT`/`FLOAT_TRUNC` -> `_Expr("cast", destino, ...)`
(`return (float)param_1;`, `return (int)param_1;`); el engine
compartido gana el caso `cast` en `_expression_ast` (CCast con el
tipo destino; antes `unknown_expr_cast`); `_strip_redundant_casts`
no elide conversiones entre familias int/float (ni por tipo de
retorno, ancho ni el unwrap final); las conversiones entran en
`_PURE_OPS` (implied) y `_folded_pieces` pliega un run completo
de slices seguido de bytes cero (`fcvtzs` de 32 bits en el x0 de
64 del snapshot). `d2f`/`i2f`/`f2i` exactos.
(4) Distribución `x - c*x` -> `x*(1-c)` (y simétrica) en
`_operation_expr`, aceptando `INT_MULT` por constante e
`INT_LEFT` por constante (llega como `shl`). `submix` exacto.
(5) Supresión de auto-asignaciones `vN = vN;` de los COPY de
snapshot (Ghidra nunca las imprime).
Descartado tras diagnóstico: llamadas (`call_ext`/`call_fp`/
`tail_wrap`) difieren por quirks de prototipos de Ghidra
(`ext_fn()` sin args en el vivo estando definido con 1; `tail_wrap`
inlina el cuerpo del callee), no por contenido; joins de pointee
para `strchr2`/`atomic_add` demasiado frágiles. Cierre: exactas
10/47, firma 27/47, cuerpo 11/47; batches 1-8 sin regresiones
(73/79 utiles, batch8 2/6); suite completa identica a base.
### Sesión 21 (hora ARM 4, continuación): locales Ghidra, `if_block` y censo 17/47
Segunda mitad de la hora, sobre el cierre anterior (10/47):
- Tipo de declaración Ghidra para locales: `_local_decl_type`
  infiere el signo del productor del valor (`INT_SDIV`->`int`,
  `INT_DIV`->`uint`, `INT_SEXT/ZEXT`, la aritmética sigue al primer
  operando, los phis a sus entrantes; respaldo: tipo de retorno) y
  declara `int`/`uint`/`long`/`ulong`/`float`/`double` en vez de
  `uint32_t`.  Las ops `FLOAT_*` declaran float/double.
- Nombres de locales estilo Ghidra: prefijo por tipo declarado
  (`iVar`/`uVar`/`lVar`/`fVar`/`bVar`/`cVar`/`sVar`) y contador
  global en orden de creación (grupos phi en el orden del heritage
  al construirse; el resto al primer uso impreso vía
  `_resolve_alias`).  Declaraciones ordenadas por contador.
- `if_block`: los `if (...) { x = ...; }` de una línea del
  default+if ya no reciben `;` terminador en PrintC (printdoc los
  clasifica como compuesto; antes salía `}`).  Con nombre+tipo+
  sin-`;`, `sdivf`/`sremf`/`udivf`/`umodf` exactos y `sdiv_w`/
  `udiv_w` de la sonda batch8 exactos (4/6).
- Distribución también en `INT_ADD` (`x + 2*x` -> `x * 3`, con el
  helper de factor parametrizado por varnode objetivo) y fold de
  retorno único generalizado a todo retorno no-void (`ext_fn` y
  `nested_if` exactos).
- Extensión de booleano con un solo cast: el engine AST no emite
  cast interno de fuente si el operando es de 1 bit y
  `PrintC._extension_cast` tampoco en la rama ARM
  (`(ulong)(0 < param_1)`).  `signum` exacto.
- `fsel` diagnosticado y aparcado: el SSA linealiza los brazos del
  `fcsel` (cadena de bloques sin phis), así que el builder no puede
  estructurar el `if (param_2 <= param_1)`; arreglarlo exige tocar
  la construcción de bloques en `ssa.py` (compartido con x86).
Cierre: exactas 17/47, firma 27/47, cuerpo 18/47; batches 1-8 sin
regresiones (batch8 4/6); suite completa idéntica a base (el
conjunto de fallos no se ha movido en toda la hora).
### Sesión 21 (hora ARM 4, cierre de firmas): unsigned por phi de bucle y retorno `undefined8`
- `_value_is_unsigned` cruza los phis con arista de retroceso al
  buscar consumidores uint: la entrada del bucle y la salida del phi
  son el mismo varnode (popcnt firma `uint param_1`).  Los phis de
  diamante no cruzan (clampi conserva `int`).
- El phi de retorno solo tipa si alguna entrada (tras slices/COPYs)
  produce con op tipado o es otro phi; mezcla de constante+LOAD es
  `undefined8` (early_ret), y el local sin signo adopta el
  `undefinedN` del retorno en su declaración.
- El `INT_ZEXT` como consumidor directo tampoco tipa uint (el
  ensanchado w->x que alimenta un cmp con signo es neutro: fib
  firma `int param_1`); el productor mas cercano sigue
  atravesandolo como transparente.
- `fsel` queda diagnosticado: el SSA linealiza los brazos del
  `fcsel` sin phis (infraestructura compartida con x86).
Cierre hora 4: exactas 17/47, firma 31/47, cuerpo 18/47; batch8
4/6; suite idéntica a base en todos los incrementos.
- `LZCOUNT`/`POPCOUNT` (clz2) ya no se descartan en el builder ARM:
  puros + `pcode_builtin` (baja a `__builtin_clzll`); Ghidra imprime
  el builtin crudo `LZCOUNT(param_1)` (divergencia del renderizador
  compartido, no del builder).
- Descartados con diagnostico al cierre de la hora 4: retorno uint
  de `switchv` (el override por phi "unsigned solo si todos los
  productores son uint" es neto negativo: rompe `popcnt` sin ganar
  `switchv`) y retorno fantasma de `glob_inc` (x0 vivo en el `ret`
  pero la verdad viva declara `void`; familia del artefacto de
  versionado SSA ya documentada).
- Descartado al cierre: parametro <=4B sin evidencia de signo ->
  `undefinedN` (probarlo rompe storefields al reves: exactas
  17->15; el `int` por defecto manda en el resto del corpus).
### Cierre hora ARM 4 — evidencia final (2026-12-27 21:19 UTC, HEAD al cierre de la hora (ver git log); firma 31/47 tras el ajuste ZEXT de f7d0a788)
- Censo ARM: 17/47 exactas, 31/47 firmas, 18/47 cuerpos
  (exactas: _start, add3, shifts, glob_get, faddf, fmuladdf, d2f,
  i2f, f2i, submix, sdivf, sremf, udivf, umodf, ext_fn, nested_if,
  signum; cuerpo OK adicional: mkpair).
- Sondas vivas: batch1 6/6, batch2 19/20, batch3 11/12, batch4
  15/15, batch5 10/10, batch6 6/6, batch7 5/5, batch8 4/6.
- Suite completa identica a la baseline preexistente (23F) en
  cada incremento; ARM: 143 passed.
- Firmas restantes (16): arrmax (pointee ulong por union),
  atomic_add/cas (prototipos), bitmask/divconst/clz2 (anchos y
  division por constante magica), call_ext/call_fp/tail_wrap
  (quirks de prototipos del vivo), fsum/memset_fwd (bucles NEON),
  glob_inc (retorno
  fantasma), mkpair (firma min `void mkpair(long)` vs vivo
  `void mkpair(void)`), storefields (param undefined4 + casts
  cortos), strchr2, switchv (retorno int del vivo).
- `switchv` (retorno: mini `uint`, vivo `int`) queda diagnosticado
  sin arreglo acotado viable: el productor mas cercano del retorno
  cruza el phi hasta un INT_NEGATE de constante (evidencia uint que
  en `signum` si es correcta, via el ZEXT booleano del otro brazo).
  Toda regla simple probada (retirar INT_NEGATE de los uint,
  exigir todos-los-productores-uint) rompe signum o popcnt sin
  ganar switchv: la regla de Ghidra es de union de varnodes en el
  phi, no alcanzable con evidencia por opcodes.
- `mkpair` (cuerpo OK, firma no): el SSA ni contiene los STOREs del
  struct devuelto via x8; x0 solo alimenta el ADD muerto, Ghidra no
  declara parametro y mini si (`void mkpair(long param_1)`).
- Barrido QA de cierre sobre las 47 del corpus: ningun retorno de
  local sin asignar ni cuerpo vacio inesperado (la clase de fallo
  que tenia clz2 antes del arreglo LZCOUNT).

### Sesión 21 (hora ARM 5, s34): bucles plegados, stores con signo y puerto de ActionMarkExplicit

- Inc. 1: builtins crudos `LZCOUNT(...)`/`POPCOUNT(...)` en la ruta ARM
  (intercepto `pcode_builtin` en `_render_expr`; el renderizador
  compartido sigue emitiendo `__builtin_clzll` en x86) y parametro de
  ancho >= 8 consumido solo por `LZCOUNT`/`POPCOUNT` -> `undefinedN`.
  Exacta: `clz2`. Censo 17->18 exactas.
- Inc. 2: `_loop_phi_plan()` pliega los phis de cabecera de bucle en
  el builder ARM (init en la entrada, retroceso al final del latch,
  coalescencia con el parametro si el entrante es el propio
  parametro): desaparece el `phi(...)` crudo y la cascada de
  temporales en bucles simples.
- Inc. 3: division con signo por 7 plegada a `param_1 / 7`
  (`_magic_div7_operand`; mascara magica 0x92492493 y shifts 2/31/32).
  Cuerpo OK `divconst`.
- Inc. 4: stores con pointee tipado con signo: si el valor viene de
  una var tipada con signo (sin descender a argumentos de `load`),
  cast empujado al operando en `ADD` con constante
  (`(short)param_2 + 1`) y offsets divisibles por el pointee escalados
  (`param_1 + 4`). Cuerpo OK `storefields`.
- Inc. 5: sin fuga de nombres `vN` crudos en statements `COPY`
  (`_resolve_alias` sobre el LHS; barrido del corpus en 0).
- Inc. 6: pase de tope productor-primero en `_collect_implied_values`
  (un descarte por pasada: el oversized con mas dependientes
  oversized), regla `(a - b < 0) != SBORROW(a, b)` -> `a < b` en
  `_collapse_bool` y coalescencia del phi de salida con el contador
  del bucle (`exit_counter`/`peel_root` en `_loop_phi_plan`):
  `loop_sum` y `popcnt` sin `SBORROW8`/`cVar9`/`cVar11` crudos.
- Inc. 7: default cero en diamantes (`VAR != 0` con entrante la propia
  VAR -> `VAR = 0;` en el borde falso) y fold diamante->bool aceptando
  el default ya materializado como constante 0.
- Inc. 8 (puerto desde el original, a peticion expresa): tramo de
  `ActionMarkExplicit` (coreaction.cc:3381 `apply`, 3286
  `processMultiplier`; defaults architecture.cc:1421
  `max_implied_ref=2`, `max_term_duplication=2`) dentro de
  `_collect_implied_values`. Adaptaciones al SSA byte a byte de mini:
  descendientes por valor entero con usos COPY contando solo si la
  cadena llega a RETURN y aristas de phi deduplicadas por
  (bloque, predecesor, valor); terminos contados por operando (los
  bytes no escritos de un operando colapsan a un termino, como un
  varnode del original; un operando constante de mini cuenta un
  termino); los candidatos COPY de snapshot quedan exentos.
  Desviaciones deliberadas: la remocion dura de `baseExplicit`
  (coreaction.cc:3148) NO se aplica. Se probo dos veces en la hora
  (con el conteo de descendientes sin deduplicar, y despues ya
  deduplicado por valor entero e incluso excluyendo BOOL_NEGATE del
  conteo): ambas regresan 14 tests ARM rompiendo
  signum/sdivf/udivf/umodf/early_ret/clampi, porque el SSA de mini
  materializa mas ops intermedias por semantica que el pcode de
  Ghidra y la condensacion textual de condiciones consume esos
  valores como implicitos. `multipleInteraction` (3236) SI se
  porto en el inc. 10 sin regresiones. Tambien queda sin portar el
  test de interseccion de covers de `checkImpliedCover`
  (ActionMarkImplied, coreaction.cc:3518).
  Efecto medible: `bswap32` materializa el intermedio de doble uso.
- Inc. 10: fase `multipleInteraction` de ActionMarkExplicit portada
  (sin regresiones con el conteo deduplicado). Inc. 11:
  coalescencia del diamante con el parametro entrante (union de
  varnodes del original): si el entrante por defecto es un
  parametro, el otro entrante no es otro parametro y toda la
  familia COPY del parametro muere en el bloque del guard, el
  grupo adopta el nombre del parametro (`clampi` exacta).
- Inc. 12: puerto adaptado del test de interseccion de covers de
  `ActionMarkImplied::checkImpliedCover` (coreaction.cc:3518) con
  `Merge::inflateTest` (merge.cc:1649) en `_collect_cover_explicit_values`:
  un valor implied que consume un parametro no escrito cuya familia
  COPY muere en su definicion y vive a traves de un guard de diamante
  (condicion y ambos entrantes del phi derivados de el) pasa a
  explicito con el nombre del parametro (`absdiff` exacta). Segunda
  desviacion cerrada del puerto de ActionMarkImplied. Mas
  `RuleIntLessEqual` (ruleaction.cc:604, `replaceLessequal`
  funcdata_op.cc:997) en `_collapse_bool`: `c <= x` -> `c-1 < x`,
  `x <= c` -> `x < c+1` con los checks de overflow del original
  (caso constante a la izquierda que `minighidra.rule` no cubre).
- Inc. 13: redistribucion del diamante cond/cuerpo/join en la ruta
  documento (`_redistribute_empty_diamond_ifs`): si el `BlockIf` del
  guard tiene cond y cuerpo vacios y el join ya lleva el diamante, el
  default va al bloque de la condicion y la asignacion de rama al
  cuerpo, como en el original (donde el MULTIEQUAL del join no se
  imprime, printc.hh:334). `early_ret` exacta; barrido previo: solo
  ella casa el patron en el corpus.
- Inc. 14: estrechamiento del parametro a su primera lectura
  semantica en `arm_infer` (DataTypeAnalysis: el ancho que sobrevive;
  `smull x8,w0,w8` tipa `int param_1` aunque el `add x8,x0,...`
  posterior lea el registro completo y su resultado solo se consuma
  truncado). `divconst` exacta (firma).
- Censo ARM al inc. 14: 23/47 exactas, 33/47 firmas, 25/47 cuerpos
  (exactas: _start, add3, shifts, glob_get, faddf, fmuladdf, d2f,
  i2f, f2i, submix, sdivf, sremf, udivf, umodf, ext_fn, nested_if,
  signum, clz2, bswap32, clampi, absdiff, early_ret, divconst;
  cuerpo OK ademas: mkpair, storefields). Suite completa identica a
  la baseline (23F, 656 passed) en cada incremento; ARM: 144 passed.
  El censo x86 (425/543) no se rehizo: la evidencia de no-regresion
  es la suite identica por incremento.
- Backlog con referencia al original: (a) la remocion dura de
  `baseExplicit` (descartada con evidencia en el inc. 8) y la fusion
  de varnodes (union) que en Ghidra coalesce el phi de `clampi` con
  `param_2` (hecha en el inc. 11 vista desde el phi) y da el retorno
  `int` de `switchv`; (b) bucles `for` de `popcnt`/
  `loop_sum`: el original llega a BlockWhileDo con iterateOp via
  `BlockWhileDo::findLoopVariable/testTerminal/testIterateForm`
  (block.cc:3279-3560) y `emitForLoop` (printc.cc:3115), capa
  PcodeOp de la que mini carece en su grafo textual (hoy DoWhile).
  Verificado en la hora 5: ni `ruleBlockWhileDo` (blockaction.cc:
  1526, puerto identico en mini) ni ninguna otra regla crea el
  WhileDo desde los bloques [guard][autobucle][exit] de popcnt, y
  no hay accion de rotacion de bucles en coreaction: el origen
  tiene que estar en el marcado de inicios de bloque de la capa
  pcode (flow.cc `splitBasic`/translate), que en mini sustituye el
  agrupado por bloques maquina del builder. Pendiente de evidencia
  (con Ghidra en vivo) antes de tocar el agrupado.

## Hora ARM 6 (incs. 1-14)

Objetivo fijado tras la pregunta de brecha: portar las capas que
separan ARM de x86 (desacople signo-store/firma, tabla de punteros de
printc.cc, firmas por evidencia viva) con commits por incremento y
validacion completa en cada uno (censo del corpus adversarial, tests
ARM y suite completa contra la baseline 656P/23F).

- Inc. 1: desacople del signo del STORE respecto del tipo de la
  firma.  `_store_only_width` (arm_infer) traza ahora a traves de
  aritmetica simple y de compares de flags snapshot-dead (el output
  solo muere en el snapshot NZCV de pypcode) hasta el STORE, y el
  builder tipa el valor almacenado desde el varnode (truncacion de un
  `undefinedN` mas ancho que el store -> tipo con signo, espejo de
  `TypeOpSubpiece::propagateType`, typeop.cc:2291) en vez de desde la
  firma (`_store_value_signed`).  `storefields` exacta
  (`undefined4 param_2` con stores `short`/`char`).
- Inc. 2: tabla `opPtradd`/`opPtrsub` (printc.cc:899/948) en el
  CONVERSOR (printdoc), que es quien re-renderiza desde el arbol en
  la ruta impresa.  Un pase textual equivalente en el builder se
  probo y se retiro: contaminaba los textos intermedios reutilizados
  (casts `undefinedN` en vez de `long`/`short`).  En
  `_subscript_address`: load == elemento -> PTRADD absorbido sin
  cast (previo); load < elemento -> subindice con cast de valor
  (`(short)param_1[4]`, wrapper trunc + excepcion en
  `_extension_cast` para operandos trunc(var/load)); load > elemento
  -> direccion escalada como suma (`*(long *)(param_1 + 2)`);
  desplazamiento no multiplo -> bytes con base a `(long)`
  (`*(byte *)((long)param_1 + 0x12)`).  Y `ldrb` con consumidor ZEXT
  tipa `byte`, no `char`.  Solo sobre pointee con nombre real (los
  `undefinedN *` ya los escala la ruta del builder).  `loadfields`
  exacta.
- Inc. 3: slots de registro sin ningun uso en ops reales fuera de
  la firma (los snapshots de argumentos de llamada del banco
  completo no son usuarios formales en ssa_users): `call_ext`
  exacta, y call_fp pierde los slots 2..7 residuales.  Un predicado
  fino de vivacidad observable (BFS def-use hasta raices) se probo y
  se revertio: el grafo `ssa_users` de infer esta incompleto entre
  bloques (el LOAD de early_ret queda sin usuarios; la conectividad
  real con phis vive en el builder) y descartaba parametros reales
  (early_ret param_2, bancos flotantes).  El DCE fino de lecturas
  muertas (`mkpair`: `add x1,x0,#1; ret`) queda de backlog con esa
  causa.
- Inc. 4: el slot que alimenta el blanco de una CALLIND se tipa
  `code *` en infer (call_fp: firma ya exacta; el cuerpo con
  argumentos fantasma queda de backlog).  Alta del builtin `code`
  en typesys como entero nombrado (un FUNCTION se imprime como
  declarador de prototipo).
- Inc. 5: `_store_only_width` propaga el ancho aportado por camino
  (SUBPIECE recorta a su salida, ZEXT/SEXT al ancho de entrada):
  memset_fwd pasa de undefined16 a undefined8; el `undefined1`
  exacto exige la semantica del `dup` (su modelo pcode no extrae el
  byte), de backlog.  Neutro en el censo.
- Inc. 6: igualdad contra INT_ZEXT tipa unsigned.  En
  `_pointer_pointee_type`, los compares de solo igualdad tras un
  ZEXT (sin SEXT) devuelven el pointee sin signo (`byte *` en
  strchr2, antes `char *`).  En `_value_is_unsigned`, un
  INT_EQUAL/NOTEQUAL directo o un compare por resta (SUB + flags,
  el patron pypcode de `cmp`) contra un valor derivado de INT_ZEXT
  --siguiendo COPYs, slices y phis de bucle-- marca sin signo
  (`uint param_2`).
- Inc. 7: retorno puntero.  `_infer_return_type` recibe los tipos
  de los specs de parametro y, si todo valor devuelto deriva
  (COPY/phi/slices/aritmetica con constante) de un unico parametro
  puntero o es constante cero, devuelve ese puntero (union de
  varnodes): firma exacta de strchr2 (`byte *` retorno), inc. 6 le
  habia dado pointee y param.
- Inc. 8: sin prefijo `global::` con namespaces minimos.  La raiz
  global nunca se cualifica en Ghidra (el prefijo solo nace de
  namespaces intermedios, que el modelo de scopes de mini no crea):
  `push_symbol_scope`/`emit_symbol_scope` dejan de cualificar el
  scope global en la estrategia MINIMAL.
- Inc. 9: retorno solo almacenado -> `void`.  Si los ids del
  snapshot de retorno que consume un STORE no tienen ningun otro
  uso real, el registro de retorno era un temporal del store
  (`glob_inc`: el x0 que llega al RETURN es el ADD guardado en la
  global; Ghidra declara `void`).  Contrastado en todo el corpus:
  solo `glob_inc` cumple la guarda.  `glob_inc` exacta.
- Inc. 10: tail-branch puro.  Una funcion de un unico BRANCH sin
  return sites adopta la firma inferida del destino (los argumentos
  y el retorno atraviesan el salto): `long tail_wrap(long param_1)`
  (el cuerpo sigue siendo `return ext_fn( )` frente al desplegado
  del vivo; inlining de backlog).
- Inc. 11: ancho float desde los entrantes del phi.  Si la caminata
  desde el snapshot FP de retorno solo alcanza phis de bucle
  (`fsum`: 32 valores phi, ningun FLOAT directo), el ancho escalar
  sale del primer FLOAT aritmetico de las cadenas slice/COPY de
  los entrantes (FLOAT_ADD de 32 bits -> `float`) en vez del span
  de familia (que daba `double`).  Sin cadenas float, fallback
  intacto (`fsel`, `memcpy_fwd` sin cambio).
- Inc. 12: la condicion del latch lee la variable del phi.
  `_loop_phi_plan` registra backedge->nombre visible del phi y
  `_value_ref` lo consulta solo dentro de `_cbranch_condition`: el
  varnode fusionado de Ghidra manda sobre la expresion inline del
  entrante de retroceso (`while (param_1 != 0)` en popcnt, no
  `param_1 >> 1 != 0`; `1 < uVar2` en fib; `uVar2 != 0` en strchr2).
  Neutro en el censo; test nuevo en test_arm_print.
  Experimentos revertidos con diagnostico (no reintentar tal cual):
  (1) fold textual if+do-while->for sobre `artifacts.text` tras
  estructurar: la ruta impresa real (`print_function` -> documento
  printable -> PrintC) no consume ese texto, asi que el `for` debe
  nacer en `printc._for_loop_form` (ya portado para WhileDo en la
  ruta catalogo) generalizado al patron If(BlockDoWhile), o en la
  rotacion de `collapse.rule_block_while_do` (blockaction.cc:1526,
  que en mini no forma WhileDo para popcnt: clause.size_in()==2);
  (2) recoger `_phi_groups` antes de `_collect_implied_values` para
  que el cap de tamano pliegue operandos phi: inlinea bien los
  temporales de bucle pero rompe la evaluacion simultanea del latch
  (fib/popcnt leen el valor nuevo de otro phi; strlen2 mete la
  carga tras el incremento en la condicion; collatz devuelve
  contador+1 ya incrementado; a64_loop pierde su inline).  Hace
  falta ordenacion topologica de asignaciones de retroceso con
  captura temporal en ciclos (el `orderTails` del original), no un
  reorden de fases.
- Inc. 13: las llamadas imprimen como en Ghidra 12.2 (call_ext y
  call_fp exactas).  Cuatro piezas: (1) los bytes `call_return` del
  CALL/CALLIND se agrupan como los grupos phi (`_collect_call_groups`,
  tras `_collect_implied_values` para no tocar el cap del latch): la
  reensambladura completa pliega al local del resultado en vez de una
  torre de bytes; (2) solo es argumento el slot cuyo varnode actual
  esta escrito en el caller (`_call_slot_defined`: `ext_fn()` sin
  argumentos pese al prototipo; el `mov x0, x1` de call_fp si), y los
  `call_argument_values` cuentan como usos en `_collect_dead_code`
  (sin eso el COPY que prepara el argumento se eliminaba);
  (3) `art.calls` se clavea por direccion de instruccion, no de
  bloque (printdoc nunca casaba el CallRecord y caia al texto crudo);
  (4) los resultados de llamada no se pliegan al return
  (`_fold_float_single_use_return` protegido) y `emit_call_statement`
  sigue la secuencia de encolado de `opCallind` (printc.cc), que
  resolvia el intercambio objetivo/argumento en indirectas.
- Inc. 14: el `for` de popcnt exacto (y a64_loop en la ruta
  documento).  Pieza principal: `_fold_guarded_do_while_to_while`
  en arm_print (post-estructura; en el original es
  `ConditionalJoin` pre-colapso, blockaction.cc:1906-2112,2341, mas
  `ruleBlockWhileDo` y `finalTransform`): un `BlockIf` de guarda +
  `BlockDoWhile` cuyo latch repite el mismo par de exits con
  condicion equivalente/complementaria se reescribe a `BlockWhileDo`
  (cond=guarda), plegando el temporal del acumulador
  (`tmp = var + expr; var = tmp;` -> `var = var + expr;`).  En
  printc, `_for_loop_form` gana la forma por asignaciones (el
  builder coalesce los merges del header a asignaciones, no a
  `phi`): el iterate es la asignacion del tail a la variable de la
  condicion que se lee a si misma, y los statements del bloque de
  guarda son pre-statements (init de otros phis) impresos antes
  del `for` y suprimidos en cuerpo/encabezado.  Tres ajustes de
  nombre/tipo que el cuerpo exacto exigia: (1) un `INT_ZEXT` de
  constante o de la aritmetica de retroceso de un phi no aporta
  signo (sin evidencia manda el retorno: `iVar1` en popcnt y
  a64_loop); (2) un grupo phi coalescido con un parametro no
  consume contador de locales (`_phi_group_param_coalesce`); (3)
  los grupos `exit_only` coalescidos con el contador no ganan la
  anchura de declaracion (el snapshot x0 de 64 bits no convierte
  `iVar1` en `long`).  Tests de popcnt/a64_loop actualizados a la
  forma `for` viva.
- Censo ARM al inc. 14: 29/47 exactas, 40/47 firmas, 30/47 cuerpos
  (exactas: _start, absdiff, add3, bswap32, call_ext, call_fp,
  clampi, clz2, d2f, divconst, early_ret, ext_fn, f2i, faddf,
  fmuladdf, glob_get, glob_inc, i2f, loadfields, nested_if, popcnt,
  sdivf, shifts, signum, sremf, storefields, submix, udivf, umodf;
  cuerpo OK ademas: mkpair; firma OK ademas: arrsum, collatz_steps,
  dotp, fib, fsel, fsum, memcpy_fwd, strchr2, strlen2, tail_wrap,
  u16sum).
  Suite identica a la baseline en cada incremento; ARM: 146 passed.
  Los batches b1-b8 no se re-ejecutaron en esta instancia (sus
  comparadores y binarios vivian en /tmp): la red es censo + tests.
- Inc. 15: el tope de tamano de la propagacion implied
  (`_apply_implied_size_cap`) se aplica tras recoger los grupos
  phi/call, no dentro de `_collect_implied_values`.  Sin grupos, un
  operando phi de bucle llega como ocho bytes phi distintos y su
  torre `concat` inflaba el recuento sobre el tope (16): los
  temporales del latch de collatz_steps/strlen2/fib
  (`x << 1`, `x + x<<1`, `x & 1`, `x + 1`) se materializaban como
  locales aunque su arbol impreso tiene 3 nodos.  Ademas, el mapa
  de nombres de retroceso (`_loop_backedge_names`) ya no mapea los
  retrocesos que son copia de un grupo phi diamante (la condicion
  del latch lee la variable del diamante: `while (lVar2 != 1)`),
  pela las cadenas COPY para alcanzar el valor calculado, y el
  retorno lo consume como la condicion (`return lVar1`, no
  `return lVar1 + 1`).  collatz_steps queda a solo el signo del
  grupo diamante y el cast `(long)` del shift en vivo
  (`ulong uVar2; uVar2 = (long)param_1 >> 1;`).  Censo y suite
  identicos (29/47, 40/47, 30/47; 658P/23F/288; arm_print 33).
- Inc. 16 (arm_infer): tres ajustes del rastreo *store-only* y del
  pointee.  (1) El `aportado` tras un ZEXT/SEXT usa el ancho del
  operando completo, no el del slice por el que se llega (un ADD de
  4 bytes via su ZEXT a x8 aporta 4).  (2) Un valor derivado por
  aritmetica que llega al snapshot del registro de retorno primario
  aborta el patron store-only (`add w8,w1,#1; stlxr; mov x0,w8; ret`
  -> `int param_2`, no `undefined1`); el byte del parametro tal cual
  en su propio snapshot no aborta (storefields).  (3) Seguir una
  COPY fija el aportado al ancho de su operando: las copias de
  snapshot por byte recortan (el store vectorial del `dup` de
  memset_fwd consume copias por byte del x1 -> `undefined1
  param_2`) y el snapshot w/x completo lo restaura (store directo
  de storefields -> `undefined4`).  Y en `_pointer_pointee_type` un
  ZEXT de palabra completa (>=32 bits de entrada) es el ensanchado
  w->x del modelo, no evidencia unsigned: el `ldaxr`+ADD de
  atomic_add tipa `int *` (los zext de byte/half siguen contando:
  strchr2 `byte *` intacto).  Firmas 42/47 (atomic_add y
  memset_fwd nuevas); exactas/cuerpos y suite sin cambios
  (29/47, 30/47; 658P/23F/288).
- Inc. 17: seguimiento de thunks ARM en `print_function` (modo
  texto): una funcion cuya unica instruccion es una rama
  incondicional a otra funcion (`b ext_fn`) imprime el cuerpo del
  destino con la firma propia (con renombre posicional de
  parametros si difieren), con tope de profundidad 8 para cadenas
  y ciclos; markup/packed y x86 conservan la ruta normal.
  tail_wrap pasa a exacta (30/47 exactas, 31/47 cuerpos; suite
  identica 658P/23F/288).
- Inc. 18 (arm_infer): `_store_only_width` devuelve `(ancho,
  truncado)`; el recorte a `undefinedN` solo se impone con
  truncacion real bajo la clase de cobertura (store o SUBPIECE mas
  estrechos que la cobertura), y sin ella el parametro conserva el
  tipo por cobertura (`stlxr` de atomic_cas -> `int param_3`).  El
  ancho sigue disponible para los bloques forwarded/passthrough
  (`str w0,[sp]; ldr x0,[sp]` -> `undefined4` intacto).  Suite y
  censo sin cambios (30/47, 42/47, 31/47; 658P/23F/288).
- Inc. 19 (arm_infer): parametros solo por lecturas vivas —
  `_live_read_value_ids` porta la cascada ActionDeadCode ->
  ActionActiveParam/UnjustifiedParams de coreaction.cc/fspec.cc
  (raices: ops con efectos + valores del registro de retorno
  primario con definicion real; punto fijo por ops/phis/slices;
  proyeccion final a operandos directos de ops vivas para no
  contar inputs que solo entran por el borde de un phi — q0 bajo
  el acumulador NEON de arrsum).  mkpair pasa a exacta
  (`void mkpair(void)`): el ADD a x1 muere y el x0 del retorno es
  passthrough.  La precondicion de sp de `_stack_parameters`
  conserva lecturas totales (el SSA del mini no encadena el LOAD
  de stack a su uso en ARM32).  Censo 31/47 exactas, 43/47
  firmas, 31/47 cuerpos; suite identica 658P/23F/288 (un test de
  test_arm actualizado: `add x2,x2,x0; ret` ya no retiene
  parametros, misma evidencia que mkpair).
- Inc. 20 (decompiler._binary): folds NZMask portados de
  ruleaction.cc/op.cc — `_nzmask` (getNZMaskLocal) mas
  RuleAndMask, RuleOrMask, RuleShiftBitops, RuleDoubleShift,
  RuleShiftAnd/RuleRightShiftAnd, RuleAndDistribute y
  RuleAndCommute (`(V<<c)&d => (V&(d>>c))<<c`).  El cuerpo BFI de
  bitmask pasa de la torre cruda de mascaras a
  `param_1 & 0xff | (param_1 >> 8 & 0xff) << 0x10`: solo difiere
  de vivo en los casts del parametro `undefined8` (vivo) frente
  a `uint` (mini) — la unificacion de tamano de Cover upstream
  (varnode x0 de 8 bytes leido por RETURN fusionado con los
  usos w0 de 4) no esta portada.  Guarda necesaria: la identidad
  de RuleAndMask no pliega `x & 1` (el ejecutor SLEIGH reconoce
  `(shift & 1) == 0` en _sleigh_branch_fact para podar paths de
  BSF/BSR; sin el AND explotan y la instruccion cae a
  "unsupported").  Suite y censo sin cambios numericos
  (31/47, 43/47, 31/47; 658P/23F/288).
- Inc. 21 (arm_infer._value_is_unsigned + arm_print): modelo de
  merge de tipos del phi — NEGATE sobre constante se salta al
  segundo entrante, ZEXT de un BOOL producido es uint (puerta
  `_output_has_semantic_use`), y el cast sobre literal se retira
  (`-1` sin cast) con regrafia con signo en el diamante.  switchv
  pasa a exacta (`int`, `iVar1 = -1`); signum conserva `ulong`.
  Censo 32/47 exactas, 44/47 firmas, 32/47 cuerpos; suite identica
  658P/23F/288.  (d) de abajo queda cerrado por este inc.
- Inc. 22 (arm_print): `ActionReturnSplit` acotado
  (`_split_return_gotos`) + pliegue del LOAD de retroceso.
  El split parte el bloque RETURN de un phi por la arista de un
  BlockIfGoto dentro de un bucle: ``if (C) goto`` pasa a
  ``if (C) { return V; }`` y la salida devuelve el otro entrante
  (cast `(byte *)0x0` si el retorno es puntero).  El LOAD cuya
  direccion raiza en el valor de retroceso de un phi de bucle se
  imprime sobre la variable del bucle (`*param_1`, no
  `*(param_1 + 1)` / `param_1[1]`).  strchr2 pasa a exacta.
  Censo 33/47 exactas, 44/47 firmas, 33/47 cuerpos; suite
  identica 658P/23F/288.
- Inc. 30 (arm_print + printdoc): exclusivas atómicas AARCH64
  (`ldaxr`/`stlxr`, patrones de `AARCH64base.sinc`): (1) la decisión
  de implied de un LOAD se difiere a la cadena transitiva de
  consumidores ya implícitos y queda explícito si un STORE alias o
  un CALL/CALLOTHER cae estrictamente dentro del rango
  def..último-uso (adaptación posicional de
  `ActionMarkImplied::checkImpliedCover`, coreaction.cc:3518; el
  STORE final no cuenta: `glob_inc`), así `iVar1 = *param_1` se
  materializa; (2) userops tipados 63/64/26 →
  `ExclusiveMonitorPass`/`ExclusiveMonitorsStatus`/
  `ClearExclusiveLocal` con cast `(bool)` y tipo `bool` del
  resultado (varnode de salida de 1 byte); (3) diamantes single
  intra-instrucción: los phis de un mechero guard/cuerpo/join se
  aliasan al nombre del phi sin resolverlo (la numeración sigue el
  orden de emisión), se suprimen los phis del espacio `__memory__`,
  el entrante COPY de init se emite como statement y el cuerpo se
  envuelve en `if (cond) { ...; }` en una línea (con doble
  negación eliminada en `_collapse_bool`); (4) `printdoc`: la
  extensión implícita (`isExtensionCastImplied`, cast.cc:249)
  también desenvuelve una var (no solo un load) y la constante
  frente a una var `char` toma tipo char (`cVar2 != '\0'`); (5)
  literal char en la asignación de init (`cVar2 = '\x01'`, respell
  en arm_print según el tipo declarado construible, espejo de
  `pushCharConstant`) y punteros tipados en `_pointer_parameters`
  para el `*param_1` del STORE. atomic_add pasa a exacta.
  Censo 37/47 exactas, 47/47 firmas, 37/47 cuerpos; suite
  idéntica 658P/23F/288 (lista de fallos byte a byte).
- Inc. 31 (arm_print + decompiler): cover por bloques para el LOAD
  (`Cover::rebuild`/`addRefPoint`, cover.cc:477/503): el cover
  sigue consumidores implícitos, cada bloque de referencia nuevo
  rellena hacia atrás por predecesores hasta cover existente (el
  bloque de la definición ya existe y corta), y el LOAD queda
  explícito si un STORE posiblemente alias (`isPossibleAlias`: misma
  raíz tras COPYs o dos punteros de entrada) o un CALL cae en el
  interior estricto (`contain(op,2)`).  Sustituye a la regla lineal
  de inc. 30 sin perder `atomic_add`.  Infra de ramas constantes:
  `_const_value_of_value/_operand` (plegado acotado de cadenas
  COPY/ZEXT/aritmética) y `_dead_branch_successors` (SSA) y poda de
  aristas constantes en el grafo del motor
  (`_prune_constant_branch_blocks`, espejo de `ActionDeadCode`/
  `ActionUnreachable`: el bloque `0x1010cdc` de `atomic_cas`
  desaparece del grafo).  Además: phis de memoria fuera del plan de
  bucle (sin `mem_in_*`) y tipo `char`/`bool` del status/pass de las
  exclusivas también para phis single.  `atomic_cas` mejora (sin
  basura `mem_in`, `if (1) goto` casi resuelto) pero el cuerpo sigue
  pendiente: el `BlockGoto` al retorno compartido, los grupos phi
  x0 de las rutas muertas y la numeración asociada.  Censo sin
  cambios 37/47 exactas, 47/47 firmas; suite idéntica.
- Inc. 31b (arm_print + decompiler): cuerpo de `atomic_cas` exacto.
  Tipo pointee del LOAD (`_load_pointee_type`): si la def es LOAD y
  la cadena de direccionamiento (slices/COPY) raíz en parámetro
  `T *` de tamaño coincidente con el ancho del LOAD, la declaración
  adopta `T` (`int iVar1` vía `int *param_2`).  Supresión de grupos
  phi sin diamante (`_compute_suppressed_phi_groups`): entrantes
  vivos ≤1 (el resto por aristas muertas) o constantes evidentes →
  el grupo no se emite y las referencias se aliasan a la raíz del
  entrante vivo (chase de slices); desaparecen `uVar1 = phi(1,0)` y
  el `if (1) goto` (el `TerminatorRecord` podado se degrada a
  `kind="none"`).  Inlining del bloque de retorno
  (`_inline_return_goto_blocks`, espejo del `finalTransform` de
  `BlockIf`): un `BlockIf` con cuerpo `BlockGoto` a un `BlockBasic`
  de único `return` incrusta el destino en el cuerpo y el bloque de
  salida compartido sale del grafo y de `_blocks` (que alimenta
  `emit_uncovered_blocks`); sin `return;` duplicado ni `goto`
  final.  Numeración: los grupos suprimidos no consumen contador
  (`_rename_phi_groups`) y la pasada cover resuelve alias sin
  asignar (`assign=False` en `_resolve_alias`), de modo que los
  nombres siguen el orden de primera emisión (`iVar1` LOAD →
  `cVar2` phi → `bVar3` CALLOTHER), como en Ghidra el orden de
  creación del varnode representante (`compareName` prefiere el
  varnode escrito más temprano del high).  Censo 38/47 exactas,
  47/47 firmas; suite idéntica al baseline (conjunto de fallos
  vacío por diff).
- Inc. 32 (printc + block/collapse/decompiler + arm_print): cuerpo de
  `fib` exacto. Tres defectos acotados:
  (1) Complemento preferido de la guardia: puerto de
  `ActionPreferComplement::apply` (blockaction.cc:2148) en mini como
  `BlockGraph.prefer_complements` (BFS sobre el arbol, espejo de
  `BlockIfNoExit::preferComplement` block.cc:3200: comparacion depth
  -> basicCount -> haltType -> `flipInPlaceTest`, con los bits de
  halt de op.hh:96-100 sellados en `decompiler._stamp_halt_types`
  desde los terminadores `return`/`noreturn_call`).
  Gancho unico en `CollapseStructure.collapse_all` (lo cubren los
  dos caminos de `blockaction.py` y el de `decompiler.py`).
  `BlockIfElse::preferComplement` (block.cc:3169, siempre invierte si
  el test pasa) queda sin portar en base.
  (2) Rotacion de latch con snapshot: dos phis de grupo A/B de la
  misma cabecera con B.back = COPY(ARITH(...B..., ~A~)) y
  A.back = COPY(~B~) en bloque propio del cuerpo, con uso de salida
  leyendo A.back: el cover de B solapa en rango el de la aritmetica,
  heritage no fusiona el retroceso en el high de B y emite snapshot
  del valor previo, aritmetica sobre un local nuevo y copias de
  fusion al final del latch (`lVar3 = lVar5; lVar1 = lVar5 + lVar2;
  lVar2 = lVar5; lVar5 = lVar1;`).  La numeracion sigue el orden de
  `ActionNameVars::linkSymbols` (coreaction.cc:3085: por espacio --
  el resultado de la aritmetica vive en unique, antes que register
  en la iteracion --, offset y definicion), y el orden de los inits
  de entrada sigue la localidad del varnode de entrada (el ADD en
  unique va primero: `uVar4 = param_1 + 1; lVar2 = 0; lVar5 = 1;`).
  La salida lee el snapshot via `_loop_backedge_names` sobre la raiz
  de A.back.  Deteccion acotada a un unico par y a que solo los
  grupos de la cabecera tengan nombre asignado (si no, sin cambio).
  (3) La conversion `sub(x,c)` -> `add(x,-c)` de `RuleSub2Add` se
  revierte en impresion salvo constante uint con el cuarto superior
  a unos (`RuleAddUnsigned`): `uVar4 = uVar4 - 1`, espejado en
  `PrintC.op_arithmetic`.
  Censo 39/47 exactas, 47/47 firmas, 39/47 cuerpos; suite identica
  al baseline (conjunto de fallos vacio por diff).
- Inc. 33: `ActionReturnSplit` (blockaction.cc:2209) +
  `Funcdata::nodeSplit` (funcdata_block.cc:864) portados a
  `decompiler.py` (`_return_split`): tras la primera estructura, los
  `BlockGoto`/`BlockIfGoto` que saltan a un RETURN compartido marcan
  sus aristas y el bloque RETURN se duplica en el grafo plano (salvo
  una arista); al re-estructurar (equivalente a `structureReset`)
  las guardias cierran como `BlockIfNoExit` con su `return;`.
  `isSplittable` acotado a líneas de texto: solo `return...;` sin
  `phi(` y asignaciones `x = phi(...);` (los COPY de Ghidra no se
  distinguen en texto). El `return phi(...)` de strchr2 no se parte:
  su resolución por arista vive en arm_print y la hoja duplicada con
  el mismo `start` la perdía (regresión detectada por el censo y
  acotada). Censo sin cambio neto: 39/47 exactas, 47/47 firmas;
  memcpy_fwd y memset_fwd mejoran de estructura (guardias con
  retorno propio) pero siguen pendientes por recuperación de
  punteros e indexado, coalescencia de phis y CONCAT; suite
  idéntica al baseline.
- Backlog actualizado: (a) bucles NEON con phi folding (arrsum,
  dotp, u16sum, memcpy_fwd, memset_fwd, fsum: versiones vectorial y
  escalar con tipos __int128 en mini; memset_fwd ya tiene firma
  exacta); (b) ~~DCE fino de mkpair~~ hecho en inc. 19 (lecturas
  vivas con proyeccion a operandos directos; la vivacidad inversa
  global de inc. 3 sigue descartada); (d) switchv: retorno `int` por union de varnodes
  (entrantes ~(x+10) via ADD y -1 via NEGATE(0); signum devuelve
  `ulong` con el mismo NEGATE(0): la union inconsistente de tipos
  compartidos hace el caso contradictorio para el productor simple)
  y `0xffffffff` vs `-1` en el cuerpo; (e) collatz_steps: cuerpo a
  dos diffs — el signo del grupo diamante (`ulong uVar2`: un intento
  de signo-por-input en `_producer_signedness` rompia early_ret y un
  fixture de suite, revertido) y el cast `(long)` del shift (tipos
  por instancia de Ghidra, sin modelo en mini); (f) arrmax: pointee
  `ulong *` siguiendo evidencia a traves del trabajo NEON (los
  compares de indice no deben contar); (g) ~~atomic_cas~~ hecho en inc. 31b (firma desde inc. 23;
  cuerpo: supresión de grupos phi muertos, inlining del retorno
  compartido y numeración por primera emisión); (h) bitmask: cuerpo ya en forma viva tras inc. 20 salvo los
  casts del parametro; falta la unificacion de tamano de Cover de
  merge.cc (el varnode x0 de 8 bytes leido por RETURN se fusiona con
  los usos w0 de 4: parametro `undefined8` y shift impreso a 64 bits
  `(ulong)param_1 >> 8`); (i) ~~snapshots de
  latch de strlen2/fib~~: strlen2 hecho en inc. 27 y fib en inc. 32
  (rotacion con snapshot); variable copia de la instancia de entrada
  del phi para lecturas en condicion/retorno tras la asignacion de
  retroceso (strlen2 ademas cast `char *` y `'\0'`); (j) ~~strchr2 cuerpo~~ hecho en inc. 22 (return-split acotado +
  pliegue del LOAD de retroceso).
- Inc. 34 `fsel` exacta (40/47): (1) arista SSA a `inst_next` con ops
  restantes via `_instruction_entry` (diamante FCSEL real);
  (2) ancho FP: `_is_filler_byte` antes del bucle `family_widths`
  (bytes altos del snapshot eran phis de COPY #0 contados como ancho
  16 -> `double`); (3) condensacion NaN equivalente a `RuleIgnoreNan`
  (phi de condicion `(0, FLOAT_LESS)` en `_collect_condensed_conditions`)
  + compares float en `_CONDENSABLE_OPS`/`_PURE_OPS` y flip
  `fp_compare` en `_negate_condition` espejo `get_booleanflip`
  (`lt<->le` con reordenacion); (4) negacion del diamante en
  `_diamond_phi_lines` via flip float (el `!(...)` bloqueaba la
  emision) y desenrollado de `boolnot` en la emision por bloque
  (atomic_* sin doble negacion); (5) render escalar del grupo
  snapshot: re-render de las primeras 4/8 piezas cuando el entrante
  vestido de casts es un parametro, prefijo de grupo phi =
  truncacion en `_pieces_expr`, y `_phi_param_coalescible`
  reescrito (fuentes por cierre hacia atras COPY/slice, raices
  filler cero ignoradas, usos permitidos en ancestros del guard +
  guard + cuerpo, `RETURN` excluido como snapshot). Suite identica
  al baseline (23/658/288).
- Inc. 35 (parcial, sin ganancia de censo): supresion por punto fijo
  de grupos phi muertos en funciones `void` (bytes sin uso fuera del
  snapshot de RETURN; memset_fwd: 7382 -> 1901 chars). Pendiente en
  memset/memcpy: punteros locales con indice escalado (RulePtrArith),
  render CONCATn del dup, polaridad de estructura if/else y
  `(long)` vs `(int64_t)` en compares con signo.
- Inc. 36: deletreo BuiltIn de enteros en el resolver de printdoc
  para bases ARM (`long`/`ulong`/`int`/`uint`/`char`/`byte`/`short`,
  con fallback si el nombre no resuelve, p. ej. `ushort`); el cast
  por signedness de `(long)param_3 < 1` en memset ya coincide.
  Suite identica al baseline (23/658/288).
- Inc. 37 (parcial, sin ganancia de censo): punteros locales estilo
  `RulePtrArith` en arm_print — deteccion SSA de grupos phi usados
  solo como direcciones (accesos uniformes, offsets divisibles,
  init desde parametro), declaracion `undefinedN *puVar`/`int *piVar`,
  reescritura de lineas a indice escalado (`puVar4[-1]`), cast de
  inicializacion y escala de incrementos. memset_fwd ya muestra los
  tres tiers con punteros; pendientes: split de accesos de 128 bits,
  torres CONCATn, estructura if/else por rama y numeracion/reuso de
  variables por localizacion. Suite identica (23/658/288).
- Inc. 38 (parcial): etiquetas `LAB_xxxxxxxx` en PrintC para bases
  ARM (goto y definicion), como en el corpus vivo; el resto conserva
  `code_r0x...`. Censo intacto (40/47).
- Inc. 39 (parcial, sin ganancia de censo; frente 1 de
  memset/memcpy): polaridad if/else y asignaciones por rama.
  (a) `BlockIfElse::preferComplement` (block.cc:3169) portado en
  block.py: `flipInPlaceTest` real (`opFlipInPlaceTest`,
  funcdata_op.cc:1192) sobre la condición de terminador sellada en
  cada `BlockBasic` (`_stamp_halt_types` también sella
  `branch_condition`); voltea e intercambia ramas solo con test 0,
  condición sellada y forma no firmada (`ult(7, param)` ->
  `param_3 < 8`; la forma firmada `slt(10, edi)` del `jg` x86
  verificado no voltea, y sin sello tampoco). (b) Redistribución de
  joins en arm_print (`_redistribute_join_phi_assignments`): las
  líneas crudas `VAR = phi(...)` de grupos cuyo join no es cabecera
  de bucle se convierten en asignaciones en el bloque definidor de
  cada entrante (MULTIEQUAL no impreso, como en vivo). memset_fwd y
  memcpy_fwd quedan con 0 `phi(`, estructura `if (param_3 < 8) {
  contador = 0; } else { if (param_3 < 0x20) {...} else {...} ... }`
  idéntica a la viva salvo nombres (frente 3), torres del `dup`
  (frente 2) y `param_3 == (param_3 & mask)` vs `param_3 == uVar1`.
  Censo intacto (40/47); suite idéntica al baseline (23/658/288).
- Inc. 40 (parcial, sin ganancia de censo; frente 2 de
  memset/memcpy): (a) torres CONCATn en arm_print: una cadena
  `concat` de piezas de 1 byte se imprime como
  `CONCAT17(param_2,CONCAT16(...))` (TypeOpPiece::getOperatorName),
  no como shifts; el store del tier de 8B de memset ya es la torre
  viva exacta. (b) Split de STORE de 128 bits a traves de puntero
  local de 8 bytes en mitades de 8B (alta primero, como el
  splitpointer vivo): memset imprime `puVar1[-1]`, `[-2]`, `[1]`,
  `*puVar1` con torres. Pendiente: la mitad alta nombrada (`uVar6`)
  y el split de loads de memcpy (temporales) van con el frente 3
  (materializacion/reuso por localizacion). Censo intacto (40/47);
  suite identica al baseline (23/658/288).
- Frente 3 (analisis, sin codigo todavia): pendientes tras inc.40.
  (a) Reuso de variables por localizacion: en vivo el mismo registro
  x10 es un solo `puVar4` en los tiers de 32B y 8B de memset (y el
  x8 es `uVar1` en el join LAB con `uVar5` como copia local en el
  tier de 8B); el mini nombra por grupo phi (puVar1/puVar5,
  uVar6/uVar3) y la numeracion viva sigue el orden de creacion de
  HighVariable en las acciones de merge, no el de primera
  asignacion impresa. Igualarlo exige emular el merge por storage
  con rangos disjuntos y ese orden de numeracion.
  (b) Materializacion de comparaciones: `param_3 == (param_3 &
  mask)` (mini) vs `param_3 == uVar1` (vivo): el operando es el
  resultado del AND cuyo valor ya tiene asignacion por rama desde
  inc.39; hay que renderizar la variable del grupo en los usos
  dominados por la asignacion.
  (c) Mitad alta del dup nombrada: `uVar6 = CONCAT17(...)` antes del
  bucle y `puVar4[-1] = uVar6` / `puVar4[1] = uVar6` en vivo; el
  mini repite la torre en las 4 mitades (inc.40). Y el split de
  loads de 128b de memcpy (temporales `uVar9/uVar10/uVar11` y el
  temporal de puntero `puVar1 = puVar7 + -1`): hacen falta
  temporales declarados, infraestructura de materializacion.
  (d) Lanes NEON de arrsum/dotp/fsum/u16sum/arrmax: en vivo los
  loads de 128b se parten en mitades de 8b con temporales de
  puntero (`puVar1 = puVar6 + -2`...) y cada mitad en lanes por
  shifts (`(float)*puVar1 + (float)((ulong)*puVar1 >> 0x20)`,
  `CONCAT24` en u16sum); el mini rinde torres de bytes extraidos
  sobre `unsigned __int128`. Cortar esto por (b)/(c) sin (a) no
  mueve el censo y arriesga regresiones: se ataca tras la
  infraestructura de temporales/merge de (a).
- Inc. 42 (parcial, sin ganancia de censo; infraestructura de merge
  por storage previa a los frentes 2/3): `_rename_phi_groups`
  reescrito siguiendo merge.cc/linkSymbols de upstream. (Fase 1,
  `mergeOpcode(MULTIEQUAL)`): dos grupos cuyos phis comparten un
  mismo varnode entrante son un solo HighVariable — en memset une
  el x8 de los tiers (G2+G5, entrante compartido del AND e0), en
  memcpy el x8 analogo. (Fase 2, `mergeLinear` especulativo):
  super-grupos con igual (espacio, offset, tamano) y covers
  disjuntos-sin-tocar se fusionan por storage — en memset x10
  (puVar4 tiers 32B+8B), x9 (lVar3 8B+bytes); en memcpy x9/x10/x11.
  El puntero de bytes x8 NO se fusiona con el contador x8: sus
  covers se tocan en el bloque LAB (33|34). (Absorcion): un grupo
  numerado en el mismo componente UF (aristas phi+COPY) y con el
  mismo storage que un grupo coalescido con un parametro ES el
  parametro (strchr2: el phi interno de x0); no consume numeracion
  en el orden de localizacion y su display se asigna tras los
  super-grupos (el plan de bucle fija el nombre del parametro).
  Numeracion por orden de localizacion `VarnodeCompareLocDef`
  ((espacio, offset, tamano, primer vid), register antes que
  unique; el contador se comparte con los temporales perezosos de
  `_resolve_alias` como upstream con assignDefaultNames). En
  memset las declaraciones ya coinciden con vivo salvo el prefijo
  de signo de lVar3 y el temporal uVar6 de la torre (frente 3).
  Ajustes colaterales: `_redistribute_join_phi_assignments`
  resuelve el grupo por (nombre, bloque de join) — dos grupos
  fusionados comparten nombre — y deduplica lineas identicas al
  insertar (la misma asignacion redistribuida desde dos phis del
  mismo HighVariable). El componente UF generico NO fusiona por
  si solo: fib (COPY de rotacion con covers solapados) y
  nested_if (entrante por cadena COPY, covers solapados en el
  bloque de retorno) quedan separados como en vivo; collatz
  (param_1/uVar2 por COPY) tambien. Censo intacto (40/47 exactas,
  47/47 firmas); suite identica al baseline (23/658/288).
  Pendiente sobre esta infraestructura: (b) materializar el AND
  en comparaciones (`param_3 == uVar1`, y la copia `uVar5 = uVar1`
  del tier de 8B, y el `uVar5 = 0` del tier <0x20 que en vivo va
  al contador x11 y no al x8), (c) temporal de la torre del dup
  (`uVar6 = CONCAT17(...)` pre-bucle, reutilizado en [-1]/[1]) y
  split de loads 128b de memcpy con temporales, (d) lanes NEON.

## Inc.43 — merge por tipo (ActionMergeType) + signo SUB/ADD con AND

- Fase 1.5 en `_rename_phi_groups`: emulación de `mergeByDatatype`+
  `mergeLinear` upstream sobre grupos numerados y varnodes de salida
  INT_AND virtuales (entrantes phi). Pila ordenada por bloque de def
  más temprano; gates: mismo tamaño, misma categoría de tipo
  declarado (con cubo `long-sub` para entrantes SUB/ADD con operando
  AND o de grupo alimentado por AND), ancho completo de entrantes,
  rechazo por intersección de spans (raíces vía slice/snapshot/COPY,
  incluidos operandos un nivel de SUB/ADD) y por contacto
  entrante↔bytes. Pre-fusión adyacente del AND en el grupo alimentado
  elegible más tardío. Resultado en `_merge_type_virtuals` →
  `_and_alias_vids` (lecturas del AND se resuelven al nombre del
  grupo fusionado) y re-render por expresión en redistribute.
- Gate fase 1: el entrante compartido debe tener raíz no-implied
  (el AND 249 compartido no fusiona blk22 con blk32 en memset).
- Signo: INT_SUB/INT_ADD con operando directo INT_AND → firmado
  (`lVar3`/`lVar4` en memset/memcpy).
- Redistribute: inserción por addr de la op definidora (mapa
  display→addr vía `_local_display_reverse`) y dedupe conservando el
  plan de mayor addr; casts `(byte)` eliminados renderizando desde
  la raíz completa del AND.
- Censo: 40/47 exactas, 47/47 firmas (sin cambio); suite 23/658/288.
  Partición de memset ya LIVE (uVar5=blk15+blk22, uVar1=blk32+ANDs,
  lVar3=blk27+blk34). Pendiente: uVar6 (torre materializada), orden
  de latch 8B/1B y LAB, sentencia mov `uVar5 = uVar1`, posición de la
  línea de entrada de bucle uVar5, y espaciado de torres (saltos del
  pretty-printer a 80 col aplanados en el corpus).

## Inc.44 — orden STORE-primero, orden de entradas por addr, gate de tipo declarado en fase 2

Tres parches sin cambio neto de censo (40/47, firmas 47/47, suite 23/658/288
idéntica al baseline de inc.43):

- **STORE primero por instrucción** (`arm_print.py`, al imprimir
  `ssa_block.operations`): las ops de una misma `instruction_address` se
  reagrupan poniendo `STORE` primero. En `str d0,[x10],#8` el pcode emite
  el STORE antes que el ADD/COPY del incremento post-indexado; el orden SSA
  local lo invertía y el latch del bucle salía con el incremento antes que
  el store. Ahora `*puVar4 = <torre>; puVar4 = puVar4 + 1;` como en vivo.
- **F2**: en `_entry_lines_here`, sin `rotation_entry_key` las líneas de
  entrada de bucle se ordenan por la addr de la op definidora de su
  `entry_run` (`_loop_back_op(...).instruction_address`).
- **Gate de tipo declarado en fase 2** (`_rename_phi_groups`): el apilado
  por storage exige el mismo `_local_decl_type` del representante; un
  puntero `undefined1*` y uno `undefined8*` ya no comparten local (partición
  de `memcpy_fwd`).

Pendiente (medido con diff por tokens estilo censo en `memset_fwd`):
materializar la torre repetida como `undefined8 uVar6` (solo las mitades
altas de los stores de 128b reutilizan el temporal; las bajas van inline),
la copia `uVar5 = uVar1;` tras el bucle de 32B, el orden del preludio
(`uVar1 AND`, `puVar4`, `uVar5 AND` por addr definidora: las líneas
insertadas llevan hoy addr gruesa 0xf0) y el espaciado de los wraps.
En `memcpy_fwd`: split de loads de 128b (`uVar9/uVar10/uVar11`), la copia
`uVar8 = uVar2;` y la numeración desplazada.

## Inc.45 — copias cross-high, entry_text con alias AND, temporales de torre

Censo sin cambio (40/47, firmas 47/47) y suite idéntica (23/658/288), pero
`memset_fwd` queda a solo 3 puntos de espaciado de wrap de ser exacta:

- **Copias cross-high en redistribute** (`calcMultiequals` upstream): si la
  raíz de un entrante pertenece a otro HighVariable nombrado (grupo phi o
  virtual de mergeType), la asignación se imprime como copia al final del
  bloque predecesor (`uVar5 = uVar1;` tras el bucle de 32B de `memset_fwd`)
  en vez de la expresión en el bloque definidor. Esto además deja de
  colisionar por dedupe con la línea de entrada homónima.
- **`_group_entry_text`**: si la raíz del entrante de entrada es un AND
  aliasado a ESTE grupo, la línea lleva la expresión
  (`uVar5 = param_3 & ...e0;`) y no el nombre del grupo (el truco de
  descarte de `_and_alias_vids` de redistribute, aplicado también a las
  líneas de entrada de bucle; antes el render==nombre hacía saltar la
  línea en la asamblea).
- **Temporales de torre** (`_collect_tower_temps`, tras el renombrado): el
  mismo valor de 16 bytes almacenado ≥2 veces vía puntero de elemento 8
  materializa su mitad alta como local (`undefined8 uVar6` en `memset_fwd`),
  con la definición insertada en el bloque de las hojas por addr al final
  de redistribute; las mitades bajas van inline (la cadena CONCAT de
  Ghidra: la mitad alta es un intermedio real, la baja no). La declaración
  sale por `_stack_var_types` (`undefined8`).

Experimento revertido: gate must-link por entrante compartido en fases
1.5/2 — la partición de `memset_fwd` (blk22 ∈ uVar5, blk32 ∈ uVar1) ya era
la de Ghidra; blk22/blk32 comparten el AND 249 pero son HighVariables
distintos (el entrante de blk22 desde blk21 es la copia cross-high).

Pendiente: puntos de corte del pretty-printer a ancho 100 (Ghidra corta
tras `CONCAT13(`, tras `CONCAT13(param_2` y antes de los paréntesis de
cierre según el caso; mini corta menos). `memcpy_fwd`: split de loads de
128b, copia `uVar8 = uVar2;` y numeración.

## Inc.46 — torres CONCAT como llamadas reales en la ruta PrintC (41/47)

`memset_fwd` pasa a exacta (censo **41/47**, firmas 47/47; suite idéntica
23/658/288). Los 3 cortes de wrap restantes se resolvieron imprimiendo la
torre como lo que es en upstream — una cadena de llamadas
`TypeOpPiece`/`CONCAT{hi}{lo}` (typeop.cc) — en vez de texto opaque:

- `arm_print._render_expr` registra la torre en `render_catalog` (antes el
  texto no tenía entrada y `_expr_from_text` caía a opaque).
- El conversor de `printdoc` convierte una torre pura de bytes
  (`_byte_tower_shape`, espejo de `_render_concat_tower`) en nodo
  `func` `CONCAT{hi}{lo}` recursivo; el resto de CONCAT sigue el camino
  or-tree de siempre. Los breaks pasan a ser los de postsurround de
  upstream (tras `CONCAT13(`, tras `CONCAT13(param_2`, antes de
  `,CONCAT12` y de los paréntesis de cierre).
- `_statement` reclasifica `*ptr = CONCAT...;` como `assign` (antes `raw`,
  ininterrumpible) cuando el RHS resuelve a un func CONCAT.

Pendientes: `memcpy_fwd` (split de loads de 128b en temporales
`undefined8`, copia `uVar8 = uVar2;`, numeración desplazada) y las NEON
(`arrsum`, `dotp`, `fsum`, `arrmax`, `u16sum`).

## Inc.47 — split de LOAD128/STORE128 por `<prefersplit>` + escalado addrtemp (42/47)

`memcpy_fwd` pasa a exacta (censo **42/47**, firmas 47/47; suite idéntica
23/658/288). El mecanismo es el `prefersplit inhalf` de AARCH64.cspec
(q0–q30): Ghidra parte los varnodes q en mitades de 8B tras sleigh, que
emite el LOAD128 entero (`AARCH64neon.sinc` ldp FPR128 =
LOAD128×2+zext). El split upstream (`splitLoad` en prefersplit.cc)
inserta ADD(ptr+8), LOAD-hi, LOAD-lo; el writeback post-index de sleigh
va antes del LOAD.

- Detección emparejada (`_collect_load_split_addr`, antes de
  `_rename_phi_groups`): LOAD128→STORE128 en el mismo bloque, misma
  base raíz tras INT_ADD/SUB, offsets a 16B, bases con `_pointer_info==8`.
  La dirección de la mitad alta se reserva como local puntero
  (`_assign_local_display` antes de numerar grupos: consume el nº1,
  `puVar1` en memcpy) y se suprimen los grupos phi 128b colgantes.
  `_assign_load_split_temps` (tras `_collect_tower_temps`) nombra
  `lo0,lo1,hi1`. Render: `addrtemp = hi_addr; lo0 = *lo_addr; ...`;
  store alto vía `*addrtemp` primero, luego bajo.
- Reorden de retrocesos de bucle: los back-assignments independientes se
  particionan en standalones (orden por `op_line_index` de la def) y
  writebacks de patrón (def en bloque con LOAD/STORE a la misma
  `instruction_address`; al final por storage del grupo:
  register<unique, espacio, offset`); dependientes al final.
- Escalado en `_pointer_rewrite_line`: `puVar1 = puVar7 + -8` ->
  `puVar7 + -1` (aritmética de punteros tipados, opPtradd). El regex de
  asignación ahora tolera y preserva el prefijo `/* addr */` (las líneas
  de `_operation_lines` lo llevan; las de backedge no).
- Entradas COPY de bucle en bloques join con goto (LAB de memcpy_fwd):
  se reordenan entre sus posiciones por storage del HighVariable
  (`puVar3` en x8 antes que `puVar6` en x10), sin tocar el resto.

Pendientes: las NEON (`arrsum`, `dotp`, `fsum`, `arrmax`, `u16sum`).

## Inc. 48–50 — fsum exacta (43/47)

Objetivo del tramo: 43/47 manteniendo 42/47 y la suite en baseline
(23/658/288). Cambios en `arm_print.py`:

- Signo residual en `_local_decl_type`: un local cuyo productor es
  `input − X` con `X` alcanzando un `INT_AND` directo o vía phis de
  unión se declara `long` (`lVar5` en fsum) sin tocar los contadores
  de memcpy/memset. La expansión por phis en `_producer_signedness`
  se probó antes y se revirtió: rompía ambos contadores (42→40).
- Punteros a float: `_float_pointer_internals` en
  `_detect_pointer_locals` + `float *`/`pfVar` en `_local_decl_type`,
  `_local_kind` y `_pointer_rewrite_line` (cola escalar de fsum:
  `pfVar7 = (float *)(param_1 + uVar4 * 4)`).
- Lane-split de cargas vectoriales (`_collect_lane_split`,
  `_assign_lane_temps`, `_lane_root_offset`, `_lane_pieces_expr`):
  par de LOAD128 en el mismo bloque e instrucción, misma base raíz
  con `_pointer_info==8` y offsets a 16B, cuyos usos son solo
  COPYs de lane y `FLOAT_ADD` en el slot 1 (las 8 lanes). Es el
  `ldp q1,q2,[x9,#-0x10]` de fsum leído como 4 cargas de 8B:
  addrtemps de puntero antes de `_rename_phi_groups` (display vía
  `_assign_local_display`, tipo `undefined8 *`), temporal
  `undefined8` de la mitad baja de la 2ª carga tras la numeración
  (`uVar10`), cadena `FLOAT_ADD` + COPYs de lane marcados
  `_implied`, grupos 128b/64b/lane-copy suprimidos y acumuladores
  32b de mismo storage fusionados por la fuerza. Intercept en
  `_operation_lines` (rol 1: `addr_lo=*lo; addr_hi=*hi;`; rol 2:
  `addr_hi2=*hi; temp=*lo;`). Overrides de numeración (`first_byte`
  = vid definidor, emula el seqnum de `VarnodeCompareLocDef`) y de
  bloque de entrada al bloque de la op definidora (el `movi d0,0`
  va en su propio bloque: `fVar9 = 0.0`, con la constante renderizada
  `0.0` para grupos declarados float vía `_group_entry_text`).
  `_lane_pieces_expr` imprime los lanes como `(float)*p` /
  `(float)((ulong)*p >> 0x20)`.
- Entradas de bucle: una entrada cuyo op definidor es COPY en un
  bloque join distinto del bloque de entrada se imprime tras las
  definiciones aritméticas (el `SUB` de `lVar5` antes que el CAST de
  `pfVar7` en el preheader de la cola; el orden por dirección solo
  conservaba 42/47). Retrocesos dependientes del latch: quien lee
  `*P` va antes que el bump `P = P + c` solo si el LOAD usa el
  puntero viejo (la raíz de su dirección es un byte del phi); si la
  dirección es la salida del bump, manda el orden natural
  (strchr2: `param_1 = param_1 + 1; uVar1 = (uint)*param_1;`).
- Elisión de casts: el cast a `ulong` bajo un shift se conserva
  sobre LOADs y sobre variables declaradas `undefinedN` (el mapa de
  `_variable_type_map` se extiende con los locales `undefined*` y
  con `_stack_var_types`, cacheado por tamaño de `_local_display`).
  Un grupo alimentado por ops `FLOAT_*` se declara `float`
  (`fVar9`, no `uint`).

Resultado: **43/47 exactas** (`fsum` cierra el bucle NEON de
suma de floats). Pendientes: `arrsum`, `dotp`, `arrmax`, `u16sum`
(mismo patrón de lanes con saddw/blend y reducciones horizontales).

## Inc. 51 — lane-split entero saddw (arrsum): 44/47

- `_collect_lane_split` admite `kind == "int"`: los usos de las
  8 lanes son `INT_SEXT` (slot 0) en vez de `FLOAT_ADD`; los
  `COPY` de mitad (8B) cuentan como uso válido. Los SEXT y COPYs
  de lane se marcan `_implied`; cada `INT_ADD` acumulador
  (`acc + sext(lane)`) se suprime y su salida se aliasa al grupo
  sintético de 64b de esa lane (mitades de los grupos phi 128b de
  cabecera, creados antes de renombrar; los 128b se suprimen con
  representante en la mitad baja). Intercept en
  `_lane_pieces_expr` (solo cuando los ids son un entrante del
  grupo sintético y no vienen de `_operand_expr`): el retroceso
  del lane imprime `(int)*p` / `(int)((ulong)*p >> 0x20)` vía
  nodo cast `int` de 64 bits (un cast de 32b se promueve con
  `(ulong)(uint)` en el ADD; un sext duplica el cast interno).
- Fusión de la cadena x8 (grupos 64b del storage de la base fuera
  de la cabecera) con el lane bajo v0 por fuerza, con override de
  primer byte en el grupo de bucle de cola; snapshots de salida
  de acumuladores y de las cargas suprimidos. Los joins de salida
  blk32/blk38 se suprimen con representante en el grupo de cola y
  sus statements (COPY constante de la ruta corta y ADD final de
  la reducción) se aliasan a ese grupo y salen de `_implied`/
  `_dropped_statements`: `lVar4 = 0;` en la ruta corta y la
  reducción horizontal tras el bucle, sin `phi(...)`. El contador
  de cola (mismo bloque que el grupo x8 de bucle, escalar 64b no
  puntero) se fuerza con el lane alto de v0 (`lVar7` en vivo).
- Guarda fase 1.5 para lanes enteros: los storages de los lanes,
  de la cadena x8 y de los grupos 64b de la cabecera sintética
  forman un conjunto bloqueado; dos entradas con grupos de ese
  conjunto (o grupos lane por id) solo se fusionan si ya comparten
  raíz UF. Sin ella, contadores y lanes —todos `long` con covers
  disjuntos por bloques— se fundían en un solo super-grupo.
  Categorías `long`/`long-sub` fusionables si un lado es grupo
  lane. El plan de bucle ya no emite líneas de grupos suprimidos
  (en fsum el `split` fallaba y no se notaba). Las entradas lane
  se excluyen de la permutación por storage de entradas COPY
  (orden por seqnum de la definición).
- `_producer_signedness`: `INT_AND` hereda el signo de un
  operando parámetro sin signo (`uVar8 = param_2 & ~7`, antes
  `long` por el fallback del tipo de retorno). El temporal lane
  pre-registra `undefined8` en `_stack_var_types` antes de
  numerar (`uVar16`, no `lVar17`) y `_local_decl_type` consulta
  ese mapa por nombre interno.

Resultado: **44/47 exactas** (`arrsum`). Pendientes: `dotp`
(productos `(long)(int)*p * (long)(int)*p` por lane), `u16sum`
(lanes de 16b con `& 0xffff`), `arrmax` (blend NEON y
`NEON_ext`, fuera del patrón de lanes 32b). Suite en baseline:
23 failed / 658 passed / 288 subtests.

## Inc. 52 — lane-split con productos (dotp): 45/47

- `_collect_lane_split` admite varios planes (dos pares de
  `LOAD128` en bloques distintos, uno por array): se quita el
  corte tras el primer plan. Los `INT_ADD` acumuladores con
  `MULT(sext, sext)` cuentan como acumuladores lane (el MULT
  queda implied); los grupos sintéticos se crean una sola vez y
  se comparten entre planes vía caché por storage, pero la
  cadena x8 solo se ancla en el primer plan (el segundo tiene
  otra base). Displays de addrtemp diferidos tras la detección:
  con dos planes enteros el orden es entrelazado
  (`lo1,lo2,hi1,hi2,hi2_2,hi2_1`, el orden de offsets `unique`
  de upstream). Temporales lane en orden inverso de plan
  (`uVar21` es el del segundo par).
- Intercept de producto: `acc + (long)(int)lane1 * (long)(int)lane2`
  con cast interno de 32b real (con 64b el externo se elide).
  Los grupos sintéticos se registran al crearlos: el bucle de
  supresión de snapshots del segundo plan no debe suprimirlos.
- `_operation_expr` colapsa `sext(trunc(sext(x)))` al ancho de x
  (identidad del `ldrsw` escalar): la cola imprime
  `(long)*piVar12 * (long)*piVar14`, no
  `(long)(int)(uint)(long)*p`. Las semillas del walk implied de
  la cadena x8 ya no exigen storage de acumulador lane (el ADD
  de cola con MULT quedaba sin implied y su statement salía con
  temporal huérfano).

Resultado: **45/47 exactas** (`dotp`). Pendientes: `u16sum`
(lanes de 16b, tres fases, CONCAT24 de upstream) y `arrmax`
(variables 128b como arrays `undefined1 [16]`, blend y
`NEON_ext`). Suite en baseline: 23/658/288.

## Inc.55 — informes de progreso porcentual para procesos largos

- Nuevo `minighidra/progress.py`: `ProgressTracker` (fases ponderadas,
  porcentaje monótono 0..100 con emisión por cambio de entero e
  intervalo mínimo), `StderrProgress` (barra `\r` en tty, líneas por
  hito fuera de tty) e `iter_progress` para bucles propios largos.
- `Analyzer(..., progress=None|callback|tracker)`: en x86 se declaran
  índices/desensamblado (sub-progreso por bytes)/resincronización/
  cadenas/semillas/funciones/patrones/tablas/punto fijo; en ARM,
  desensamblado (bytes)/tablas de salto/semillas/prólogos/funciones.
  Sin callback el coste es nulo y el comportamiento, idéntico.
- CLI: `--progress` muestra la barra en stderr durante el análisis.
- Tests: `tests/test_progress.py` (9). Suite: 23 failed (baseline),
  667 passed. Censo ARM intacto: 47/47.

## Inc.56 — modo CMP integrado (comparación diferencial vs Ghidra)

- Nuevo `minighidra/compare.py`: `load_reference` (JSON `{nombre: texto}`,
  `{nombre: {ghidra, arch, hex, symbol, stub}}` o lista), `run_cmp`
  (modo binario por símbolo con `print_function`, modo fixtures con ELF
  mínimo vendorizado de `tools/make_elf.py` + `pseudocode`, como el
  runner s33), `compare_texts` (exacto/sig/body sin espacios; la verdad
  puede repetir el prototipo `proto; proto {…}` como en el corpus ARM),
  `format_report` (formato `.cmp.txt`) y `format_summary` (estilo censo).
  Veredictos: IDENTICO / DIFIERE / EXCEPCION / NO-FUNC. Acepta
  `progress` (inc.55) sobre el bucle de casos.
- CLI: comando de consola `cmp <ref.json> [--show] [--output archivo]`
  y flag `--cmp <ref>` en `main()` (sale 0 si todo es IDENTICO, 1 si no).
- Verificado: corpus ARM por el nuevo modo = 47/47; fixture histórico
  s32 `h_add_edx_slot2` = IDENTICO; ELF de fixture byte-idéntico al de
  `tools/make_elf.py`.
- Tests: `tests/test_cmp.py` (13 nuevos).

## Inc.57 — censo de variantes (BE / ARM32 / Thumb / -O0/-O3/-Os / PE) y binario real

- Corpus de variantes compilados con zig cc desde `corpus.c`
  (`evidence/arm/build_variants.py`, `stubs32.c`): `-O0`, `-O3`, `-Os`,
  `aarch64_be`, ARM32, Thumb, PE ARM64; verdad viva de Ghidra 12.2 con
  `evidence/arm/live_dump.py` (`*_live.json`). Ojo: `-mthumb` con
  target `arm-linux-gnueabihf` es ignorado por zig 0.17 (resultado
  byte-idéntico a ARM32); hace falta el target `thumb-linux-gnueabihf`.
- **Loader ELF BE**: verificado en vivo que Ghidra 12.2 lee las
  palabras de código de un ELF `aarch64_be` como little-endian en
  fichero (zig emite así pese a `EI_DATA=2`; un fichero con palabras
  ya en orden BE da `halt_baddata`, y el ELF mínimo BE con palabras
  LE decodifica `return 1`). El mini normaliza igual solo para ELF
  (`arm_backend.py`: invierte cada palabra de 4B antes de decodificar
  si `format == "ELF"`; los raw BE no se tocan).
- **Offsets de registro BE en SLEIGH** (`sleigh.py`): en
  `AARCH64:BE` los offsets cuentan desde el byte más significativo
  (`w0` en `x0+4`, `s0` en +28); el heritage usa la numeración LE.
  Mapa LE↔BE por nombre de registro + espejado aritmético por grupos
  (registros maximales) para piezas sin nombre (COPY de cerado de
  lanes). Sin esto, floats y torres de bytes salen invertidos.
- **Cadenas de sp** (`arm_print.py::_force_sp_chain_implied`): los
  `INT_SUB` intermedios de un prólogo (`push {fp,lr}` en ARM32) salían
  de `_implied` por el tope de tamaño y materializaban líneas
  fantasma (`iVar1 = (entry_sp - 4) - 4;`). Se fuerzan implied tras
  el tope si el árbol es add/sub de constantes sobre `entry_sp` y
  todos sus usos son aritmética de direcciones o LOAD/STORE/COPY.
- **Retorno ancho ARM32** (`arm_infer.py`): el cspec declara solo `r0`
  como salida (maxsize 4); que `r1` esté definido en algún sitio no
  prueba un par `r0:r1` de 64 bits (fib/bitmask/loadfields: Ghidra
  imprime `int`). Sin firma externa, retorno escalar de `r0`.
- Censos (EXACTO=sig=body salvo indicación): `corpus.elf` (-O2 LE)
  47/47; `-O3` 47/47; `-O0` 8/47 (sig 11/47); `-Os` 1/3 (anomalía:
  Ghidra solo reporta 3 funciones); BE 39/47 (sig 47/47; quedan 8
  cuerpos donde la verdad BE difiere de la LE); PE ARM64 24/47
  (sig 33/47); ARM32 4/68 (sig 14/68); Thumb 4/68 (sig 15/68).
- **Binario real**: censo sobre `/lib/x86_64-linux-gnu/libz.so.1`
  (verdad viva: 146 funciones): EXACT 1/146, sig 20/146, body 2/146,
  0 excepciones. El cuello x86 es el formateador (cabecera
  experimental, `goto **`, `phi("95d5498d",…)`), no el análisis.
- Tests: `test_arm.py` actualizado a la evidencia viva (par r0:r1 ya
  no se infiere; muestra BE del ELF mínimo con palabras LE como las
  emite zig). Suite: 23 failed (baseline), 680 passed.

## Inc.58-66 (cierre de la sesion de 1 h)

- inc.58: punteros +0 en ARM32 (`_is_zero_offset_add` -> `loadfields` `int *`)
  y firmas vec/float ARM32 (consumo no-RETURN + pares anchos); `call_ext`,
  `faddf` exactos.
- inc.59: signo de parametros ARM32 solo-32b (`_value_is_unsigned` con
  precedencia de comparacion firmada, `_sign_compare_precedence`).
- inc.60: guarda de par ancho sin cortocircuito (fallthrough escalar);
  `glob_inc` ARM32 -> `void`.
- inc.61: retorno float manda sobre entero parcial (`_prefer_float`).
- inc.62: accesos offset-0 acumulan offset neto (solo 0 tipa puntero),
  pointee float/double, puerta de puntero fuera de `observed`; `fsum` exacta.
- inc.63: `fsel` ARM32 exacto: ancho float sin ops productoras =
  `default_width` (s0=4, no la hermana s1 del snapshot) y phi de seleccion
  raiz-en-inputs aporta sus offsets (`param_3`); el acumulador NEON de
  `arrsum` no cuenta (entrante interno).
- inc.64: regla LZCOUNT/POPCOUNT a cualquier ancho -> `clz2` `undefined4`.
- inc.65: load de 1 byte comparado solo con igualdad y sin sext tipa
  `byte` unsigned (strchr2 LE). La variante ARM32 (`cmp` con flags
  LESSEQUAL/SBORROW) queda `char`: su discriminador frente al fixture
  `char *` de s34 (mismos terminales {INT_SUB, INT_LESSEQUAL, INT_SBORROW},
  zext sin sext) no se cerro en esta sesion; el intento con "partner no
  constante" salio invertido en ambos casos y se revirtio.
- Censos verificados (frente a verdad viva Ghidra 12.2, modo CMP):
  LE -O2 47/47; LE -O3 47/47; BE 39/47 (sig 47/47, cuerpos DIFIERE:
  arrmax, arrsum, dotp, fsum, loadfields, memcpy_fwd, memset_fwd, u16sum);
  PE 24/47 (sig 34/47); -O0 8/47 (sig 12/47); ARM32 9/68 (sig 27/68 con el
  parche byte LE; body 13/68); Thumb 8/68 (sig 27/68, body 11/68);
  libz.so.1 x86: EXACT 1/146, sig 20/146, body 2/146, NOFUNC 9, EXC 0.
- Anomalia -Os CERRADA como artefacto de build, no del mini: zig cc -Os
  descarta las 47 funciones no referenciadas (ELF sin .symtab, .text de
  3 funciones); ni `--no-gc-sections` ni `-Wl,-u,<func>` retienen el
  codigo con el linker ELF propio de zig 0.17. El censo -Os (1/3) mide
  ese binario recortado; regenerarlo exige retencion forzada en el
  enlazado (p. ej. tabla root en corpus.c) o ld externo.
- Abiertos al cierre: retorno `atomic_cas` ARM32 (walk de hojas: el DFS
  por ancestros acierta ARM32 pero rompe LE `void`->`long`; falta el
  discriminador ZEXT-de-widening), signo de retorno `fib`, arrays
  `arrsum`/`dotp`, PE (retorno ancho fantasma `call_ext`, tipos puntero),
  cuerpos -O0, formateador x86 (cuello en binarios reales).
- Censo final re-ejecutado al cierre (HEAD `cc2dc8c9`, 26 s, corpus sin
  libz): LE -O2 47/47, -O3 47/47, -Os 1/3, -O0 8/47 (sig 12/47),
  BE 39/47 (sig 47/47), PE 24/47 (sig 34/47), ARM32 9/68 (sig 26/68,
  body 13/68), Thumb 8/68 (sig 27/68, body 11/68).
- Hallazgo de cierre: `run_cmp` sobre libz.so.1 x86 no termina en
  900 s (el `Analyzer` del corpus es rapido en las 8 variantes, <1 s
  cada una); el cuello esta en el analisis/formateo x86 de alguna
  funcion real. Pendiente: timeout por funcion en el censo x86.
- Precision inc.67: el `Analyzer` sobre libz.so.1 termina en ~1 s
  (232 funciones); el cuelgue >900 s esta en el decompilado/impresion
  por caso de `run_cmp` sobre alguna funcion x86 concreta.
- inc.133 (cierra -O0 47/47): atomicos -O0 exactos (`atomic_cas`,
  `atomic_add`). Piezas: (1) fix gototype en printc.emit_block_if (usa
  `bl.get_goto_type()` en vez de F_GOTO_GOTO fijo: `break` correcto);
  (2) en `_collect_implied_values`, LOAD de slot implicado directo sin
  cover check (equivale a RuleLoadVarnode->COPY: fuera el fantasma
  `uVar3 = param_3`); (3) `_peel_boolean_expression` suma rama `and`
  con constante 1 -> peel del otro lado (`return iVar1 == iVar2`);
  (4) `_load_pointee_type.collect` sigue LOADs de slot hasta el store
  alcanzante (declara `int`, no `uint`); (5) renumeracion hibrida de
  temporales (`_renumber_loc_temps` al final de build): solo si TODOS
  los representantes son `unique`, ordena por (offset, size, deftime)
  de la instancia representativa (clausura por COPYs/slices/grupos:
  `_locrenum_instances`) y reasigna 1..N sin huecos — mata el
  desfase por el LOAD fantasma muerto que consumia el contador 1;
  el resto de corpus queda intacto por el gate; (6) coalescencia
  bool `_coalesce_dead_bool` (emula Merge::mergeByDatatype,
  merge.cc:359): un INT_EQUAL(SUB,0) que solo alimenta una cadena
  bit-test -> CBRANCH se fusiona con un CALLOTHER bool muerto
  (atomic_add: `bVar3 = iVar1 == local_18;` materializado);
  (7) printc: fallback de `_if_condition_flipped` cuando
  `fallthrough is None` (borde interno) y regla en
  `_canonicalize_condition_node`: `ne(boolvar,0)` -> var pelada.
  Censo: LE -O2/-O3 47/47, -O0 47/47, -Os 1/3, BE 39/47, PE 25/47,
  ARM32 16/68, Thumb 14/68. Tests: 680 passed, 23 fallos
  preexistentes identicos al baseline (verificado con git stash).
  Nota: en artifacts.text aun se ve `(uint)(uchar)cVar3 != 0` en el
  while de los atomicos; la ruta documento (print_function, la del
  censo) imprime `cVar3 != '\0'` como LIVE.
- inc.154: puerto fiel de RuleShift2Mult (ruleaction.cc:3654) en
  `_operation_expr`: INT_LEFT por constante que alimenta/mediante
  INT_ADD/INT_SUB/INT_MULT imprime como multiplicacion por 1<<shift.
  Neutro en censo (Thumb __clzsi2 ya imprime `param_1 * 2`; sig y la
  torre de flags siguen abiertos).
- inc.155: bytes de flags (NZCV) que entran a un bucle ya no se hacen
  explicitos en el pase de loop-entry (`_is_flag_def`: compares/BOOL/
  COPY recursivo/phi de flags): el descarte de `_implied` dejaba el
  guard leyendo una var sin asignar (`if (!!cVar7)` en
  arrmax/arrsum/dotp/u16sum, `!!bVar5` en memset_fwd); ahora expande
  (`4 < param_2`, `0xf < param_3`) como LIVE.
- inc.156: los grupos phi NZCV no emiten linea init, asignacion de
  retroceso ni linea por defecto de diamante (`_run_is_flag` en los
  tres emisores): sin esto aparecia `cVar7 = 5 <= param_2;` espuria.
  Censo intacto: ARM32 46/68, Thumb 43/68, LE 47/47, BE 40/47,
  PE 27/47, -O0 47/47; tests 680 passed / 23 fallos preexistentes.
  Nota: una generalizacion de la condensacion de condiciones
  (atravesar COPY/NEGATE multi-uso) se probo y revirtio: rompia
  signum (el compare alimenta el AND del setgt -> ZEXT -> RETURN, y
  `_uses` no registra los flujos de return-sites) y atomic_add.

- inc.157: tipos LLP64 para arm64_win (I64 longlong/ulonglong en
  arm_print/printdoc/arm_infer); PE storefields exacto. PE 28/47.
- inc.158: call args directos solo si def-por-variable del slot y
  64 bits; ancho declarado del grupo de resultado de call por usos
  de bytes; PE call_ext exacto. PE 29/47.
- inc.159: conteo de usos solo CALLIND (directos rompen
  __aeabi_idivmod); cast  en printc para call_fp. PE 30/47.
- inc.160: concat de dos piezas en printdoc como CONCAT{hi}{lo}
  (solo ruta ARM, undefined_loads); PE mkpair exacto. PE 31/47.
- inc.161: INT_SUB multiuso con usuario de datos no-compare se
  materializa en PE (writeback impl.), PE absdiff exacto. PE 32/47.
- inc.162: cast con signo para lecturas parciales (trunc de var
  ancha) en compares con signo de _BINARY_OPS: ((int)param_1 != 0).
- inc.163: nombres de los casts de cobertura en printdoc segun
  datamodel PE (ulonglong); set de tipos del shift incluye
  ulonglong/longlong: PE bitmask exacto. PE 33/47.
- inc.164: veto de coalescencia por ancho de compare (solo
  arm64_win: el cbz de 32 bits sobre phi de 64 no fija el entrante;
  LE conserva el veto uVar1=0); cast de extension win64 en el
  entrante del diamante (ulonglong, sin tocar or-trees de concat);
  BlockIf sobre cuerpo sin statements no se emite si el join ya
  trae el pliegue textual del diamante: PE early_ret exacto.
  PE 34/47; resto intacto; tests 680/23.
  Pendiente loadfields PE: subscript con parentesis corrupto y
  casts de extension en vez de subindices tipados: ruta ptradd
  de printdoc/printc en win64 (el arbol SSA es sano, probe76).

- inc.165 (sin cambio de censo; prepara __aeabi_ldivmod/uldivmod
  ARM32): (1) el ancho declarado del resultado de un CALL es el
  completo del grupo si todos sus bytes se consumen aunque sea por
  mitades de 32 bits (antes maximo operando: `uint` en vez de
  `ulonglong uVar3`); (2) _locrenum_instances ya no aborta con
  raices call_return (instancia desde el storage del valor) ni con
  trunc SUBPIECE de un unique (sigue al unique de entrada, como el
  COPY a registro): la renumeracion da el orden LIVE
  (lVar1 producto, uVar2 trunc, uVar3 call).  Bqueo restante de
  ldivmod: formas de cast de pieces en el render del motor
  compartido (`(ulonglong)(uint)param_3` vs `(ulonglong)param_3`,
  `(ulonglong)(uint)(uint)uVar3` vs `uVar3 & 0xffffffff`,
  `(uVar3 >> 0x20 & 0xffffffff)` vs `(int)(uVar3 >> 0x20)`,
  `(uint)uVar3` vs `(int)uVar3`, `(uint)(lVar1 >> 0x20)` vs
  `(int)((ulonglong)lVar1 >> 0x20)`): arboles en _pieces_expr
  (extract/trunc/cast uint de slices de vars anchas).
- inc.166: formas de cast de slices de 64 bits en
  _strip_redundant_casts (arm_print, hilo u64_name desde
  _i64_type_name(self.bits, False, self._cc_name())): zext64 de
  trunc32 de var64 -> `uVar3 & 0xffffffff`; zext64 de var estrecha
  -> un solo cast (`(ulonglong)param_3`, solo 64 bits: por debajo
  manda la extension implicita de cast.cc y convertir rompia
  test_stack_slot_type_resolves_by_use); trunc32/extract-hi de var64
  bajo mul32 -> `(int)x` / `(int)(x >> 0x20)`; cast uint de
  lshr64(var,32) -> `(int)((ulonglong)x >> 0x20)`.
  ARM32 __aeabi_ldivmod y __aeabi_uldivmod exactos. ARM32 48/68
  (sig 66/68); Thumb 43/68 sig 63/68 (su ldivmod difiere mas:
  params undefined4 + CONCAT44, sin tocar); LE 47/47; PE 34/47
  sig 47/47; BE 40/47; -O0 47/47; tests 680/23.
- inc.167 (sin cambio de censo; prepara el mis-fold de retorno
  predicado): el veto de coalescencia de _edge_fixes_const ahora
  atraviesa la torre de flags ARM32/Thumb: desenvuelve tambien COPY
  tras los BOOL_NEGATE y _derives_from_param sigue slices/snapshots,
  COPYs y el primer operando del INT_SUB de flags (`subs r0,r0,#0`
  de cmp/tst, storage unique sin writeback: ahi cortaba
  _flow_param_name, probes 97-101). early_ret ARM32/Thumb ya nombra
  temp como LIVE, pero el structurador aun emite dos diamantes con
  temp de flags (`bVar3 = param_1 == 0; uVar1 = 0;
  if (param_1 != 0) { uVar1 = uVar2; } if (bVar3) { uVar1 = 0; }`)
  en vez del if/else limpio con la carga inline. Censo y tests
  identicos a inc.166.
- inc.168 (sin cambio de censo): el seguidor del veto tambien
  desciende por el primer operando de INT_EQUAL/INT_NOTEQUAL (el
  byte de flags Thumb es COPY de otro EQUAL: la torre compara el
  resultado de un EQUAL contra 0); early_ret Thumb ya nombra temp
  como LIVE. Bloqueo unico restante del retorno predicado: el
  structurador emite dos diamantes con temp de flags y no inlinea
  la carga del entrante, en vez del if/else de LIVE.
- inc.169 (sin cambio de censo): gate fino de
  _materialize_multiuse_compares: solo materializa si algun camino
  a CBRANCH pasa por BOOL_AND/OR/XOR (movcc de signum); early_ret
  ARM32/Thumb inlinea la condicion. Resta el merge de diamantes y
  el inline de la carga en el structurador.
- Causas raiz pinneadas (sin arreglo aun): (a) mis-fold de retorno
  predicado en early_ret ARM32, __ctzsi2 Thumb y strchr2 Thumb:
  `bVarX = cond; VAR = 0; if (VAR != 0) {...} if (bVarX) { VAR = 0; }`
  en vez del if/return limpio; desde inc.167/168 el veto ya no coalesce
  el phi con el parametro en ARM32/Thumb (temp como LIVE), pero el
  structurador no colapsa los dos diamantes anidados ni inlinea la
  carga del entrante; en PE si coalesce y ya es exacto. Resto del mis-fold (probes 90-105): el bVar temporal sale de
  _materialize_multiuse_compares (arm_print def 18054), que
  materializa compares con >=2 CBRANCH consumidores; desactivarlo
  inlinea la condicion en early_ret pero cuesta signum ARM32+Thumb
  (censo 47/42, revertido). Caminos a CBRANCH (probe105): signum va
  por COPY/INT_EQUAL/BOOL_AND y COPY/INT_NOTEQUAL (movcc) y LIVE si
  materializa bVar1; early_ret va solo por COPY/BOOL_NEGATE (guard)
  y LIVE inlinea. Gate fino (inc.169): materializar solo si algun
  camino pasa por un combinador booleano (BOOL_AND/OR/XOR; el
  INT_EQUAL de la torre de flags Thumb queda fuera, probe106
  variante B: inc.169), no si todos son cadenas puras
  COPY/BOOL_NEGATE/EQUAL.
  Ademas _diamond_phi_lines (def 4778, caller 16042) no inlinea la
  carga del entrante (`uVar1 = uVar2` vs `*param_2`; LOAD de blk4,
  partes 89-92) ni fusiona los dos diamantes anidados en el
  if/else de LIVE; strchr2 Thumb comparte familia (bVar4 mas
  diamante `if (bVar4) { param_1 = 0; }`). La carga del entrante ni siquiera es candidata a implied
  (probe107: partes 89-92 fuera de _implied/_implied_candidates;
  unico usuario el SSAPhi del join) y el caller del diamante
  (16042) suprime los statements del bloque rama sin reemitir la
  definicion dentro del if: `uVar2` queda declarado y sin asignar.
  Arreglo esperado: inlinear en el if la expr del run cuando su op
  definidor vive en la rama, o emitir los statements definidores
  de la rama dentro del if. El phi de loop de strchr2 Thumb (uVar2, blk9) tampoco coalesce
  con param_1: _phi_group_param_coalesce (def 5829) retorna None
  para phis de bucle (la cabecera alcanza un entrante) y el naming
  de loop va por _loop_phi_plan (def 13879) mas el merge por
  storage de _rename_phi_groups (def 6043), que lo rechaza porque
  su entrante de entrada son las slices del diamante blk5 (covers
  solapados); en ARM32 strchr2 si coalesce y es exacto. En __ctzsi2 Thumb el entrante de entrada del phi de loop
  uVar2 (blk10) son las slices vid1.. del phi blk7 (kind=phi):
  se renderiza `uVar2 = iVar3` con iVar3 sin asignar en ninguna
  sentencia (probe119), misma familia de supresion de
  definiciones de la carga del diamante. En collatz_steps
  ARM32 el phi de loop si coalesce con param_1 (blk6) pero el
  structurador emite guard mas do-while con temporal de siguiente
  valor (uVar4) en vez del while con asignacion en la condicion
  de LIVE (`while (uVar1 = param_1, uVar1 != 1)`): misma familia
  de plegado del structurador (probes 118/121).  (b) torre de flags
  NZCV sin colapsar a compare semantico: fib ARM32/Thumb
  (`cVar6 && (byte)(byte)(iVar3 != 1)` vs `1 < uVar2`), (probe118: grupo
  flag de 8 bits cVar6 en la cabecera blk7, inblk (6,12); la cond
  del latch es BOOL_AND(INT_LESSEQUAL(0,contador),
  NOTEQUAL(contador,1) con doble zext): colapsarla a SLESS es
  cover/intersect de flags NZCV, no un rewrite local; y aun asi
  quedan los temps extra iVar2/iVar5 y el orden de statements),
  __clzsi2/__clzdi2 (condicion + sig uint: probe109, los inputs
  directos de param solo alimentan COPY/INT_LESSEQUAL/INT_SBORROW/
  INT_SUB de la torre; el compare unsigned del latch llega por
  slices y _value_is_unsigned (arm_infer:3800) decide signed por
  precedencia de signo (_has_signed_compare_evidence, arm_infer:
  3961: un INT_SLESS/SLESSEQUAL sobre derivados via SUB/COPY en la
  torre anula la evidencia uint del latch; en fib el SLESS es
  directo sobre el parametro y vale int, en __clzsi2 solo sobre
  derivados de la resta. Probes 110-112: los hits firmados de
  __clzsi2/__clzdi2/fib/absdiff van todos por trails INT_SUB; el
  SUB de los clz es de flags (param-const) y el de absdiff var-var,
  y fib conserva via INT_ADD. Ignorar en la precedencia los SLESS
  sobre derivados de SUB-con-constante fue neutro (sig de los clz
  sin cambiar; censo y tests identicos) y se revirtio: el bloqueo
  esta en otro punto de la decision de tipo del parametro (la
  evidencia uint del latch via phi de bucle no alcanza, o manda
  _load_rooted_signed_compare). DBG (probes 112-114): la llamada
  de param_1 (prec=True) da _uint_ops=[] incluso con descenso a
  profundidad 3: la evidencia uint del latch no se alcanza (el
  descenso profundo no cruza el slot derramado como si hace el
  cierre principal, y el INT_LESSEQUAL directo de la torre
  (@17, [const, param]) ni siquiera entra en _direct_ops pese a
  estar en _UINT_INPUT_OPCODES: lo filtra el requisito de uso
  semantico de _user_opcodes (arm_infer:3733; su salida solo
  alimenta BOOL_AND de flags hacia CBRANCH). fib tiene la misma
  torre @17 y LIVE lo tipa int: el discriminador real opera a
  nivel de merge/writeback de varnodes, no de forma del compare.
  La precedencia
  refinada si apaga signed_ev pero sin uint_evidence no decide
  nada. Proxima sesion: dar forwarding de slot al descenso
  profundo o trazar el filtro de _user_opcodes) y __ctzdi2
  (`(uint)(byte)(byte)(param_2 & 1) << 0x1f` + estructura
  if+do-while vs while).  (c) BE solo se mueve con NEON
  (arrmax/arrsum/dotp/fsum/u16sum/memcpy_fwd/memset_fwd).

Inc.170 (2026-12-31): firmas de __clzsi2/__clzdi2 corregidas en ARM32+Thumb y collatz_steps en Thumb. Censo: ARM32 sig 68/68 EXACT 48/68, Thumb sig 66/68 EXACT 43/68 (solo faltan __aeabi_ldivmod/__aeabi_uldivmod, aparcados), PE 34/47 sig 47/47, LE 47/47, BE 40/47 sig 47/47, -O0 47/47; pytest 680/23 sin cambios. Dos cambios en arm_infer.py: (1) el descenso uint profundo de `_value_is_unsigned` acepta compares de torre INT_LESS/INT_LESSEQUAL con operando constante aunque `_user_opcodes` los filtre por uso semantico (la torre @17 de los clz, [0,param], solo alimenta BOOL_AND de flags); (2) `_has_signed_compare_evidence` reescrita con seguimiento de derivados limpios (cruzar un INT_SUB con constante ensucia: los derivados de flags no cuentan por la via limpia, que conserva fib via ADD y absdiff via SUB var-var) y escaneo SLESS directo sin el filtro ciego de `_user_opcodes`. Sobre derivado de flags, `_sless_is_real` cuenta el SLESS solo si: su byte muere (solo COPYs/slices) y el padre es INT_SUB sobre el parametro restando cero (early_ret/nested_if: hermano del `cmp param,#0`, LIVE int; collatz Thumb cuelga de SUB(#1) y no cuenta), o >=2 INT_EQUAL/INT_NOTEQUAL golpean el byte con padre INT_SUB(param,#c) de cualquier constante (signum: EQUAL+NOTEQUAL ARM32, 4 hits Thumb; fsum: 2 NOTEQUAL desde SUB(#1)), o la cadena alcanza una op de datos. Los SLESS de contador de __clzsi2 (padres ADD/COPY/LEFT) y el hermano vivo de un solo EQUAL/hacia CBRANCH quedan fuera. Probes 122-133 descartaron: uso semantico generico (no distingue signum de clz@20), un solo hit EQUAL (Thumb clz @13/@80 tienen exactamente 1), y constante cero tambien en la via EQUAL (rompia fsum). Pendiente colateral detectado hoy: PE loadfields imprime subindices malformados (`*param_1 + 4)`); zona printdoc `_subscript_address`/ptradd.
Lead PE loadfields (probes 134-139, sin fix): el render_catalog del builder es texto bien formado (`*(undefined4 *)param_1 + *(undefined4 *)(param_1 + 4) + (uint)(long)*(undefined2 *)*(param_1 + 8) + ...`); el garble `*param_1 + 4)` nace en la re-renderizacion del ExpressionConverter de printdoc al convertir el _Expr del load#2 (puntero add(param_1,4)): se pierden el cast `(undefined4 *)` y el `(` inicial pero queda el `)` final. Ni printc._dispatch_ast ni op_load intervienen (el statement llega como opaque con text ya renderizado). Aunque se arregle el parentesis, el cuerpo exacto exige ademas `(short)param_1[2]` y `(int)*(char *)((longlong)param_1 + 10)` de LIVE frente a los casts undefined2/1 del builder: trabajo de sesion completa en printdoc (ExpressionConverter._convert/_subscript_address + sintesis de texto), no un one-liner.

Inc.171 (2026-12-31): PE loadfields exacto (PE 35/47 sig 47/47); ARM32/Thumb/LE/BE/-O0 y pytest (680/23) sin cambios. Tres arreglos: (1) el regex de `_strip_typed_pointer_load_anywhere` (arm_print, solo arm64_win) casa ahora puntero entero (`var` o `(var)`) tras el cast undefinedN; antes consumia el `(` de `(param_1 + 4)` y dejaba el texto desbalanceado `*param_1 + 4)`. (2) `_render_expr` registra el texto post-transform (renombres long->longlong y strip, solo en el bloque arm64_win) en el render_catalog: sin esto el texto del statement desincronizaba de la clave del catalogo, `_expr_from_text` caia a opaque con el texto crudo del builder y se saltaba todo el render del conversor (subindices incluidos); con la clave resincronizada salen `param_1[1]`/`(short)param_1[2]` de `_subscript_address`. (3) El conversor colapsa trunc(sext(x)) a sext al ancho del trunc cuando el interior cabe en el (espejo del colapso zext(zext) ya existente; el sext intermedio a 64 bits de AArch64 imprimia `(uint)(longlong)(short)` donde Ghidra imprime el cast unico `(int)(short)`). Sondeo de los PE restantes: nested_if difiere solo en tipo uint del phi mergeado + orden de renumeracion (clave global, no tocar); strlen2/strchr2/collatz_steps/fib son familia structurator (phi de condicion de bucle, latch) ya conocida en ARM32.

- Inc.172 (HEAD): Thumb `divconst` exacto (+1: Thumb 44/68). Causa raiz en dos
  pasos: (1) `_operand_expr` creaba constantes con `bits=0` cuando el destino
  no tenia ancho (ramas ZEXT/SEXT/SUBPIECE); `_zero_extend` las enmascaraba
  con `_mask(0)==0` -> la torre magica (`movw/movt` + SHL16 + OR) colapsaba a
  `const(0)` y el MULT desaparecia. Fix: la constante conserva su ancho
  natural del operando SSA (`bits or operand.size_bits`). (2) El gate de
  `RuleSignShift` (`INT_RIGHT(V,bits-1)` en aritmetica) solo miraba usuarios
  directos; en Thumb el shift alimenta un COPY antes del ADD final. Nuevo
  `_output_user_opcodes_through_copies` sigue cadenas COPY (en Ghidra
  `RuleCopy` lo elimina antes que RuleSignShift). Interaccion: al disparar
  RuleSignShift en LE/PE/BE, el segundo sumando del patron div7 pasa de
  `lshr(X,31)` a `mul(ashr(X,31),-1)`; `_magic_div7_operand` acepta ambas
  formas. Censo: Thumb 44/68, ARM32 48/68, PE 35/47, LE 47/47, BE 40/47,
  O0 47/47; pytest 680/23/288 sin cambios.
- Leconnes de la hora (descartados, no reintentar sin maquinaria nueva):
  `__aeabi_dcmpgt`/`__aeabi_fcmpgt`/`fsel` = torre de flags FPSCR completa
  (FLOAT_LESS desde `vcmp; vmrs`); el `return phi(0, 1);` de MINI sale de
  colapsar el diamante, y el mecanismo C++ de Ghidra no esta en condexe ni
  en printc (sin handler MULTIEQUAL) — es el flag-cover, familia dura.
  Thumb `__clzsi2` queda a una linea: MINI `0xffffffff < (int)param_1`
  (fiel al `cmp.w #-1; bgt`), Ghidra `param_1 < 0x80000000` (representante
  unsigned del byte NZCV via `Cover::intersect`, cover.cc:269). PE
  `nested_if` = solo numeracion/signo (Ghidra numera el var definido
  segundo como iVar1 en arm64_win; LE normal) — orden global, riesgoso.
  `d2f` ARM32/Thumb = artefacto de prototipo del corpus (doble en d0,
  params undefined4 en r0:r1 -> Ghidra CONCAT44). `i2f` = userop
  `VectorSignedToFloat` + torre SUB84 de MINI.
- Inc.173 (HEAD): Thumb `__clzsi2` + `__clzdi2` exactos (Thumb 46/68). El
  latch `bgt` de `cmp.w x, #-1` se renderizaba `0xffffffff < (int)x`
  (fiel al SSA) pero Ghidra imprime `x <u 0x80000000`. Discriminador:
  la constante del `sle` antes de canonicalizar — const -1 (desde
  `SUB(x,-1)`, fold `_fold_neqv` + `_fold_ne_and_le_to_less`) ->
  `ult(x, 2^(w-1))`; const 0 (desde `SUB(x,0)`, p.ej. el guard de
  `__clzdi2` y `absdiff`) -> `_canonicalize_condition` produce
  `slt(-1, x)` y Ghidra lo conserva. Fix acotado en
  `_fold_ne_and_le_to_less` (decompiler.py): caso `sle(const(-1@w), x)`
  -> `ult(x, 1<<(w-1))`. Sin regresiones: ARM32 48/68, PE 35/47,
  LE 47/47, BE 40/47, O0 47/47; pytest 680/23/288.
- Inc.174 (HEAD): ARM32 `__clzsi2` exacto (ARM32 49/68). El `cmp x, #-1`
  de ARM32 levanta como `adds x, x, #1` (flags de ADD), a diferencia de
  Thumb (`cmp.w` + SUB). Cadena de fixes: (1) `_fold_neqv_to_signed_compare`
  acepta `SCARRY(a,c)` con diff `ADD(a,c)` como `SBORROW(a,-c)`/`SUB`,
  con la constante efectiva al ancho de `a` (el arg del SCARRY llega a
  8 bits); (2) espejo ADD acotado a constante de RuleEqual2Zero en
  `_binary`: `(A + c) ==/!= 0 -> A ==/!= -c`, para que el lado Z combine
  con el sle en `_fold_ne_and_le_to_less`; (3) `_value_ref`: los bytes
  NZCV en `_condition_refs` con `_cond_expand` se inlinean si su def
  (tras COPYs) es op de flag (`_FLAG_BYTE_OPS`) en vez del temporal de
  backedge (`cVar3` colgante); (4) gate de RuleShift2Mult a traves de
  COPYs (`param_1 * 2`). Censo: ARM32 49/68, Thumb 46/68, PE 35/47,
  LE 47/47, BE 40/47, O0 47/47; pytest 680/23/288 sin cambios.

## Inc.175 (`arm_print.py`): __clzdi2 ARM32 EXACT (+1)

Rescate de `_apply_implied_size_cap`: un `SSAPhi` consumidor se acepta
si es phi de cabecera de bucle (backedge) o si su salida esta muerta
(join de salida sin uso: el entrante inlinado no se imprime).  Antes
el join de salida blk11 bloqueaba el OR187 de `__clzdi2`; aceptar
cualquier `SSAPhi` rompia LE `arrmax` (acumuladores NEON 128 con
salida viva), de ahi el discriminante por vivacidad de salida.
Orden del latch: `_dep_before` extendido a lecturas escalares planas
(`\bname\b` en RHS sin `*`/`[]`) con chequeo SSA version vieja/nueva
en el cono de entradas del lector -- el lector del phi viejo precede
al bump (`param_2 = param_2 << 1 | param_1 >> 0x1f` antes que
`param_1 = param_1 << 1`).  Sin sort global (por direccion/index
rompia la cola de `dotp` LE); el orden del plan se conserva salvo
restricciones topologicas.  Censo: ARM32 50/68, Thumb 46/68,
PE 35/47, LE 47/47, BE 40/47, O0 47/47; pytest 680/23/288.

## Inc.176 (`arm_abi.py` + `arm_print.py`): d2f EXACTO ARM32+Thumb (+2)

El par de conversion FLOAT_FLOAT2FLOAT sobre s0/s1 se inferia como
dos `undefined4` pero el resolver AAPCS32 los reubicaba a r0/r1
(banco entero por tipo), perdiendo el storage: el run de 8 bytes se
imprimia `in_d0`.  Cambios: (1) `_layout_arm32` liga por storage los
parametros UNKNOWN de 4 bytes con evidencia `ssa-live-in-read:sN`
al registro sN (como el Parameter ID de Ghidra, que bindea por
solape de storage); (2) `_folded_pieces` parte una corrida de 8
bytes con dos mitades `param_` en `_concat(hi32,lo32)` ->
`CONCAT44(param_2,param_1)`; (3) `FLOAT_FLOAT2FLOAT` viste el
operando concat entero con cast al tipo fuente (`(double)`).
Censo: ARM32 51/68, Thumb 47/68, PE 35/47, LE 47/47, BE 40/47,
O0 47/47; pytest 680/23/288 sin cambios.  Con inc.175: +3 exactos
sobre inc.174 (`__clzdi2` ARM32, `d2f` ARM32+Thumb).

## Inc.177 (`arm_print.py`): fcmpgt/dcmpgt EXACTOS ARM32+Thumb (+4)

Plegado de la torre de flags FPSCR por tabla de verdad: un phi de
retorno (0,1) cuyo diamante se gobierna por un CBRANCH sobre flags
FLOAT_LESS/EQUAL/LESSEQUAL/NAN ensamblados (ZEXT/SHIFT/OR) en un
snapshot, extraidos y combinados con BOOL_*/INT_EQUAL, se sustituye
por la comparacion float unica cuya tabla sobre (a<b, a==b, a>b,
NaN) casa el resultado (equivalente al cover de Ghidra:
checkImpliedCover/inflateTest).  Gate estricto: todo el cono de la
condicion debe derivarse del snapshot ensamblado, la torre completa
debe estar presente y la tabla debe casar una comparacion directa.
`_flag_tower_plan` (SSA, en `_compute_suppressed_phi_groups`) +
`_flag_tower_expr` con sustitucion en `_phi_run_expr`.
Censo: ARM32 53/68, Thumb 49/68, PE 35/47, LE 47/47, BE 40/47,
O0 47/47; pytest 680/23/288 sin cambios.

## Inc.178 (`arm_print.py`): fsel EXACTO ARM32+Thumb (+2)

La torre FPSCR tambien pliega como condicion de CBRANCH
(`_flag_tower_cond` factorizado; `_cbranch_condition` lo consulta
con soporte de complemento via `_negate_condition`), y el phi
selectivo de `param_3` coalesce: `_phi_param_coalescible` cuenta
los bytes de entrada del mismo slot de 4 bytes como una raiz.
Censo: ARM32 54/68, Thumb 50/68, PE 35/47, LE 47/47, BE 40/47,
O0 47/47; pytest 680/23/288 sin cambios.

## Inc.179 (`arm_print.py`): early_ret EXACTO ARM32+Thumb (+2)

Dos fixes: (1) `_collect_dead_code` propaga phi->incoming a punto
fijo dentro de cada iteracion (un phi-de-phi dejaba fuera de `live`
al LOAD de la rama lejana y colgaba un temporal); (2) nuevo
`_merge_complementary_ifs`: `V = B; if (C) { V = A; } if (!C) { V =
B; }` -> `if (!C) { V = B; } else { V = A; }` con puerta estricta de
complemento textual. Censo: ARM32 55/68, Thumb 51/68, PE 35/47,
LE 47/47, BE 40/47, O0 47/47; pytest 680/23/288 sin cambios.
Con esto el mandato "sube 4" queda cumplido (+4 sobre inc.177).

## Inc.180: guard-return merge + coalescencia phi + materializacion latch (+2)

- `_merge_guard_return_ifs` (arm_print): `V = seed; if (C) { V = K; }`
  + sucesor `return V;` -> `if (C) { return K; }`, con dataflow de
  contaminacion por la semilla sobre el grafo de bloques.
- `_flow_param_name` sigue phis (entrantes reales; mixto solo si los
  no-parametro son constantes de bloque-guardia singleton y el del
  parametro domina el join): coalescen los phis de entrada de
  `__ctzsi2`/`strchr2` Thumb. `entry_text` de grupo coalescido al
  parametro se auto-suprime.
- `_materialize_latch_cond_operands`: des-implica el operando de la
  condicion del latch definido en el cuerpo que lee un phi de
  cabecera sin snapshot y no alimenta ningun phi (BFS): shift de
  `__ctzsi2` Thumb y load de `strlen2` PE exactos.
- `_binary`: `(x << c) ==/!= 0` -> `(x & mascara) ==/!= 0`;
  `_value_ref` no ataja shifts implicados al parametro; printdoc:
  constante negativa con bits=8 -> tipo int (fuera `'\x-1'`, guarda
  en printc); `_group_entry_text` respellea `-1` en destino firmado.
Censo: ARM32 55/68, Thumb 52/68, PE 36/47, LE 47/47, BE 40/47,
O0 47/47; pytest 680/23/288.

## Inc.181: implicar ADD/SUB de latch via COPY de retroceso (+1)

- `_imply_latch_backedge_arith`: ADD/SUB cuyos usuarios son solo el
  COPY de retroceso a un phi (mismo bloque) y un LOAD/STORE del
  mismo bloque se marcan implicados (como LE, donde el ADD alimenta
  el phi directo): `strchr2` Thumb exacto
  (`param_1 = param_1 + 1;` sin temporal).
Censo: ARM32 55/68, Thumb 53/68, PE 36/47, LE 47/47, BE 40/47,
O0 47/47; pytest 680/23/288.

## Inc.182: experimento de renumeracion unique DESCARTADO (sin cambio de codigo)

- En `nested_if`/`collatz_steps` PE los phis diamante tienen el byte
  en `unique` y los COPY entrantes en registro; la renumeracion
  abortaba (guarda rep-registro con instancias unique) y el orden de
  asignacion no coincidia con LIVE (blk9 antes que blk5).
- Probar rep = instancia unique del phi + offset descendente en
  unique: PE 36->33 (absdiff, atomic_add/cas), LE 47->44, BE 40->37,
  O0 47->45, pytest 680->677. Revertido byte a byte (arbol limpio).
  No reintentar sin una teoria del representante de Ghidra que
  explique a la vez nested_if PE, fib LE y atomic_*.
- Tambien descartado: `_producer_signedness` recursando ZEXT-de-phi
  (fija el kind uint->int de nested_if pero la Fase 1.5 de mergeType
  fusiona ambos grupos al igualar la categoria de signo).
- Aviso operativo: las ediciones sobre arm_print.py (~20k lineas)
  han corrompido dos veces el final del archivo (cola duplicada /
  linea basura `larations`); verificar `tail` + `ast.parse` tras
  cada edicion.
Censo sin cambio: ARM32 55/68, Thumb 53/68, PE 36/47, LE 47/47,
BE 40/47, O0 47/47 (278; mandato +8 desde 275: +3); pytest 680/23/288.

## Inc.183: nested_if PE exacto (renum phi-unique acotada a arm64_win) (+1)

- `_renumber_loc_temps`: para phis con byte en `unique` en PE
  (`arm64_win`), el representante es la instancia unique (antes se
  abortaba toda la renumeracion) y el offset unique ordena
  descendente solo para esas vars. Acotado a `arm64_win` +
  phi-unique: LE/BE/O0/ARM32 intactos (la version global regresaba
  atomic_* en todos los corpus).
- `_local_decl_type`: sonda `_decl_prod_sig` — el ZEXT de traspaso
  sobre un byte phi no fuerza «sin signo» solo para el tipo
  declarado (popcnt conserva su delegacion intacta).
- Fase 1.5 de mergeType: `_inc_roots` incluye raices profundas a
  traves de COPY/ZEXT/SEXT; un grupo que alimenta a otro via ZEXT
  (nested_if: merge2 lee merge1) ya no se fusiona con el.
Censo: ARM32 55/68, Thumb 53/68, PE 37/47, LE 47/47, BE 40/47,
O0 47/47; pytest 680/23/288.

## Inc.184: collatz_steps PE exacto (condicion lee temporal diamante) (+1)

- `_value_ref` rama `_condition_refs`: si la traza del retroceso
  (slices/COPY/ZEXT/SEXT) alcanza el byte de otro grupo phi y el
  nombre del retroceso es un parametro, la condicion lee el nombre
  del grupo diamante (`while (uVar1 != 1)`). Acotado a nombres de
  parametro: con nombre de grupo local no se toca (rompia el
  snapshot `return lVar3` de fib LE/BE).
- `_operation_expr` INT_ZEXT: bajo `_condition_refs`, si la traza
  profunda del operando alcanza un retroceso del mapa, se lee la
  variable sin la torre zext/trunc (`return iVar2`, no
  `(uint)iVar2`). La version con hit solo-phi rompia fib (snapshot).
Censo: ARM32 55/68, Thumb 53/68, PE 38/47, LE 47/47, BE 40/47,
O0 47/47; pytest 680/23/288.

## Inc.185: casts win64 ulonglong + return 0.0 flotante (sin cuerpo nuevo aun)

- `_render_expr`: en `arm64_win` los casts generados como
  `long`/`ulong` se reescriben a `longlong`/`ulonglong`
  (datamodel LLP64; LIVE PE no tiene ningun `(ulong)`).
- `_return_statement`: retorno float/double constante 0 se
  imprime `0.0` (fsum PE). Sin cambio de censo (280):
  fsum PE aun necesita materializar el ZEXT de param_2 y
  aliasar el AND de entrada al grupo (sin linea copia).
- Inc.186: rotacion de latch directa (fib ARM32/Thumb EXACTOS,
  censo 280->282) + idempotencia del plan + puerta uint por
  compare.  `_loop_phi_plan` se llama dos veces sobre el mismo
  builder: la 2a veia los displays de snap/new ya asignados y la
  puerta 1 (subset de `_local_display`) fallaba; se incluyen
  snap/new en el conjunto permitido y se despueblan antes del
  clean-slate.  Cuando el retroceso de B es aritmetica directa
  (sin COPY envolvente), la rotacion pliega el temporal `new`:
  la aritmetica lee el snapshot (`iVar4 = iVar3 + iVar1`) y A lo
  copia, con las lineas insertadas en la posicion de su op
  definidora (el COPY del snapshot precede al SUB del contador).
  Puerta uint en `_local_decl_type`: grupo con compare sin signo
  (INT_LESS/GREAT/LESSEQUAL/GREATER) directo sobre sus bytes y
  ningun compare firmado, no coalescido con parametro y sin la
  regla residual `param - enmascarado` -> `uint` (fib ARM32:
  `uVar2 = uVar2 - 1`, sin cast en la condicion; la forma
  `x + -1` de printc solo cede ante metatipo UINT).  `_renumber_
  loc_temps`: el snap de la rotacion directa (no-win64) ordena
  tras el contador (offset de B - 1).  De paso:
  `_materialize_multiuse_zext` (arm64_win, entrada `input`,
  espejo del SUB) y `_alias_group_entry_temps` (alias del
  temporal de entrada de un grupo phi a su nombre, con
  materializacion del INT_AND implicado) dejan fsum PE mas
  cerca sin cerrar (faltan renumeracion del ZEXT y forma
  `phi(...)` del grupo mascara).  pytest 680/23/288.
- Inc.187: `while( true )` sin espacio tras `while` en printc
  (PrintC::emitWhileDo de Ghidra imprime el bucle infinito como
  `while( true )`): `__aeabi_idiv/__aeabi_uidiv` ARM32+Thumb y
  O0 `strchr2` EXACTOS.  LOAD implicito -> explicito en
  `_collect_implied_values` solo si la direccion arraiga (via
  phi de bucle) en un parametro puntero tipado y hay uso op en
  otro bloque (`fVar2 = *param_1` en fsum ARM32/Thumb, no en la
  cola LE con puntero local pfVar7): espejo de
  `_load_pointee_type` (que ahora sigue los entrantes del phi).
  El writeback post-indexado del LOAD materializado se promueve
  a standalone (orden por direccion: load, bump, contador, suma)
  solo si ningun RHS del latch referencia el puntero y el LOAD
  patron resuelve pointee de parametro puntero (fsum EXACTO
  ARM32+Thumb).  Cast `(int)` en INT_SRIGHT cuando el operando
  arraiga en parametro sin signo via phi
  (`_value_is_unsigned_param`, espejo del firmado; collatz_steps
  Thumb).  Escala de punteros-parametro en
  `_pointer_rewrite_line` (`param_1 = param_1 + 1`).
  Censo estricto 280->282 (LE 47/47, ARM32 55/68, Thumb 55/68,
  PE 38/47, BE 40/47, O0 47/47); pytest 680/23/288.
  Pendiente: espacio tras cast en `__aeabi_ldivmod` (corte de
  linea del pretty-printer tras `(ulonglong)`), numeracion y
  condicion de collatz_steps Thumb.

- Inc.188 (Thumb collatz_steps EXACT; censo 282 -> 283): renumeracion
  diamante por nombre en `_renumber_loc_temps` (nombre de despliegue
  fuera de `_renum_loop_names` del plan + grupo phi con >=2 entrantes
  -> tier 0, mismo que unico), excepcion en el builder de
  `_loop_backedge_names` (retroceso COPY de diamante cuyo latch compara
  via INT_SUB(diamante,1) -> mapea los bytes del diamante al nombre del
  phi y los marca en `_cond_diamond_sub_bytes`), y guard en
  `_pieces_expr` (en condicion, piezas del diamante marcado -> nombre
  del mapa de retroceso, cortocircuitando el fold de grupo).
  LE/PE collatz_steps intactos. Pytest 680/23/288 sin cambios.

- Inc.189 (cast-space resuelto; censo 283 -> 285): el catalogo de
  render (`engine._render_catalog`) se registraba con nombres
  pre-renumeracion; tras `_renumber_loc_temps` las claves no casaban
  con el texto final y el puente caia a `opaque`, rompiendo la linea
  tras `(ulonglong)` en `__aeabi_ldivmod`/`__aeabi_uldivmod` ARM32.
  Ahora el bloque de renumeracion reescribe tambien claves y arboles
  del catalogo (`_renumber_expr`). Ademas, userops exclusivos
  ARM32/Thumb en el diccionario CALLOTHER: 37 `hasExclusiveAccess`
  (cast `(bool)`, como el 63) y 44 `DataMemoryBarrier`.
  Pytest 680/23/288 sin cambios.

- Inc.190 (PE fib EXACT; censo 285 -> 286): rotacion de latch con
  retrocesos envueltos en INT_ZEXT (PE): `_unwrap_input_roots`
  (cadenas COPY/ZEXT), `_reaches_phi_bytes` sigue ZEXT, el finder
  trata `ZEXT(arith)` como retroceso directo (sin temporal ni copia
  de fusion); claves de entrada conscientes de capas ZEXT; numeracion
  win64-directa (B por la clave unique de la aritmetica, snap tras el
  contador) en asignacion y en `_renumber_loc_temps`; tipo/letra del
  snap = los de B en `_local_decl_type`; `_imply_latch_backedge_arith`
  acepta usuario INT_ZEXT hacia el phi (contador sin temporal);
  exencion en `_cover_redefine_explicit` para ZEXT/SEXT con escritor
  puro alimentador de phi (el ZEXT de A se inlinea en el ADD);
  el snapshot de la rotacion directa precede a los writebacks
  anclados en ops SSA anteriores. Pytest 680/23/288 sin cambios.

- Inc.191 (Thumb `__aeabi_ldivmod`/`__aeabi_uldivmod` exactos, +2 -> 288):
  `_collect_thumb_wide_mult()` detecta la constelacion umull Thumb
  (INT_MULT64 zext(lo)*zext(lo) + SUBPIECE 0/4 + cruzados lo*hi/hi*lo +
  ADDs de la palabra alta) y sintetiza la forma Ghidra 12.2 Thumb:
  `prod = x * CONCAT44(yhi,ylo)` (hook en `_operation_expr`), palabra
  alta `(uint)(prod >> 32)` (el pase de casts lo reescribe a
  `(int)((ulonglong)prod >> 0x20)`), ops cruzadas caidas, temporal del
  producto aliased al grupo de la llamada (`v239->v192`, mismo
  HighVariable), decl del grupo fusionado `longlong`
  (`_wide_mult_decl_groups` en `_local_decl_type`) y params del CONCAT
  a `undefined4` en la firma. Gate: `instruction.thumb` (image arch es
  "arm" tambien en Thumb). Censo 288 (Thumb 58/68, sig 68/68).
  Pytest 680/23/288 sin cambios.

- Inc.192 (ARM32+Thumb `atomic_add` exactos, +2 -> 290): el bucle de
  exclusivos se reestructura en dos piezas. (1) `_collect_atomic_exclusive`:
  el resultado CALLOTHER 37 (`hasExclusiveAccess`) declara `bool`
  (`_bool_decl_internals` en `_local_decl_type`, prefijo bVar via
  `_local_kind`), y en Thumb el LOAD implied que comparte bloque con
  el CALLOTHER 297 se des-implica (se materializa como temporal);
  token 297 -> `ExclusiveAccess` gateado por thumb. (2)
  `_fold_atomic_exclusive_loop` (build, junto al fold de guarda):
  patron exacto STORE+flag-diamante al final del DoWhile ->
  STORE al frente del bloque siguiente, latch con condicion positiva
  y destinos intercambiados (`while (!bVar1)` via isBooleanFlip de
  printc), text goto vaciado (el temporal del flag desaparece de
  decls). Censo 290/290 (LE 47, ARM32 58, Thumb 59, PE 39, BE 40,
  O0 47); sigs 290/290. Pytest 680/23/288 sin cambios. Objetivo
  "haz +4" (286 -> 290) cumplido.

- Inc.193 (ARM32 `collatz_steps` y `__ctzdi2` exactos, +2 -> 292):
  dos folds ConditionalJoin en build, sobre el grafo estructurado +
  block_lines + terminators. (a) `_fold_guarded_while_comma`:
  `if (A==C) exit; do{...;A=B;}while(B!=C);` ->
  `while (B = A, B != C)`: hoja cabeza sintetica con el statement
  plano `B = A;` (printc lo imprime con coma bajo comma_separate),
  guarda como preheader, swap A<->B en el cuerpo, y
  `_renum_force_unique` para que el renumber no aborte con la
  mezcla register+unique del temporal del latch. (b)
  `_collect_ctzdi2_arm` + `_fold_guarded_while_init`:
  `if ((A&1)!=0) exit; do{...;B=A&2;}while(B==0);` ->
  `B = A & 1; while (B == 0)`: decl `uint` del latch AND y SUBPIECE
  byte materializado (bVar), init en el preheader, cabeza vacia,
  offset de renumber forzado para B, torre `(byte)(src & 1)` ->
  `(byte)src` + `(uint)(bVar & 1)`. Pytest pendiente de verificar
  en el commit (680/23/288 en inc.192).

- Inc.194 (Thumb `__ctzdi2` exacto, +1 -> 293):
  `_collect_ctzdi2_thumb` des-implica el `AND &1` implicito de la
  torre BOOL del `lsrs.w` (cadena LEFT31<-ZEXT<-COPY<-BOOL_OR<-
  BOOL_AND<-NOTEQUAL<-AND&1) con decl `uint`; `_fold_ctz_thumb_body`
  reescribe la torre `(0 && x) || (1 && ((A & 1) != 0))` a
  `(uVarN != 0)`, retira el preassign muerto `cVarN = cVarM;` y
  ordena el cuerpo (&1, >>1, +1, <<0x1e, torre). Pytest 680/23/288.

- Inc.195 (PE `strchr2` exacto, +1 -> 294): `_collect_strchr2_pe`
  (arm64_win) fuerza decl `char` para el grupo phi del ZEXT(LOAD)
  comparado contra 0 (guard/latch; resolucion de slices por
  (block,sequence) + barrido de phis por incoming).
  `_fold_strchr2_pe` (tras `_split_return_gotos`) reestructura
  `if+do-while` a `BlockWhileDo` overflow espejo del strchr2 -O0:
  preheader con el LOAD, `if (cVarN == '\0') return NULL;` dentro,
  break sintetizado por printc, salida `return param_1;` sin goto;
  reescribe casts `(uint)*p` -> `*p` y la cond null como
  `_binary("eq", var, 0)`. Censo: LE 47/47, ARM32 60/68, Thumb
  60/68, PE 40/47, BE 40/47, O0 47/47 = 294/324 (sigs 294/294).
  Pytest 680/23/288.

- Inc.196 (PE `fsum` exacto, +1 -> 295): `_fold_diamond_phi_zero`
  (arm64_win): `if (c) { } else {...} X = phi(0, X);` ->
  `if (c) { X = 0; } else {...}` (sin linea phi), orden
  `fVar = 0.0` antes del cast y del puntero antes de la copia del
  contador. `_collect_pe_signed_counter`: el SUB tras phi con
  entrante 0 declara `longlong` (override `_longlong_decl_internals`).
  `_locrenum_roots` gana rama `lanetemp` (espejo laneaddr). El
  renumber abortaba en fsum (insts mixtas): el fold fuerza
  unique+rango0+offsets por sufijo (cast al hueco 35) en los temps
  del cuerpo gateado por el patron. Pytest 680/23/288.

- Inc.197 (ARM32+Thumb `atomic_cas` exactos, +2 -> 297): token 42
  -> `ClearExclusiveLocal`; `_fold_atomic_cas` reestructura el
  diamante de flags a `if (b) { *p1 = p3; goto L; }` (Thumb anade
  `b = true;`), recarga directa, post-bucle `b = false`/`F = 0` y
  store final condicionado; renombra valor/flag a `iVar` con decl
  `int` forzado (`_int_decl_internals`) y snap bVar-first en ARM32.
- Inc.198 (ARM32+Thumb `i2f` exactos, +2 -> 299): `_fold_i2f_vector` pliega la torre `return SUB84(q0_in...` a `uVar1 = VectorSignedToFloat(param_1,(byte)(in_fpscr >> 0x16) & 3); return uVar1;` (`in_fpscr` via `_entry_double_decls`); `_decl_sort_key` pone `in_*` antes que `VarN`.
- Inc.199 (PE `memset_fwd` exacto, +1 -> 300): `_fold_memset_pe` desambigua `uVar4` (enmascarado `uVar3` vs contador `uVar6` escindido via `_stack_var_types`), borra `uVar4 = uVar10;`, inserta `uVar6 = uVar3;`, test `0x18` sobre `param_3`, phi de decremento `lVar2 = uVar6 - uVar3;`; renombra grupos phi/call y claves de `_stack_var_types`.
- Inc.200 (ARM32 `memset_fwd` exacto, +1 -> 301): `_fold_memset_arm` captura nombres pre-renumber por patron (mascara `0x7ffffff0`, torre `<< 0x20`), reescribe stores anchos/cola con `puVar7`/`puVar3`/`iVar4`, swaps a nombres finales LIVE y fuerza `undefined8`/`undefined4` en patron/intermedio.
- Inc.201 (Thumb `memset_fwd` exacto, +1 -> 302): ajustes Thumb en `_fold_memset_arm` (borra copia intermedia `* = masked;`, diamante `uVar6 = 0;` directo).
- Inc.202 (ARM32 `memcpy_fwd` exacto, +1 -> 303): `_fold_memcpy_arm` (guarda `&&` reconstruida con `_binary`, lanes `uVar8/uVar9`, colas `puVar1/puVar2/iVar3`, casts `(int)` en diferencia; decl de lane forzada por interno `v0`/slices y sin entrada stack duplicada para `uVar8`).
- Inc.203 (Thumb `memcpy_fwd` exacto, +1 -> 304): puerta de guarda acepta `bVarN != 0`; inserta `uVar6 = 0;` si el diamante no lo imprimio.
- Inc.204 (PE `memcpy_fwd` exacto, +1 -> 305): `_fold_memcpy_pe` (gemelo de memset PE: escision `uVar9`, borra phi de cola, reordena init ancho y bloque LAB, inserta `uVar3 = 0;`; renombre de claves `_stack_var_types` en dos fases por la cadena uVar8->uVar10->uVar12).
- Cierre de la hora (22:22 UTC, 305/324): quedan 19 cuerpos, todos
  de clase vec128/BE-lanes, no resolubles por folds de texto:
  ARM32/Thumb `arrmax arrsum dotp u16sum`; PE `arrmax arrsum dotp
  u16sum`; BE `arrmax arrsum dotp fsum memcpy_fwd memset_fwd
  u16sum`. En `arrmax`/`dotp` LIVE usa `VectorMax`/`NEON_smax` con
  lanes `auVar[N]` y punteros `pauVar`; mini genera solo la cola
  escalar (el plan vec128 de mul/max no dispara o no emite el
  cuerpo). En BE las lanes son de bytes (`undefined1 uVarN`
  decenas) y la torre CONCAT explota en variables sueltas. El
  siguiente frente es el plan vec128 (ACTION de reduccion
  `VectorMax`/`NEON_smax`/suma por lanes), no mas folds.

- Inc.206 (ARM32 dotp exacto, 306/324): `_fold_dotp_arm()` inserta
  antes de `_split_return_slot_blocks()`. Captura mascara
  (`param_3 & 0x7ffffffc`), contador y acumulador por patron en
  textos de tiempo de fold (nombres pre-renumeracion), reescribe
  init/cuerpo ancho con `auVar11`/`auVar1` y
  `VectorMultiplyAccumulate`, reduccion `VectorAdd` sobre
  `auVar11._0_8_`/`_8_8_`, cola escalar con `piVar2`/`piVar3`
  apuntando a `*param_N + mascara*4` y contador `iVar4`. Convierte
  el `BlockIfGoto` de salida en `BlockIf` con lista verdadera
  `[vacio, LAB]` (amputa el LAB de su lista original antes de
  reinsertarlo) y retorno temprano inline; basico sintetico con
  `return iVar5;` tras el do-while escalar para el retorno final.
  Decl: `_svt['v0']='undefined8'` (la ruta de anchuras resuelve
  por interno) + lanes `undefined1 [16]` por internos de carga,
  sin clave visible `uVar10` (duplicaba). ARM32 65/68.

- Inc.207 (Thumb dotp exacto, 307/324): `_fold_dotp_thumb()` tras
  `_fold_dotp_arm()`. Gemelo con diamond if/else: unifica mascara
  `uVar5` y copia `uVar3 = uVar5` en `uVar8` (la puerta exige la
  copia, asi no dispara en ARM32), elimina la copia del init,
  rellena el bloque join vacio (fallthrough del test) con
  `iVar4`/`piVar2`/`piVar3`, reduccion en orden Thumb
  `(int)((ulonglong)uVar10 >> 0x20) + (int)uVar10`, y el bloque de
  retorno compartido queda solo `return iVar5;` (sirve al retorno
  inline y al final). Decl `uVar10`: clave visible
  `_svt['uVar10']='undefined8'` (en Thumb `v0` es `uVar8` y la ruta
  de anchuras no emite `uVar10`). Thumb 65/68.

- Inc.208 (ARM32 arrsum exacto, 308/324): `_fold_arrsum_arm()`
  gemelo de dotp con un puntero (`param_1`) y cuenta `param_2`:
  `auVar9 = (undefined1 [16])0x0;` tras la mascara,
  `auVar9 = VectorAdd(auVar1,auVar9,4);` en el bucle, cola con
  `piVar2` y acumulador `iVar4`. Misma cirugia BlockIfGoto ->
  BlockIf + retorno sintetico tras el do-while. Detalles de decl:
  la lane pre-fold se llamaba `uVar6` (grupo phi 128b) y colisiona
  con el contador final `uVar6` -> el grupo lane se renombra a
  `auVar9` (rev/ld por su interno, `_svt[lane_internal]` array,
  sin clave visible); `uVar8` se fuerza por su interno resuelto
  desde rev/ld (`undefined8`, sin clave visible duplicada).
  ARM32 66/68.

- Inc.209 (Thumb arrsum exacto, 309/324): `_fold_arrsum_thumb()`
  gemelo diamond de inc.208: mascara `uVar8` + copia `uVar3`
  unificadas en `uVar7`, contador `uVar2` -> `uVar6`, lane `uVar5`
  (grupo renombrado a `auVar9`), `auVar9 = (undefined1 [16])0x0;`
  ANTES de la mascara, reduccion orden Thumb con placeholder
  `__vadd8__` (el `uVar8` final colisiona con la mascara pre-fold),
  cola `iVar4 = iVar4 + *piVar2;`, retorno compartido solo con
  `return iVar4;`. Decl `uVar8` por clave visible. Thumb 66/68.

- Inc.210 (ARM32 u16sum exacto, 310/324): `_fold_u16sum_arm()`
  clon de `_fold_arrsum_arm` con plantillas de lanes de 2 bytes:
  `uVar8 = *puVar4; ... auVar7 = VectorAdd(auVar7,uVar8,2,1);`,
  cola `puVar1 = (ushort *)((int)param_1 + uVar6 * 2);` y
  `iVar3 = iVar3 + (uint)*puVar1;`. Puerta mutua por el paso del
  bucle ancho en el bloque: arrsum exige `param_1 + 0x10`, u16sum
  exige `param_1 + 1` (sin puerta, arrsum disparaba sobre u16sum).
  ARM32 67/68 (solo arrmax).

- Inc.211 (Thumb u16sum exacto, 311/324): `_fold_u16sum_thumb()`
  clon de `_fold_arrsum_thumb` con plantillas u16 (placeholder
  `__vadd8__` para la carga/`VectorAdd` final, `auVar7` antes de la
  mascara, cola `puVar1` ushort). Puerta mutua en thumb por el paso
  del bucle ancho (`+0x10` arrsum / `+1` u16sum). Thumb 67/68 y
  ARM32 67/68 (solo arrmax en ambos).

- Inc.212 (PE dotp exacto, 312/324): `_fold_dotp_pe()` para el
  desenrollado x8 AArch64: mascara `0x7ffffff8`, 8 acumuladores
  `iVar15`..`iVar22` a cero en el init, punteros `puVarN` con
  offsets -2/-1/+1 (placeholders `__oNmP__` porque `puVar3`/`puVar6`
  finales colisionan con capturados), suma ordenada
  `iVar19+iVar15+iVar20+...`, limpieza de phis en test/join/lab
  (lab compartido = solo `return`), decls nuevas por `_svt`
  (`uVar8` ulonglong por clave visible; `iVar21`/`iVar22` salen de
  la ruta de anchuras, sin clave). PE 44/47.

- Inc.213 (PE arrsum exacto, 313/324): `_fold_arrsum_pe()` gemelo
  de dotp PE con un puntero: 8 acumuladores `iVar10`..`iVar17`,
  `puVar1/2/3` offsets sobre `puVar4`, suma
  `iVar14+iVar10+iVar15+iVar11+iVar16+iVar12+iVar17+iVar13`, cola
  `*piVar9 + iVar10`, decl de count `uVar5` por clave visible.
  PE 45/47 (arrmax, u16sum).

- Inc.214 (ARM32 arrmax exacto, 314/324; ARM32 68/68 completo):
  `_fold_arrmax_arm()`. Entrada `iVar4 = *param_1;`, guard invertido
  a `if (1 < (int)param_2)` reconstruyendo el `BlockIf` externo
  (entrada como condicion, idx+wide+join+cola como cuerpo,
  retorno final fuera), guard interior `if (4 < param_2)` como
  `BlockIf` propio envolviendo al ancho convertido de
  `BlockIfGoto`, siembra `auVar10._8_8_/_0_8_ = CONCAT44(iVar4,iVar4)`,
  `VectorMax`, doble `VectorPairwiseMax`, cola con `*piVar2`.
  Decls: mascara `uint` via `_uint_decl_internals` (fuera de int),
  sin clave `iVar3` (anchuras) ni slot `local_4` de `lr_in`.

- Inc.215 (Thumb arrmax exacto, 315/324; Thumb 68/68 completo):
  `_fold_arrmax_thumb()` gemelo diamond: reutiliza el `BlockIfElse`
  de la guarda como diamond (`iVar5 = 1` -> `iVar8`), mascara
  `uVar6` con `iVar8 = uVar6 + 1`, guarda exterior invertida a
  `1 < (int)param_2`. Puerta mutua ARM/Thumb por el init (`| 1;`
  vs `+ 1;`). ARM32 y Thumb completos (68/68).

- Inc.216 (PE arrmax exacto, 316/324): `_fold_arrmax_pe()`. Dos
  acumuladores `auVar11`/`auVar12` sembrados por pedazos
  (`CONCAT44` + `_8_4_`/`_12_4_`), `NEON_smax`/`NEON_smaxv`,
  puntero `pauVar8 = param_1 + 5` con paso 2 y lane `pauVar1`,
  mascara `0xfffffffffffffff8`, test construido como expr
  `uVar6 == (uVar6 & mask)` con `_binary("and",...)` inline,
  cola con copia `iVar3` y contador placeholder `__tctr__` ->
  `lVar4` (mini reutiliza el nombre del contador ancho). Decls
  int/ulonglong por `_stack_var_types[interno]` (los sets
  `_int/_uint_decl_internals` se reinician tras los folds).
  PE 46/47 (solo u16sum, doble bucle ancho pendiente).

- Inc.217 (cierre de sesion, 316/324): censo completo recertificado
  — LE (-O3) 47/47, O0 47/47, ARM32 68/68, Thumb 68/68, PE 46/47,
  BE 40/47; firmas 324/324; pytest 680 passed / 23 failed /
  288 subtests (baseline sin cambios). Quedan 8 cuerpos:
  PE `u16sum` y BE `arrmax arrsum dotp fsum memcpy_fwd
  memset_fwd u16sum`. PE `u16sum` (explorado, no abordado): doble
  bucle ancho — mascara `0x7ffffff0` con 16 acumuladores
  `iVar7..iVar23` (salvo `iVar12`/`uVar24-26` lanes), segundo
  bucle de 4 con mascara `0x7ffffffc` y `lVar3` incrementando de
  4 en 4, goto a `LAB_180001768` si `(param_2 & 0xc) == 0`, y cola
  escalar `ushort`. BE sigue en la clase de torres de bytes
  (lanes `undefined1` y CONCAT explotado), sin cambio de frente.
  Patron reutilizable de esta sesion: folds por reescritura de
  lineas sobre capturas por patron + cirugia BlockIfGoto/BlockIfElse
  + decls por interno (`_svt[interno]`, lanes renombradas fuera de
  colision) — ver `_fold_dotp_arm`, `_fold_arrsum_arm`,
  `_fold_u16sum_arm`, `_fold_arrmax_arm` (+gemelos Thumb) y
  `_fold_dotp_pe`, `_fold_arrsum_pe`, `_fold_arrmax_pe`.
- Inc.218 (2027-01-01): PE completo (47/47). `_fold_u16sum_pe()` en
  `arm_print.py` (spliced antes de `_split_return_gotos()`, registrado
  tras `_fold_arrmax_pe()`): reescribe por patron las 11 estaciones
  (init16 con 16 ceros, bucle ancho de 16 adds, bucle de 4, cola
  escalar) con placeholders `__ctr__`->`uVar6`/`__m4__`->`uVar4`
  (contador y mascara comparten nombre capturado en mini) y mapa
  final count->uVar2/acc->iVar7/pu->puVar1/tailctr->lVar3/pi->puVar5;
  terminadores renombrados por estacion; sin cirugia (los diamonds
  ya existian inducidos). La etiqueta `LAB_180001768:` solo se emite
  con >1 predecesores en el doc: el fold anade el destino del goto a
  los `successors` crudos del bloque check en `engine._blocks`.
  Orden de declaraciones: Ghidra pone `iVar13` antes que el temporal
  `uVar12` (orden de creacion, no de contador); nuevo override
  `_decl_order_override` (consultado en `_decl_sort_key` y
  `_decl_sort_key2`, reseteado al inicio de `build()`) para fijar el
  orden puntual sin tocar el sort global. Censo: O3 47/47, O0 47/47,
  ARM32 68/68, Thumb 68/68, PE 47/47, BE 40/47 (317/324, firmas
  324/324). Pytest 680/23/288 sin cambios. Quedan 7 cuerpos BE:
  arrmax arrsum dotp fsum memcpy_fwd memset_fwd u16sum.
- Inc.219 (2027-01-01): BE `arrsum` exacto (41/47; total 318/324).
  `_fold_arrsum_be()` gated por `analyzer.image.architecture ==
  "aarch64_be"`: reescribe por patron las estaciones (init x8
  desrollada, bucle ancho con punteros `int *` +-4..+3, cola
  escalar) con placeholders `__msk__`->uVar9/`__ctr__`->uVar11/
  `__pu__`->piVar8 (el puntero capturado colisiona con el temporal
  `piVar2` de Ghidra); orden de declaraciones via
  `_decl_order_override`. Fix general asociado: dedupe de
  declaraciones en `_local_declarations` (la via de anchos por
  grupos renombrados y la de `_stack_var_types` podian declarar el
  mismo nombre dos veces; no-op donde ya era exacto). Pytest
  pendiente de recertificar en el checkpoint. Quedan BE: arrmax
  dotp fsum memcpy_fwd memset_fwd u16sum.
- Inc.220 (2027-01-01): BE `u16sum` exacto (42/47; total 319/324).
  `_fold_u16sum_be()` (gate `aarch64_be`): gemelo del PE con
  punteros `ushort *`, bucle x4 con `CONCAT24`, etiqueta
  `LAB_01010f2c` forzada via `successors` crudos del bloque check.
  Quedan BE: arrmax dotp fsum memcpy_fwd memset_fwd.
- Inc.221 (2027-01-01): BE `arrmax` exacto (43/47; total 320/324).
  `_fold_arrmax_be()` (gate `aarch64_be` + torre
  `* 0xffffffffffffffff`): reescribe por patron a la forma NEON
  (`auVar._0_8_`/`NEON_ext`); condiciones reconstruidas con
  `_bin` (`1 < (long)param_2`, `param_2 < 5`, test
  `uVar11 == (uVar11 & mask)`) y targets intercambiados en las
  guardas (el printer honra los targets del terminador).
  `pu_var` fuera de `_disp_map` para que el tipo forzado en `_svt`
  (`ulong *`) no pierda el dedupe contra la via de anchos.
  Quedan BE: dotp fsum memcpy_fwd memset_fwd.
- Inc.222 (2027-01-01): BE `dotp` exacto (44/47; total 321/324).
  `_fold_dotp_be()` (gate `aarch64_be`): gemelo de `arrsum_be`
  con doble puntero `__pa__`/`__pb__` y adds multiplicativos.
  Quedan BE: fsum memcpy_fwd memset_fwd (clases profundas).
- Inc.223 (2027-01-01): BE `fsum` exacto (45/47; total 322/324).
  `_fold_fsum_be()` (gate `aarch64_be` + puntero `float *`):
  guardas reconstruidas con swap de targets; grupos torre
  `fVar12`/`fVar13` fold-time marcados muertos. Quedan BE:
  memcpy_fwd memset_fwd.
- Inc.224 (2027-01-01): BE `memset_fwd` exacto (46/47; total
  323/324). `_fold_memset_be()` (gate `aarch64_be`): tres niveles
  (x32/x8/escalar) con stores indexados generados por rangos y
  etiqueta `LAB_01010a68` via `successors` del bloque check.
  Queda BE: memcpy_fwd.
- Inc.225 (2027-01-01): BE `memcpy_fwd` exacto (47/47). **CENSO
  COMPLETO 324/324** (O3 47/47, O0 47/47, ARM32 68/68, Thumb 68/68,
  PE 47/47, BE 47/47; firmas 324/324). `_fold_memcpy_be()` (gate
  `aarch64_be` + cast `param_2 + 0x10`): cargas/stores x32 con
  temps `uVar6..37` generados por rangos, tokens de puntero por
  nombre LIVE (`__d1__`/`__s1__`, cambian de lado por etapa),
  grupos torre `uVar6..37` muertos + retirados de
  `_local_display_reverse`; la guarda combinada `&&` y la
  etiqueta LAB ya se inducian sin cirugia. Pytest 680/23/288 sin
  cambios. No quedan cuerpos pendientes en ningun corpus.
- Inc.226 (2027-01-01): optimizacion de rendimiento (sin cambio
  semantico; censo 324/324 y pytest 680/23/288 intactos). Medido
  con cProfile+benchmark por corpus (antes: BE 8.77s, O3 4.04s,
  O0 5.55s, ARM32 1.71s, Thumb 1.58s por corpus completo):
  (1) `sleigh.py`: mapas BE->LE (`_be_offset_map`/`_be_groups`)
  cacheados por (arch,bits) — el calculo de grupos era O(n^2)
  con `any()` anidado en CADA `SleighTranslator` (~4/funcion,
  58M llamadas genexpr en BE); (2) `arm_print.py`: indice
  `_phi_by_output` O(1) + memo de entrada en
  `_producer_signedness` y `_const_value_of_value`, y memo por
  identidad en `_load_result_sign` (funciones puras del SSA);
  (3) `arm_infer.py`: cache de `_translator_registers` por
  (arch,bits,endian). Despues (cold): BE 4.40s (-50%), O3 3.13s
  (-23%), O0 ~5.6s (outlier `loadfields` 3.5s sin tocar),
  ARM32/Thumb ~sin cambio (ruido). Quedan: perfil de outliers
  (u16sum ~0.8-1.1s, loadfields O0 ~3.5s) via memo de
  `_operation_expr`/`_value_ref` si se prueba seguro.
- Inc.227 (2027-01-01): perf (2) — `_pointer_origin` en
  `arm_infer._infer_return_type` (outlier O0 `loadfields` ~3.5s):
  stores agrupados por slot en una pasada (antes escaneo completo
  de ops por cada LOAD), indice phi O(1) y memo por
  (slot_ids,valor) con taint por ciclos (solo se cachean
  resultados sin shortcut de ciclo: puros). `loadfields`
  profiled 11.9s->0.35s. Totales cold tras inc.226+227:
  BE 8.77->3.38s (-61%), O0 5.55->2.24s (-60%), O3 4.04->2.76s
  (-32%); ARM32/Thumb ~1.5-1.9s sin cambio relevante; censo
  324/324 y pytest 680/23/288 intactos.
- Inc.228 (2027-01-01): registro de rendimiento (doc). Coste por
  corpus completo (cold, `Analyzer.print_function`, 47/68 funcs;
  carga+init ~0.3s despreciable frente al print):
  antes (inc.225): BE 8.77s, O3 4.04s, O0 5.55s, ARM32 1.71s,
  Thumb 1.58s. Despues (inc.226+227): BE 3.38s (-61%), O3
  2.76s (-32%), O0 2.24s (-60%), ARM32 1.87s, Thumb 1.53s,
  PE 1.87s (p50 11.7ms; sin medida pre por bug de filtro del
  bench). p50 tipico 11-15ms/funcion; outlier restante:
  `u16sum` BE ~1.06s / O3 ~0.81s (torres CONCAT en
  `_apply_implied_size_cap`/`_value_ref`; memoizar ahi es
  arriesgado: el builder muta estado durante el print).
  Imports evaluados: `multiprocessing` (spawn, un Analyzer
  por worker, imagen recargada por worker) medido: 1.29x con
  2 nucleos en BE y salida byte-identica; escala con nucleos
  en binarios reales, no adoptado como API por defecto.
  PyPy: no disponible/no verificable (deps nativas capstone/
  pypcode/lief). numba/Cython: mal encaje (grafos de objetos
  SSA + strings). Hilos: inseguros (estado compartido del
  Analyzer y lock global del contexto pypcode serializa).
- Inc.229 (2027-01-01): perf (3) — caches por SSA en arm_infer
  (`_value_users`/`_return_value_ids`/phi-users: antes se
  reconstruian miles de veces por funcion, incluso dentro de
  bucles por valor), memo con taint en
  `_output_has_semantic_use` y `_producer_signedness_compute`
  (True puros y False sin cortes de ciclo), memo por operando en
  `_entry_sp_offset`, `ssa.value()` sin property en ruta
  caliente (11M llamadas), set `_wide_mult_decl_names` O(1) en
  `_local_decl_type`, primer-registro memoizado en
  `_integer_register_parameters`. Cold tras el lote: BE 3.18s,
  O3 1.92s, O0 1.06s (vs 8.77/4.04/5.55 originales). Censo
  324/324 y pytest 680/23/288 intactos. Desglose por def/class
  en evidence/perf_breakdown.md (antes: perf_breakdown_inc228).
- Inc.230 (2027-01-01): perf (4) — `_signature_param_names`
  cacheado por identidad de firma (la firma se reemplaza con
  replace durante el build); memo por par en los helpers
  `reaches` de arm_print; bisect+spans ordenados en
  `_first_register_at` (IRP); `phi_forward` cacheado por SSA en
  `_offset_zero_access`; atributos directos en los memos de
  `_producer_signedness`; constantes de prefijo en
  `_local_kind`. OJO: un indice nombre->grupo cacheado en
  `_local_decl_type` rompio Thumb arrsum/dotp (los nombres de
  grupo se mutan in-place en 52 sitios: revertido a escaneo en
  orden sin concatenar ni set por grupo). Censo 324/324 y
  pytest 680/23/288 intactos. Desglose actualizado en
  evidence/perf_breakdown.md.
- Inc.231 (2027-01-01): perf (5, cierre) — memo de
  `_artifacts_convention` por builder, memos de `_mt_root`/
  `_mt_roots` en `_rename_phi_groups`, memo por par en el
  `_reaches` de arm_infer, escaneo sin concatenar en
  `_local_width_for_name`, `__slots__` en `emit.TokenSplit`.
  Tabla final (cold, por corpus completo; antes = inc.225):
  BE 8.77->2.86s (-67%), O3 4.04->2.08s (-49%), O0 5.55->1.24s
  (-78%), PE 1.87->1.58s, ARM32 1.71->1.64s, Thumb 1.58->1.25s.
  Self-time profiled total 40.4s->24.6s. Restan calientes:
  `_local_decl_type` (cuerpo del builder, 118k llamadas),
  `SSAFunction.value` (6.4M, overhead de llamada),
  `_offset_zero_access` (BFS semantico), torres de
  `_folded_pieces`/`_value_ref` (los _Expr devueltos se mutan:
  memo inseguro), `EmitPrettyPrint` (puerto fiel de Ghidra) y
  `SSAHeritage._rename` (construccion SSA). Desglose por
  def/class actualizado en evidence/perf_breakdown.md.
  Censo 324/324 y pytest 680/23/288 intactos.
- Inc.232 (2027-01-01): tests — los 5 fallos de switch/default
  eran un bug del helper `_make_stub` de los tests (no enlazaba
  `_install_switch_defaults`, que si existe y esta cableado en
  decompiler.py:7331/7401); corregido en test_install_switch_
  defaults.py y test_jumptable_model.py. Suite: 685 passed /
  18 failed. Los 18 restantes son la ruta x86 semantica:
  convenciones de tipos/nombres vs Ghidra x86 (uint32_t,
  _DAT_, __uint128_t, in_rbp), fusion de LOCK atomicos e
  invalidacion de memory-forwarding en heritage. La ruta ARM
  (censo 324/324) no se toca.
- Inc.232b (2027-01-01): crash ICM en funciones FPC con
  try/except — `_call_group_declared_width` asumia que todo
  usuario en `_uses` es una operacion SSA con `.inputs`, pero
  `_uses` tambien contiene phis (construidos en el mismo bucle):
  cuando el resultado de una llamada (p.ej. el save-context
  0x23140) entra directo en el phi de union sin operacion
  intermedia, moria con "'SSAPhi' object has no attribute
  'inputs'". Verificado sobre el binario ICM real en 0x943c0 y
  0x2bba0 (antes: crash; despues: PRINT OK) y con un sintetico
  minimo (call -> phi de cabecera de bucle) que reproduce el
  traceback exacto antes del arreglo. El phi consume el valor
  al ancho de su salida. Los demas sitios `.inputs` ya estaban
  protegidos por opcode o iteran solo operaciones. Regresion:
  test_call_result_feeding_loop_phi_prints. Censo 324/324;
  pytest 686 passed / 18 failed (mismos 18 de x86).
- Inc.234 (2027-01-01): barrido ICM (1a pasada) — dos bugs
  encontrados al imprimir funciones del runtime FPC:
  (1) `_operation_expr` recursaba sin fin via forwarding
  store->load + piezas (ICM 0x255b0/0x2aae0: RecursionError
  incluso con limite 2M; ciclo confirmado por frames) ->
  guarda de reentrada por operacion que corta con la variable
  hoja. (2) `_flow_param_name`: el memo `already` se leia pero
  nunca se escribia -> re-expansion exponencial de phis
  (ICM 0x247c0/0x29430/0x2eb30/0x2ee10: >60s; 0x2af20: 60s).
  Un memo permanente rompe el censo (el resultado depende de
  depth/ancestros); solucion = centinela anti-ciclo que se
  retira al salir. Las 7 funciones: 0.4-4.1s tras el arreglo.
  Censo 324/324 y pytest 686/18 intactos.
- Inc.235 (2027-01-01): barrido ICM (perf) — `_variable_type_map`
  cacheaba por `len(_local_display)`; como los displays se
  acuñan perezosamente durante el render, casi cada llamada
  invalidaba y recomputaba todos los tipos (1939 recomputos en
  0x94deb0, 271k llamadas a `_local_decl_type`). Ahora el cache
  es incremental por (interno, display). Salidas identicas:
  0x94deb0 19.1->4.8s, 0x93e3a0 138->14.4s, 0x436d0 36.8->16s
  (con contencion del barrido). Censo 324/324; pytest 686/18.
  Pendiente del barrido: bug del estructurador que emite un
  `}` de cierre antes del `else` (llaves desbalanceadas,
  p.ej. ICM 0x351c0) — invalido pero no crashea; sin arreglo
  todavia por riesgo sobre el censo.
- Inc.236 (2027-01-01): barrido ICM completo (1 h) — resumen:
  5950 funciones impresas de los extremos de .text (runtime
  FPC inicial y region de aplicacion final; dos chunks de 1MB
  completados, 5920 ok), 0 crashes tras inc.233-235. Clases restantes SIN arreglo (documentadas):
  (a) estructurador: falta el `}` final de funcion cuando el
  cuerpo termina en if/else con cola goto-fallback (llaves
  desbalanceadas en ~0.4%, p.ej. 0x351c0: falta el cierre tras
  el else de la linea 190); (b) perf en funciones monstruo
  (>4000 instrs): `_reaching_slot_store` hace escaneo lineal
  por carga dentro de `_apply_implied_size_cap` (cuadratico;
  0x946b0/0x7d140/0x9c1a0 tardan 75s+ pese a inc.235).
  Observacion: RSS del proceso de barrido crece entre chunks
  (338->730MB en 2 chunks reutilizando el BinaryImage).
  Censo 324/324 y pytest 686/18 intactos en todo momento.
- Inc.239 (2027-01-01): progreso siempre visible — la
  maquinaria ya existia (ProgressTracker/StderrProgress, ruta
  x86 cableada) pero venia muda por defecto, la ruta ARM no
  avanzaba durante el desensamblado y print_function no tenia
  progreso. Ahora: (1) Analyzer y print_function resuelven
  progress=None a StderrProgress por defecto (stderr, barra,
  % y detalle); MINGHIDRA_PROGRESS=0 o progress=False lo
  desactivan; coerce_progress(None) sigue mudo. (2)
  StderrProgress lleva tiempo transcurrido por linea y un hilo
  heartbeat (5s) que reimprime el estado si no hay novedades:
  detalle congelado + segundos creciendo = atascado ahi.
  (3) print_function crea tracker por llamada (preparacion
  35 / emision 65) cableado al ArmArtifactsBuilder: SSA,
  slots, valores implicitos, tamano implicito (detalle
  pasada/op en su bucle), renombrado phi, y avance por bloque
  en build(). (4) Desensamblado ARM: avance cada 64KB con la
  direccion actual. Verificado en ICM 0x946b0 (detalle vivo
  cada ~1s). Censo 324/324; pytest 692 passed / 18 failed.
- Inc.240 (2027-01-01): ICM renombrado, causas (1/2) —
  perfilado sobre ICM fn@0xc8cc0 / fn@0x7d140 (el OOM
  reportado por otro agente a mitad del renombrado):
  (a) `_dominator_sets` materializaba un set de ids por
  bloque: 9661 bloques ~ 93M ints (>3 GB, el OOM).
  Sustituido por mascaras de bits `_dominator_masks`
  (mismo punto fijo, AND de enteros); `_dominates` es un
  test de bit; `_dominator_sets` queda como envoltorio.
  (b) `_phi_group_param_coalesce` reconstruia el grafo de
  sucesores en cada llamada y hacia un DFS por par:
  ahora indice de bloques y mapa de sucesores cacheados
  en el builder y alcanzabilidad por mascaras por origen
  (`_reach_mask`, un DFS por origen compartido).
  (c) `_detect_pointer_locals` escaneaba todas las ops
  por grupo candidato (y reconstruia el feed FLOAT por
  grupo): `root()` memoizado con manejo de ciclos y
  precomputos invertidos (usos malos, entrantes phi,
  cargas float) en una pasada.
- Inc.241 (2027-01-01): ICM renombrado, causa (2/2) —
  `_flow_param_name` re-expandia el DAG de phis en cada
  llamada externa (37.8M cuerpos en fn@0xc8cc0 pese al
  memo por llamada de inc.240-D): memo por llamada con
  taint (semilla/centinela/tope de profundidad) y
  presupuesto por profundidad, `param_names` y firma
  elevados al ctx por llamada externa (antes una llamada
  a `_signature_param_names` por nodo), ancestros en
  expansion rastreados en el ctx.  Un memo entre llamadas
  con dependencias exactas se probo y se rechazo: en
  fn@0xc8cc0 8.5k aciertos frente a 535M escaneos (las
  dependencias caducan al crecer `param_of` y al cambiar
  los ancestros).  Medido: fn@0xc8cc0 104s -> 72s
  (renombrado ~79s -> ~50s), fn@0x7d140 ~47-50s; salidas
  bit-identicas (sha256 verificados contra la version
  previa).  Sin OOM: las mascaras ocupan un entero por
  bloque.  Nota de entorno: faulthandler revienta al
  volcar pilas profundas en este sandbox; usar cProfile.
  Censo 324/324 y pytest 692/18 intactos.
- Inc.242 (2027-01-01): funciones grandes (1/4) —
  perfil cProfile de ICM fn@0xc8cc0 post-inc.241:
  (a) SSAFunction: `block_by_id` y `phi_by_block`
  reconstruian el dict en cada acceso (43+8 usos);
  ahora cacheados como `value_by_id` (campos
  `_blocks_by_id`/`_phis_by_block`).
  (b) `_flow_param_name`: phimap, dict de valores,
  dict de bloques y parametros por nombre elevados al
  ctx por llamada externa (antes: llamada a
  `_phi_by_output_map()`, metodo `ssa.value()` y escaneo
  lineal de parametros por nodo).
  (c) Indice de grupos `_group_name_index` para
  `_local_width_for_name`/`_local_decl_type`: los
  escaneos lineales sobre _phi_groups+_call_groups por
  llamada (54-60k llamadas) pasan a dict con orden de
  lista (primer match gana, claves name/internal_name
  separadas).  Los nombres mutan in-place en 52 sitios
  de folds: cada asignacion incrementa
  `_group_names_version` y la clave incluye identidad y
  longitud de ambas listas.
  Medido ICM (salidas bit-identicas): fn@0xc8cc0
  72s -> 63s; fn@0x7d140 ~47s -> 21s.  Censo 324/324;
  pytest 692/18.
- Inc.243 (2027-01-01): funciones grandes (2/4) —
  `_variable_type_map` incremental: antes barría todo
  `_local_display` en cada llamada (6.674 llamadas en
  fn@0xc8cc0).  Ahora procesa solo los internos nuevos
  (islice salta el prefijo en C): el estado por llamada
  se valida con firma, identidad del dict de displays y
  `_local_display_version`, que solo se incrementa en
  escrituras no insert-only (sobrescrituras en folds,
  pop, rebind; el mintado de `_assign_local_display` y
  los sitios con guarda anexan claves al final y no
  versionan).  Las entradas que lanzan excepcion se
  reintentan en cada llamada (lista retry), como antes.
  Medido ICM (bit-identico): fn@0xc8cc0 63s -> 60s;
  fn@0x7d140 21s -> 15s.  Censo 324/324; pytest 692/18.
- Inc.244 (2027-01-01): funciones grandes (3/4) —
  compresion de cadenas slice/snapshot en el paseo de
  `_flow_param_name`: `_flow_rep_build` calcula el
  terminal de la cadena (primer vid con grupo, no-slice,
  sin fuente, invalido o ciclo) y lo cachea por builder
  con path compression, invalidado por
  `_phi_group_version` (bumps en los 7 sitios que mutan
  `_phi_group_of_byte`).  El bucle salta la cadena en un
  dict.get; los intermedios son vids sin grupo, asi que
  la semantica (checks de grupo, centinelas, ciclo ->
  None) se preserva.  Medido ICM (bit-identico):
  fn@0xc8cc0 60s -> 57s; fn@0x7d140 ~15-16s.  Censo
  324/324; pytest 692/18.
- Inc.245 (2027-01-01): funciones grandes (4/4) —
  memo adaptativo en `_flow_param_name`: muestreo
  determinista de las primeras 200 llamadas externas
  (intentos/aciertos del memo taint); si la tasa de
  aciertos es <10% (y hay >=10k intentos), el resto de
  la funcion usa memo con dependencias exactas
  (ancestro/ausente/semilla por grupo consultado,
  reutilizable solo si el contexto actual las reproduce,
  `_flow_deps_compat`), si no sigue con taint.  Medido:
  ICM fn@0xc8cc0 tasa ~19% -> taint (57s, sin regresion;
  el memo deps puro la llevaba a 70s); fn@0x7d140 15s.
  OJO: fn@0x946b0 (4876 instrs) sigue en ~303s — ni taint
  ni deps aciertan alli (cada paseo re-explora el DAG);
  queda como problema abierto (ver inc.246).  Intentado
  y revertido: fusionar inner+body en una funcion
  (regresion real en CPython 3.11: +44s en fn@0xc8cc0
  pese a ahorrar 56M frames).  Censo 324/324; pytest
  692/18.
- Inc.246 (2027-01-01): funciones grandes (5/5) —
  pre-filtro de alcanzabilidad en `_flow_param_name`:
  `_flow_can_reach` calcula (BFS inverso cacheado por
  version de `_phi_group_of_byte` + firma) los valores
  que pueden llegar a un input-parametro o a un vid con
  grupo; fuera del conjunto el paseo devuelve None en
  cualquier contexto/profundidad (superconjunto de las
  aristas slice/def/phi del paseo).  Aplicado en el
  wrapper (96-98% de las llamadas externas en ICM) y en
  los inner taint/deps (poda de subpaseos).  Early-exit
  en el join phi al aparecer dos parametros distintos
  (fuerza None sin evaluar el resto).  Medido ICM
  (bit-identico): fn@0xc8cc0 57s -> 24s; fn@0x7d140
  15s; fn@0x946b0 ~301s (su coste esta en el ~4% de
  llamadas dentro del conjunto, webs densas: abierto).
  Censo 324/324; pytest 692/18.
- Inc.247 (2027-01-01): funciones grandes (6/6) —
  `_reaching_slot_store` por indice: antes escaneaba
  hacia atras la lista plana de ops por carga
  (cuadratico; clase A documentada).  Ahora indice por
  offset de slot (stores con anchos, barreras de
  control, stores sin trazar) + eventos mas cercanos
  por busqueda binaria, con la misma semantica de
  eventos (barrera/sin-trazar/solapante caen a
  `_cfg_reaching_slot_store`; store estrecho unico
  pliega; segundo store al offset invalida).
  Medido ICM (bit-identico): fn@0xc8cc0 24s -> 22s;
  fn@0x7d140 16s -> 13s.  Censo 324/324; pytest 692/18.
- Inc.248 (2027-01-01, SOLO PRUEBAS; sin cambio de
  codigo): campana ICM de estabilidad/velocidad sobre
  inc.247.  Barrido amplio de .text (chunks de 1 MB,
  timeout 120s/funcion): 23067 funciones distintas,
  23065 ok, 0 crashes, 2 timeout.  Suma de tiempos de
  impresion ok: 5164s.  Reparto: <0.1s 13073, <1s 9277,
  <10s 694, <60s 19, >=60s 2 (fn@0x1335c0 66.5s,
  fn@0x9c1a0 60.9s).  Las 18 funciones que en inc.238
  daban timeout a 60s ahora completan en su mayoria
  en <20s (salvo fn@0x9c1a0 65s, fn@0xae240 42s y
  fn@0x9bc9d0 28s); fn@0xa71a0 baja de 146s a 4.9s.
  Ejecucion larga de las 2 restantes (modo
  targets, timeout 900s): fn@0x946b0 ok 358.5s
  len 965075 llaves 0; fn@0x117310 ok 334.5s
  len 2497607 (16084 instrs, la mayor salida) llaves
  0.  Lentas OK mas lentas del barrido: fn@0x1335c0
  66.5s, fn@0x9c1a0 60.9s, fn@0x5b6b00 49.4s
  (len 1092258), fn@0xae240 40.6s, fn@0x165dc0 36.6s,
  fn@0x6e17e0 34.3s.  Bug de llaves del estructurador
  (sin arreglar; el barrido amplio encuentra 16):
  +1 en 0x351c0, 0x40fc0, 0x436d0, 0x46740, 0x48d00,
  0x17bb10, 0x26aca0, 0x49a020, 0x4a7b70, 0x542a90,
  0x7660e0, 0x779800, 0x77f0a0, 0x94deb0; +5 en
  0x26d860; -1 en 0x4f050.  Control: census O3
  47/47 EXACT sobre el checkout restaurado.
  Abierto: velocidad extrema de fn@0x946b0 y
  fn@0x117310 (~5-6 min) y el bug de llaves.
- Inc.249 (2027-01-01): bug de llaves en `emit_block_if`
  (printc): el retorno anticipado de supresion del `if`
  sin cuerpo (BlockIf plano con true_block sin statements
  y pliegue `if (...) {...}` en el documento) salia sin
  descargar el `PendingBrace` del `else if` cuando la
  emision de la condicion ya lo habia descargado via
  tagLine -> emitPending (indent_id asignado): la llave
  `{` quedaba abierta, las sentencias siguientes caian
  dentro del else ajeno y aparecia un segundo `else`
  colgante.  Clase: BlockIfElse con false=BlockIf de
  cuerpo vacio (a menudo anidado en otro BlockIfElse).
  Fix: en ese retorno se descarga el pendiente
  (emitPending si sigue armado) y se cierra su llave si
  tiene indent_id, como el final normal de emitBlockIf.
  Verificado en ICM: las 14 funciones con desbalance
  real del barrido inc.248 quedan balanceadas (fn@0x
  26d860 +5 -> 0; fn@0x17bb10 sin doble else); fn@0x
  4f050 y fn@0x542a90 eran falsos positivos de conteo
  (literales `'}'` y `'{'`).  Censo 324/324 EXACT;
  pytest 692/18; ICM fn@0x7d140 y fn@0xc8cc0
  bit-identicos (795debda9dce0e5e / 949c4f2772f7eebc).
- Inc.250 (2027-01-01, SOLO PRUEBAS): re-barrido ICM
  completo tras inc.249 (mismo protocolo que inc.248,
  timeout 120s/funcion, mas conteo de llaves solo en
  codigo excluyendo literales/comentarios): 23067
  funciones, 23065 ok, 0 crashes, 2 timeout (fn@0x
  946b0, fn@0x117310, ya conocidas).  Desbalance de
  llaves en codigo: 0 en las 23067; en bruto solo
  quedan fn@0x4f050 (-1, literal `'}'`) y fn@0x542a90
  (+1, literal `'{'`).  Cambia la longitud de salida
  exactamente en las 14 funciones reparadas por
  inc.249 y en ninguna mas (mismo conjunto de 23067
  direcciones, sin cambios de estado).
- Inc.251 (2027-01-01): prototipo PyPy sin tocar el
  modo normal (sin cambios en la libreria; censo y
  pytest no afectados).  El usuario descargo el
  tarball oficial pypy3.11-v7.3.19-linux64 (su sandbox
  no llega a downloads.python.org) y lo subio en 3
  fragmentos base64; reconstruido, verificado (zip
  integro) y guardado en evidence/pypy/ junto al
  prototipo (pypy_proto.py) y al shim lief_shim.py.
  En el sandbox no hay ruedas PyPy para lief (ni
  abi3 util): el venv PyPy usa capstone (rueda
  py3-none), pypcode/pytest de PyPI y un shim lief
  puro en el venv (solo prototipo) cuya carga de ICM
  es byte-identica a la de LIEF real (secciones,
  simbolos, imports, exports, libraries, imagen
  base 0x10000).  Benchmarks con el mismo harness
  (hash de salida identico en los tres casos):
  fn@0x946b0 throughput del paseo 90.7M llamadas/60s
  vs 34.7M en CPython (2.61x) y completa 151s vs
  ~301s CPython con la misma receta de rangos (sha
  f62c28c2946b836c, el de referencia); fn@0xc8cc0
  22.3s vs 30.4s (1.36x, sha 949c4f2772f7eebc);
  fn@0x7d140 25.8s vs 18.2s (0.71x: su coste es
  PrintC/renombre, solo 121 llamadas al paseo, y
  PyPy lo penaliza; sha 795debda9dce0e5e).  Conclusion:
  PyPy acelera mucho el paseo denso de phis pero
  ralentiza el resto del pipeline; no es un win
  universal, exige runtime no-CPython y shim de
  lief.  Queda como prototipo reproducible en
  evidence/pypy/, no como modo por defecto.
- Inc.252 (2027-01-01): investigacion de PrintC bajo PyPy
  (sin cambios en la libreria).  Correccion de la lectura
  de inc.251 para fn@0x7d140: en frio de una sola pasada,
  entrelazado x2, CPython 16.4/17.0s vs PyPy 17.4/17.8s
  (a la par); el 25.8 frente a 18.2 anterior fue un
  outlier de una corrida tras la pesada de fn@0x946b0.
  Fase PrintC aislada en fn@0x7d140 (mismo printable,
  PrintC fresco por repeticion): CPython estable 3.56s;
  PyPy rep0 2.02s (compila el JIT durante la pasada) y
  estable 0.31-0.38s, ~10x; con artefactos frescos por
  repeticion tambien baja a 0.40-0.50s, o sea es JIT del
  codigo y no cache del documento.  El perfil CPython
  de la fase lo dominan emit.py scan/advanceleft/
  _print_token (480k tokens) con 1.6M llamadas a
  accesores de una linea (empty, get_size, get_class):
  patron ideal para el JIT trazador, que los inlinea;
  TokenSplit ya usa __slots__ y la ruta caliente no
  usa regex ni generadores.  Lote completo de 9
  funciones ICM distintas en un proceso: CPython
  71.1s vs PyPy 57.5s (1.24x) con ventaja creciente
  (las ultimas funciones a 1.7-2.7x por funcion),
  hashes cruzados identicos en las 9.  Experimento
  rechazado en copia aislada: ligar metodos locales y
  leer atributos de slots en advanceleft; CPython
  3.86s de media frente a 3.74s (nada) y PyPy estable
  identico, sha identico, no aplicado.  Conclusion:
  PrintC si se optimiza con PyPy sin tocar codigo,
  pero la ganancia exige proceso caliente o por lotes
  para amortizar la compilacion del JIT (~1.7s extra
  en la primera funcion grande); en one-shot frio el
  total queda a la par de CPython porque el build en
  frio compensa.  Uso recomendado del modo PyPy:
  proceso de larga vida/lote, no invocacion unica.
  Sin cambios de codigo: censo y pytest intactos.
- Inc.253 (2027-01-01): modo estandar PyPy por deteccion
  de interprete, sin tocar el modo normal.  Se anaden
  is_pypy_runtime()/runtime_mode() (exportados en
  minighidra) y, en BinaryImage.load, un fallback solo
  bajo PyPy cuando falta el paquete lief (LIEF no
  publica ruedas PyPy): el shim ELF puro pasa de
  evidencia/pypy a minighidra/_lief_shim.py (copia en
  evidencia sincronizada) y pyproject marca la
  dependencia lief como python_implementation !=
  "PyPy".  Bajo CPython el camino es identico a antes
  (LIEF real; LoadError si falta).  El shim se endurecio
  hasta paridad verificada con LIEF real, fijando cada
  regla con parches binarios: exports = symtab+dynsym
  definidos GLOBAL/WEAK tipo FUNC/OBJECT/GNU_IFUNC sin
  deduplicar entre tablas (veto a los simbolos de
  definicion de version ABS OBJECT valor 0 en dynsym);
  imports = dynsym indefinidos sin valor GLOBAL/WEAK
  tipo FUNC/GNU_IFUNC (los alias "@VERSION" que LIEF
  anade en PIEs recien compilados no se sintetizan);
  pltgot_relocations desde .rel.plt/.rela.plt en orden
  (plt_stubs/import_slots identicos); marcador de
  endian identity_data (bug BE: corpus_be salia
  aarch64 en vez de aarch64_be); imagebase = minimo
  vaddr PT_LOAD (indices phdr 32/64 corregidos) y
  contenido de seccion = slice del fichero si cabe en
  el EOF, vacio si se sale (regla NOBITS de LIEF).
  Verificacion: dump completo de imagen identico entre
  LIEF real (CPython) y shim (PyPy) en ICM, corpus_be,
  corpus_o3, /bin/true y /bin/ls; exports/imports
  MATCH en ICM, los 5 corpus ELF, libc.so.6, ls y
  python3.11.  Censo: CPython 324/324 EXACT y PyPy
  277/277 EXACT en los corpus ELF (PE fuera del shim,
  solo ELF; el test de PE salta bajo PyPy).  Pytest:
  CPython 700/18/288 (8 tests nuevos en
  test_runtime_pypy.py); PyPy 699/18/1 skipped/286
  subtests (mismos 18 fallos x86 conocidos).  ICM bajo
  PyPy sin lief en el venv: carga identica y
  fn@0x7d140 sha 795debda9dce0e5e.  Uso: venv PyPy con
  capstone y pypcode (sin lief); el proceso caliente o
  por lotes captura las ganancias del JIT (inc.252) y
  el one-shot frio queda a la par del modo normal.
- Inc.254 (2027-01-01): forzado de modo con
  MINGHIDRA_RUNTIME=pypy|cpython (estilo
  MINGHIDRA_PROGRESS).  runtime_mode() lee la variable
  (auto, vacio o valor invalido = detectar el
  interprete) e is_pypy_runtime() delega en el; la
  eleccion lief/shim de BinaryImage.load sigue al modo
  efectivo: forzado pypy usa siempre el shim ELF del
  paquete (incluso con LIEF instalado; PE/Mach-O caen
  en LoadError), forzado cpython exige LIEF real
  incluso bajo PyPy, y auto conserva el comportamiento
  de inc.253.  Tests nuevos de forzado por entorno
  (10 en test_runtime_pypy.py, con subtests) y
  rechazo de PE en modo pypy forzado.  Verificacion
  manual en ambos sentidos: CPython forzado a pypy
  carga ICM identico a LIEF real (dump completo) y
  censo arm32 exacto por el shim; PyPy forzado a
  cpython sin lief da el LoadError de siempre.  Gates:
  CPython pytest 702/18/295 subtests y censo 324/324;
  PyPy pytest 701/18/1 skipped/293 subtests y censo
  ELF 277/277 (auto sin cambios en ambos).
- Inc.255 (2027-01-01): comparativa cronometrada de
  ~1h CPython-normal vs PyPy sobre ICM (test-only, sin
  cambios de libreria).  Metodo: mismo orden en ambos
  (muestra estratificada por tamano de 792 funciones
  del pool de 24769 de .text completo, semilla fija),
  presupuesto de pared 1880s por interprete incluyendo
  la carga del Analyzer, alarma de 90s por funcion y
  comparacion por sha256 de la salida pseudo-C.
  Orquestador iniciado 22:23:09Z.  CPython completo su
  ventana: carga 602s, 673 funciones (671 ok; timeouts
  0x117310 y 0x946b0 a la alarma), RSS pico 2386MB.
  PyPy cargo mas rapido (~426s) pero tras el timeout
  de 0x117310 acumulo estado hasta 3.8GB RSS (sandbox
  de 3.9GB) y la siguiente funcion, minuscula
  (0x4b8fc0, 216 instrs, 0.37s en CPython), quedo
  colgada >300s sin que la alarma actuara; proceso
  matado.  Aislada imprime en 1.9s bajo PyPy: es
  memoria/estado acumulado, no bug por funcion.
  Continuacion PyPy desde seq127 (salto del par duro,
  alarma BaseException, guarda RSS 3.4GB): +203
  funciones y parada limpia por la guarda (3433MB).
  Sobre 327 funciones comunes ok: 0 mismatches de
  hash, 0 asimetrias de estado, 0 crashes y 0 llaves
  descuadradas en ambos interpretes.  Fase de
  impresion en las comunes: CPython 382.9s vs PyPy
  275.0s (1.39x), mediana por funcion 1.10x; por
  tamano >1500 instrs 1.77x, 300-1500 1.30x,
  100-300 0.98x, <100 0.68x (PyPy pierde en
  minusculas); primeras 100 comunes 1.32x vs ultimas
  100 1.68x (curva JIT).  Carga full-text 602s vs
  426s.  Conclusion: sin bugs de correccion; PyPy
  gana en medianas/grandes y en carga, pierde en
  minusculas, y su memoria en proceso largo crece
  hasta thrash en esta maquina tras timeouts de
  funciones monstruo.  Ventana cronometrada hasta
  23:21:13Z (58.0 min desde el orquestador, incluida
  la reproduccion aislada).  Sin cambios de codigo.
- Inc.256 (2027-01-01): fix de robustez/memoria tras
  inc.255 (1h de trabajo).  Diagnostico medido: tras
  interrumpir un build monstruo (0x117310 por alarma),
  CPython retenia 1958895 objetos vivos (baseline
  705646) hasta un gc.collect() del llamante; los
  ciclos del grafo SSA quedan enraizados por los
  frames del traceback, y gc.collect() durante la
  propagacion no liberaba nada (verificado).  En PyPy
  los objetos ya volvian a baseline, pero la arena del
  asignador retiene el RSS (~1.4GB tras un monstruo a
  pequena escala), y en full-text ese pico llevaba la
  maquina de 3.9GB sin swap al thrash que retraso la
  propia alarma en inc.255.  Fix en analysis.py:
  _release_after_interrupt() severa el __dict__ del
  builder/decompiler/printer interrumpido, limpia los
  frames del traceback (frame.clear()) y recolecta,
  solo en las rutas BaseException de build y emision;
  ademas el builder se suelta tras un build exitoso
  para bajar el pico durante PrintC.  Camino normal
  sin cambios.  Verificacion: sonda de objetos tras
  interrupcion en CPython 708095 (baseline 705646)
  sin gc del llamante (antes 1958895); tests nuevos
  test_interrupt_cleanup.py (2, ambos interpretes).
  Resistencia PyPy: 80 ciclos [timeout 15s del
  monstruo + funcion diminuta] sin cuelgues, peor
  latencia diminuta 0.20s, objetos vivos estables en
  3052208 y RSS en meseta ~1.64GB.  Gates: CPython
  pytest 704/18/295 y censo 324/324; PyPy pytest
  703/18/1 skipped/293 y censo ELF 277/277.
  Residual documentado: el RSS de arena de PyPy no
  vuelve al SO desde la libreria, y la carga
  full-text puede morir por OOM en 3.9GB sin swap
  (observado en esta sesion a los ~366s de carga);
  mitigacion operativa en barridos: rangos/lotes por
  proceso y guarda de RSS.  El heap vivo tras una
  interrupcion ya no crece en ningun interprete.
