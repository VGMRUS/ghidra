# AGENTS_INSTRUCTIONS_FOR_INSTALLING.md

**Cómo llevar Ghidra 12.2 *original* (Java) a ejecución desde los volúmenes
`ghidra_12.2_PUBLIC_20261016/` que están en `master`, en este entorno.**

Escrito por el agente que lo hizo por primera vez (2026-12-20/21). Todo lo de
abajo está verificado paso a paso; los comandos son los que funcionaron, no
una reconstrucción teórica. Si algo falla, mira primero la sección
«Trampas y errores conocidos» — casi todo ya ha fallado antes.

---

## 0. TL;DR (receta completa)

```sh
# 1. Materializar los 6 volúmenes desde git SIN meter 543 MB en el working tree
mkdir -p /home/user/ghidra_dist/parts
for i in 1 2 3 4 5 6; do
  git cat-file blob origin/master:ghidra_12.2_PUBLIC_20261016/ghidra_12.2_PUBLIC_20261016.7z.00$i \
    > /home/user/ghidra_dist/parts/ghidra_12.2_PUBLIC_20261016.7z.00$i
done

# 2. Reensamblar el .7z (orden estricto)
cat /home/user/ghidra_dist/parts/ghidra_12.2_PUBLIC_20261016.7z.00{1,2,3,4,5,6} \
  > /home/user/ghidra_dist/ghidra.7z
# comprobar: 569712878 bytes exactos

# 3. Extraer (py7zr saca un .zip; el .zip saca la carpeta final)
python3 - <<'EOF'
import py7zr, zipfile, pathlib
py7zr.SevenZipFile('/home/user/ghidra_dist/ghidra.7z').extractall('/home/user/ghidra_dist/extract')
zipfile.ZipFile('/home/user/ghidra_dist/extract/ghidra_12.2_PUBLIC_20261016.zip').extractall('/home/user/ghidra_dist/extract')
EOF

# 4. Permisos de ejecución (zipfile NO los preserva)
cd /home/user/ghidra_dist/extract/ghidra_12.2_PUBLIC
chmod +x support/*Run support/*.sh support/analyzeHeadless support/launch.sh \
         Ghidra/RuntimeScripts/Common/**/*.sh os/linux_x64/* os/linux64/* 2>/dev/null

# 5. Java 25 (NO hay java del sistema; descargar JDK está bloqueado) → jdk4py desde pypi
python3 -m venv /home/user/ghidra/.venv
/home/user/ghidra/.venv/bin/pip install -q capstone lief pypcode pyflakes jdk4py py7zr
export JAVA_HOME=/home/user/ghidra/.venv/lib/python3.11/site-packages/jdk4py/java-runtime
export PATH=$JAVA_HOME/bin:$PATH

# 6. EL STUB DE javac (crítico; ver sección 4)
cat > $JAVA_HOME/bin/javac <<'EOF'
#!/bin/sh
if [ "$1" = "-version" ]; then echo "javac 25.0.5.1" >&2; exit 0; fi
exit 1
EOF
chmod +x $JAVA_HOME/bin/javac

# 7. Primer arranque (funciona DE VERDAD)
cd /home/user/ghidra_dist/extract/ghidra_12.2_PUBLIC
mkdir -p /home/user/ghidra_diff/proj            # el directorio del proyecto DEBE existir
./support/analyzeHeadless /home/user/ghidra_diff/proj Test -import /ruta/al/bin \
   -loader BinaryLoader -loader-baseAddr 0x1000 -processor x86:LE:32:default \
   -postScript /home/user/ghidra/mini_ghidra_py/tools/dump_functions.py -deleteProject
```

Si el paso 7 imprime `FUNC 0x…`, Ghidra está instalado y ejecutando análisis
real. Fin de la instalación.

---

## 1. Qué es lo que hay en `master`

El usuario subió la distribución oficial `ghidra_12.2_PUBLIC_20261016`
(release `Ghidra_12.2_build`, zip oficial de 569.7 MB) **partida en volúmenes
7z** porque git no admite ficheros de 500 MB. Los volúmenes están en la rama
`master`, carpeta `ghidra_12.2_PUBLIC_20261016/`:

| fichero en git | bytes | md5 |
|---|---|---|
| `ghidra_12.2_PUBLIC_20261016.7z.001` | 103809024 | `d48f66d7d5de94df97918f9a1e5ca455` |
| `ghidra_12.2_PUBLIC_20261016.7z.002` | 103809024 | `743fcce73f6b60d6d275e27b6918ed14` |
| `ghidra_12.2_PUBLIC_20261016.7z.003` | 103809024 | `a599c4342ed3ba3df4f03a01b4dc1e3f` |
| `ghidra_12.2_PUBLIC_20261016.7z.004` | 103809024 | `f03a60614671c1f7a4c0396e2e57b70c` |
| `ghidra_12.2_PUBLIC_20261016.7z.005` | 103809024 | `0a9bcbf593e3ee2170bafe2d40fa3c41` |
| `ghidra_12.2_PUBLIC_20261016.7z.006` | 50667758 | `38e6b42f9d1e4b5f0dc9e472c34bd362` |

- `cat` de los 6 en orden = `ghidra.7z` de **569712878 bytes** = tamaño exacto
  del `ghidra_12.2_PUBLIC_20261016.zip` oficial de GitHub Releases. Si tu suma
  no da eso, algo está mal (orden, fichero duplicado, fetch incompleto).
- **NO hagas `git checkout` de esos volúmenes en tu rama de trabajo**: son
  543 MB en el árbol, reventaría diffs/artifact-caps y no hacen falta. Se
  *materializan* con `git cat-file blob` (devuelve el contenido del blob sin
  tocar el working tree) hacia `/home/user/ghidra_dist/`, que queda fuera del
  repositorio. Ver apartado 6 por si `/home/user/ghidra_dist` desaparece
  entre sesiones: los volúmenes siguen en git, la receta los reconstruye.

## 2. Reensamblar y extraer

El `.7z` es un 7z multiparte real: se reensambla con `cat` (no hace falta
7z con soporte multipartido) y se extrae con `py7zr` (pypi). **Ojo: el
contenido del 7z es un `.zip`**, no la carpeta directamente:

```
ghidra.7z (569712878 B)
└── ghidra_12.2_PUBLIC_20261016.zip
    └── ghidra_12.2_PUBLIC/          ← la distribución (879 MB extraídos)
        ├── Ghidra/  Features/  Extensions/  GPL/  GhidraBuild/  ...
        ├── support/analyzeHeadless  support/pyghidraRun  support/ghidraRun ...
        ├── Ghidra/application.properties
        └── os/linux_x64/ ...
```

## 3. Permisos de ejecución (trampa #1)

`zipfile.extractall()` **no guarda los bits de ejecución**. Sin `chmod +x`,
los fallos son confusos («command not found» sobre `analyzeHeadless` que
*existe*). Repara:

```sh
cd .../ghidra_12.2_PUBLIC
find support Ghidra RuntimeScripts os -maxdepth 3 \( -name '*.sh' -o -name '*Run' \
    -o -name 'analyzeHeadless' -o -name 'launch.sh' -o -path 'os/linux*' \) -type f -exec chmod +x {} +
```

(o el `chmod` concreto del TL;DR). Los binarios nativos (`os/linux_x64/*`,
`os/linux64/*`: `demangler_*`, `aarch64_oprofile`, etc.) lo necesitan también.

## 4. Java: la parte realmente difícil

### 4.1 Requisito

`Ghidra/application.properties` de la 12.2:

```
application.version=12.2
application.java.min=25
application.java.max=
```

→ **Java ≥ 25 obligatorio** (las 12.x no valen con 17 ni 21).

### 4.2 De dónde sale el JDK en este sandbox

- No hay `java` del sistema (`which java` vacío).
- La descarga de JDKs está bloqueada: el allowlist de red solo deja
  `github.com`, `api.github.com`, `codeload.github.com`, `pypi.org`,
  `files.pythonhosted.org`, `registry.npmjs.org`. Ni adoptium.net ni
  `objects.githubusercontent.com` (los release-assets de GitHub devuelven
  `curl: (35)`).
- **Solución: `jdk4py` (pypi)** — wheel que trae OpenJDK completo embebido.
  v25.0.5.1 = OpenJDK 25.0.5.1. Se instala en el venv y su home está en
  `site-packages/jdk4py/java-runtime`.

```sh
export JAVA_HOME=/home/user/ghidra/.venv/lib/python3.11/site-packages/jdk4py/java-runtime
export PATH=$JAVA_HOME/bin:$PATH
java -version   # → openjdk 25.0.5.1
```

### 4.3 EL STUB DE `javac` (trampa #2 — la más contraintuitiva)

Ghidra no necesita compilar nada para arrancar, pero su **LaunchSupport**
(`GhidraBuild/LaunchSupport`, el que valida y guarda el JDK en
`~/.config/ghidra/.../launch.properties`) filtra candidatos de JDK con
`JavaFilter.JDK_ONLY`, que exige **`$JAVA_HOME/bin/javac` exista y responda
a `-version`**. `jdk4py` trae `java` pero **no `javac`** (es un runtime sin
`jdk.compiler`).

Sin `javac`, el fallo es **engañoso**: LaunchSupport sale con código 1 y el
análisis dice `unsupported java version` / `No Java home found` — *aunque la
versión sea correcta*. El mensaje no habla de javac.

**Fix**: crear un stub que finge ser javac:

```sh
cat > $JAVA_HOME/bin/javac <<'EOF'
#!/bin/sh
if [ "$1" = "-version" ]; then echo "javac 25.0.5.1" >&2; exit 0; fi
exit 1
EOF
chmod +x $JAVA_HOME/bin/javac
```

Verificación: al relanzar, LaunchSupport termina con exit 0 e imprime
`Java home: …` (el JDK queda guardado). **No borres este stub**: vive dentro
del venv, así que hay que recrearlo cada vez que se recrea `.venv`.

### 4.4 Consecuencia: no se pueden compilar scripts `.java`

`jdk4py` no incluye el módulo `jdk.compiler` (solo la API `java.compiler`).
`analyzeHeadless` compila los GhidraScripts `.java` con la toolchain del JDK
→ **imposible**. Tampoco sirve `jep` (solo sdist en pypi; necesita javac).

Alternativas (por orden de comodidad):

1. **Scripts `.py` con PyGhidra** (la vía usada y verificada, ver §5).
2. Script **Groovy**: el propio dist de Ghidra incluye
   `Ghidra/Features/GhidraServer/data/yajsw-stable-13.18/lib/extended/groovy/groovy-4.0.12.jar`
   (Groovy solo necesita `java.base`). *No probado en esta instalación;
   candidato si PyGhidra falla.*
3. Un JDK 25 completo con `javac` de verdad (fuera de este sandbox).

## 5. Arranque: analyzeHeadless y PyGhidra

### 5.1 `support/analyzeHeadless`

El binario de siempre. Formato:

```
./support/analyzeHeadless <project_dir> <project_name> [opciones]
```

- **`<project_dir>` DEBE existir** (si no: `ERROR Abort due to error:
  Directory not found: …`). Haz `mkdir -p` antes.
- JVM: usa el JDK de §4.2 vía `JAVA_HOME`. Heap máx.: 2G por defecto, se
  ajusta con `GHIDRA_MAXMEM` (todos los Ghidra) o `GHIDRA_HEADLESS_MAXMEM`
  (solo headless). Para fixtures pequeños no hace falta tocar nada.
- El análisis estándar de 12.2 trae **`Function Start Patterns` activo por
  defecto** — es el analizador que nos interesa para el diferencial.

### 5.2 `support/pyghidraRun` (scripts Python dentro de Ghidra)

`pyghidraRun` gestiona PyGhidra 3.2.0 (basado en **JPype1**, no en jep):

- **Primer uso**: crea el venv en
  `~/.config/ghidra/ghidra_12.2_PUBLIC/venv` («Ghidra Python Environment») e
  instala `pyghidra` + `JPype1`. Responde **`y`** a la pregunta
  (`Create it? [Y/n]`). Este venv es *independiente* del `.venv` del repo.
- `./support/pyghidraRun` sin más = shell PyGhidra interactivo.
- **`./support/pyghidraRun -H <project_dir> <proj> …` = analyzeHeadless con
  scripts Python** (mismas opciones que analyzeHeadless; los `.py` pasados a
  `-postScript`/`-preScript` se ejecutan en el entorno PyGhidra). Si lo
  lanzas sin argumentos verás el usage de analyzeHeadless — es normal.

### 5.3 Un postScript de volcado que funciona

`mini_ghidra_py/tools/dump_functions.py` (o el mismo contenido):

```python
# postScript de Ghidra (PyGhidra): volcado de funciones a stdout.
_program = globals().get("currentProgram")
if _program is None:
    raise SystemExit("Este script solo funciona como postScript de Ghidra")
fm = _program.getFunctionManager()
for f in fm.getFunctions(True):
    print("FUNC 0x%x %s" % (f.getEntryPoint().getOffset(), f.getName()))
print("IMAGE %s %d bits" % (_program.getLanguageID(), _program.getDefaultPointerSize() * 8))
```

En PyGhidra, los scripts reciben la API plana de GhidraScript por globals
(`currentProgram`, `currentAddress`, `monitor`, …). El volcado por stdout se
mezcla con los logs de Ghidra: filtra con `grep '^FUNC'`.

## 6. Referencia de invocación (lo que funciona y lo que no)

### Línea buena (probada)

```sh
export JAVA_HOME=/home/user/ghidra/.venv/lib/python3.11/site-packages/jdk4py/java-runtime
export PATH=$JAVA_HOME/bin:$PATH
cd /home/user/ghidra_dist/extract/ghidra_12.2_PUBLIC
./support/pyghidraRun -H /home/user/ghidra_diff/proj TestProj \
   -import /home/user/ghidra_diff/x86_fixture.bin \
   -processor x86:LE:32:default \
   -loader BinaryLoader -loader-baseAddr 0x1000 \
   -postScript /home/user/ghidra/mini_ghidra_py/tools/dump_functions.py \
   -deleteProject
```

Procesadores probados: `x86:LE:32:default`, `x86:LE:64:default`,
`ARM:LE:32:v8`, `ARM:BE:32:v8`, `AARCH64:LE:64:v8A`.

### Flags que NO existen / comportamientos raros

| cosa | realidad |
|---|---|
| `-compiler gcc` | **NO existe** (`Bad argument: -compiler`, `InvalidInputException` en `parseOptions`). El compiler-id lo asigna el loader (ELF→`gcc` típico). Para probar scopes usa ELF, no raw. |
| `-export` | **NO existe** en analyzeHeadless (sí `-loader-reexport`). Para sacar resultados usa un postScript (§5.3). |
| `analyzeHeadless` sin args | imprime el usage y sale; no es un error. |
| mensajes `WARN Unknown/unsupported charset names found in charset_info.json: […]` | ruido normal de 12.2, ignorar. |
| función de entrada | el loader raw marca entrada en la base; puede crear o no una función en ella según bytes (p.ej. `ret` inicial no genera función; un `nop` sí). Tenlo en cuenta al comparar listas de funciones. |

### Un smoke-test mínimo reproducible

Fixture de 22 bytes (x86-32): `c3 90 55 8b ec 83 ec 20 5d c3` + `90`×12.
Esperado: Ghidra imprime exactamente `FUNC 0x1002 FUN_00001002` (el `push
ebp; mov ebp,esp` tras `ret;nop`). Si eso sale, el pipeline completo
(JDK→LaunchSupport→análisis→postScript) está sano.

## 7. Diferencial vs el port (`mini_ghidra_py`)

- Harness: `mini_ghidra_py/tools/differential_ghidra.py` (copia de trabajo en
  `/home/user/ghidra_diff/differential.py`), resultados y divergencias en
  `mini_ghidra_py/DIFFERENTIAL.md`.
- Estado: primera pasada hecha — 2 coincidencias exactas (prologo x86-32,
  mark_offset x86-64 con nops) y 4 divergencias abiertas (x86-64 push r13/r12,
  fixture thumb mal codificado, arm32 stmdb, aarch64 stp). Lee `DIFFERENTIAL.md`
  antes de tocar nada.

## 8. Trampas del sandbox (Arena) — persistencia

| cosa | persistencia | qué hacer si desaparece |
|---|---|---|
| `/home/user/ghidra` (repo + rama) | persiste (git) | — |
| `/home/user/ghidra/.venv` | **NO persiste entre sesiones** | recrear con `pip install capstone lief pypcode pyflakes jdk4py py7zr` **y volver a crear el stub `javac`** (§4.3) |
| `/home/user/ghidra_dist/` (volúmenes, ghidra.7z, extract/) | **NO persiste** | re-ejecutar §0 pasos 1–4 (los volúmenes están en `origin/master`, siempre recuperables) |
| `~/.config/ghidra/ghidra_12.2_PUBLIC/venv` (PyGhidra) | dudoso | se re-bootstrappa solo al lanzar `pyghidraRun` (responder `y`) |
| release-assets de GitHub (`objects.githubusercontent.com`) | bloqueados (curl 35) | por eso los volúmenes viven en git; no intentes descargar el zip oficial |
| `raw.githubusercontent.com` | bloqueado | usa `api.github.com` o `git` |

Reglas generales del trabajo aquí: commits validados (suite + pyflakes +
`git diff --check`) desde `/home/user/ghidra`; nunca cambiar de rama;
nunca meter los volúmenes en el árbol de la rama de trabajo.

## 9. Rutas canónicas

| ruta | qué es |
|---|---|
| `/home/user/ghidra` | repo de trabajo (rama Arena), contiene el port `mini_ghidra_py/` |
| `/home/user/ghidra_dist/parts/` | los 6 `.7z.00x` materializados de git |
| `/home/user/ghidra_dist/ghidra.7z` | 7z reensamblado (569712878 B) |
| `/home/user/ghidra_dist/extract/ghidra_12.2_PUBLIC/` | **la instalación de Ghidra** |
| `/home/user/ghidra/.venv/` | venv de trabajo (capstone, lief, pypcode, jdk4py, py7zr, pyflakes) |
| `/home/user/ghidra/.venv/lib/python3.11/site-packages/jdk4py/java-runtime` | **JAVA_HOME** (JDK 25 + stub javac) |
| `~/.config/ghidra/ghidra_12.2_PUBLIC/` | preferencias de Ghidra + venv PyGhidra |
| `/home/user/ghidra_diff/` | harness y fixtures del diferencial (fuera del repo) |

## 10. Checklist de verificación

```sh
export JAVA_HOME=/home/user/ghidra/.venv/lib/python3.11/site-packages/jdk4py/java-runtime
export PATH=$JAVA_HOME/bin:$PATH
java -version                                  # openjdk 25.0.5.1
[ -x "$JAVA_HOME/bin/javac" ] && echo "stub ok" # stub presente
stat -c%s /home/user/ghidra_dist/ghidra.7z     # 569712878
ls /home/user/ghidra_dist/extract/ghidra_12.2_PUBLIC/support/analyzeHeadless  # existe y ejecutable
# smoke test (§6): debe imprimir FUNC 0x1002

```

Con eso, Ghidra 12.2 original está instalado y listo para análisis reales.

## 11. Diferencial vs el port Python

El harness de verificación Ghidra-vs-mini está en `mini_ghidra_py/tools/differential_ghidra.py`
con resultados y semántica de patrones documentados en `mini_ghidra_py/DIFFERENTIAL.md`
(14 fixtures raw, **14/14 iguales a Ghidra 12.2**).  Para correrlo hace falta
este mismo entorno (JDK con stub `javac`, dist descomprimido) y `pyghidraRun`
tal como arriba.

## 12. Semántica de patternpairs verificada contra Ghidra 12.2 (2026-12-21)

El motor de patrones de mini (`function_starts.py`, `X86StartSignature` con
`pre_patterns`/`pair_*`) replica el `PatternPairSet` de Ghidra validado con el
diferencial:

- **Filtro de bits**: un pair solo genera patrón final si `fixed(post) ≥
  postbits` y `fixed(pre)+fixed(post) ≥ totalbits` (grupos 32/16, 16/8, 40/24,
  32/24).  `fixed` cuenta bits no comodín (`.......0` = 1 bit).
- **`<align mark="N" bits="B"/>`** = dirección del mark alineada:
  `((matchoffset+mark) & ((1<<B)-1)) == 0` (no una máscara literal).
- **Listing vacío en raw**: `after="defined"/"data"/"ptr"` solo aplican en el
  bypass de comienzo de bloque; en raw los patrones corren sin instrucciones
  previas definidas.  `after="function"` = `fnContaining(start-1)` no nulo y
  sin que el candidato esté dentro (campo `function_bodies`).
- **Pres/post literales por grupo** (`_PRE_BY_NAME_PREFIX`): pre con fillers
  (`mov r0,r0` matchea cadenas arbitrarias), posts con combos (push;sub,
  stmdb;mov r4,r0, etc.).  Los grupos ya transcritos: LE G1/G2/G3 (thumb+arm),
  BE G1'/G2'/G3', AARCH64.  Los x86 conservan la aproximación legacy
  documentada (converge en los fixtures probados).
- **Heurísticas de prólogo ARM** (`arm_backend._discover_arm_prologues`)
  acotadas por `pattern_pair_context_allows` (PRE de bytes con filtro de bits):
  no inventar inicios donde el motor de patrones no marcaría.
- Formas exactas: `cpy ip,sp; stmdb` exige rlist 0xC0...; `str lr,[sp,#-imm]!`
  solitario solo inm=-8; `push.w {rlist}` exige lr; el pre a64 del XML
  `20 00 20 d4` sí vale pero `brk #1` real no; ids de lenguaje x86-16 =
  `x86:LE:16:Real Mode` (no existe `x86:LE:16:default`).

## 13. Transcripción de parejas x86 + carga de formatos reales (2026-12-21)

- **Parejas x86 transcritas literalmente** (`_PRE_X86WIN_G12/G3/G4`,
  `_PRE_X86GCC_G1`, `_PRE_X86_64GCC_G1`, `_PRE_X86_16`): pre patterns con
  sus bitstrings (`0.011... 1100.011`), `pair=(32,16)` win/gcc, `(40,24)`
  64gcc, `(32,24)` 16.  El filtro de bits del parseo vale igual para
  parejas y solitarios: `fixed(post) >= postbits` Y `fixed(pre) +
  fixed(post) >= totalbits`.  La gate de pareja va PRIMERO en
  `find_function_start_candidates` (los posts `after=` solo aplican a
  patrones sueltos).
- **Probado con Ghidra 12.2**: `c3`+`83 ec` (8+19=27<32) NO marca;
  `cc cc`+`83 ec` (35) marca; sin pre NO marca.  64gcc `c3 90`+`55 89 e5`
  (40) marca, `eb`+`55 89 e5` (32<40) NO.  `-cspec gcc` funciona en el
  headless para fixtures de scope gcc.
- **Formatos reales**: ELF64 (`.so` de los ejercicios de Ghidra) y PE32
  (WallaceSrc.exe) cargados con auto-loader en Ghidra y con
  `BinaryImage.load()` (lief) en mini.  Ghidra reubica ET_DYN en 0x100000
  (delta fijo); PE: 120/121 funciones en común.  Ver
  `mini_ghidra_py/DIFFERENTIAL.md`.
- **`PossibleDelayedFunctionCreator`** (FunctionStartAnalyzer.added()):
  es un callback que se dispara al AÑADIR una función: crea funciones en
  los targets de sus referencias NO condicionales (skips: refs
  condicionales, ya existentes).  En raw (BinaryLoader) NO se crea ninguna
  función por referencias (probado: `call->c3` y `jcc->c3` dan `[]`).
  Mini siembra call-targets globalmente — aproximación documentada; el
  modelo fiel (cierre transitivo por función añadida) queda como siguiente
  paso.
