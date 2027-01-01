"""PrintC printing for ARM32/AArch64 (``minighidra.arm_print``).

The Ghidra printing engine (``printdoc``/``PrintC``) is architecture-neutral;
these fixtures exercise the ARM artifacts front-end that feeds it: one
statement per p-code op with varnode references, ``COPY`` aliasing,
compare-into-branch condensation, machine-block grouping of the split p-code
CFG and AAPCS prototypes.
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from minighidra.analysis import Analyzer
from minighidra.image import BinaryImage


class ArmPrintC(unittest.TestCase):
    def setUp(self) -> None:
        self.path = Path(tempfile.mktemp())

    def tearDown(self) -> None:
        self.path.unlink(missing_ok=True)

    def analyze(self, code: bytes, architecture: str, base: int = 0x1000) -> Analyzer:
        self.path.write_bytes(code)
        return Analyzer(BinaryImage.load(self.path, raw_arch=architecture, base=base))

    def test_mov_return_prints_prototype_and_return(self) -> None:
        analyzer = self.analyze(bytes.fromhex("200080d2c0035fd6"), "aarch64")
        printed = analyzer.print_function(analyzer.functions[0x1000])
        # ActionMarkImplied + copy propagation: the const reaches the return
        # site directly, exactly like Ghidra's `return 1;`.  Verdad Ghidra
        # 12.2 sobre `mov x0,#1; ret`: `undefined8 tb_mov(void) { return
        # 1; }` -- una constante pura no tipa el valor devuelto.
        self.assertIn("undefined8 entry(void)", printed)
        self.assertIn("return 1;", printed)
        # The p-code CFG splits `ret` into its own SSA block: the grouping
        # must not leak a self-goto into the output.
        self.assertNotIn("goto code_r0x00001000", printed)

    def test_call_result_feeding_loop_phi_prints(self) -> None:
        # Regresion ICM (inc.233): el resultado de una llamada que
        # entra directo en el phi de cabecera de bucle (sin operacion
        # intermedia en la arista de entrada) crasheaba
        # _call_group_declared_width con
        # "'SSAPhi' object has no attribute 'inputs'": _uses mezcla
        # operaciones SSA y phis, y el pase asumia solo operaciones.
        words = [
            0xE92D4800,  # push {fp, lr}
            0xE1A0B00D,  # mov fp, sp
            0xEB000006,  # bl helper @0x1028 -> r0 = call result
            0xE3500003,  # loop: cmp r0, #3
            0x0A000002,  # bge exit
            0xE2800001,  # add r0, r0, #1
            0xEAFFFFFB,  # b loop
            0xE1A00000,  # nop
            0xE1A01000,  # exit: mov r1, r0
            0xE8BD8800,  # pop {fp, pc}
            0xE12FFF1E,  # helper: bx lr
        ]
        code = b"".join(w.to_bytes(4, "little") for w in words)
        analyzer = self.analyze(code, "arm")
        printed = analyzer.print_function(analyzer.functions[0x1000])
        self.assertIn("for (", printed)
        self.assertIn("return", printed)

    def test_conditional_branch_prints_condition(self) -> None:
        # cmp x0, #0; b.eq L1; mov x0, #1; ret; L1: mov x0, #2; ret
        # (el offset real de b.eq cae sobre el primer ret: el `mov x0, #2`
        # es codigo muerto, verificado con Ghidra 12.2).
        code = bytes.fromhex("1f0000f140000054200080d2c0035fd6400080d2c0035fd6")
        analyzer = self.analyze(code, "aarch64")
        printed = analyzer.print_function(analyzer.functions[0x1000])
        # Verdad Ghidra 12.2 capturada sobre este blob (t_cond):
        #   bool entry(long param_1) { return param_1 != 0; }
        # El compare que alimenta la rama se condensa en la condicion
        # (branch-condition merge de Ghidra) y el pliegue return-condense
        # (phi->expresion-condicional + tipo de retorno bool) produce el
        # return directo.
        self.assertIn("bool entry(long param_1)", printed)
        self.assertIn("return param_1 != 0;", printed)
        self.assertNotIn("<= param_1", printed)
        self.assertNotIn("goto code_r0x", printed)
        self.assertNotIn("phi(", printed)
        self.assertNotIn("return v0;", printed)
        self.assertNotIn("if (", printed)
        self.assertNotIn("<< 0x38", printed)

    def test_sdiv_guard_phi_structures_to_if(self) -> None:
        # sdiv w0, w0, w1; ret -- la semantica SLEIGH del sdiv trae su
        # propio guard (divisor cero -> 0) como CBRANCH interno con phi
        # en el join.  Ghidra lo estructura como default + if:
        # `uVar1 = 0; if (param_2 != 0) { uVar1 = param_1 / param_2; }`
        # (local estilo Ghidra: el phi de w0 se declara `uint uVar1`).
        analyzer = self.analyze(bytes.fromhex("0008c11ac0035fd6"), "aarch64")
        printed = analyzer.print_function(analyzer.functions[0x1000])
        self.assertIn("uVar1 = 0;", printed)
        self.assertIn("if (param_2 != 0)", printed)
        self.assertIn("param_1 / param_2", printed)
        self.assertNotIn("phi(", printed)

    def test_bswap32_intermediate_materializes(self) -> None:
        # rev w0, w0; ret -- la semantica SLEIGH de REV expande a
        # AND/SHIFT/OR; el OR intermedio alimenta dos shifts (doble
        # uso).  ActionMarkExplicit::processMultiplier (coreaction.cc:
        # 3286; max_term_duplication=2) lo fuerza explicito por
        # terminos duplicados si se inlina, y Ghidra imprime el
        # temporal materializado en vez de repetir la expresion en
        # el return (verdad viva: `uVar1 >> 0x10 | uVar1 << 0x10`).
        analyzer = self.analyze(bytes.fromhex("0008c05ac0035fd6"), "aarch64")
        printed = analyzer.print_function(analyzer.functions[0x1000])
        self.assertIn(
            "uVar1 = (param_1 & 0xff00ff00) >> 8 | (param_1 & 0xff00ff) << 8;",
            printed,
        )
        self.assertIn("return uVar1 >> 0x10 | uVar1 << 0x10;", printed)

    def test_stack_frame_stores_reference_parameters(self) -> None:
        # sub sp, sp, #16; str x0, [sp]; ldr x1, [sp]; add sp, sp, #16; ret
        code = bytes.fromhex("ff4300d1e00300f9e10340f9ff430091c0035fd6")
        analyzer = self.analyze(code, "aarch64")
        printed = analyzer.print_function(analyzer.functions[0x1000])
        # Copy propagation inlines the frame address at each read site and
        # the store keeps the x86-quoted pointer form `*(T *)(addr)`.
        # Ghidra tipa los casts de STORE a memoria sin tipo como undefinedN
        # (verdad Ghidra 12.2 sobre a64_load_store: `*(undefined8 *)
        # (param_2 + 0x18) = *param_1; *(undefined4 *)((long)param_1 + 4)
        # = *(undefined4 *)(param_2 + 0x20);`).  Nota: para este blob exacto
        # Ghidra 12.2 imprime `void entry(void) { return; }` -- el store
        # redundante al stack frame se elimina (delta de sobre-siembra
        # documentado en DIFFERENTIAL.md, backlog); el assert conserva la
        # forma del cast fiel.
        # El store->load se pliega y la carga es muerta: Ghidra 12.2
        # imprime exactamente `void entry(void) { return; }` (sin
        # parametro ni slot), y el motor ahora tambien.
        self.assertIn("void entry(void)", printed)
        self.assertNotIn("local_10", printed)
        self.assertIn("return", printed)

    def test_arm32_prints_through_same_engine(self) -> None:
        # mov r0, #1; bx lr — verdad Ghidra 12.2: `undefined4 processEntry
        # tb_arm32(void) { return 1; }` (la constante pura deja el valor
        # devuelto sin tipar, y en ARM32 el registro es de 4 bytes).
        analyzer = self.analyze(bytes.fromhex("0100a0e31eff2fe1"), "arm")
        printed = analyzer.print_function(analyzer.functions[0x1000])
        self.assertIn("undefined4", printed)
        self.assertIn("return 1;", printed)

    def test_copy_aliases_do_not_print_temporaries(self) -> None:
        # mov x1, x0; mov x0, x1; ret — register-to-register copies alias away
        # entirely; the return folds back to the parameter.
        analyzer = self.analyze(bytes.fromhex("e10300aae00301aac0035fd6"), "aarch64")
        printed = analyzer.print_function(analyzer.functions[0x1000])
        self.assertIn("return param_1;", printed)
        assignments = [
            line for line in printed.splitlines() if " = " in line and "phi" not in line
        ]
        self.assertEqual(assignments, [])

    def test_loop_counter_phis_group_as_32_bit_variables(self) -> None:
        # a64_loop: mov w0,#0; cbz w1, ret; loop: add w0,w0,#1; sub w1,w1,#1;
        # cbnz w1, loop; ret — the byte-granular heritage phis of the two
        # w-register counters must regroup as whole 32-bit merges (Ghidra's
        # varnode heritage: w0 IS a 4-byte varnode), not as per-byte locals
        # with shift/or reassembly towers.
        code = bytes.fromhex("00008052810000340004001121040051c1ffff35c0035fd6")
        analyzer = self.analyze(code, "aarch64")
        printed = analyzer.print_function(analyzer.functions[0x1000])
        # Los phis de cabecera de bucle se pliegan en variables (estilo
        # Ghidra): init antes del bucle y asignacion de retroceso al
        # final del cuerpo, sin statements `phi(...)` para el contador;
        # el parametro contador se coalesce consigo mismo.  La guarda y
        # el latch duplicados se fusionan (ConditionalJoin) y el bucle
        # imprime como `for` con el acumulador `int iVar1` de 32 bits
        # (verdad Ghidra 12.2 sobre a64_loop).
        self.assertIn("int iVar1;", printed)
        self.assertIn("iVar1 = 0;", printed)
        self.assertIn("for (; param_2 != 0; param_2 = param_2 + -1)", printed)
        self.assertIn("iVar1 = iVar1 + 1;", printed)
        self.assertNotIn("iVar1 = phi(", printed)
        self.assertNotIn("phi(param_2,uVar", printed)
        # Ghidra imprime las restas con constante como suma con negativo con
        # signo (`param_2 = param_2 + -1`, verdad Ghidra 12.2 sobre a64_loop:
        # pushConstant tipa como INT la constante de INT_ADD) y sin el cast
        # (uint32_t) sobre el parametro, que ya es `int` con signo.
        self.assertNotIn("<< 0x18", printed)
        self.assertNotIn("uint8_t v8", printed)


    def test_single_use_loads_inline_like_ghidra(self) -> None:
        # a64_load_store: ldr x8,[x0]; str x8,[x1,#24]; ldr w9,[x1,#32];
        # str w9,[x0,#4]; ret — Ghidra's ActionMarkImplied marks loads
        # implied by default (no single-use requirement) when no store or
        # call clobbers them inside the varnode's cover, so each load
        # prints inline at its read site instead of as a named local.
        code = bytes.fromhex("080040f9280c00f9292040b9090400b9c0035fd6")
        analyzer = self.analyze(code, "aarch64")
        printed = analyzer.print_function(analyzer.functions[0x1000])
        # Verdad Ghidra 12.2 (capturada sobre este mismo blob como
        # a64_load_store): `void a64_load_store(undefined8 *param_1,long
        # param_2) { *(undefined8 *)(param_2 + 0x18) = *param_1;
        # *(undefined4 *)((long)param_1 + 4) = *(undefined4 *)(param_2 +
        # 0x20); return; }` -- los casts de STORE y de LOAD son undefinedN
        # (memoria sin tipo de dato conocido), el load via el puntero
        # tipado `undefined8 *param_1` se imprime sin cast (`*param_1`) y
        # la aritmetica con el puntero lleva cast `((long)param_1 + 4)`.
        self.assertIn("void entry(undefined8 *param_1,long param_2)", printed)
        self.assertIn("*(undefined8 *)(param_2 + 0x18) = *param_1;", printed)
        self.assertIn("*(undefined4 *)((long)param_1 + 4) = *(undefined4 *)(param_2 + 0x20);", printed)
        self.assertNotIn("v18 =", printed)
        self.assertNotIn("v54 =", printed)

    def test_nested_deref_inlines_temporaries(self) -> None:
        # a64_deref_chain: ldr x8,[x0,#8]; ldr w0,[x8,#16]; ret — both
        # single-use loads inline into the nested expression exactly as
        # Ghidra prints it: return *(T *)(*(T *)(param_1 + 8) + 0x10);
        # Verdad Ghidra 12.2 (capturada sobre este mismo blob como
        # a64_deref_chain): `undefined4 a64_deref_chain(long param_1) {
        # return *(undefined4 *)(*(long *)(param_1 + 8) + 0x10); }` -- el
        # cast del LOAD externo es undefined4 (memoria sin tipo) y el cast
        # interno es `*(long *)` porque el valor del load interno se usa
        # como puntero (deref anidado).  Ambos reproducidos exactamente.
        code = bytes.fromhex("080440f9001140b9c0035fd6")
        analyzer = self.analyze(code, "aarch64")
        printed = analyzer.print_function(analyzer.functions[0x1000])
        self.assertIn("undefined4 entry(long param_1)", printed)
        self.assertIn("return *(undefined4 *)(*(long *)(param_1 + 8) + 0x10);", printed)
        self.assertNotIn("v18 =", printed)
        self.assertNotIn("v36 =", printed)


class GhidraTruthFlagFoldPrintTests(unittest.TestCase):
    """Regresiones de la sesion 24: ops de flag, pliegues de comparacion,
    retorno bool y elision de casts, contra la verdad Ghidra 12.2.

    El hex esta derivado con tools/compare_fixtures.py::asm64, no a mano.
    """

    def setUp(self) -> None:
        self.path = Path(tempfile.mktemp())

    def tearDown(self) -> None:
        self.path.unlink(missing_ok=True)

    def analyze(self, hexcode: str) -> str:
        self.path.write_bytes(bytes.fromhex(hexcode))
        analyzer = Analyzer(BinaryImage.load(self.path, raw_arch="aarch64", base=0x1000))
        return analyzer.print_function(analyzer.functions[0x1000])

    def test_carry_flag_op_prints_carry_call(self) -> None:
        # adds x0,x0,x1; cset w0,cs; ret — Ghidra 12.2 imprime
        # `bool flag_cs(ulong param_1,ulong param_2) { return
        # CARRY8(param_1,param_2); }` (TypeOpFunc + getOperatorName,
        # typeop.cc:1355-1397).  La version vieja lo renderizaba como una
        # suma -- bug semantico -- y el retorno no era bool.
        printed = self.analyze("000001abe0379f1ac0035fd6")
        self.assertIn("bool entry(", printed)
        self.assertIn("return CARRY8(param_1,param_2);", printed)
        self.assertNotIn("CARRY8(param_1,param_2) +", printed)

    def test_cset_gt_prints_ghidra_operand_direction(self) -> None:
        # cmp x0,x1; cset w0,gt; ret — verdad Ghidra 12.2:
        # `bool flag_gt(long,long) { return param_2 < param_1; }`.  Ghidra
        # SIEMPRE imprime las relaciones "mayor" como "menor" con los
        # operandos intercambiados, tambien en valores.  (Los casts
        # (int64_t) desapareceran con el port de signosidad de parametros.)
        printed = self.analyze("1f0001ebe0d79f1ac0035fd6")
        self.assertIn("bool entry(", printed)
        self.assertIn("bool entry(long param_1,long param_2)", printed)
        self.assertIn("return param_2 < param_1;", printed)
        self.assertNotIn("param_1 < param_2", printed)

    def test_return_drops_widening_and_identity_casts(self) -> None:
        # sub w0,w0,#1; ret — verdad Ghidra 12.2:
        # `int negadd_w(int param_1) { return param_1 + -1; }`:
        # castStandard no imprime la cadena de ensanchado ni el cast
        # identidad sobre el propio tipo del parametro (cast.cc).
        printed = self.analyze("00040051c0035fd6")
        self.assertIn("return param_1 + -1;", printed)
        self.assertNotIn("(uint32_t)param_1", printed)
        self.assertNotIn("(uint64_t)(uint32_t)", printed)

    def test_shift2mult_in_arithmetic_context(self) -> None:
        # lsl x0,x0,#3; add x0,x0,#-24; ret — verdad Ghidra 12.2:
        # `long negshl(long param_1) { return param_1 * 8 + -0x18; }`.
        # RuleShift2Mult (ruleaction.cc): un shift constante < 32 consumido
        # por ADD/SUB/MULT se reescribe como multiplicacion, y la constante
        # sale por most_natural_base (8 decimal; 16 -> 0x10 hex).
        # Hex derivado con tools/compare_fixtures.py::asm64.
        printed = self.analyze("00f87fd3006000d1c0035fd6")  # lsl #1 + add
        self.assertIn("return param_1 * 2 + -0x18;", printed)
        printed = self.analyze("00ec7cd3006000d1c0035fd6")  # lsl #4 + add
        self.assertIn("return param_1 * 0x10 + -0x18;", printed)
        printed = self.analyze("00ec7cd3c0035fd6")  # lsl #4 suelto
        self.assertIn("return param_1 << 4;", printed)

    def test_cset_lt_bool_return_no_widening_casts(self) -> None:
        # cmp x0,#0; cset w0,lt; ret — verdad Ghidra 12.2:
        # `bool flag_lt0(int param_1) { return param_1 < 0; }`.  El tipo de
        # retorno es bool (DataTypeAnalysis: ops con booloutput) y el
        # retorno no lleva la cadena (uint64_t)(uint8_t) de ensanchado.
        printed = self.analyze("1f0000f1e0a79f1ac0035fd6")
        self.assertIn("bool entry(", printed)
        self.assertIn("bool entry(long param_1)", printed)
        # Verdad Ghidra 12.2: `bool tb_lt0(long param_1) { return param_1 <
        # 0; }` -- exacto byte a byte, sin ningun cast.
        self.assertIn("return param_1 < 0;", printed)
        self.assertNotIn("(uint64_t)(uint8_t)", printed)

    def test_pair_load_typed_pointer_and_subscript(self) -> None:
        # ldr x8,[x0]; ldr x9,[x0,#8]; add x0,x8,x9; ret — verdad
        # Ghidra 12.2: `long fn(long *param_1) { return *param_1 +
        # param_1[1]; }` (pointee resuelto a `long` por el uso
        # aritmetico; subindice solo con puntero tipado).
        printed = self.analyze("020c40a94000038bc0035fd6")
        self.assertIn("long *param_1", printed)
        self.assertIn("return *param_1 + param_1[1];", printed)

    def test_entry_stack_byte_load_is_in_stack_local(self) -> None:
        # ldrb w0,[sp]; ret — verdad Ghidra 12.2: `undefined1 fn(void)
        # { undefined1 in_stack_00000000; return
        # in_stack_00000000; }` (slot local AAPCS64, sin parametros).
        printed = self.analyze("e0034039c0035fd6")
        self.assertIn("undefined1 in_stack_00000000;", printed)
        self.assertIn("return in_stack_00000000;", printed)
        self.assertNotIn("param_1", printed)

    def test_byte_load_compare_char_pointer_and_char_literal(self) -> None:
        # ldrb w0,[x0]; cmp w0,#0; cset w0,eq; ret — verdad Ghidra
        # 12.2: `bool fn(char *param_1) { return *param_1 == '\0'; }`
        # (pointee `char` por la comparacion; extension implicita sin
        # cast; literal de caracter para la constante).
        printed = self.analyze("000040391f000071e0179f1ac0035fd6")
        self.assertIn("char *param_1", printed)
        self.assertIn(r"return *param_1 == '\0';", printed)

    def test_stack_slot_type_resolves_by_use(self) -> None:
        # ldrb w0,[sp]; add w0,w0,#1; ret — verdad Ghidra 12.2:
        # `int fn(void) { byte in_stack_00000000; return
        # in_stack_00000000 + 1; }` (tipo del slot resuelto por el uso:
        # zext+aritmetica -> byte; extension implicita sin cast).
        printed = self.analyze("e003403900040011c0035fd6")
        self.assertIn("byte in_stack_00000000;", printed)
        self.assertIn("return in_stack_00000000 + 1;", printed)

    def test_sext_return_is_signed_wide_with_cast(self) -> None:
        # ldrsb x0,[x0]; ret — verdad Ghidra 12.2: `long fn(char
        # *param_1) { return (long)*param_1; }` (el sext de retorno no
        # es filler de ensanchado: tipo firmado del ancho del sext).
        printed = self.analyze("00008039c0035fd6")
        self.assertIn("long entry(char *param_1)", printed)
        self.assertIn("return (long)*param_1;", printed)
        # sxtb x0,w0; ret — `long fn(char param_1) { return
        # (long)param_1; }` (parametro estrechado al ancho del sext).
        printed = self.analyze("001c4093c0035fd6")
        self.assertIn("long entry(char param_1)", printed)
        self.assertIn("return (long)param_1;", printed)

    def test_frame_saved_register_slot_is_unaff(self) -> None:
        # sub sp,sp,#32; str x30,[sp,#24]; ldr x0,[sp,#24];
        # add sp,sp,#32; ret — verdad Ghidra 12.2: `undefined8 fn(void)
        # { undefined8 unaff_x30; return unaff_x30; }` (el store del
        # registro salvado no se imprime).
        printed = self.analyze("ff8300d1fe0f00f9e00f40f9ff830091c0035fd6")
        self.assertIn("undefined8 unaff_x30;", printed)
        self.assertIn("return unaff_x30;", printed)
        self.assertNotIn("x30_in", printed)

    def test_slot_fold_across_widths(self) -> None:
        # str w0,[sp,#8]; ldr x0,[sp,#8]; ret — verdad Ghidra 12.2:
        # `undefined4 fn(undefined4 param_1) { return param_1; }`
        # (store estrecho unico: la carga ancha se pliega y el retorno
        # se estrecha al ancho del store).
        printed = self.analyze("e00b00b9e00740f9c0035fd6")
        self.assertIn("undefined4 entry(undefined4 param_1)", printed)
        self.assertIn("return param_1;", printed)
        # str x0,[sp,#8]; ldr w0,[sp,#8]; ret — `undefined4
        # fn(undefined4 param_1) { return param_1; }` (passthrough con
        # truncacion: parametro undefined4 pese al store de 8 bytes).
        printed = self.analyze("e00700f9e00b40b9c0035fd6")
        self.assertIn("undefined4 entry(undefined4 param_1)", printed)
        self.assertIn("return param_1;", printed)

    def test_ldp_offsets_fold_and_signed_load_cast(self) -> None:
        # ldp w0,w1,[x0,#16]; add w0,w0,w1; ret — verdad Ghidra 12.2:
        # `int fn(long param_1) { return *(int *)(param_1 + 0x10) +
        # *(int *)(param_1 + 0x14); }` (offsets encadenados plegados
        # en una constante, sin sufijo U por el loneDescend a traves
        # del ADD intermedio, y cast firmado por el consumidor
        # aritmetico).
        printed = self.analyze("000442290000010bc0035fd6")
        self.assertIn("*(int *)(param_1 + 0x10)", printed)
        self.assertIn("*(int *)(param_1 + 0x14)", printed)
        self.assertNotIn("0x10U", printed)

    def test_float_parameters_use_sequential_param_names(self) -> None:
        # fadd s0,s0,s1; ret — verdad Ghidra 12.2 (firma): `float
        # fn(float param_1,float param_2)`; los parametros float de
        # AAPCS64 se numeran param_N secuencial, no float_param_N.
        # (El cuerpo float tiene brecha conocida: snapshot de retorno
        # y nombrado de registros vectoriales, ver PORTING_NOTES.)
        printed = self.analyze("0028211ec0035fd6")
        self.assertIn("float entry(float param_1,float param_2)", printed)
        self.assertNotIn("float_param_", printed)

    def test_store_only_parameter_narrows_to_store_width(self) -> None:
        # strb w1,[x0,#3]; ret — verdad Ghidra 12.2: `void fn(long
        # param_1,undefined1 param_2) { *(undefined1 *)(param_1 + 3) =
        # param_2; return; }` (el parametro se recorta al ancho del
        # store destino).
        printed = self.analyze("010c0039c0035fd6")
        self.assertIn("undefined1 param_2", printed)
        self.assertIn("*(undefined1 *)(param_1 + 3) = param_2;", printed)

    def test_float_conversions_print_explicit_casts(self) -> None:
        # fcvt s0,d0; ret / scvtf s0,w0; ret / fcvtzs w0,s0; ret —
        # verdad Ghidra 12.2: `float d2f(double param_1) { return
        # (float)param_1; }`, `float i2f(int param_1) { return
        # (float)param_1; }`, `int f2i(float param_1) { return
        # (int)param_1; }`.  Las conversiones FP se imprimen siempre
        # como cast, sin elidir por tipo de retorno ni por ancho.
        printed = self.analyze("0040621ec0035fd6")
        self.assertIn("float entry(double param_1)", printed)
        self.assertIn("return (float)param_1;", printed)
        printed = self.analyze("0000221ec0035fd6")
        self.assertIn("float entry(int param_1)", printed)
        self.assertIn("return (float)param_1;", printed)
        printed = self.analyze("0000381ec0035fd6")
        self.assertIn("int entry(float param_1)", printed)
        self.assertIn("return (int)param_1;", printed)

    def test_sub_of_shifted_self_distributes_to_mul(self) -> None:
        # submix del corpus (a - b*3 compilado a sub/shl): verdad
        # Ghidra 12.2: `int submix(int param_1,int param_2) { return
        # param_2 * -3 + param_1; }` — la resta sobre el producto de
        # factor constante se distribuye a INT_MULT por (1-c).
        printed = self.analyze("2808014b0001000bc0035fd6")
        self.assertIn("int entry(int param_1,int param_2)", printed)
        self.assertIn("return param_2 * -3 + param_1;", printed)

    def test_bool_extension_prints_single_cast_and_ghidra_local_name(self) -> None:
        # signum del corpus: cmp x0,#0; cset...; csel... — verdad
        # Ghidra 12.2: `ulong signum(long param_1) { ulong uVar1;
        # uVar1 = (ulong)(0 < param_1); ... }`.  La extension de un
        # booleano de 1 bit lleva un solo cast (sin `(uint8_t)` interno)
        # y el phi de diamante se declara con nombre/tipo Ghidra.
        printed = self.analyze("1f0000f1e8d79f9a00519fdac0035fd6")
        self.assertIn("ulong entry(long param_1)", printed)
        self.assertIn("ulong uVar1;", printed)
        self.assertIn("uVar1 = (ulong)(0 < param_1);", printed)
        self.assertNotIn("(uint8_t)(0 <", printed)

    def test_loop_phi_carried_parameter_is_unsigned(self) -> None:
        # popcnt del corpus: el parametro entra al phi del contador del
        # bucle y sus consumidores reales (and/lsr) cuelgan de la salida
        # del phi — verdad Ghidra 12.2: `int popcnt(uint param_1)`.
        printed = self.analyze(
            "e8031f2aa000003409000012007c01530801090ba0ffff35e003082ac0035fd6"
        )
        self.assertIn("int entry(uint param_1)", printed)

    def test_loop_latch_condition_reads_phi_variable(self) -> None:
        # popcnt del corpus: la condicion del latch lee el varnode
        # fusionado del phi del bucle, no la expresion del entrante de
        # retroceso.  La guarda duplicada se fusiona con el latch
        # (ConditionalJoin) y el bucle imprime como `for` con la
        # condicion del phi (verdad Ghidra 12.2:
        # `for (; param_1 != 0; param_1 = param_1 >> 1)`, no
        # `while (param_1 >> 1 != 0)`).
        printed = self.analyze(
            "e8031f2aa000003409000012007c01530801090ba0ffff35e003082ac0035fd6"
        )
        self.assertIn("for (; param_1 != 0; param_1 = param_1 >> 1)", printed)
        self.assertNotIn("param_1 >> 1 != 0", printed)

    def test_call_results_materialize(self) -> None:
        # call_fp del corpus (`mov x8,x0; mov x0,x1; blr x8; lsl x0,x0,#1`):
        # el resultado de la llamada se materializa en un local (los
        # bytes `call_return` se agrupan como los grupos phi), el
        # callee indirecto se dereferencia `(*param_1)` y solo el
        # registro escrito es argumento (verdad Ghidra 12.2).
        printed = self.analyze(
            "fd7bbfa9fd030091e80300aae00301aa00013fd600f87fd3fd7bc1a8c0035fd6"
        )
        self.assertIn("lVar1 = (*param_1)(param_2);", printed)
        self.assertIn("return lVar1 << 1;", printed)
        self.assertNotIn("x2_in", printed)
        # call_ext del corpus (`bl` sin preparar registros): la llamada
        # directa imprime sin argumentos y su resultado tampoco se
        # inlinea en el return.
        printed = self.analyze("fd7bbfa9fd0300910400009400040091fd7bc1a8c0035fd6")
        self.assertIn("lVar1 = loc_1018();", printed)
        self.assertIn("return lVar1 + 1;", printed)
        self.assertNotIn("x0_in", printed)

    def test_lzcount_is_not_dropped(self) -> None:
        # clz2 del corpus (`clz x0,x0; ret`): el LZCOUNT se imprime crudo
        # como en Ghidra 12.2 (`return LZCOUNT(param_1);`), no desaparece
        # ni baja a __builtin_clzll en la ruta ARM.
        printed = self.analyze("0010c0dac0035fd6")
        self.assertIn("return LZCOUNT(param_1);", printed)
        self.assertNotIn("__builtin_clzll", printed)

    def test_untyped_phi_return_is_undefined8(self) -> None:
        # early_ret del corpus (`if (!a) return 0; return *p;`): el phi
        # de retorno mezcla una constante y un LOAD sin tipo — verdad
        # Ghidra 12.2: `undefined8 early_ret(long,undefined8 *)`, y el
        # local se declara tambien `undefined8`.
        printed = self.analyze("400000b4200040f9c0035fd6")
        self.assertIn("undefined8 entry(long param_1,undefined8 *param_2)", printed)
        self.assertIn("undefined8 uVar1;", printed)


if __name__ == "__main__":
    unittest.main()
