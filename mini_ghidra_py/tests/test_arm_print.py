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
        # site directly, exactly like Ghidra's `return 1;`.
        self.assertIn("uint64_t entry(void)", printed)
        self.assertIn("return 1;", printed)
        # The p-code CFG splits `ret` into its own SSA block: the grouping
        # must not leak a self-goto into the output.
        self.assertNotIn("goto code_r0x00001000", printed)

    def test_conditional_branch_prints_condition(self) -> None:
        # cmp x0, #0; b.eq L1; mov x0, #1; ret; L1: mov x0, #2; ret
        # (el offset real de b.eq cae sobre el primer ret: el `mov x0, #2`
        # es codigo muerto, verificado con Ghidra 12.2).
        code = bytes.fromhex("1f0000f140000054200080d2c0035fd6400080d2c0035fd6")
        analyzer = self.analyze(code, "aarch64")
        printed = analyzer.print_function(analyzer.functions[0x1000])
        # The compare feeding the branch is condensed into the condition
        # (Ghidra's branch-condition merge): no boolean temporary, and the
        # flag side-computations die with it.
        self.assertIn("param_1 != 0", printed)
        self.assertNotIn("<= param_1", printed)
        self.assertIn("param_1", printed)
        self.assertIn("return", printed)
        # Ghidra structures the CFG (ActionStructure runs for every
        # architecture): the goto-form is gone; the branch is an if.
        self.assertNotIn("goto code_r0x", printed)
        self.assertIn("if (", printed)
        # Whole-register phi grouping: the byte-run of x0 merges prints as
        # one phi statement, and the reassembly folds to its variable
        # (no concat towers).  Ghidra folds this further into
        # `return param_1 != 0;` (phi->conditional-expression + bool return
        # type) — tracked in DIFFERENTIAL.md.
        self.assertIn("phi(param_1,1)", printed)
        self.assertIn("return v0;", printed)
        self.assertNotIn("<< 0x38", printed)

    def test_stack_frame_stores_reference_parameters(self) -> None:
        # sub sp, sp, #16; str x0, [sp]; ldr x1, [sp]; add sp, sp, #16; ret
        code = bytes.fromhex("ff4300d1e00300f9e10340f9ff430091c0035fd6")
        analyzer = self.analyze(code, "aarch64")
        printed = analyzer.print_function(analyzer.functions[0x1000])
        # Copy propagation inlines the frame address at each read site and
        # the store keeps the x86-quoted pointer form `*(T *)(addr)`.
        self.assertIn("*(uint64_t *)(entry_sp - 0x10) = param_1;", printed)
        self.assertIn("return", printed)

    def test_arm32_prints_through_same_engine(self) -> None:
        # mov r0, #1; bx lr
        analyzer = self.analyze(bytes.fromhex("0100a0e31eff2fe1"), "arm")
        printed = analyzer.print_function(analyzer.functions[0x1000])
        self.assertIn("uint32_t", printed)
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
        self.assertIn("v0 = phi(0,v0 + 1);", printed)
        # Ghidra imprime las restas con constante como suma con negativo con
        # signo (`param_2 = param_2 + -1`, verdad Ghidra 12.2 sobre a64_loop:
        # pushConstant tipa como INT la constante de INT_ADD).
        self.assertIn("v4 = phi((uint32_t)param_2,v4 + -1);", printed)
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
        self.assertIn("*(uint64_t *)(param_2 + 0x18) = *(uint64_t *)param_1;", printed)
        self.assertIn("*(uint32_t *)(param_1 + 4) = *(uint32_t *)(param_2 + 0x20);", printed)
        self.assertNotIn("v18 =", printed)
        self.assertNotIn("v54 =", printed)

    def test_nested_deref_inlines_temporaries(self) -> None:
        # a64_deref_chain: ldr x8,[x0,#8]; ldr w0,[x8,#16]; ret — both
        # single-use loads inline into the nested expression exactly as
        # Ghidra prints it: return *(T *)(*(T *)(param_1 + 8) + 0x10);
        code = bytes.fromhex("080440f9001140b9c0035fd6")
        analyzer = self.analyze(code, "aarch64")
        printed = analyzer.print_function(analyzer.functions[0x1000])
        self.assertIn("*(uint32_t *)(*(uint64_t *)(param_1 + 8) + 0x10)", printed)
        self.assertNotIn("v18 =", printed)
        self.assertNotIn("v36 =", printed)


if __name__ == "__main__":
    unittest.main()
