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
        self.assertIn("uint64_t", printed)
        self.assertIn("v0 = 1;", printed)
        self.assertIn("return v0;", printed)
        # The p-code CFG splits `ret` into its own SSA block: the grouping
        # must not leak a self-goto into the output.
        self.assertNotIn("goto code_r0x00001000", printed)

    def test_conditional_branch_prints_condition(self) -> None:
        # cmp x0, #0; b.eq L1; mov x0, #1; ret; L1: mov x0, #2; ret
        code = bytes.fromhex("1f0000f140000054200080d2c0035fd6400080d2c0035fd6")
        analyzer = self.analyze(code, "aarch64")
        printed = analyzer.print_function(analyzer.functions[0x1000])
        # The compare feeding the branch is condensed into the condition
        # (Ghidra's branch-condition merge): no boolean temporary, and the
        # flag side-computations die with it.
        self.assertIn("== 0) goto code_r0x", printed)
        self.assertNotIn("<= param_1", printed)
        self.assertIn("param_1", printed)
        self.assertIn("return", printed)
        # The heritage merges x0 at byte granularity: the join is a byte-run
        # of phis today (whole-register phi grouping is a documented gap).
        self.assertIn("phi(", printed)

    def test_stack_frame_stores_reference_parameters(self) -> None:
        # sub sp, sp, #16; str x0, [sp]; ldr x1, [sp]; add sp, sp, #16; ret
        code = bytes.fromhex("ff4300d1e00300f9e10340f9ff430091c0035fd6")
        analyzer = self.analyze(code, "aarch64")
        printed = analyzer.print_function(analyzer.functions[0x1000])
        self.assertIn("*(uint64_t *)", printed)
        self.assertIn("= param_1;", printed)
        self.assertIn("return", printed)

    def test_arm32_prints_through_same_engine(self) -> None:
        # mov r0, #1; bx lr
        analyzer = self.analyze(bytes.fromhex("0100a0e31eff2fe1"), "arm")
        printed = analyzer.print_function(analyzer.functions[0x1000])
        self.assertIn("uint32_t", printed)
        self.assertIn("= 1;", printed)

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


if __name__ == "__main__":
    unittest.main()
