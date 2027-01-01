"""Regression tests for the first ARM32/AArch64 support slice."""

from __future__ import annotations

import io
import random
import zipfile
import struct
import tempfile
import unittest
from types import SimpleNamespace
from contextlib import redirect_stdout
from pathlib import Path

from minighidra import (
    AARCH64_AAPCS,
    ARM_AAPCS,
    Analyzer,
    BinaryImage,
    FunctionParameter,
    FunctionSignature,
    ProjectState,
    SleighTranslator,
    calling_convention_for,
    is_pypy_runtime,
)
from minighidra.cli import Console, build_parser, main
from minighidra.model import Instruction, Section, Symbol
from minighidra.typesys import TypeDatabase
from minighidra.image import _collect_pe_exception_function_ranges
from minighidra.arm_backend import (
    _build_blocks,
    _discover_aarch64_windows_helpers,
    _recover_functions,
    _recover_thumb_switch_callfixups,
    _recover_switch8_callfixups,
)
from minighidra.ssa import _register_family
from minighidra.decompiler import (
    _binary,
    _const,
    _unary,
    _var,
    _zero_extend,
)


class ArmSupportTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "firmware.bin"

    def tearDown(self) -> None:
        self.temp.cleanup()

    def analyze(self, code: bytes, architecture: str, base: int = 0x1000) -> Analyzer:
        self.path.write_bytes(code)
        return Analyzer(BinaryImage.load(self.path, raw_arch=architecture, base=base))

    def test_aarch64_tbz_and_cbz_targets_skip_bit_and_register_immediates(self) -> None:
        # `tbz w8, #0, #+12` (operands: reg, bit, target) and `cbz w1, #+8`
        # (operands: reg, target): the branch target is the *last* immediate
        # operand.  Taking the first one yielded the bit number (0) and the
        # CFG never split at the destination (goto unknown_label artefacts).
        code = bytes.fromhex(
            "68000036"  # 0x1000: tbz w8, #0, #0x100c
            "c0035fd6"  # 0x1004: ret
            "c0035fd6"  # 0x1008: ret
            "c0035fd6"  # 0x100c: ret (tbz destination)
            "41000034"  # 0x1010: cbz w1, #0x1018
            "c0035fd6"  # 0x1014: ret
            "c0035fd6"  # 0x1018: ret (cbz destination)
        )
        analyzer = self.analyze(code, "aarch64")
        self.assertEqual(analyzer.instructions[0x1000].branch_target, 0x100C)
        self.assertEqual(analyzer.instructions[0x1010].branch_target, 0x1018)
        blocks = _build_blocks(list(analyzer.instructions.values()))
        by_start = {block.start: block for block in blocks}
        self.assertIn(0x100C, by_start)
        self.assertIn(0x100C, by_start[0x1000].successors)
        self.assertIn(0x1018, by_start)
        self.assertIn(0x1018, by_start[0x1010].successors)

    def test_arm_range_analysis_limits_decoding_and_cli_accepts_multiple_ranges(
        self,
    ) -> None:
        self.path.write_bytes(bytes.fromhex("00f020e3") * 64)
        image = BinaryImage.load(
            self.path, raw_arch="arm", base=0x1000, arm_float_abi="hard"
        )
        analyzer = Analyzer(image, analysis_ranges=[(0x1040, 0x1060), (0x1070, 0x1080)])
        self.assertEqual(len(analyzer.instructions), 12)
        self.assertEqual(
            (min(analyzer.instructions), max(analyzer.instructions)), (0x1040, 0x107C)
        )
        self.assertEqual(
            analyzer.summary()["analysis_ranges"],
            ((0x1040, 0x1060), (0x1070, 0x1080)),
        )
        self.assertFalse(
            any(0x1060 <= address < 0x1070 for address in analyzer.instructions)
        )
        parsed = build_parser().parse_args(
            ["sample.elf", "--range", "0x1040:0x1060", "--range", "0x1070:0x1080"]
        )
        self.assertEqual(parsed.analysis_ranges, [(0x1040, 0x1060), (0x1070, 0x1080)])
        with self.assertRaisesRegex(ValueError, "no intersecta código ejecutable"):
            Analyzer(image, analysis_ranges=[(0x2000, 0x2010)])
        with self.assertRaisesRegex(ValueError, "inicio, fin"):
            Analyzer(image, analysis_ranges=[(0x1080, 0x1040)])

    def test_arm32_pc_relative_switch_table_is_data_and_computed_flow(self) -> None:
        code = bytes.fromhex("040050e3 020040e2 00f19fe7 00f020e3")
        code += struct.pack("<III", 0x101C, 0x1020, 0x1024)
        code += bytes.fromhex("00f020e3 00f020e3 00f020e3")
        analyzer = self.analyze(code, "arm", base=0x1000)
        table = analyzer.address_tables[0]
        self.assertEqual((table.address, table.entry_size), (0x1010, 4))
        self.assertEqual(table.targets, (0x101C, 0x1020, 0x1024))
        jump = analyzer.instructions[0x1008]
        self.assertEqual(jump.computed_targets, table.targets)
        self.assertFalse(
            any(
                table.address <= address < table.end
                for address in analyzer.instructions
            )
        )
        self.assertEqual(
            {xref.target for xref in analyzer.xrefs if xref.kind == "computed jump"},
            set(table.targets),
        )
        self.assertEqual(
            {xref.target for xref in analyzer.xrefs if xref.kind == "table"},
            set(table.targets),
        )
        self.assertTrue(
            set(table.targets).issubset(
                {i.address for i in analyzer.functions[0x1000].instructions}
            )
        )

    def test_constant_register_indirect_branches_resolve_arm_targets(self) -> None:
        arm_code = bytes.fromhex(
            "04309fe5 13ff2fe1 00f020e3 14100000 00f020e3 0100a0e3 1eff2fe1"
        )
        arm = self.analyze(arm_code, "arm")
        self.assertEqual(arm.instructions[0x1004].branch_target, 0x1014)
        self.assertEqual(arm.instructions[0x1004].computed_targets, (0x1014,))
        self.assertIn(
            (0x100C, 0x1014),
            {(xref.source, xref.target) for xref in arm.xrefs if xref.kind == "table"},
        )
        self.assertIn(0x1014, arm.functions)
        self.assertTrue(arm.functions[0x1000].is_thunk)

        adr_code = bytes.fromhex(
            "81000010 20001fd6 1f2003d5 1f2003d5 200080d2 c0035fd6"
        )
        adr = self.analyze(adr_code, "aarch64")
        self.assertEqual(adr.instructions[0x1004].branch_target, 0x1010)
        self.assertEqual(adr.instructions[0x1004].computed_targets, (0x1010,))
        self.assertTrue(adr.functions[0x1000].is_thunk)

        adrp_code = bytes.fromhex(
            "01000090 21400091 20001fd6 1f2003d5 200080d2 c0035fd6"
        )
        adrp = self.analyze(adrp_code, "aarch64")
        self.assertEqual(adrp.instructions[0x1008].branch_target, 0x1010)
        self.assertEqual(adrp.instructions[0x1008].computed_targets, (0x1010,))
        self.assertTrue(adrp.functions[0x1000].is_thunk)

    def test_windowed_constant_register_branches_and_calls_resolve(self) -> None:
        # movw/movt address materialization feeds a tail bx: the target is a
        # separate thunk target function.
        movw_movt = self.analyze(
            bytes.fromhex("103001e3 003040e3 13ff2fe1 0000a0e1 0100a0e3 1eff2fe1"),
            "arm",
        )
        branch = movw_movt.instructions[0x1008]
        self.assertEqual(branch.branch_target, 0x1010)
        self.assertEqual(branch.computed_targets, (0x1010,))
        self.assertIn(0x1010, movw_movt.functions)
        self.assertTrue(movw_movt.functions[0x1000].is_thunk)
        self.assertEqual(movw_movt.functions[0x1000].thunk_target, 0x1010)

        # The literal load no longer needs to be the immediate predecessor.
        gapped = self.analyze(
            bytes.fromhex(
                "08309fe5 0000a0e1 0000a0e1 13ff2fe1 18100000 0000a0e1 0100a0e3 1eff2fe1"
            ),
            "arm",
        )
        self.assertEqual(gapped.instructions[0x100C].branch_target, 0x1018)
        self.assertEqual(
            [(table.address, table.entry_size, table.targets) for table in gapped.address_tables],
            [(0x1010, 4, (0x1018,))],
        )
        self.assertIn(
            (0x1010, 0x1018),
            {
                (xref.source, xref.target)
                for xref in gapped.xrefs
                if xref.kind == "table"
            },
        )
        self.assertNotIn(0x1010, gapped.instructions)

        # Register-indirect calls resolve to call xrefs and function seeds,
        # and the caller body keeps the call fall-through.
        arm_call = self.analyze(
            bytes.fromhex(
                "143001e3 003040e3 33ff2fe1 0000a0e3 1eff2fe1 0100a0e3 1eff2fe1"
            ),
            "arm",
        )
        call = arm_call.instructions[0x1008]
        self.assertEqual(call.branch_target, 0x1014)
        self.assertEqual(call.computed_targets, ())
        self.assertIn(
            (0x1008, 0x1014),
            {
                (xref.source, xref.target)
                for xref in arm_call.xrefs
                if xref.kind == "call"
            },
        )
        self.assertIn(0x1014, arm_call.functions)
        self.assertEqual(
            arm_call.function_seeds[0x1014][1],
            "indirect call",
        )
        self.assertIn(
            0x100C,
            {instruction.address for instruction in arm_call.functions[0x1000].instructions},
        )

        # AArch64 literal pool load feeding br through a nop gap.
        literal = self.analyze(
            bytes.fromhex(
                "83000058 1f2003d5 60001fd6 1f2003d5 18100000 00000000 1f2003d5 200080d2 c0035fd6"
            ),
            "aarch64",
        )
        self.assertEqual(literal.instructions[0x1008].branch_target, 0x1018)
        self.assertEqual(
            [
                (table.address, table.entry_size, table.targets)
                for table in literal.address_tables
            ],
            [(0x1010, 8, (0x1018,))],
        )
        self.assertTrue(literal.functions[0x1000].is_thunk)

        # movz address materialization feeding blr.
        a64_call = self.analyze(
            bytes.fromhex(
                "030382d2 60003fd6 000080d2 c0035fd6 1f2003d5 1f2003d5 200080d2 c0035fd6"
            ),
            "aarch64",
        )
        self.assertEqual(a64_call.instructions[0x1004].branch_target, 0x1018)
        self.assertIn(
            (0x1004, 0x1018),
            {
                (xref.source, xref.target)
                for xref in a64_call.xrefs
                if xref.kind == "call"
            },
        )
        self.assertEqual(a64_call.function_seeds[0x1018][1], "indirect call")
        self.assertIn(0x1018, a64_call.functions)

        # adrp/add no longer need to be adjacent.
        gapped_add = self.analyze(
            bytes.fromhex(
                "03000090 1f2003d5 63600091 60001fd6 1f2003d5 1f2003d5 200080d2 c0035fd6"
            ),
            "aarch64",
        )
        self.assertEqual(gapped_add.instructions[0x100C].branch_target, 0x1018)
        self.assertEqual(gapped_add.functions[0x1000].thunk_target, 0x1018)

    def test_constant_flow_windows_stop_at_barriers_and_redefinitions(self) -> None:
        # A redefinition of the register inside the window vetoes resolution.
        redefined = self.analyze(
            bytes.fromhex("08309fe5 0030a0e3 13ff2fe1 0000a0e1 18100000 0100a0e3 1eff2fe1"),
            "arm",
        )
        self.assertIsNone(redefined.instructions[0x1008].branch_target)
        self.assertEqual(redefined.instructions[0x1008].computed_targets, ())
        self.assertFalse(
            any(xref.kind == "computed jump" for xref in redefined.xrefs)
        )

        # Control flow between the definition and the transfer blocks the scan.
        barrier = self.analyze(
            bytes.fromhex("08309fe5 000000ea 13ff2fe1 1eff2fe1 14100000"),
            "arm",
        )
        self.assertIsNone(barrier.instructions[0x1008].branch_target)

        # A wN write clobbers xN on AArch64: the scan must not keep walking.
        wide_kill = self.analyze(
            bytes.fromhex("03038252 60001fd6 1f2003d5 200080d2 c0035fd6"),
            "aarch64",
        )
        self.assertIsNone(wide_kill.instructions[0x1004].branch_target)
        self.assertEqual(wide_kill.instructions[0x1004].computed_targets, ())

    def test_aarch64_relative_switch_table_is_recovered_from_rodata(self) -> None:
        base = 0x1000
        words = (
            0x7100081F,  # cmp w0, #2
            0x54000128,  # b.hi default at 0x1028
            0xB0000001,  # adrp x1, 0x2000
            0x91000021,  # add x1, x1, #0
            0xB8A07822,  # ldrsw x2, [x1, w0, sxtw #2]
            0x8B020022,  # add x2, x1, x2
            0xD61F0040,  # br x2
            0xD2800020,  # case 0: mov x0, #1
            0xD2800040,  # case 1: mov x0, #2
            0xD2800060,  # case 2: mov x0, #3
            0xD65F03C0,  # default: ret
        )
        code = struct.pack("<11I", *words)
        targets = (base + 0x1C, base + 0x20, base + 0x24)
        table = struct.pack("<3i", *(target - 0x2000 for target in targets))
        image = BinaryImage(
            path=self.path,
            raw=code + table,
            format_name="ELF",
            architecture="aarch64",
            bits=64,
            image_base=base,
            entrypoint=base,
            sections=[
                Section(".text", base, len(code), 0, code, True, True, False),
                Section(
                    ".rodata", 0x2000, len(table), len(code), table, False, True, False
                ),
            ],
            symbols=[],
            imports=[],
            exports=[],
            libraries=[],
        )
        analyzer = Analyzer(image)
        self.assertEqual(len(analyzer.address_tables), 1)
        recovered = analyzer.address_tables[0]
        self.assertEqual(recovered.address, 0x2000)
        self.assertEqual(recovered.entry_size, 4)
        self.assertEqual(recovered.targets, targets)
        self.assertEqual(analyzer.instructions[base + 0x18].computed_targets, targets)
        function_addresses = {
            instruction.address for instruction in analyzer.functions[base].instructions
        }
        self.assertTrue(set(targets).issubset(function_addresses))

        absolute_words = (
            0xF1000C1F,  # cmp x0, #3
            0x54000102,  # b.hs default at 0x1024
            0xB0000001,  # adrp x1, 0x2000
            0x91000021,  # add x1, x1, #0
            0xF8607822,  # ldr x2, [x1, x0, lsl #3]
            0xD61F0040,  # br x2
            0xD2800020,
            0xD2800040,
            0xD2800060,
            0xD65F03C0,
        )
        absolute_code = struct.pack("<10I", *absolute_words)
        absolute_targets = (base + 0x18, base + 0x1C, base + 0x20)
        absolute_entries = struct.pack("<3Q", *absolute_targets)
        absolute_image = BinaryImage(
            path=self.path,
            raw=absolute_code + absolute_entries,
            format_name="ELF",
            architecture="aarch64",
            bits=64,
            image_base=base,
            entrypoint=base,
            sections=[
                Section(
                    ".text",
                    base,
                    len(absolute_code),
                    0,
                    absolute_code,
                    True,
                    True,
                    False,
                ),
                Section(
                    ".rodata",
                    0x2000,
                    len(absolute_entries),
                    len(absolute_code),
                    absolute_entries,
                    False,
                    True,
                    False,
                ),
            ],
            symbols=[],
            imports=[],
            exports=[],
            libraries=[],
        )
        absolute = Analyzer(absolute_image)
        self.assertEqual(absolute.address_tables[0].entry_size, 8)
        self.assertEqual(absolute.address_tables[0].targets, absolute_targets)
        self.assertEqual(
            absolute.instructions[base + 0x14].computed_targets, absolute_targets
        )

    def test_arm_pc_relative_literal_ldr_to_pc_resolves_destination(self) -> None:
        code = bytes.fromhex("00f09fe5 1eff2fe1 10100000 00f020e3 0100a0e3 1eff2fe1")
        analyzer = self.analyze(code, "arm")
        self.assertEqual(len(analyzer.address_tables), 1)
        self.assertEqual(analyzer.address_tables[0].address, 0x1008)
        self.assertEqual(analyzer.address_tables[0].targets, (0x1010,))
        jump = analyzer.instructions[0x1000]
        self.assertEqual(jump.branch_target, 0x1010)
        self.assertEqual(jump.computed_targets, (0x1010,))
        self.assertNotIn(0x1008, analyzer.instructions)
        self.assertIn(
            (0x1008, 0x1010),
            {
                (xref.source, xref.target)
                for xref in analyzer.xrefs
                if xref.kind == "table"
            },
        )
        self.assertEqual(
            {xref.target for xref in analyzer.xrefs if xref.kind == "computed jump"},
            {0x1010},
        )
        self.assertIn(0x1010, analyzer.functions)
        self.assertTrue(analyzer.functions[0x1000].is_thunk)

    def test_ghidra_thumb1_switch_helper_signatures_are_named(self) -> None:
        helpers = (
            (
                "__gnu_thumb1_case_si",
                "03b4 7146 0231 8908 8000 8900 0858 4018 8646 03bc f746",
            ),
            (
                "__gnu_thumb1_case_uqi",
                "02b4 7146 4908 4900 095c 4900 8e44 02bc 7047",
            ),
            (
                "__gnu_thumb1_case_sqi",
                "02b4 7146 4908 4900 0956 4900 8e44 02bc 7047",
            ),
            (
                "__gnu_thumb1_case_shi",
                "03b4 7146 4908 4000 4900 095e 4900 8e44 03bc 7047",
            ),
            (
                "__gnu_thumb1_case_uhi",
                "03b4 7146 4908 4000 4900 095a 4900 8e44 03bc 7047",
            ),
        )
        for expected_name, encoded in helpers:
            with self.subTest(helper=expected_name):
                analyzer = self.analyze(bytes.fromhex(encoded), "thumb")
                self.assertEqual(analyzer.functions[0x1000].name, expected_name)

    def test_arm64_win_convention_uses_shadow_space(self) -> None:
        from minighidra.abi import default_calling_convention
        from minighidra.arm_abi import (
            ARM64_WIN,
            ArmPrototypeResolver,
            arm_calling_convention,
        )

        convention = arm_calling_convention(64, "aarch64", "arm64_win")
        self.assertIs(convention, ARM64_WIN)
        self.assertEqual(convention.stack_argument_offset, 0x20)
        self.assertEqual(convention.home_space_size, 0x20)
        self.assertEqual(
            arm_calling_convention(64, "aarch64", None).name, "aapcs64"
        )
        pe = SimpleNamespace(
            image=SimpleNamespace(
                architecture="aarch64",
                bits=64,
                format="PE",
                arm_float_abi=None,
            )
        )
        self.assertEqual(default_calling_convention(pe).name, "arm64_win")

        resolver = ArmPrototypeResolver(TypeDatabase(64), 64, "aarch64")

        def ten_ints() -> FunctionSignature:
            return FunctionSignature(
                "void",
                tuple(FunctionParameter(f"a{i}", "uint64_t") for i in range(10)),
                "inferred",
            )

        layout = resolver.resolve(ten_ints(), convention)
        resolved = layout.signature
        self.assertEqual(
            [parameter.locations[0].register for parameter in resolved.parameters[:8]],
            [f"x{i}" for i in range(8)],
        )
        self.assertEqual(resolved.parameters[8].locations[0].stack_offset, 0x20)
        self.assertEqual(resolved.parameters[9].locations[0].stack_offset, 0x28)

        # AAPCS64 stack arguments still start at zero.
        layout = resolver.resolve(
            ten_ints(), arm_calling_convention(64, "aarch64", "aapcs64")
        )
        self.assertEqual(
            layout.signature.parameters[8].locations[0].stack_offset, 0
        )

    def test_arm_win32_convention_models_windows_cspec(self) -> None:
        from minighidra.abi import default_calling_convention
        from minighidra.arm_abi import (
            ARM_WIN32,
            ArmPrototypeResolver,
            arm_calling_convention,
        )

        convention = arm_calling_convention(32, "arm", "arm_win32")
        self.assertIs(convention, ARM_WIN32)
        self.assertEqual(convention.name, "arm_win32")
        self.assertEqual(
            arm_calling_convention(32, "arm", "__stdcall").name, "aapcs"
        )
        self.assertIn("s15", convention.vector_argument_registers)

        pe = SimpleNamespace(
            image=SimpleNamespace(
                architecture="arm_thumb",
                bits=32,
                format="PE",
                arm_float_abi=None,
            )
        )
        self.assertEqual(default_calling_convention(pe).name, "arm_win32")

        resolver = ArmPrototypeResolver(TypeDatabase(32), 32, "arm")
        signature = FunctionSignature(
            "float",
            (
                FunctionParameter("a", "float"),
                FunctionParameter("b", "uint32_t"),
            ),
            "inferred",
        )
        layout = resolver.resolve(signature, convention)
        resolved = layout.signature
        self.assertEqual(resolved.calling_convention, "arm_win32")
        self.assertEqual(
            [parameter.locations[0].register for parameter in resolved.parameters],
            ["s0", "r0"],
        )
        self.assertEqual(resolved.return_locations[0].register, "s0")

        # End to end: set_prototype accepts the alias and the pseudocode
        # header keeps the resolved locations.
        analyzer = self.analyze(bytes.fromhex("1eff2fe1"), "arm")
        analyzer.set_prototype(
            0x1000,
            FunctionSignature(
                "float",
                (
                    FunctionParameter("a", "float"),
                    FunctionParameter("b", "uint32_t"),
                ),
                "user",
            ),
            calling_convention="arm_win32",
        )
        signature = analyzer.functions[0x1000].signature
        self.assertEqual(signature.calling_convention, "arm_win32")
        self.assertEqual(
            [
                parameter.locations[0].register
                for parameter in signature.parameters
            ],
            ["s0", "r0"],
        )
        self.assertEqual(
            analyzer.pseudocode(analyzer.functions[0x1000]).splitlines()[0],
            "float entry(float a, uint32_t b)",
        )

    def test_setISAMode_callotherfixup_is_nop_in_pseudocode(self) -> None:
        # blx r3 and pop {r4,pc} emit setISAMode CALLOTHERs; the ARM cspec
        # callotherfixup turns them into NOPs (r0 = r0).
        analyzer = self.analyze(
            bytes.fromhex("10402de9 33ff2fe1 1080bde8"), "arm"
        )
        text = analyzer.pseudocode(analyzer.functions[0x1000])
        self.assertNotIn("callother", text)
        self.assertIn("call", text)

        # Thumb-mode pops switch ISA mode too.
        analyzer = self.analyze(bytes.fromhex("10bd"), "thumb")
        text = analyzer.pseudocode(analyzer.functions[0x1000])
        self.assertNotIn("callother", text)

    def test_arm_variadic_prototypes(self) -> None:
        from minighidra.arm_abi import (
            AARCH64_AAPCS,
            ARM64_WIN,
            ARM_AAPCS,
            ARM_WIN32,
            ArmPrototypeResolver,
        )

        signature = FunctionSignature(
            "int",
            (
                FunctionParameter("fmt", "uint32_t"),
                FunctionParameter("count", "uint32_t"),
                FunctionParameter("value", "float"),
            ),
            "aapcs",
            variadic=True,
        )
        resolver = ArmPrototypeResolver(TypeDatabase(32), 32, "arm")

        # AAPCS variadic named arguments allocate exactly like non-variadic.
        layout = resolver.resolve(signature, ARM_AAPCS).signature
        self.assertEqual(
            [parameter.locations[0].register for parameter in layout.parameters],
            ["r0", "r1", "s0"],
        )

        # ARM_win.cspec: variadic calls drop the float bank entirely.
        layout = resolver.resolve(signature, ARM_WIN32).signature
        self.assertEqual(
            [parameter.locations[0].register for parameter in layout.parameters],
            ["r0", "r1", "r2"],
        )

        signature64 = FunctionSignature(
            "int",
            (
                FunctionParameter("fmt", "uint64_t"),
                FunctionParameter("value", "double"),
            ),
            "aapcs64",
            variadic=True,
        )
        resolver64 = ArmPrototypeResolver(TypeDatabase(64), 64, "aarch64")
        layout = resolver64.resolve(signature64, AARCH64_AAPCS).signature
        self.assertEqual(
            [parameter.locations[0].register for parameter in layout.parameters],
            ["x0", "v0"],
        )

        # The Windows ARM64 variadic rule (LLVM CC_AArch64_Win64_VarArg):
        # named arguments included, floats are bit-converted to integers
        # and everything is laid out in eight-byte slots x0-x7/stack.
        layout = resolver64.resolve(signature64, ARM64_WIN).signature
        self.assertEqual(
            [parameter.locations[0].register for parameter in layout.parameters],
            ["x0", "x1"],
        )
        types64 = TypeDatabase(64)
        types64.structure("pair", (("f0", "uint64_t"), ("f1", "uint64_t")))
        types64.structure(
            "quad",
            (("f0", "uint64_t"), ("f1", "uint64_t"),
             ("f2", "uint64_t"), ("f3", "uint64_t")),
        )
        straddle = FunctionSignature(
            "void",
            tuple(FunctionParameter(f"i{i}", "uint64_t") for i in range(7))
            + (FunctionParameter("agg", "pair"),),
            "arm64_win",
            variadic=True,
        )
        resolver_win = ArmPrototypeResolver(types64, 64, "aarch64")
        aggregate = resolver_win.resolve(straddle, ARM64_WIN).signature.parameters[7]
        self.assertEqual(
            [(loc.kind, loc.register, loc.stack_offset, loc.value_offset) for loc in aggregate.locations],
            [("register", "x7", None, 0), ("stack", None, 0x20, 8)],
        )
        indirect = FunctionSignature(
            "void",
            (
                FunctionParameter("big", "quad"),
                FunctionParameter("after", "uint64_t"),
                FunctionParameter("d", "double"),
            ),
            "arm64_win",
            variadic=True,
        )
        layout = resolver_win.resolve(indirect, ARM64_WIN).signature
        self.assertTrue(layout.parameters[0].locations[0].indirect)
        self.assertEqual(layout.parameters[0].locations[0].register, "x0")
        self.assertEqual(layout.parameters[1].locations[0].register, "x1")
        self.assertEqual(layout.parameters[2].locations[0].register, "x2")

    def test_arm_hva_vector_aggregates(self) -> None:
        from minighidra.arm_abi import (
            ARM_AAPCS,
            ARM_AAPCS_SOFTFP,
            ArmPrototypeResolver,
        )
        from minighidra.typesys import CType, TypeKind

        types = TypeDatabase(32)
        types.add(CType("float32x2_t", TypeKind.VECTOR, 8, 8))
        types.add(CType("int16x4_t", TypeKind.VECTOR, 8, 8))
        types.add(CType("float32x4_t", TypeKind.VECTOR, 16, 16))
        types.structure("hva2_64", (("a", "float32x2_t"), ("b", "float32x2_t")))
        types.structure("hva2_128", (("a", "float32x4_t"), ("b", "float32x4_t")))
        types.structure(
            "hva_fmt", (("a", "float32x2_t"), ("b", "int16x4_t"))
        )
        types.structure(
            "not_hva", (("a", "float32x2_t"), ("b", "float32x4_t"))
        )
        resolver = ArmPrototypeResolver(types, 32, "arm")

        def sig(*params: tuple[str, str], ret: str = "void"):
            return FunctionSignature(
                ret,
                tuple(FunctionParameter(n, t) for n, t in params),
                "aapcs",
            )

        # HVA of two 64-bit vectors -> consecutive D registers.
        layout = resolver.resolve(sig(("v", "hva2_64")), ARM_AAPCS).signature
        self.assertEqual(
            [(loc.register, loc.value_offset) for loc in layout.parameters[0].locations],
            [("d0", 0), ("d1", 8)],
        )
        # HVA of two 128-bit vectors -> Q registers.
        layout = resolver.resolve(sig(("v", "hva2_128")), ARM_AAPCS).signature
        self.assertEqual(
            [loc.register for loc in layout.parameters[0].locations],
            ["q0", "q1"],
        )
        # AAPCS32: vector aggregates are homogeneous by size even when
        # the internal formats differ.
        layout = resolver.resolve(sig(("v", "hva_fmt")), ARM_AAPCS).signature
        self.assertEqual(
            [loc.register for loc in layout.parameters[0].locations],
            ["d0", "d1"],
        )
        # Different member sizes are not homogeneous -> generic.
        layout = resolver.resolve(sig(("v", "not_hva")), ARM_AAPCS).signature
        self.assertEqual(layout.parameters[0].locations[0].register, "r0")
        # A lone 128-bit vector is a one-member HVA (q0), Q-aligned.
        layout = resolver.resolve(
            sig(("d", "double"), ("v", "float32x4_t")), ARM_AAPCS
        ).signature
        self.assertEqual(layout.parameters[0].locations[0].register, "d0")
        self.assertEqual(layout.parameters[1].locations[0].register, "q1")
        # softfp keeps vectors in the core registers (2 or 4 words).
        layout = resolver.resolve(
            sig(("v", "float32x4_t")), ARM_AAPCS_SOFTFP
        ).signature
        self.assertEqual(
            [loc.register for loc in layout.parameters[0].locations],
            ["r0", "r1", "r2", "r3"],
        )
        # Returns: VFP variant uses d0/q0; HVA returns in consecutive D.
        layout = resolver.resolve(sig(ret="float32x4_t"), ARM_AAPCS).signature
        self.assertEqual(layout.return_locations[0].register, "q0")
        layout = resolver.resolve(sig(ret="hva2_64"), ARM_AAPCS).signature
        self.assertEqual(
            [loc.register for loc in layout.return_locations], ["d0", "d1"]
        )

    def test_known_arm_runtime_helper_prototypes(self) -> None:
        from minighidra.arm_infer import infer_arm_signature

        for architecture, word, register in (
            ("arm", "uint32_t", "r0"),
            ("aarch64", "uint64_t", "x0"),
        ):
            code = (
                bytes.fromhex("c0035fd6")
                if architecture == "aarch64"
                else bytes.fromhex("10402de9 1080bde8")
            )
            analyzer = self.analyze(code, architecture)
            function = analyzer.functions[0x1000]

            function.name = "__chkstk"
            signature = infer_arm_signature(analyzer, function)
            self.assertEqual(signature.return_type, word)
            self.assertEqual(signature.source, "known-helper")
            self.assertEqual(
                [parameter.locations[0].register for parameter in signature.parameters],
                [register],
            )

            function.name = "___alloca_probe"
            signature = infer_arm_signature(analyzer, function)
            self.assertEqual(signature.source, "known-helper")

            function.name = "__aeabi_memclr4"
            signature = infer_arm_signature(analyzer, function)
            self.assertEqual(signature.return_type, "void")
            self.assertEqual(len(signature.parameters), 2)

            function.name = "__aeabi_memcpy"
            signature = infer_arm_signature(analyzer, function)
            self.assertEqual(len(signature.parameters), 3)

            function.name = "__aeabi_uidiv"
            signature = infer_arm_signature(analyzer, function)
            self.assertEqual(signature.return_type, word)

            # __aeabi_*divmod: {quotient, remainder} as the r0:r1 pair.
            function.name = "__aeabi_uidivmod"
            signature = infer_arm_signature(analyzer, function)
            self.assertEqual(signature.source, "known-helper")
            self.assertEqual(signature.return_type, "uint64_t")
            self.assertEqual(len(signature.parameters), 2)
            function.name = "__aeabi_idivmod"
            signature = infer_arm_signature(analyzer, function)
            self.assertEqual(signature.source, "known-helper")
            self.assertEqual(len(signature.parameters), 2)
            function.name = "__aeabi_ldivmod"
            signature = infer_arm_signature(analyzer, function)
            self.assertEqual(signature.source, "known-helper")
            self.assertEqual(len(signature.parameters), 2)
            function.name = "__aeabi_lcmp"
            signature = infer_arm_signature(analyzer, function)
            self.assertEqual(signature.return_type, "int32_t")
            self.assertEqual(len(signature.parameters), 2)
            function.name = "__aeabi_ulcmp"
            signature = infer_arm_signature(analyzer, function)
            self.assertEqual(signature.return_type, "int32_t")

            # RTABI 64-bit multiply/shifts.
            function.name = "__aeabi_lmul"
            signature = infer_arm_signature(analyzer, function)
            self.assertEqual(signature.return_type, "int64_t")
            self.assertEqual(len(signature.parameters), 2)
            function.name = "__aeabi_llsl"
            signature = infer_arm_signature(analyzer, function)
            self.assertEqual(signature.source, "known-helper")
            self.assertEqual(signature.parameters[1].type_name, "uint32_t")
            function.name = "__aeabi_lasr"
            signature = infer_arm_signature(analyzer, function)
            self.assertEqual(signature.return_type, "int64_t")

            # 64-bit libgcc shift/compare helpers.
            function.name = "__ashldi3"
            signature = infer_arm_signature(analyzer, function)
            self.assertEqual(signature.return_type, "int64_t")
            self.assertEqual(signature.parameters[1].type_name, "int32_t")
            function.name = "__ucmpdi2"
            signature = infer_arm_signature(analyzer, function)
            self.assertEqual(signature.return_type, "int32_t")
            function.name = "__negdi2"
            signature = infer_arm_signature(analyzer, function)
            self.assertEqual(len(signature.parameters), 1)

            # GCC/Clang __atomic_* (libatomic ABI).
            function.name = "__atomic_load_4"
            signature = infer_arm_signature(analyzer, function)
            self.assertEqual(signature.return_type, "void")
            self.assertEqual(len(signature.parameters), 3)
            function.name = "__atomic_fetch_add_8"
            signature = infer_arm_signature(analyzer, function)
            self.assertEqual(signature.return_type, "uint64_t")
            self.assertEqual(signature.parameters[1].type_name, "uint64_t")
            function.name = "__atomic_compare_exchange_16"
            signature = infer_arm_signature(analyzer, function)
            self.assertEqual(len(signature.parameters), 6)

            # Itanium personality routines.
            function.name = "__gxx_personality_v0"
            signature = infer_arm_signature(analyzer, function)
            self.assertEqual(signature.return_type, "int32_t")
            self.assertEqual(len(signature.parameters), 5)
            function.name = "__gcc_personality_v0"
            signature = infer_arm_signature(analyzer, function)
            self.assertEqual(len(signature.parameters), 5)

            # GCC unwinder API (word-sized return follows the image).
            function.name = "_Unwind_GetIP"
            signature = infer_arm_signature(analyzer, function)
            self.assertIn(signature.return_type, ("uint32_t", "uint64_t"))
            self.assertEqual(len(signature.parameters), 1)
            function.name = "_Unwind_SetGR"
            signature = infer_arm_signature(analyzer, function)
            self.assertEqual(signature.return_type, "void")
            self.assertEqual(len(signature.parameters), 3)
            function.name = "_Unwind_GetIPInfo"
            signature = infer_arm_signature(analyzer, function)
            self.assertEqual(signature.return_type, "int32_t")

            # Emutls (TLS emulation).
            function.name = "__emutls_get_address"
            signature = infer_arm_signature(analyzer, function)
            self.assertEqual(signature.return_type, "void *")
            function.name = "__emutls_register_common"
            signature = infer_arm_signature(analyzer, function)
            self.assertEqual(signature.return_type, "void")
            self.assertEqual(len(signature.parameters), 4)

            # libgcc frame registry.
            function.name = "__register_frame_info"
            signature = infer_arm_signature(analyzer, function)
            self.assertEqual(signature.return_type, "void *")
            self.assertEqual(len(signature.parameters), 2)
            function.name = "__deregister_frame_info_bases"
            signature = infer_arm_signature(analyzer, function)
            self.assertEqual(len(signature.parameters), 4)

            # RTABI unaligned access helpers.
            function.name = "__aeabi_uread16"
            signature = infer_arm_signature(analyzer, function)
            self.assertEqual(signature.return_type, "uint16_t")
            self.assertEqual(signature.parameters[0].type_name, "void *")
            function.name = "__aeabi_uwrite32"
            signature = infer_arm_signature(analyzer, function)
            self.assertEqual(signature.return_type, "void")
            self.assertEqual(len(signature.parameters), 2)

            # Soft-float EABI families keep their fixed shapes.
            function.name = "__aeabi_f2d"
            signature = infer_arm_signature(analyzer, function)
            self.assertEqual(signature.return_type, "double")
            self.assertEqual(signature.parameters[0].type_name, "float")
            function.name = "__aeabi_dcmpge"
            signature = infer_arm_signature(analyzer, function)
            self.assertEqual(signature.return_type, "int32_t")
            self.assertEqual(len(signature.parameters), 2)
            function.name = "__aeabi_frsub"
            signature = infer_arm_signature(analyzer, function)
            self.assertEqual(signature.return_type, "float")

            # Unary sign/absolute-value helpers.
            function.name = "__aeabi_fneg"
            signature = infer_arm_signature(analyzer, function)
            self.assertEqual(signature.return_type, "float")
            self.assertEqual(len(signature.parameters), 1)
            function.name = "__aeabi_dabs"
            signature = infer_arm_signature(analyzer, function)
            self.assertEqual(signature.return_type, "double")

            # Itanium exception plumbing.
            function.name = "__gxx_personality_v0"
            signature = infer_arm_signature(analyzer, function)
            self.assertEqual(signature.return_type, "int32_t")
            self.assertEqual(len(signature.parameters), 5)
            function.name = "_Unwind_Resume"
            signature = infer_arm_signature(analyzer, function)
            self.assertEqual(signature.return_type, "void")
            self.assertEqual(signature.parameters[0].type_name, word)
            function.name = "__aeabi_d2lz"
            signature = infer_arm_signature(analyzer, function)
            self.assertEqual(signature.return_type, "int64_t")
            function.name = "__aeabi_ul2f"
            signature = infer_arm_signature(analyzer, function)
            self.assertEqual(signature.return_type, "float")
            function.name = "__divsi3"
            signature = infer_arm_signature(analyzer, function)
            self.assertEqual(signature.return_type, "int32_t")
            self.assertEqual(
                [p.type_name for p in signature.parameters],
                ["int32_t", "int32_t"],
            )
            function.name = "___umoddi3"
            signature = infer_arm_signature(analyzer, function)
            self.assertEqual(signature.return_type, "uint64_t")
            function.name = "__security_check_cookie"
            signature = infer_arm_signature(analyzer, function)
            self.assertEqual(signature.return_type, "void")
            self.assertEqual(signature.parameters[0].type_name, word)
            self.assertEqual(signature.source, "known-helper")
            function.name = "___security_push_cookie"
            signature = infer_arm_signature(analyzer, function)
            self.assertEqual(signature.parameters, ())
            function.name = "___report_gsfailure"
            signature = infer_arm_signature(analyzer, function)
            self.assertEqual(signature.parameters, ())
            function.name = "___divdf3"
            signature = infer_arm_signature(analyzer, function)
            self.assertEqual(signature.return_type, "double")
            self.assertEqual(
                [p.type_name for p in signature.parameters], ["double", "double"]
            )
            function.name = "___extendsfdf2"
            signature = infer_arm_signature(analyzer, function)
            self.assertEqual(signature.return_type, "double")
            function.name = "___ltsf2"
            signature = infer_arm_signature(analyzer, function)
            self.assertEqual(signature.return_type, "int32_t")
            function.name = "___clzsi2"
            signature = infer_arm_signature(analyzer, function)
            self.assertEqual(signature.return_type, "int32_t")
            self.assertEqual(signature.parameters[0].type_name, "uint32_t")
            function.name = "___bswapdi2"
            signature = infer_arm_signature(analyzer, function)
            self.assertEqual(signature.return_type, "uint64_t")
            function.name = "___cxa_throw"
            signature = infer_arm_signature(analyzer, function)
            self.assertEqual(signature.return_type, "void")
            self.assertEqual(len(signature.parameters), 3)
            function.name = "___cxa_begin_catch"
            signature = infer_arm_signature(analyzer, function)
            self.assertEqual(signature.return_type, word)
            function.name = "___assert_fail"
            signature = infer_arm_signature(analyzer, function)
            self.assertEqual(len(signature.parameters), 4)
            # RTABI: __aeabi_memset(dest, n, c) puts n before c.
            function.name = "___aeabi_memset"
            signature = infer_arm_signature(analyzer, function)
            self.assertEqual(
                [p.name for p in signature.parameters], ["dst", "size", "value"]
            )
            function.name = "___aeabi_memcpy"
            signature = infer_arm_signature(analyzer, function)
            self.assertEqual(
                [p.name for p in signature.parameters], ["dst", "src", "size"]
            )
            function.name = "___sync_fetch_and_add_4"
            signature = infer_arm_signature(analyzer, function)
            self.assertEqual(signature.return_type, "uint32_t")
            self.assertEqual(len(signature.parameters), 2)
            function.name = "___cxa_atexit"
            signature = infer_arm_signature(analyzer, function)
            self.assertEqual(signature.return_type, "int32_t")
            function.name = "__aeabi_lcmp"
            signature = infer_arm_signature(analyzer, function)
            self.assertEqual(signature.return_type, "int32_t")
            self.assertEqual(
                [p.type_name for p in signature.parameters],
                ["int64_t", "int64_t"],
            )

            # Unknown names keep the evidence-based inference.
            function.name = "funcion_desconocida"
            signature = infer_arm_signature(analyzer, function)
            self.assertEqual(signature.source, "inferred")

    def test_arm_exidx_unwind_seeds_function_starts(self) -> None:
        from pathlib import Path

        from minighidra.image import BinaryImage
        from minighidra.model import Section

        def prel31(entry: int, target: int) -> int:
            return (target - entry) & 0x7FFFFFFF

        def exidx_image(architecture: str, byteorder: str) -> BinaryImage:
            code = bytes.fromhex("7047") * 3  # bx lr at 0x1000/1002/1004
            text = Section(
                ".text", 0x1000, len(code), 0, code, executable=True
            )
            entries = b""
            for target in (0x1002, 0x1004, 0x2000, 0x3000):
                entries += prel31(0x2000 + len(entries), target).to_bytes(
                    4, byteorder
                )
                entries += (0x80000001).to_bytes(4, byteorder)
            exidx = Section(
                ".ARM.exidx",
                0x2000,
                len(entries),
                len(code),
                entries,
                executable=False,
                writable=False,
            )
            return BinaryImage(
                path=Path("/tmp/exidx.bin"),
                raw=code,
                format_name="ELF",
                architecture=architecture,
                bits=32,
                image_base=0x1000,
                entrypoint=0x1000,
                sections=[text, exidx],
                symbols=[],
                imports=[],
                exports=[],
                libraries=[],
            )

        analyzer = Analyzer(exidx_image("arm_thumb", "little"))
        self.assertEqual(
            analyzer.function_seeds[0x1002][1], "ARM.exidx unwind"
        )
        self.assertEqual(
            analyzer.function_seeds[0x1004][1], "ARM.exidx unwind"
        )
        self.assertEqual(
            {
                (xref.source, xref.target)
                for xref in analyzer.xrefs
                if xref.kind == "unwind"
            },
            {(0x2000, 0x1002), (0x2008, 0x1004)},
        )
        # Entries pointing at non-executable or undecoded memory stay inert.
        self.assertNotIn(0x2000, analyzer.functions)
        self.assertNotIn(0x3000, analyzer.functions)

        # The PREL31 words follow the image endianness.
        analyzer = Analyzer(exidx_image("arm_thumb_be", "big"))
        self.assertIn(0x1002, analyzer.functions)
        self.assertIn(0x1004, analyzer.functions)

    def test_arm_exidx_compact_unwind_big_endian(self) -> None:
        from pathlib import Path

        from minighidra.image import BinaryImage
        from minighidra.model import Section

        # The same compact model (0x21, 0xa9, 0xb0) but stored big-endian.
        code = bytes.fromhex("7047") * 3
        text = Section(".text", 0x1000, len(code), 0, code, executable=True)
        entry = ((0x1000 - 0x2000) & 0x7FFFFFFF).to_bytes(4, "big")
        entry += (0x8021A9B0).to_bytes(4, "big")
        exidx = Section(
            ".ARM.exidx",
            0x2000,
            len(entry),
            len(code),
            entry,
            executable=False,
            writable=False,
        )
        image = BinaryImage(
            path=Path("/tmp/exidx_be.bin"),
            raw=code,
            format_name="ELF",
            architecture="arm_thumb_be",
            bits=32,
            image_base=0x1000,
            entrypoint=0x1000,
            sections=[text, exidx],
            symbols=[],
            imports=[],
            exports=[],
            libraries=[],
        )
        analyzer = Analyzer(image)
        unwind = analyzer.functions[0x1000].arm_unwind_info
        self.assertEqual(unwind.stack_allocation_bytes, 0x88)
        self.assertEqual(unwind.saved_registers, ("r4", "r5", "lr"))
        self.assertTrue(unwind.complete)

    def test_arm_extab_unwind_end_to_end(self) -> None:
        from pathlib import Path

        from minighidra.image import BinaryImage
        from minighidra.model import Section

        # .ARM.exidx entry points at an .ARM.extab entry (personality 1,
        # "1suw"): two opcode bytes in the header plus one continuation
        # word with three more (0x21 0x21 -> +0x110; 0xa9 0xb0 -> pop
        # {r4, r5, lr}; finish).
        code = bytes.fromhex("7047") * 3
        text = Section(".text", 0x1000, len(code), 0, code, executable=True)
        entry = ((0x1000 - 0x2000) & 0x7FFFFFFF).to_bytes(4, "little")
        entry += ((0x3000 - 0x2004) & 0x7FFFFFFF).to_bytes(4, "little")
        exidx = Section(
            ".ARM.exidx",
            0x2000,
            len(entry),
            len(code),
            entry,
            executable=False,
            writable=False,
        )
        extab_data = (0x81012121).to_bytes(4, "little")
        extab_data += (0xA9B00000).to_bytes(4, "little")
        extab = Section(
            ".ARM.extab",
            0x3000,
            len(extab_data),
            len(code) + len(entry),
            extab_data,
            executable=False,
            writable=False,
        )
        image = BinaryImage(
            path=Path("/tmp/extab.bin"),
            raw=code,
            format_name="ELF",
            architecture="arm_thumb",
            bits=32,
            image_base=0x1000,
            entrypoint=0x1000,
            sections=[text, exidx, extab],
            symbols=[],
            imports=[],
            exports=[],
            libraries=[],
        )
        analyzer = Analyzer(image)
        unwind = analyzer.functions[0x1000].arm_unwind_info
        self.assertEqual(unwind.stack_allocation_bytes, 0x110)
        self.assertEqual(unwind.saved_registers, ("r4", "r5", "lr"))
        self.assertTrue(unwind.complete)
        self.assertIn(
            (0x2000, 0x3000, "extab"),
            {(x.source, x.target, x.kind) for x in analyzer.xrefs},
        )

    def test_arm_switch_bound_via_literal_pool(self) -> None:
        from minighidra.arm_backend import _arm_switch_entry_count

        code = bytes.fromhex("00bf") * 8

        def ins(
            address: int,
            mnemonic: str,
            op_str: str,
            *groups: str,
            refs: tuple = (),
        ) -> Instruction:
            return Instruction(
                address,
                2,
                code[:2],
                mnemonic,
                op_str,
                groups=groups,
                memory_references=tuple(refs),
            )

        # ldr r2, [pc, #..] ; cmp r0, r2 — the bound comes from a literal
        # pool word when it does not fit the compare's immediate field.
        instructions = [
            ins(0x1000, "ldr", "r2, [pc, #4]", refs=(0x1010,)),
            ins(0x1002, "cmp", "r0, r2"),
            ins(0x1004, "bhi", "#0x1080", "jump"),
            ins(0x1006, "bl", "#0x1100", "call"),
        ]
        self.assertEqual(
            _arm_switch_entry_count(instructions, 3, "r0", read_word=lambda _a: 3),
            4,
        )
        # Without a reader the bound cannot be resolved.
        self.assertIsNone(_arm_switch_entry_count(instructions, 3, "r0"))

        # movw r2, #500 builds bounds beyond the cmp/movs immediates in a
        # single instruction; movt accumulates the high half.
        instructions = [
            ins(0x1000, "movw", "r2, #0x1f4"),
            ins(0x1002, "movt", "r2, #0x0"),
            ins(0x1004, "cmp", "r0, r2"),
            ins(0x1006, "bhi", "#0x1080", "jump"),
            ins(0x1008, "bl", "#0x1100", "call"),
        ]
        self.assertEqual(
            _arm_switch_entry_count(instructions, 4, "r0", read_word=lambda _a: 0),
            501,
        )

        # Composite form: ``mov rN, rM`` copy chains resolve the bound
        # register transitively (bounded to three hops).
        instructions = [
            ins(0x1000, "movs", "r3, #5"),
            ins(0x1002, "mov", "r2, r3"),
            ins(0x1004, "cmp", "r0, r2"),
            ins(0x1006, "bhi", "#0x1080", "jump"),
            ins(0x1008, "bl", "#0x1100", "call"),
        ]
        self.assertEqual(_arm_switch_entry_count(instructions, 4, "r0"), 6)

        # Composite form: add/sub chains accumulate a bias on the bound.
        instructions = [
            ins(0x1000, "movs", "r3, #5"),
            ins(0x1002, "add", "r2, r3, #2"),
            ins(0x1004, "cmp", "r0, r2"),
            ins(0x1006, "bhi", "#0x1080", "jump"),
            ins(0x1008, "bl", "#0x1100", "call"),
        ]
        self.assertEqual(_arm_switch_entry_count(instructions, 4, "r0"), 8)
        instructions = [
            ins(0x1000, "movw", "r3, #5"),
            ins(0x1002, "sub", "r2, r3, #1"),
            ins(0x1004, "cmp", "r0, r2"),
            ins(0x1006, "bhi", "#0x1080", "jump"),
            ins(0x1008, "bl", "#0x1100", "call"),
        ]
        self.assertEqual(_arm_switch_entry_count(instructions, 4, "r0"), 5)

        # A bias past the cap rejects the bound instead of guessing.
        instructions = [
            ins(0x1000, "movs", "r3, #5"),
            ins(0x1002, "add", "r2, r3, #4096"),
            ins(0x1004, "cmp", "r0, r2"),
            ins(0x1006, "bhi", "#0x1080", "jump"),
            ins(0x1008, "bl", "#0x1100", "call"),
        ]
        self.assertIsNone(_arm_switch_entry_count(instructions, 4, "r0"))

    def test_aarch64_switch_bound_via_register_compare(self) -> None:
        from minighidra.arm_backend import _aarch64_switch_entry_count

        code = bytes.fromhex("00000014") * 16

        def ins(
            address: int,
            mnemonic: str,
            op_str: str,
            *groups: str,
            refs: tuple = (),
        ) -> Instruction:
            return Instruction(
                address,
                4,
                code[:4],
                mnemonic,
                op_str,
                groups=groups,
                memory_references=tuple(refs),
            )

        # movz x2, #0x10 ; cmp x0, x2 ; b.gt out — the bound lives in a
        # register when it does not fit the compare's immediate field.
        instructions = [
            ins(0x1000, "movz", "x2, #0x10"),
            ins(0x1004, "cmp", "x0, x2"),
            ins(0x1008, "b.gt", "#0x1080", "jump"),
            ins(0x100C, "adrp", "x1, #0x2000"),
        ]
        self.assertEqual(_aarch64_switch_entry_count(instructions, 3, "x0"), 17)
        # Composite form: ``mov xN, xM`` copy chains resolve the bound
        # transitively (bounded to three hops).
        instructions = [
            ins(0x1000, "movz", "x3, #5"),
            ins(0x1004, "mov", "x2, x3"),
            ins(0x1008, "cmp", "x0, x2"),
            ins(0x100C, "b.gt", "#0x1080", "jump"),
            ins(0x1010, "adrp", "x1, #0x2000"),
        ]
        self.assertEqual(_aarch64_switch_entry_count(instructions, 4, "x0"), 6)

        # A bias past the cap rejects the bound instead of guessing.
        instructions = [
            ins(0x1000, "movz", "x3, #5"),
            ins(0x1004, "add", "x2, x3, #4096"),
            ins(0x1008, "cmp", "x0, x2"),
            ins(0x100C, "b.gt", "#0x1080", "jump"),
            ins(0x1010, "adrp", "x1, #0x2000"),
        ]
        self.assertIsNone(_aarch64_switch_entry_count(instructions, 4, "x0"))

        # Composite form: add/sub chains accumulate a bias on the bound.
        instructions = [
            ins(0x1000, "movz", "x3, #5"),
            ins(0x1004, "add", "x2, x3, #2"),
            ins(0x1008, "cmp", "x0, x2"),
            ins(0x100C, "b.gt", "#0x1080", "jump"),
            ins(0x1010, "adrp", "x1, #0x2000"),
        ]
        self.assertEqual(_aarch64_switch_entry_count(instructions, 4, "x0"), 8)

        # Literal pool bound: ldr w2, =imm (symmetric to the ARM case).
        instructions = [
            ins(0x1000, "ldr", "x2, 0x2000", refs=(0x2000,)),
            ins(0x1004, "cmp", "x0, x2"),
            ins(0x1008, "b.gt", "#0x1080", "jump"),
            ins(0x100C, "adrp", "x1, #0x2000"),
        ]
        self.assertEqual(
            _aarch64_switch_entry_count(
                instructions, 3, "x0", read_word=lambda _a: 3
            ),
            4,
        )
        self.assertIsNone(_aarch64_switch_entry_count(instructions, 3, "x0"))
        # mov w2, #3 ; cmp w0, w2 ; b.hi out.
        instructions = [
            ins(0x1000, "mov", "w2, #3"),
            ins(0x1004, "cmp", "w0, w2"),
            ins(0x1008, "b.hi", "#0x1080", "jump"),
            ins(0x100C, "adrp", "x1, #0x2000"),
        ]
        self.assertEqual(_aarch64_switch_entry_count(instructions, 3, "w0"), 4)
        # movz + movk builds the bound in two steps.
        instructions = [
            ins(0x1000, "movz", "w2, #0x1f4"),
            ins(0x1004, "movk", "w2, #0x0, lsl #16"),
            ins(0x1008, "cmp", "w0, w2"),
            ins(0x100C, "b.hi", "#0x1080", "jump"),
            ins(0x1010, "adrp", "x1, #0x2000"),
        ]
        self.assertEqual(_aarch64_switch_entry_count(instructions, 4, "w0"), 501)
        # The immediate form keeps its own semantics (b.hs -> count = max).
        instructions = [
            ins(0x1000, "cmp", "w0, #2"),
            ins(0x1004, "b.hs", "#0x1080", "jump"),
            ins(0x1008, "adrp", "x1, #0x2000"),
        ]
        self.assertEqual(_aarch64_switch_entry_count(instructions, 2, "w0"), 2)

    def test_arm_extab_unwind_big_endian_end_to_end(self) -> None:
        from pathlib import Path

        from minighidra.image import BinaryImage
        from minighidra.model import Section

        # Same extended entry stored big-endian: PREL31 words and the
        # EHT16 halves follow the image byte order.
        code = bytes.fromhex("7047") * 3
        text = Section(".text", 0x1000, len(code), 0, code, executable=True)
        entry = ((0x1000 - 0x2000) & 0x7FFFFFFF).to_bytes(4, "big")
        entry += ((0x3000 - 0x2004) & 0x7FFFFFFF).to_bytes(4, "big")
        exidx = Section(
            ".ARM.exidx",
            0x2000,
            len(entry),
            len(code),
            entry,
            executable=False,
            writable=False,
        )
        extab_data = (0x81012121).to_bytes(4, "big")
        extab_data += (0xA9B00000).to_bytes(4, "big")
        extab = Section(
            ".ARM.extab",
            0x3000,
            len(extab_data),
            len(code) + len(entry),
            extab_data,
            executable=False,
            writable=False,
        )
        image = BinaryImage(
            path=Path("/tmp/extab_be.bin"),
            raw=code,
            format_name="ELF",
            architecture="arm_thumb_be",
            bits=32,
            image_base=0x1000,
            entrypoint=0x1000,
            sections=[text, exidx, extab],
            symbols=[],
            imports=[],
            exports=[],
            libraries=[],
        )
        analyzer = Analyzer(image)
        unwind = analyzer.functions[0x1000].arm_unwind_info
        self.assertEqual(unwind.stack_allocation_bytes, 0x110)
        self.assertEqual(unwind.saved_registers, ("r4", "r5", "lr"))
        self.assertTrue(unwind.complete)

    def test_arm_extab_unwind_personality_layouts(self) -> None:
        from minighidra.arm_backend import _decode_arm_extab_unwind

        words = {0x3000: 0x81012121, 0x3004: 0xA9B00000}

        def read(address: int) -> int:
            return words[address]

        # Personality 0: three inline opcode bytes, same as compact.
        info = _decode_arm_extab_unwind(0x2000, 0x3000, 0x8021A9B0, read)
        self.assertEqual(info.stack_allocation_bytes, 0x88)
        self.assertEqual(info.saved_registers, ("r4", "r5", "lr"))
        # Personality 2 ("2uws") shares the word layout of 1.
        info = _decode_arm_extab_unwind(0x2000, 0x3000, 0x82012121, read)
        self.assertEqual(info.stack_allocation_bytes, 0x110)
        # Custom personality (bit 31 clear) and index >= 3 stay undecoded.
        self.assertIsNone(
            _decode_arm_extab_unwind(0x2000, 0x3000, 0x40000010, read)
        )
        self.assertIsNone(
            _decode_arm_extab_unwind(0x2000, 0x3000, 0x8321A9B0, read)
        )
        # Truncated continuation words -> incomplete model.
        info = _decode_arm_extab_unwind(
            0x2000, 0x3000, 0x81022121, lambda _a: (_ for _ in ()).throw(OSError)
        )
        self.assertFalse(info.complete)

    def test_arm_extab_landing_pad_descriptors(self) -> None:
        from minighidra.arm_backend import _decode_arm_extab_unwind

        # Personality 1 with trivial opcodes (0xb0) and three EHT16
        # records: cleanup, catch (is_reference) and spec with two RTTI
        # words plus its optional landing pad.
        words = {
            0x3000: 0x8100B000,
            # cleanup: offset=0x10 length=0x20
            0x3004: (0x0010 << 16) | 0x0020,
            0x3008: (0x1500 - 0x3008) & 0x7FFFFFFF,
            # catch: offset=0x30 length=0x21 (bit 0 flags the kind)
            0x300C: (0x0030 << 16) | 0x0021,
            0x3010: 0x80000000 | ((0x1600 - 0x3010) & 0x7FFFFFFF),
            0x3014: 0x33333333,
            # spec: offset=0x51 length=0x40
            0x3018: (0x0051 << 16) | 0x0040,
            0x301C: 0x80000002,
            0x3020: 0x11111111,
            0x3024: 0x22222222,
            0x3028: (0x1700 - 0x3028) & 0x7FFFFFFF,
            0x302C: 0,
        }
        info = _decode_arm_extab_unwind(
            0x2000, 0x3000, words[0x3000], lambda a: words[a], fnstart=0x1000
        )
        cleanup, catch, spec = info.landing_pads
        self.assertEqual(cleanup.kind, "cleanup")
        self.assertEqual((cleanup.start, cleanup.end), (0x1010, 0x1030))
        self.assertEqual(cleanup.landing_pad, 0x1500)
        self.assertEqual(catch.kind, "catch")
        self.assertEqual((catch.start, catch.end), (0x1030, 0x1050))
        self.assertEqual(catch.landing_pad, 0x1600)
        self.assertTrue(catch.is_reference)
        self.assertEqual(catch.typeinfo, (0x33333333,))
        self.assertEqual(spec.kind, "spec")
        self.assertEqual((spec.start, spec.end), (0x1050, 0x1090))
        self.assertEqual(spec.landing_pad, 0x1700)
        self.assertEqual(spec.typeinfo, (0x11111111, 0x22222222))
        # _Unwind_decode_typeinfo_ptr: unreadable GOT slots fall back to
        # the pc-relative direct form.
        self.assertEqual(catch.typeinfo_addresses, (0x33333333 + 0x3014,))
        self.assertEqual(
            spec.typeinfo_addresses,
            (0x11111111 + 0x3020, 0x22222222 + 0x3024),
        )
        # EHT32 records (personality 2) use two words per record.
        words32 = {
            0x3000: 0x8200B000,
            0x3004: 0x00000020,
            0x3008: 0x00000010,
            0x300C: (0x1500 - 0x300C) & 0x7FFFFFFF,
            0x3010: 0,
        }
        info = _decode_arm_extab_unwind(
            0x2000, 0x3000, words32[0x3000], lambda a: words32[a], fnstart=0x1000
        )
        self.assertEqual(info.landing_pads[0].kind, "cleanup")
        self.assertEqual(info.landing_pads[0].landing_pad, 0x1500)

    def test_arm_extab_descriptors_big_endian(self) -> None:
        from minighidra.arm_backend import _decode_arm_extab_unwind

        # EHT16 halves swap with the image byte order: in big-endian the
        # length field occupies the high half of the record word.
        words = {
            0x3000: 0x8100B000,
            0x3004: (0x0020 << 16) | 0x0010,
            0x3008: (0x1500 - 0x3008) & 0x7FFFFFFF,
            0x300C: 0,
        }
        info = _decode_arm_extab_unwind(
            0x2000,
            0x3000,
            words[0x3000],
            lambda a: words[a],
            fnstart=0x1000,
            big_endian=True,
        )
        cleanup = info.landing_pads[0]
        self.assertEqual(cleanup.kind, "cleanup")
        self.assertEqual((cleanup.start, cleanup.end), (0x1010, 0x1030))
        self.assertEqual(cleanup.landing_pad, 0x1500)
        # The same word read as little-endian would flip the halves.
        info = _decode_arm_extab_unwind(
            0x2000, 0x3000, words[0x3000], lambda a: words[a], fnstart=0x1000
        )
        cleanup = info.landing_pads[0]
        self.assertEqual((cleanup.start, cleanup.end), (0x1020, 0x1030))

    def test_arm_compact_unwind_opcode_families(self) -> None:
        from minighidra.arm_backend import _decode_arm_compact_unwind

        def word(*opcodes: int) -> int:
            packed = 0
            for value in opcodes:
                packed = (packed << 8) | value
            packed <<= (3 - len(opcodes)) * 8
            return 0x80000000 | packed

        # 0x45: vsp -= (5<<2)+4 = -0x18.
        info = _decode_arm_compact_unwind(0x2000, word(0x45, 0xB0))
        self.assertEqual(info.stack_allocation_bytes, -0x18)
        # 0x8044 pair: pops r6 and r10 per the 12-bit mask.
        info = _decode_arm_compact_unwind(0x2000, word(0x80, 0x44, 0xB0))
        self.assertEqual(info.saved_registers, ("r6", "r10"))
        self.assertTrue(info.complete)
        # 0xa1: pop r4..r5; 0xaa: pop r4..r6 + lr.
        info = _decode_arm_compact_unwind(0x2000, word(0xA1, 0xB0))
        self.assertEqual(info.saved_registers, ("r4", "r5"))
        info = _decode_arm_compact_unwind(0x2000, word(0xAA, 0xB0))
        self.assertEqual(info.saved_registers, ("r4", "r5", "r6", "lr"))
        # 0xb1 with r0/r2/r3 mask.
        info = _decode_arm_compact_unwind(0x2000, word(0xB1, 0x0D, 0xB0))
        self.assertEqual(info.saved_registers, ("r0", "r2", "r3"))
        # 0xb2 + uleb128(0): vsp += 0x204.
        info = _decode_arm_compact_unwind(0x2000, word(0xB2, 0x00, 0xB0))
        self.assertEqual(info.stack_allocation_bytes, 0x204)
        self.assertTrue(info.complete)
        # 1-byte VFP pops: d8-d[8+n].
        info = _decode_arm_compact_unwind(0x2000, word(0xBA, 0xB0))
        self.assertEqual(info.saved_registers, ("d8-d10",))
        info = _decode_arm_compact_unwind(0x2000, word(0xD5, 0xB0))
        self.assertEqual(info.saved_registers, ("d8-d13",))
        # 0xb3 fldmx and PAC markers.
        info = _decode_arm_compact_unwind(0x2000, word(0xB3, 0x32, 0xB0))
        self.assertEqual(info.saved_registers, ("d3-d5",))
        info = _decode_arm_compact_unwind(0x2000, word(0xB4, 0xB0))
        self.assertEqual(info.saved_registers, ("pac",))
        info = _decode_arm_compact_unwind(0x2000, word(0xB5, 0xB0))
        self.assertEqual(info.saved_registers, ("pac-sp",))
        # 0xb6: obsolete FPA -> incomplete.
        info = _decode_arm_compact_unwind(0x2000, word(0xB6, 0xB0))
        self.assertFalse(info.complete)
        # iWMMXt and VFPv3 two-byte forms.
        info = _decode_arm_compact_unwind(0x2000, word(0xC1, 0xB0))
        self.assertEqual(info.saved_registers, ("wR10-wR11",))
        info = _decode_arm_compact_unwind(0x2000, word(0xC6, 0x22, 0xB0))
        self.assertEqual(info.saved_registers, ("wD2-wD4",))
        info = _decode_arm_compact_unwind(0x2000, word(0xC7, 0x05, 0xB0))
        self.assertEqual(info.saved_registers, ("wCGR0", "wCGR2"))
        info = _decode_arm_compact_unwind(0x2000, word(0xC8, 0x02, 0xB0))
        self.assertEqual(info.saved_registers, ("d16-d18",))
        info = _decode_arm_compact_unwind(0x2000, word(0xC9, 0x11, 0xB0))
        self.assertEqual(info.saved_registers, ("d1-d2",))
        # Spares stay incomplete.
        for spare in (0xC7, 0xCA, 0xD8):
            filler = 0x10 if spare == 0xC7 else 0xB0
            info = _decode_arm_compact_unwind(0x2000, word(spare, filler, 0xB0))
            self.assertFalse(info.complete)
        # 0x8000: refuse to unwind -> incomplete; truncated pair too.
        info = _decode_arm_compact_unwind(0x2000, word(0x80, 0x00, 0xB0))
        self.assertFalse(info.complete)
        info = _decode_arm_compact_unwind(0x2000, word(0x21, 0x21, 0x80))
        self.assertFalse(info.complete)
        # Non-compact words are left to .ARM.extab.
        self.assertIsNone(_decode_arm_compact_unwind(0x2000, 0x40000010))

    def test_arm_prel31_and_unwind_core_registers(self) -> None:
        from minighidra.arm_backend import (
            _arm_prel31,
            _arm_unwind_core_register,
        )

        # Negative and positive offsets, thumb bit cleared on targets.
        self.assertEqual(_arm_prel31(0x2000, 0x7FFFF000), 0x1000)
        self.assertEqual(_arm_prel31(0x2000, 0x11), 0x2010)
        self.assertEqual(_arm_prel31(0x2000, 0x7FFFF001), 0x1000)
        # Core register bit map (r4-r15 in the low nibbles of the masks).
        self.assertEqual(_arm_unwind_core_register(0), "r0")
        self.assertEqual(_arm_unwind_core_register(4), "r4")
        self.assertEqual(_arm_unwind_core_register(13), "sp")
        self.assertEqual(_arm_unwind_core_register(14), "lr")
        self.assertEqual(_arm_unwind_core_register(15), "pc")

    def test_arm_exidx_compact_unwind_decodes_stack_and_saves(self) -> None:
        from pathlib import Path

        from minighidra.arm_backend import _decode_arm_compact_unwind
        from minighidra.image import BinaryImage
        from minighidra.model import Section

        # 0x21: vsp += 0x88; 0xa9: pop {r4, r5, lr}; 0xb0: finish.
        info = _decode_arm_compact_unwind(0x2000, 0x8021A9B0)
        self.assertEqual(info.stack_allocation_bytes, 0x88)
        self.assertEqual(info.saved_registers, ("r4", "r5", "lr"))
        self.assertTrue(info.complete)
        # 0x42: vsp -= 0x88; 0x80 0x00: refuse to unwind.
        info = _decode_arm_compact_unwind(0x2000, 0x80428000)
        self.assertFalse(info.complete)

        def prel31(entry: int, target: int) -> int:
            return (target - entry) & 0x7FFFFFFF

        code = bytes.fromhex("7047") * 3
        text = Section(".text", 0x1000, len(code), 0, code, executable=True)
        entries = b""
        for target, word2 in ((0x1002, 0x8021A9B0), (0x1004, 1)):
            entries += prel31(0x2000 + len(entries), target).to_bytes(
                4, "little"
            )
            entries += word2.to_bytes(4, "little")
        exidx = Section(
            ".ARM.exidx",
            0x2000,
            len(entries),
            len(code),
            entries,
            executable=False,
            writable=False,
        )
        analyzer = Analyzer(
            BinaryImage(
                path=Path("/tmp/exidx-compact.bin"),
                raw=code,
                format_name="ELF",
                architecture="arm_thumb",
                bits=32,
                image_base=0x1000,
                entrypoint=0x1000,
                sections=[text, exidx],
                symbols=[],
                imports=[],
                exports=[],
                libraries=[],
            )
        )
        unwind = analyzer.functions[0x1002].arm_unwind_info
        self.assertEqual(unwind.stack_allocation_bytes, 0x88)
        self.assertEqual(unwind.saved_registers, ("r4", "r5", "lr"))
        # EXIDX_CANTUNWIND carries no unwind data.
        self.assertIsNone(analyzer.functions[0x1004].arm_unwind_info)

        # The metadata shows in function markers and the CLI unwind command.
        listing = analyzer.format_function(analyzer.functions[0x1002])
        self.assertIn("EHABI_STACK=136", listing)
        self.assertIn("EHABI_SAVES=r4,r5,lr", listing)
        console = Console(
            analyzer.image,
            ProjectState(),
            self.path.with_name("arm-ehabi-project.json"),
        )
        output = io.StringIO()
        with redirect_stdout(output):
            console.execute("unwind 0x1002")
        report = output.getvalue()
        self.assertIn("EHABI", report)
        self.assertIn("Asignación de pila: 136 bytes", report)
        self.assertIn("r4, r5, lr", report)

    def test_arm_extab_landing_pads_in_cli_unwind(self) -> None:
        import io

        from minighidra.cli import Console
        from minighidra.image import BinaryImage
        from minighidra.model import Section
        from minighidra.project import ProjectState

        code = bytes.fromhex("7047") * 3
        text = Section(".text", 0x1000, len(code), 0, code, executable=True)
        entry = ((0x1000 - 0x2000) & 0x7FFFFFFF).to_bytes(4, "little")
        entry += ((0x3000 - 0x2004) & 0x7FFFFFFF).to_bytes(4, "little")
        exidx = Section(
            ".ARM.exidx", 0x2000, len(entry), len(code), entry, False, False
        )
        extab = (0x8100B000).to_bytes(4, "little")
        extab += ((0x0010 << 16) | 0x0020).to_bytes(4, "little")
        extab += ((0x1500 - 0x3008) & 0x7FFFFFFF).to_bytes(4, "little")
        extab += ((0x0030 << 16) | 0x0021).to_bytes(4, "little")
        extab += (
            0x80000000 | ((0x1600 - 0x3010) & 0x7FFFFFFF)
        ).to_bytes(4, "little")
        extab += (0x33333333).to_bytes(4, "little")
        extab += (0).to_bytes(4, "little")
        section_extab = Section(
            ".ARM.extab",
            0x3000,
            len(extab),
            len(code) + len(entry),
            extab,
            False,
            False,
        )
        image = BinaryImage(
            path=self.path,
            raw=code,
            format_name="ELF",
            architecture="arm_thumb",
            bits=32,
            image_base=0x1000,
            entrypoint=0x1000,
            sections=[text, exidx, section_extab],
            symbols=[],
            imports=[],
            exports=[],
            libraries=[],
        )
        console = Console(
            image, ProjectState(), self.path.with_name("arm-extab-project.json")
        )
        output = io.StringIO()
        with redirect_stdout(output):
            console.execute("unwind 0x1000")
        report = output.getvalue()
        self.assertIn("Landing pads (2):", report)
        self.assertIn("cleanup: [0x1010, 0x1030) -> 0x1500", report)
        self.assertIn("catch: [0x1030, 0x1050) -> 0x1600 ref rtti=1", report)

    def test_arm32_stack_prologue_combos_from_pattern_file(self) -> None:
        bx = bytes.fromhex("1eff2fe1")
        push_lr = bytes.fromhex("10402de9")
        push_rr = bytes.fromhex("30002de9")
        sub_sp = bytes.fromhex("10d04de2")
        str_lr = bytes.fromhex("04e02de5")
        mov = bytes.fromhex("0040a0e1")
        # push {r4,lr}; <instr>; sub sp,sp,#imm (ARM_LE_patterns.xml form).
        analyzer = self.analyze(bx + push_lr + mov + sub_sp + mov + bx, "arm")
        self.assertIn(0x1004, analyzer.functions)
        # push {r4,lr}; sub sp,sp,#imm immediately after.
        analyzer = self.analyze(bx + push_lr + sub_sp + mov + bx, "arm")
        self.assertIn(0x1004, analyzer.functions)
        # Companion form: push {r4,r5} without lr plus str lr,[sp,#-4]!.
        analyzer = self.analyze(bx + push_rr + str_lr + mov + bx, "arm")
        self.assertIn(0x1004, analyzer.functions)
        # push {r4,r5} alone never saves lr and must not seed.
        analyzer = self.analyze(bx + push_rr + mov + mov + bx, "arm")
        self.assertNotIn(0x1004, analyzer.functions)
        # The companion form also seeds through a data function pointer.
        pool = (0x1008).to_bytes(4, "little")  # ARM-mode pointer to 0x1008
        analyzer = self.analyze(bx + pool + push_rr + str_lr + mov + bx, "arm")
        self.assertEqual(
            analyzer.function_seeds[0x1008][1], "data function pointer"
        )

        # cpy ip,sp; stmdb sp!,{...,lr} frame prelude (ARM_LE_patterns.xml L72).
        # El post del XML exige los bits altos 0xC0 del rlist (pc+lr); con
        # push {r4,lr} (0x4010) Ghidra NO marca — verificado con Ghidra 12.2.
        mov_ip_sp = bytes.fromhex("0dc0a0e1")
        push_lr_ip = bytes.fromhex("30c02de9")  # stmdb sp!,{r4,r5,lr,pc}
        analyzer = self.analyze(bx + mov_ip_sp + push_lr_ip + mov + bx, "arm")
        self.assertIn(0x1004, analyzer.functions)
        analyzer = self.analyze(bx + mov_ip_sp + mov + mov + bx, "arm")
        self.assertNotIn(0x1004, analyzer.functions)
        analyzer = self.analyze(
            bx + pool + mov_ip_sp + push_lr_ip + mov + bx, "arm"
        )
        self.assertEqual(
            analyzer.function_seeds[0x1008][1], "data function pointer"
        )

        # Thumb reversed combo: sub sp,#imm ; push {r4,lr} (postpatterns).
        sub_sp_thumb = bytes.fromhex("84b0")
        push_lr_thumb = bytes.fromhex("10b5")
        bx_thumb = bytes.fromhex("7047")
        nop = bytes.fromhex("00bf")
        analyzer = self.analyze(
            bx_thumb + sub_sp_thumb + push_lr_thumb + nop + bx_thumb, "thumb"
        )
        self.assertIn(0x1002, analyzer.functions)
        # Aligned pointer to the same reversed combo.
        analyzer = self.analyze(
            bx_thumb
            + nop
            + (0x1009).to_bytes(4, "little")
            + sub_sp_thumb
            + push_lr_thumb
            + nop
            + bx_thumb,
            "thumb",
        )
        self.assertEqual(
            analyzer.function_seeds[0x1008][1], "data function pointer"
        )

        # Thumb-2 wide push.w: el post del XML (0x2de9........0100....) exige
        # lr en el rlist; push.w {r4,r5} solo NO marca (verificado con
        # Ghidra 12.2, que sí marca push.w {r4,r5,lr}).
        push_w_rr = bytes.fromhex("2de93000")  # push.w {r4, r5} (sin lr)
        push_w_rlr = bytes.fromhex("2de93040")  # push.w {r4, r5, lr}
        analyzer = self.analyze(
            bx_thumb + push_w_rlr + nop + bx_thumb, "thumb"
        )
        self.assertIn(0x1002, analyzer.functions)
        analyzer = self.analyze(
            bx_thumb + push_w_rr + nop + nop + bx_thumb, "thumb"
        )
        self.assertNotIn(0x1002, analyzer.functions)

        # Rellenos entre el fin de función y el marco.  Los prepatterns del
        # XML cubren la palabra 0x00000000 y "mov r0,r0"; este último también
        # matchea con una cadena arbitraria de movs (el pre de 4 bytes) —
        # verificado con Ghidra 12.2 (marca incluso con tres movs).
        arm_nop = bytes.fromhex("00f020e3")
        mov_r0 = bytes.fromhex("0000a0e1")
        analyzer = self.analyze(bx + mov_r0 + push_lr + mov + mov + bx, "arm")
        self.assertIn(0x1008, analyzer.functions)
        analyzer = self.analyze(
            bx + mov_r0 + mov_r0 + push_lr + mov + mov + bx, "arm"
        )
        self.assertIn(0x100c, analyzer.functions)
        analyzer = self.analyze(
            bx + mov_r0 + mov_r0 + mov_r0 + push_lr + mov + mov + bx, "arm"
        )
        self.assertIn(0x1010, analyzer.functions)
        # La palabra nop (0xe320f000) NO es relleno del XML; Ghidra no marca.
        analyzer = self.analyze(bx + arm_nop + push_lr + mov + mov + bx, "arm")
        self.assertNotIn(0x1008, analyzer.functions)

        # The same combos hold for the big-endian twin (ARM_BE_patterns.xml).
        analyzer = self.analyze(
            bytes.fromhex("e12fff1e e92d4010 e24dd010 e1a04000 e12fff1e"),
            "arm_be",
        )
        self.assertIn(0x1004, analyzer.functions)

    def test_aarch64_leaf_sub_sp_prologue_is_seeded(self) -> None:
        # ret ; sub sp, sp, #0x20 ; mov x0, xzr ; ret — the leaf postpattern
        # of AARCH64_LE_patterns.xml has no link-register save.
        analyzer = self.analyze(
            bytes.fromhex("c0035fd6 ff8300d1 000080d2 c0035fd6"),
            "aarch64",
        )
        self.assertIn(0x1004, analyzer.functions)
        reason = analyzer.function_seeds[0x1004][1]
        self.assertIn("Ghidra pattern", reason)
        self.assertIn("sub sp leaf", reason)

    def test_data_pointer_function_starts_need_prologues(self) -> None:
        # A read-only word (literal pool) pointing at a stack prologue seeds
        # the target even without a call reference.
        push_lr = bytes.fromhex("10b5")
        bx_lr = bytes.fromhex("7047")
        pool = (0x1011).to_bytes(4, "little")  # Thumb pointer to 0x1010
        code = push_lr + bx_lr + pool + bytes(8) + push_lr + bx_lr
        analyzer = self.analyze(code, "thumb")
        self.assertEqual(
            analyzer.function_seeds[0x1010][1], "data function pointer"
        )
        self.assertEqual(
            {
                (xref.source, xref.target)
                for xref in analyzer.xrefs
                if xref.kind == "data pointer"
            },
            {(0x1004, 0x1010)},
        )

        # The same pointer to a non-prologue target stays a plain data word.
        code = bx_lr + bx_lr + pool + bytes(8) + bx_lr + bx_lr
        rejected = self.analyze(code, "thumb")
        self.assertNotIn(0x1010, rejected.functions)

    def test_arm_switch8_helper_bodies_are_named(self) -> None:
        # armcc __ARM_common_switch8 Thumb-1 (r4,r5), Thumb-1 (r0-r3) and
        # Thumb-2 (ite) forms, plus two ARM-mode switch8_r3 orderings from
        # ARM_switch_patterns.xml.
        thumb_forms = (
            "30b4 7446 641e 2578 641c ab42 00d2 1d46 635d 5b00 e318 30bc 1847",
            "0fb4 7046 401e 0178 401c 8b42 00d2 1900 435c 5b00 c018 8446 0fbc 6047",
            "1ef8 01cc 6345 34bf 1ef8 0330 1ef8 0c30 0eeb 430c 6047",
        )
        for encoded in thumb_forms:
            with self.subTest(form=encoded[:12]):
                analyzer = self.analyze(bytes.fromhex(encoded), "thumb")
                self.assertEqual(
                    analyzer.functions[0x1000].name, "__ARM_common_switch8"
                )
        arm_forms = (
            "01c05ee5 0c0053e1 0330de37 0c30de27 83c08ee0 1cff2fe1",
            "01c05ee5 0c0053e1 0c30de27 0330de37 83c08ee0 1cff2fe1",
            "01c05ee5 0c0053e1 0330de37 0c30de27 83e08ee0 1eff2fe1",
            "01c05ee5 0c0053e1 0c30de27 0330de37 83e08ee0 1eff2fe1",
        )
        for encoded in arm_forms:
            with self.subTest(form=encoded[:12]):
                analyzer = self.analyze(bytes.fromhex(encoded), "arm")
                self.assertEqual(analyzer.functions[0x1000].name, "switch8_r3")

    def test_switch8_callfixup_recovers_armcc_inline_table(self) -> None:
        # cmp r3, #2 ; bhi past ; bl helper ; count=4 ; entries 6..10
        # → cases at 0x1008 + 2 * entry.
        def halfword(value: int) -> bytes:
            return struct.pack("<H", value)

        helper = (
            "30b4 7446 641e 2578 641c ab42 00d2 1d46 635d 5b00 e318 30bc 1847"
        )
        code = b"".join(
            (
                halfword(0x2B02),  # cmp r3, #2
                halfword(0xD804),  # bhi 0x100e
                halfword(0xF000) + halfword(0xF87C),  # bl 0x1100
                bytes([4, 6, 7, 8, 9, 10]),  # count + N+1 byte entries
                halfword(0xBF00) * 3,  # padding nops
                *(halfword(0x3601) for _ in range(5)),  # case bodies
                halfword(0x4770),  # bx lr
            )
        )
        code += bytes(0x1100 - 0x1000 - len(code))
        code += bytes.fromhex(helper) + halfword(0x4770)
        analyzer = self.analyze(code, "thumb")
        self.assertEqual(
            analyzer.functions[0x1100].name, "__ARM_common_switch8"
        )
        call = analyzer.instructions[0x1004]
        self.assertEqual(
            call.computed_targets, (0x1014, 0x1016, 0x1018, 0x101A, 0x101C)
        )
        self.assertEqual(
            {
                xref.target
                for xref in analyzer.xrefs
                if xref.source == 0x1004 and xref.kind == "computed jump"
            },
            {0x1014, 0x1016, 0x1018, 0x101A, 0x101C},
        )
        self.assertEqual(
            {
                xref.source
                for xref in analyzer.xrefs
                if xref.kind == "table"
            },
            {0x1009, 0x100A, 0x100B, 0x100C, 0x100D},
        )
        # The callfixup dispatch merges the case bodies into the caller CFG.
        entry_blocks = {
            block.start for block in analyzer.functions[0x1000].blocks
        }
        self.assertIn(0x1014, entry_blocks)

        # Entries that point back into the table are rejected.
        bad = bytearray(code)
        bad[0x9:0xF] = bytes([1, 2, 3, 4, 5, 6])
        self.path.write_bytes(bytes(bad))
        rejected = Analyzer(
            BinaryImage.load(self.path, raw_arch="thumb", base=0x1000)
        )
        self.assertEqual(rejected.instructions[0x1004].computed_targets, ())

    def test_switch8_callfixup_uses_pcode_layout_for_arm_callers(self) -> None:
        # Ghidra's switch8_r3 p-code reads the count byte at lr-1 and the
        # unsigned byte entries at lr..lr+N.  Model the caller's lr with a
        # hand-built call whose last byte is the count.
        code = bytearray(0x30)
        code[0:4] = bytes.fromhex("00000003")  # "bl" with count 3 at lr-1
        code[4:8] = bytes([10, 12, 14, 16])  # entries → targets lr + 2*entry
        self.path.write_bytes(bytes(code))
        analyzer = Analyzer(BinaryImage.load(self.path, raw_arch="arm", base=0x1000))
        analyzer.instructions[0x1000] = Instruction(
            0x1000, 4, code[0:4], "bl", "#0x1100", groups=("call",),
            branch_target=0x1100, thumb=False,
        )
        for address in (0x1018, 0x101C, 0x1020, 0x1024):
            analyzer.instructions[address] = Instruction(
                address, 4, bytes.fromhex("0000a0e1"), "mov", "r0, r0", thumb=False,
            )
        analyzer.instructions[0x1100] = Instruction(
            0x1100, 4, bytes.fromhex("1eff2fe1"), "bx", "lr",
            groups=("ret",), thumb=False,
        )
        analyzer.function_seeds[0x1100] = ("switch8_r3", "symbol")
        _recover_switch8_callfixups(analyzer)
        self.assertEqual(len(analyzer.address_tables), 1)
        self.assertEqual(analyzer.address_tables[0].address, 0x1004)
        self.assertEqual(
            analyzer.instructions[0x1000].computed_targets,
            (0x1018, 0x101C, 0x1020, 0x1024),
        )

    def test_thumb1_switch_callfixup_recovers_inline_table_and_case_cfg(self) -> None:
        code = bytearray.fromhex("0228 00d8 00f0 00f8 040506 00bf 00bf 00bf 00bf 00bf")
        self.path.write_bytes(code)
        analyzer = Analyzer(BinaryImage.load(self.path, raw_arch="thumb", base=0x1000))
        analyzer.instructions[0x1000] = Instruction(
            0x1000, 2, bytes.fromhex("0228"), "cmp", "r0, #2", thumb=True
        )
        analyzer.instructions[0x1002] = Instruction(
            0x1002,
            2,
            bytes.fromhex("00d8"),
            "bhi",
            "#0x1020",
            groups=("jump",),
            branch_target=0x1020,
            thumb=True,
        )
        analyzer.instructions[0x1004] = Instruction(
            0x1004,
            4,
            bytes.fromhex("00f0 00f8"),
            "bl",
            "#0x1100",
            groups=("call",),
            branch_target=0x1100,
            thumb=True,
        )
        for address in (0x1010, 0x1012, 0x1014, 0x1020):
            analyzer.instructions[address] = Instruction(
                address,
                2,
                bytes.fromhex("7047"),
                "bx",
                "lr",
                groups=("ret",),
                thumb=True,
            )
        analyzer.function_seeds[0x1100] = ("__gnu_thumb1_case_uqi", "symbol")
        _recover_thumb_switch_callfixups(analyzer)
        self.assertEqual(len(analyzer.address_tables), 1)
        self.assertEqual(analyzer.address_tables[0].address, 0x1008)
        self.assertEqual(analyzer.address_tables[0].targets, (0x1010, 0x1012, 0x1014))
        self.assertEqual(
            analyzer.instructions[0x1004].computed_targets, (0x1010, 0x1012, 0x1014)
        )
        self.assertNotIn(0x1008, analyzer.instructions)
        _recover_functions(analyzer)
        function = analyzer.functions[0x1000]
        switch_block = next(block for block in function.blocks if block.start == 0x1004)
        self.assertEqual(switch_block.successors, (0x1010, 0x1012, 0x1014))

    def test_thumb1_switch_callfixup_case_si_accepts_gnu_table_format(self) -> None:
        def build(table_words: list[int]) -> Analyzer:
            code = bytearray.fromhex("0228 00d8 00f0 00f8")
            for word in table_words:
                code += word.to_bytes(4, "little")
            code += bytes.fromhex("00bf") * 16
            self.path.write_bytes(code)
            analyzer = Analyzer(
                BinaryImage.load(self.path, raw_arch="thumb", base=0x1000)
            )
            analyzer.instructions[0x1000] = Instruction(
                0x1000, 2, bytes.fromhex("0228"), "cmp", "r0, #2", thumb=True
            )
            analyzer.instructions[0x1002] = Instruction(
                0x1002,
                2,
                bytes.fromhex("00d8"),
                "bhi",
                "#0x1020",
                groups=("jump",),
                branch_target=0x1020,
                thumb=True,
            )
            analyzer.instructions[0x1004] = Instruction(
                0x1004,
                4,
                bytes.fromhex("00f0 00f8"),
                "bl",
                "#0x1100",
                groups=("call",),
                branch_target=0x1100,
                thumb=True,
            )
            for address in (0x1020, 0x1024, 0x1028):
                analyzer.instructions[address] = Instruction(
                    address,
                    2,
                    bytes.fromhex("7047"),
                    "bx",
                    "lr",
                    groups=("ret",),
                    thumb=True,
                )
            analyzer.function_seeds[0x1100] = (
                "__gnu_thumb1_case_si",
                "symbol",
            )
            _recover_thumb_switch_callfixups(analyzer)
            return analyzer

        # libgcc compact-PIC format: word = case − table base (t = 0x1008).
        analyzer = build([0x18, 0x1C, 0x20])
        self.assertEqual(len(analyzer.address_tables), 1)
        self.assertEqual(
            analyzer.address_tables[0].targets, (0x1020, 0x1024, 0x1028)
        )

        # ARM.cspec p-code format: word = (case − LR)/4, kept as fallback.
        analyzer = build([6, 7, 8])
        self.assertEqual(len(analyzer.address_tables), 1)
        self.assertEqual(
            analyzer.address_tables[0].targets, (0x1020, 0x1024, 0x1028)
        )

        # A table matching neither interpretation is rejected.
        analyzer = build([0x18, 0x1C, 0x50])
        self.assertEqual(len(analyzer.address_tables), 0)

    def test_thumb1_switch_bound_via_register_compare(self) -> None:
        # movs r2, #3 ; cmp r0, r2 — the bound lives in a register when it
        # does not fit the compare's immediate field.
        code = bytearray.fromhex("0322 9042 00d8 00f0 00f8 03040506")
        code += bytes.fromhex("00bf") * 16
        self.path.write_bytes(code)
        analyzer = Analyzer(
            BinaryImage.load(self.path, raw_arch="thumb", base=0x1000)
        )
        analyzer.instructions[0x1000] = Instruction(
            0x1000, 2, bytes.fromhex("0322"), "movs", "r2, #3", thumb=True
        )
        analyzer.instructions[0x1002] = Instruction(
            0x1002, 2, bytes.fromhex("9042"), "cmp", "r0, r2", thumb=True
        )
        analyzer.instructions[0x1004] = Instruction(
            0x1004,
            2,
            bytes.fromhex("00d8"),
            "bhi",
            "#0x1020",
            groups=("jump",),
            branch_target=0x1020,
            thumb=True,
        )
        analyzer.instructions[0x1006] = Instruction(
            0x1006,
            4,
            bytes.fromhex("00f0 00f8"),
            "bl",
            "#0x1100",
            groups=("call",),
            branch_target=0x1100,
            thumb=True,
        )
        for address in (0x1010, 0x1012, 0x1014, 0x1016, 0x1020):
            analyzer.instructions[address] = Instruction(
                address,
                2,
                bytes.fromhex("7047"),
                "bx",
                "lr",
                groups=("ret",),
                thumb=True,
            )
        analyzer.function_seeds[0x1100] = ("__gnu_thumb1_case_uqi", "symbol")
        _recover_thumb_switch_callfixups(analyzer)
        self.assertEqual(len(analyzer.address_tables), 1)
        self.assertEqual(
            analyzer.address_tables[0].targets,
            (0x1010, 0x1012, 0x1014, 0x1016),
        )

    def test_pe_arm32_xdata_unwind_info(self) -> None:
        from minighidra.image import (
            _collect_pe_arm_unwind_infos,
            _collect_pe_exception_function_ranges,
            _decode_pe_arm_unwind_codes,
        )

        image_base = 0x400000
        header = struct.pack(
            "<I", 8 | (1 << 20) | (1 << 23) | (1 << 28)
        )  # len=8 hw, X=1, epilogs=1, codes=1
        epilog = struct.pack("<I", 12 | (0xE << 20) | (4 << 24))
        codes = bytes([0x21, 0xEC, 0x90, 0xFF])  # alloc 132; pop {r4,r7}; end
        handler = struct.pack("<I", 0x3000)
        xdata = header + epilog + codes + handler
        pdata = struct.pack("<II", 0x1001, 0x300) + struct.pack(
            "<II", 0x1020, (8 << 2) | 1
        )
        sections = (
            Section(".text", image_base + 0x1000, 0x100, 0x400, bytes(0x100), True),
            Section(".pdata", image_base + 0x200, len(pdata), 0x200, pdata),
            Section(".xdata", image_base + 0x300, 0x40, 0x300, xdata),
        )
        binary = SimpleNamespace(
            data_directories=[
                SimpleNamespace(type="EXCEPTION_TABLE", rva=0x200, size=len(pdata))
            ]
        )
        # xdata entries seed ranges from the header's 18-bit length.
        ranges = _collect_pe_exception_function_ranges(
            binary, "PE", 32, image_base, sections, "arm_thumb"
        )
        self.assertEqual(
            ranges,
            [
                (image_base + 0x1000, image_base + 0x1010),
                (image_base + 0x1020, image_base + 0x1030),
            ],
        )
        infos = _collect_pe_arm_unwind_infos(binary, image_base, sections, ranges)
        info = infos[image_base + 0x1000]
        self.assertEqual(info.function_length, 16)
        self.assertTrue(info.exception_data_present)
        self.assertFalse(info.epilog_in_header)
        self.assertEqual(info.epilogs, ((12, 14, 4),))
        self.assertEqual(info.handler_rva, 0x3000)
        self.assertEqual(
            [(op.name, op.operand) for op in info.operations],
            [("ARM_ALLOC_SMALL", 132), ("ARM_POP_MASK", 0x90), ("ARM_END", None)],
        )
        self.assertEqual(info.stack_allocation_bytes, 132)
        # Standalone stream: small alloc, vpop {d8-d10}, bx lr.
        ext_codes = _decode_pe_arm_unwind_codes(bytes([0x01, 0xE2, 0xFD]))
        self.assertEqual(
            [(op.name, op.operand) for op in ext_codes],
            [("ARM_ALLOC_SMALL", 4), ("ARM_VPOP", 10), ("ARM_BX_LR", None)],
        )

    def test_pe_arm64_xdata_unwind_info(self) -> None:
        from minighidra.image import (
            _collect_pe_arm64_exception_ranges,
            _collect_pe_arm64_unwind_infos,
        )

        image_base = 0x140000000
        header = struct.pack(
            "<I", 3 | (1 << 20) | (1 << 23) | (2 << 28)
        )  # len=3 words, X=1, epilogs=1, codes=2
        epilog = struct.pack("<I", 2 | (8 << 22))  # byte offset 2, code index 8
        codes = bytes([0x04, 0xE1, 0xC8, 0x00, 0xE4, 0x00, 0x00, 0x00])
        handler = struct.pack("<I", 0x21000)
        xdata = header + epilog + codes + handler
        pdata = struct.pack("<III", 0x1000, 0x1010, 0x3000)
        sections = (
            Section(".text", image_base + 0x1000, 0x100, 0x400, bytes(0x100), True),
            Section(".pdata", image_base + 0x2000, len(pdata), 0x2000, pdata),
            Section(".xdata", image_base + 0x3000, 0x40, 0x3000, xdata),
        )
        binary = SimpleNamespace(
            data_directories=[
                SimpleNamespace(type="EXCEPTION_TABLE", rva=0x2000, size=len(pdata))
            ]
        )
        ranges = _collect_pe_exception_function_ranges(
            binary, "PE", 64, image_base, sections, "aarch64"
        )
        self.assertEqual(ranges, [(image_base + 0x1000, image_base + 0x1010)])
        self.assertEqual(
            ranges,
            _collect_pe_arm64_exception_ranges(binary, image_base, sections),
        )
        infos = _collect_pe_arm64_unwind_infos(binary, image_base, sections, ranges)
        info = infos[image_base + 0x1000]
        self.assertEqual(info.function_length, 12)
        self.assertTrue(info.exception_data_present)
        self.assertEqual(info.epilogs, ((2, 8),))
        self.assertEqual(info.handler_rva, 0x21000)
        self.assertEqual(
            [(op.name, op.register) for op in info.operations],
            [
                ("A64_ALLOC_S", None),
                ("A64_SET_FP", None),
                ("A64_SAVE_REGP", "x19"),
                ("A64_END", None),
            ],
        )
        self.assertEqual(info.stack_allocation_bytes, 64)
        self.assertEqual(info.saved_registers, ("x19",))

    def test_macho_compact_unwind_info(self) -> None:
        from minighidra.image import _collect_macho_unwind_infos

        base = 0x100000000
        common = [0x02001001]  # frameless: stack 16, x19/x20 saved
        header = struct.pack("<7I", 1, 28, 1, 32, 0, 32, 1)
        common_blob = struct.pack("<I", common[0])
        index = struct.pack("<3I", 0x1000, 64, 88)
        page = struct.pack("<IHHHH", 3, 12, 2, 20, 1)  # compressed page
        entries = struct.pack("<I", 0x00000000) + struct.pack(
            "<I", 0x80 | (1 << 24)
        )
        page += entries
        page += struct.pack("<I", 0x44000000)  # FRAME | HAS_LSDA (page encoding 1)
        lsda = struct.pack("<II", 0x1080, 0x9000)
        blob = header + common_blob + index
        blob = blob.ljust(64, b"\x00") + page
        blob = blob.ljust(88, b"\x00") + lsda
        sections = (Section("__unwind_info", base + 0x2000, len(blob), 0x2000, blob),)
        result = _collect_macho_unwind_infos(None, "Mach-O", sections, base)
        self.assertEqual(sorted(result), [base + 0x1000, base + 0x1080])
        first = result[base + 0x1000]
        self.assertEqual(first.mode, "frameless")
        self.assertEqual(first.end_address, base + 0x1080)
        self.assertEqual(first.stack_size, 16)
        self.assertEqual(first.saved_registers, ("x19", "x20"))
        self.assertFalse(first.has_lsda)
        second = result[base + 0x1080]
        self.assertEqual(second.mode, "frame")
        self.assertEqual(second.saved_registers, ("fp", "lr"))
        self.assertTrue(second.has_lsda)
        self.assertEqual(second.lsda_address, base + 0x9000)

    def test_arm_pattern_function_starts_after_defined(self) -> None:
        from types import SimpleNamespace

        from minighidra.function_starts import find_function_start_candidates

        image_base = 0x1000
        data = bytearray(0x100)
        # mov r4, r0 ; sub sp, sp, #0x10 ; stmdb sp!, {r4, lr} ; then filler.
        struct.pack_into("<I", data, 0x00, 0xE1A04000)  # mov r4, r0
        struct.pack_into("<I", data, 0x04, 0xE24DD010)  # sub sp, sp, #0x10
        struct.pack_into("<I", data, 0x08, 0xE92D4010)  # stmdb sp!, {r4, lr}
        for index in range(12):
            struct.pack_into("<I", data, 0x0C + 4 * index, 0xE1A00000)  # nop-ish
        section = Section(".text", image_base, len(data), 0, bytes(data), True)
        image = SimpleNamespace(
            bits=32,
            architecture="arm",
            executable_sections=(section,),
        )

        def make_instructions(count_after: int, with_previous: bool):
            instructions = {}
            if with_previous:
                instructions[0x1000] = Instruction(
                    0x1000, 4, bytes(4), "mov", "r4, r0"
                )
            instructions[0x1004] = Instruction(
                0x1004, 4, bytes(4), "sub", "sp, sp, #0x10"
            )
            instructions[0x1008] = Instruction(
                0x1008, 4, bytes(4), "stmdb", "sp!, {r4, lr}"
            )
            for index in range(count_after):
                address = 0x100C + 4 * index
                instructions[address] = Instruction(address, 4, bytes(4), "mov", "r0, r0")
            return instructions

        # Prev instruction defined + long contiguous run -> both Ghidra
        # patterns fire (sub+stmdb at 0x1004, bare stmdb at 0x1008).
        candidates = find_function_start_candidates(
            image, make_instructions(10, True)
        )
        self.assertEqual([c.address for c in candidates], [0x1004, 0x1008])
        self.assertIn("sub sp", candidates[0].pattern)

        # Ghidra's checkAfterName bypass: a candidate at the start of a
        # memory block cannot come after anything, so the gate passes even
        # with nothing defined before it.
        data2 = bytearray(0x100)
        struct.pack_into("<I", data2, 0x00, 0xE92D4010)
        for index in range(10):
            struct.pack_into("<I", data2, 0x04 + 4 * index, 0xE1A00000)
        image2 = SimpleNamespace(
            bits=32,
            architecture="arm",
            executable_sections=(
                Section(".text", image_base, len(data2), 0, bytes(data2), True),
            ),
        )
        instructions = {
            0x1000: Instruction(0x1000, 4, bytes(4), "stmdb", "sp!, {r4, lr}")
        }
        for index in range(10):
            address = 0x1004 + 4 * index
            instructions[address] = Instruction(address, 4, bytes(4), "mov", "r0, r0")
        candidates = find_function_start_candidates(image2, instructions)
        self.assertEqual([c.address for c in candidates], [0x1000])

        # The same stmdb NOT at the start of the block, with nothing
        # defined before it, is rejected by the after="defined" gate.
        instructions3 = {
            0x1004: Instruction(0x1004, 4, bytes(4), "stmdb", "sp!, {r4, lr}")
        }
        for index in range(10):
            address = 0x1008 + 4 * index
            instructions3[address] = Instruction(address, 4, bytes(4), "mov", "r0, r0")
        self.assertEqual(find_function_start_candidates(image2, instructions3), [])

        # Too short contiguous run -> validcode rejects it.
        self.assertEqual(
            find_function_start_candidates(image, make_instructions(3, True)), []
        )
        # The same bytes on an x86 image never match ARM signatures.
        x86_image = SimpleNamespace(
            bits=32,
            architecture="x86",
            executable_sections=(section,),
        )
        self.assertEqual(
            find_function_start_candidates(x86_image, make_instructions(10, True)), []
        )

    def test_arm_pattern_after_data_and_rare_prologues(self) -> None:
        from types import SimpleNamespace

        from minighidra.function_starts import (
            _ARM_SIGNATURES,
            find_function_start_candidates,
        )

        image_base = 0x1000

        def build(data: bytes, arch: str, bits: int):
            return SimpleNamespace(
                bits=bits,
                architecture=arch,
                executable_sections=(
                    Section(".text", image_base, len(data), 0, data, True),
                ),
            )

        # after="data": str lr,[sp,#..]; sub sp right after a literal-pool
        # word referenced by a decoded ldr (Ghidra: defined data before).
        data = bytearray(0x20)
        struct.pack_into("<I", data, 0x00, 0xE59F2000)  # ldr r2, [pc, #0]
        struct.pack_into("<I", data, 0x04, 0xDEADBEEF)  # literal pool word
        struct.pack_into("<I", data, 0x08, 0xE52DE004)  # str lr, [sp, #-4]!
        struct.pack_into("<I", data, 0x0C, 0xE24DD010)  # sub sp, sp, #0x10
        for index in range(4):
            struct.pack_into("<I", data, 0x10 + 4 * index, 0xE1A00000)
        image = build(bytes(data), "arm", 32)
        instructions = {
            0x1000: Instruction(
                0x1000,
                4,
                bytes(4),
                "ldr",
                "r2, [pc, #0]",
                memory_references=(0x1004,),
            ),
            0x1008: Instruction(0x1008, 4, bytes(4), "str", "lr, [sp, #-4]!"),
            0x100C: Instruction(0x100C, 4, bytes(4), "sub", "sp, sp, #0x10"),
        }
        for index in range(4):
            address = 0x1010 + 4 * index
            instructions[address] = Instruction(address, 4, bytes(4), "mov", "r0, r0")
        candidates = find_function_start_candidates(image, instructions)
        self.assertEqual([c.address for c in candidates], [0x1008])
        self.assertIn("str lr", candidates[0].pattern)

        # Without the literal reference (and no known_data) nothing is
        # defined before the candidate: rejected.
        instructions[0x1000] = Instruction(0x1000, 4, bytes(4), "ldr", "r2, [pc, #0]")
        self.assertEqual(find_function_start_candidates(image, instructions), [])

        # Explicit known_data ranges work as the caller-side data model.
        candidates = find_function_start_candidates(
            image, instructions, known_data=((0x1004, 0x1008),)
        )
        self.assertEqual([c.address for c in candidates], [0x1008])

        # Pattern table: byte signatures of the new entries match their
        # canonical encodings and reject near-misses.
        by_name = {signature.name: signature for signature in _ARM_SIGNATURES}

        def matches(name: str, hexbytes: str) -> bool:
            return by_name[name].matches(bytes.fromhex(hexbytes), 0)

        self.assertTrue(
            matches("arm: str lr,[sp,#..]; sub sp (tras datos)", "04 e0 2d e5 10 d0 4d e2")
        )
        self.assertFalse(
            matches("arm: str lr,[sp,#..]; sub sp (tras datos)", "04 e0 2d e5 10 d0 4d e3")
        )
        self.assertTrue(
            matches(
                "arm: stmdb {r4+,lr}; <instr>; sub sp (tras datos)",
                "10 40 2d e9 00 40 a0 e1 10 d0 4d e2",
            )
        )
        self.assertFalse(
            matches(
                "arm: stmdb {r4+,lr}; <instr>; sub sp (tras datos)",
                "10 40 2d e8 00 40 a0 e1 10 d0 4d e2",
            )
        )
        self.assertTrue(
            matches(
                "arm: str lr,[sp,#..]; <instr>; sub sp (tras datos)",
                "04 e0 2d e5 00 40 a0 e1 10 d0 4d e2",
            )
        )
        self.assertTrue(matches("thumb: push; movs", "10 b5 00 1c"))
        self.assertFalse(matches("thumb: push; movs", "11 b5 00 1c"))
        self.assertTrue(matches("thumb: push; mov (registro alto)", "10 b5 00 46"))
        self.assertTrue(matches("thumb: push; ldr (literal)", "10 b5 00 48"))
        self.assertTrue(matches("thumb: push; ldr [reg]", "10 b5 00 68"))
        self.assertTrue(matches("thumb: push; ldr; sub sp", "10 b5 00 48 80 b0"))
        self.assertTrue(matches("thumb: push r7; add r7,sp,#imm", "80 b5 00 af"))
        self.assertTrue(matches("thumb: push.w {rlist,lr !pc !sp}", "2d e9 30 40"))
        self.assertFalse(matches("thumb: push.w {rlist,lr !pc !sp}", "2d e9 30 60"))
        self.assertTrue(
            matches(
                "aarch64: stp x29,x30,[sp,#-0x10]!; mov x29,sp",
                "fd 7b bf a9 fd 03 00 91",
            )
        )
        self.assertFalse(
            matches(
                "aarch64: stp x29,x30,[sp,#-0x10]!; mov x29,sp",
                "fd 7b bf a9 fd 03 00 92",
            )
        )
        self.assertTrue(
            matches("aarch64: pacibsp; sub sp,sp,#..", "7f 23 03 d5 ff 43 00 d1")
        )
        self.assertFalse(
            matches("aarch64: pacibsp; sub sp,sp,#..", "7f 23 03 d5 ff 43 00 91")
        )

        # Engine-level: push.w needs validcode=20 contiguous instructions.
        thumb = bytearray(0x40)
        thumb[0:4] = bytes.fromhex("2d e9 30 40")  # push.w {r4, r5, lr}
        for offset in range(4, 0x40, 2):
            thumb[offset : offset + 2] = bytes.fromhex("00 bf")  # nop
        thumb_image = build(bytes(thumb), "arm", 32)
        thumb_instructions = {}
        thumb_instructions[0x1000] = Instruction(
            0x1000, 4, bytes(4), "push.w", "{r4, r5, lr}"
        )
        for index in range(19):
            address = 0x1004 + 2 * index
            thumb_instructions[address] = Instruction(address, 2, bytes(2), "nop", "")
        candidates = find_function_start_candidates(thumb_image, thumb_instructions)
        self.assertEqual([c.address for c in candidates], [0x1000])
        self.assertIn("push.w", candidates[0].pattern)
        # Too short: rejected.
        short = {
            0x1000: Instruction(0x1000, 4, bytes(4), "push.w", "{r4, r5, lr}"),
            0x1004: Instruction(0x1004, 2, bytes(2), "nop", ""),
            0x1006: Instruction(0x1006, 2, bytes(2), "nop", ""),
        }
        self.assertEqual(find_function_start_candidates(thumb_image, short), [])

        # Engine-level: the solid A64 prologue fires with only two decoded
        # instructions (the stp-pair pattern needs validcode=3 and misses).
        a64 = bytearray(0x20)
        a64[0:8] = bytes.fromhex("fd 7b bf a9 fd 03 00 91")
        for offset in range(8, 0x20, 4):
            a64[offset : offset + 4] = bytes.fromhex("1f 20 03 d5")  # nop
        a64_image = build(bytes(a64), "aarch64", 64)
        a64_instructions = {
            0x1000: Instruction(
                0x1000, 4, bytes(4), "stp", "x29, x30, [sp, #-0x10]!"
            ),
            0x1004: Instruction(0x1004, 4, bytes(4), "mov", "x29, sp"),
        }
        for index in range(2):
            address = 0x1008 + 4 * index
            a64_instructions[address] = Instruction(address, 4, bytes(4), "nop", "")
        candidates = find_function_start_candidates(a64_image, a64_instructions)
        self.assertEqual([c.address for c in candidates], [0x1000])
        self.assertIn("mov x29,sp", candidates[0].pattern)

        # Engine-level: pacibsp; sub sp,sp needs the PAC prologue bytes.
        pac = bytearray(0x20)
        pac[0:8] = bytes.fromhex("7f 23 03 d5 ff 43 00 d1")
        for offset in range(8, 0x20, 4):
            pac[offset : offset + 4] = bytes.fromhex("1f 20 03 d5")
        pac_instructions = {
            0x1000: Instruction(0x1000, 4, bytes(4), "pacibsp", ""),
            0x1004: Instruction(0x1004, 4, bytes(4), "sub", "sp, sp, #0x10"),
        }
        for index in range(2):
            address = 0x1008 + 4 * index
            pac_instructions[address] = Instruction(address, 4, bytes(4), "nop", "")
        candidates = find_function_start_candidates(
            build(bytes(pac), "aarch64", 64), pac_instructions
        )
        self.assertEqual([c.address for c in candidates], [0x1000])
        self.assertIn("pacibsp", candidates[0].pattern)

    def test_arm_thunk_patterns_and_veneers(self) -> None:
        from types import SimpleNamespace

        from minighidra.arm_backend import _classify_arm_veneer
        from minighidra.function_starts import (
            _ARM_SIGNATURES,
            find_function_start_candidates,
        )

        by_name = {signature.name: signature for signature in _ARM_SIGNATURES}

        def matches(name: str, hexbytes: str) -> bool:
            return by_name[name].matches(bytes.fromhex(hexbytes), 0)

        # Pattern table: the five thunk signatures carry thunk=True and
        # match their canonical encodings.
        self.assertTrue(by_name["thumb: thunk push {r0,r1}; ldr; str; pop {r0,pc}"].thunk)
        self.assertTrue(
            matches("thumb: thunk push {r0,r1}; ldr; str; pop {r0,pc}", "03 b4 01 48 01 90 01 bd")
        )
        self.assertTrue(
            matches(
                "thumb: thunk push {r4,lr}; ldr; ldr; str; pop {r4,pc}",
                "10 b5 02 4c 24 68 01 94 10 bd",
            )
        )
        self.assertTrue(
            matches(
                "arm: thunk adr r12; add r12; ldr pc,[r12,#..]",
                "00 c0 8f e2 04 c0 8c e2 00 f0 bc e5",
            )
        )
        self.assertFalse(
            matches(
                "arm: thunk adr r12; add r12; ldr pc,[r12,#..]",
                "00 c0 8f e2 04 c0 8c e2 00 f0 bc e6",
            )
        )
        self.assertTrue(
            matches(
                "aarch64: thunk adrp x16; ldr x17; add x16; br x17",
                "10 10 00 90 11 06 40 f9 10 22 00 91 20 02 1f d6",
            )
        )
        self.assertFalse(
            matches(
                "aarch64: thunk adrp x16; ldr x17; add x16; br x17",
                "10 10 00 90 11 06 40 f9 10 22 00 91 20 02 1f d7",
            )
        )
        self.assertTrue(
            matches(
                "aarch64: thunk bti; adrp x16; ldr x17; add x16; br x17",
                "5f 24 03 d5 10 10 00 90 11 06 40 f9 10 22 00 91 20 02 1f d6",
            )
        )

        # Engine-level: a Thumb veneer start is discovered and flagged.
        image_base = 0x1000
        data = bytearray(0x20)
        data[0:8] = bytes.fromhex("03 b4 01 48 01 90 01 bd")
        for offset in range(8, 0x20, 2):
            data[offset : offset + 2] = bytes.fromhex("00 bf")
        image = SimpleNamespace(
            bits=32,
            architecture="arm",
            executable_sections=(
                Section(".text", image_base, len(data), 0, bytes(data), True),
            ),
        )
        instructions = {
            0x1000 + 2 * index: Instruction(
                0x1000 + 2 * index, 2, bytes(2), "nop", ""
            )
            for index in range(4)
        }
        instructions[0x1000] = Instruction(0x1000, 2, bytes(2), "push", "{r0, r1}")
        instructions[0x1002] = Instruction(
            0x1002, 2, bytes(2), "ldr", "r0, [pc, #4]", memory_references=(0x1010,)
        )
        instructions[0x1004] = Instruction(0x1004, 2, bytes(2), "str", "r0, [sp, #0]")
        instructions[0x1006] = Instruction(0x1006, 2, bytes(2), "pop", "{r0, pc}")
        candidates = find_function_start_candidates(image, instructions)
        self.assertEqual([c.address for c in candidates], [0x1000])
        self.assertTrue(candidates[0].thunk)
        # <funcstart> entries (thunks) are solid: high confidence.
        self.assertEqual(candidates[0].confidence, "alta")

        # _classify_arm_veneer: Thumb veneer 1 resolves the literal target.
        memory = {0x1010: (0x22220000).to_bytes(4, "little")}

        def stub(image_memory, import_slots=None):
            return SimpleNamespace(
                _arm_big_endian=False,
                _name_by_address={},
                image=SimpleNamespace(
                    bits=32,
                    read_memory=lambda address, size: image_memory.get(
                        address, b""
                    )[:size],
                    import_slots=import_slots or {},
                ),
            )

        body = [
            instructions[0x1000],
            instructions[0x1002],
            instructions[0x1004],
            instructions[0x1006],
        ]
        self.assertEqual(
            _classify_arm_veneer(stub(memory), body), (0x22220000, None)
        )

        # Thumb veneer 2: literal -> GOT slot -> target, import name found.
        slot = 0x30000000
        memory2 = {
            0x1010: slot.to_bytes(4, "little"),
            slot: (0x40001000).to_bytes(4, "little"),
        }
        body2 = [
            Instruction(0x1000, 2, bytes(2), "push", "{r4, lr}"),
            Instruction(
                0x1002, 2, bytes(2), "ldr", "r4, [pc, #8]", memory_references=(0x1010,)
            ),
            Instruction(0x1004, 2, bytes(2), "ldr", "r4, [r4, #0]"),
            Instruction(0x1006, 2, bytes(2), "str", "r4, [sp, #4]"),
            Instruction(0x1008, 2, bytes(2), "pop", "{r4, pc}"),
        ]
        self.assertEqual(
            _classify_arm_veneer(stub(memory2, {slot: "printf"}), body2),
            (0x40001000, "printf"),
        )

        # ARM veneer: slot = pc+8 + imm1 + imm2 + imm3 from the body.
        body3 = [
            Instruction(0x1000, 4, bytes(4), "adr", "r12, pc, #0x10"),
            Instruction(0x1004, 4, bytes(4), "add", "r12, r12, #0x4"),
            Instruction(0x1008, 4, bytes(4), "ldr", "pc, [r12, #0x8]"),
        ]
        slot3 = 0x1000 + 8 + 0x10 + 0x4 + 0x8
        memory3 = {slot3: (0x40002000).to_bytes(4, "little")}
        self.assertEqual(
            _classify_arm_veneer(stub(memory3), body3), (0x40002000, None)
        )

        # Not a veneer: rejected.
        self.assertEqual(
            _classify_arm_veneer(
                stub(memory),
                [
                    Instruction(0x1000, 4, bytes(4), "mov", "r0, r1"),
                    Instruction(0x1004, 4, bytes(4), "bx", "r0"),
                ],
            ),
            (None, None),
        )

    def test_arm_thunk_target_promotion(self) -> None:
        # End to end: the Thumb veneer pattern seeds the start, the veneer
        # classifier resolves the literal target (with the Thumb mode bit
        # cleared) and the recovery promotes the target to a function.
        veneer = bytes.fromhex(
            "03 b4"  # push {r0, r1}
            "01 48"  # ldr r0, [pc, #4] -> 0x1008
            "01 90"  # str r0, [sp, #0]
            "01 bd"  # pop {r0, pc}
        )
        literal = struct.pack("<I", 0x100C | 1)  # target | thumb bit
        target = bytes.fromhex("70 47")  # bx lr
        padding = bytes.fromhex("00 bf") * 24
        analyzer = self.analyze(veneer + literal + target + padding, "thumb")
        function = analyzer.functions.get(0x1000)
        self.assertIsNotNone(function)
        self.assertTrue(function.is_thunk)
        self.assertEqual(function.thunk_target, 0x100C)
        promoted = analyzer.functions.get(0x100C)
        self.assertIsNotNone(promoted)
        self.assertFalse(promoted.is_thunk)
        self.assertEqual(promoted.source, "thunk target")

    def test_arm_be_thunk_target_promotion_end_to_end(self) -> None:
        # BE mirror: the veneer bytes are the halfword-swapped Thumb
        # sequence, the literal pool word is a big-endian 0x0000100D and
        # the target promotion clears the Thumb mode bit.
        veneer = bytes.fromhex(
            "b4 03"  # push {r0, r1}
            "48 01"  # ldr r0, [pc, #4] -> 0x1008
            "90 01"  # str r0, [sp, #0]
            "bd 01"  # pop {r0, pc}
        )
        literal = (0x100C | 1).to_bytes(4, "big")
        target = bytes.fromhex("70 47")  # bx lr
        padding = bytes.fromhex("00 bf") * 24
        analyzer = self.analyze(
            veneer + literal + target + padding, "arm_thumb_be"
        )
        function = analyzer.functions.get(0x1000)
        self.assertIsNotNone(function)
        self.assertTrue(function.is_thunk)
        self.assertEqual(function.thunk_target, 0x100C)
        promoted = analyzer.functions.get(0x100C)
        self.assertIsNotNone(promoted)
        self.assertFalse(promoted.is_thunk)

    def test_arm_be_pattern_signatures_and_gates(self) -> None:
        from types import SimpleNamespace

        from minighidra.function_starts import (
            _ARM_BE_SIGNATURES,
            find_function_start_candidates,
        )
        from minighidra.model import Instruction, Section

        image_base = 0x1000

        def build(data: bytes, arch: str, bits: int = 32):
            return SimpleNamespace(
                bits=bits,
                architecture=arch,
                executable_sections=(
                    Section(".text", image_base, len(data), 0, data, True),
                ),
            )

        def matches(name: str, hexbytes: str) -> bool:
            data = bytes.fromhex(hexbytes)
            return any(
                signature.name == name and signature.matches(data, 0)
                for signature in _ARM_BE_SIGNATURES
            )

        # Verbatim byte patterns from ARM_BE_patterns.xml.
        self.assertTrue(matches("arm (BE): stmdb sp!,{r0+,lr}", "e9 2d 40 00"))
        self.assertTrue(
            matches(
                "arm (BE): sub sp; stmdb sp!,{r0+,lr}",
                "e2 4d d0 10 e9 2d 40 00",
            )
        )
        self.assertTrue(
            matches(
                "arm (BE): ldr; stmdb sp!,{r4+,lr}",
                "e5 9f 00 00 e9 2d 40 00",
            )
        )
        self.assertTrue(
            matches(
                "arm (BE): sub sp; str lr,[sp,#..]",
                "e2 4d d0 10 e5 2d e0 04",
            )
        )
        self.assertTrue(
            matches(
                "arm (BE): <any>; stmdb {r4+,lr} (tras puntero)",
                "e1 a0 00 00 e9 2d 40 00",
            )
        )
        self.assertTrue(
            matches(
                "arm (BE): <any 2>; stmdb {r4+,lr} (tras puntero)",
                "e1 a0 00 00 e3 a0 00 00 e9 2d 40 00",
            )
        )
        self.assertTrue(
            matches(
                "arm (BE): stmdb {r4+,lr}; <instr>; sub sp (tras datos)",
                "e9 2d 40 00 e1 a0 00 00 e2 4d d0 10",
            )
        )
        self.assertTrue(matches("thumb (BE): push; sub sp", "b5 10 b0 82"))
        self.assertTrue(matches("thumb (BE): push.w {rlist,lr !sp !pc !r12}", "e9 2d 40 00"))
        self.assertTrue(
            matches(
                "thumb (BE): thunk push {r0,r1}; ldr; str; pop {r0,pc}",
                "b4 03 48 01 90 01 bd 01",
            )
        )
        self.assertTrue(
            matches(
                "arm (BE): thunk adr r12; add r12; ldr pc,[r12,#..]",
                "e2 8f c0 00 e2 8c c0 00 e5 bc f0 00",
            )
        )
        # Near misses: wrong condition/rlist or LE bytes never match BE.
        self.assertFalse(matches("arm (BE): stmdb sp!,{r0+,lr}", "00 40 2d e9"))
        self.assertFalse(matches("thumb (BE): push; sub sp", "10 b5 82 b0"))
        self.assertFalse(
            matches("thumb (BE): thunk push {r0,r1}; ldr; str; pop {r0,pc}", "03 b4 01 48")
        )

        # Engine level: BE Thumb blob — bx lr; push {r4,lr}; sub sp; movs;
        # bx lr.  The push;sub candidate follows the function-ending bx lr
        # and reaches 4 valid instructions.
        blob = bytearray(0x20)
        blob[0:2] = bytes.fromhex("70 47")  # bx lr
        blob[2:4] = bytes.fromhex("b5 10")  # push {r4, lr}
        blob[4:6] = bytes.fromhex("b0 82")  # sub sp, #8
        blob[6:8] = bytes.fromhex("20 00")  # movs r0, #0
        for offset in range(8, 0x20, 2):
            blob[offset : offset + 2] = bytes.fromhex("70 47")
        thumb_be = build(bytes(blob), "arm_thumb_be")

        def thumb_be_instructions():
            result = {
                0x1000: Instruction(0x1000, 2, bytes(2), "bx", "lr"),
                0x1002: Instruction(0x1002, 2, bytes(2), "push", "{r4, lr}"),
                0x1004: Instruction(0x1004, 2, bytes(2), "sub", "sp, #8"),
                0x1006: Instruction(0x1006, 2, bytes(2), "movs", "r0, #0"),
            }
            for index in range(12):
                address = 0x1008 + 2 * index
                result[address] = Instruction(
                    address, 2, bytes(2), "bx", "lr"
                )
            return result

        candidates = find_function_start_candidates(
            thumb_be, thumb_be_instructions()
        )
        self.assertEqual([c.address for c in candidates], [0x1002])
        self.assertIn("thumb (BE): push; sub sp", candidates[0].pattern)

        # The same BE bytes on a LE image match nothing (endian filter).
        thumb_le = build(bytes(blob), "arm_thumb")
        self.assertEqual(
            find_function_start_candidates(thumb_le, thumb_be_instructions()),
            [],
        )

    def test_arm_pair_postpattern_signatures(self) -> None:
        from types import SimpleNamespace

        from minighidra.function_starts import (
            _ARM_BE_SIGNATURES,
            _ARM_SIGNATURES,
            find_function_start_candidates,
        )
        from minighidra.model import Instruction, Section

        image_base = 0x1000

        def build(data: bytes, arch: str, bits: int = 32):
            return SimpleNamespace(
                bits=bits,
                architecture=arch,
                executable_sections=(
                    Section(".text", image_base, len(data), 0, data, True),
                ),
            )

        def matches(table, name: str, hexbytes: str) -> bool:
            data = bytes.fromhex(hexbytes)
            return any(
                signature.name == name and signature.matches(data, 0)
                for signature in table
            )

        # LE ARM32 pair postpatterns.
        self.assertTrue(
            matches(
                _ARM_SIGNATURES,
                "arm (tras fn): stmdb sp!,{r0+,lr}",
                "00 40 2d e9",
            )
        )
        self.assertTrue(
            matches(
                _ARM_SIGNATURES,
                "arm (tras fn): sub sp; stmdb sp!,{r0+,lr}",
                "10 d0 4d e2 00 40 2d e9",
            )
        )
        self.assertTrue(
            matches(
                _ARM_SIGNATURES,
                "arm (tras fn): mov ip,sp; stmdb sp!,{}",
                "0d c0 a0 e1 00 c0 2d e9",
            )
        )
        self.assertFalse(
            matches(_ARM_SIGNATURES, "arm (tras fn): stmdb sp!,{r0+,lr}", "00 40 2d e8")
        )
        # BE ARM32 pair postpatterns (funcstart validcode=3).
        self.assertTrue(
            matches(
                _ARM_BE_SIGNATURES,
                "arm (BE, tras fn): stmdb sp!,{r0+,lr}",
                "e9 2d 40 00",
            )
        )
        self.assertTrue(
            matches(
                _ARM_BE_SIGNATURES,
                "arm (BE, tras fn): str lr,[sp,#-0x8]",
                "e5 2d e0 08",
            )
        )
        # BE Thumb loosened postpatterns (incl. the file-only push.w bytes).
        self.assertTrue(
            matches(
                _ARM_BE_SIGNATURES,
                "thumb (BE, tras fn): push.w lr",
                "f8 4d ed 04",
            )
        )
        self.assertTrue(
            matches(_ARM_BE_SIGNATURES, "thumb (BE, tras fn flojo): push", "b5 10")
        )
        self.assertTrue(
            matches(
                _ARM_BE_SIGNATURES, "thumb (BE, tras fn flojo): push sin lr", "b4 10"
            )
        )
        self.assertFalse(
            matches(_ARM_BE_SIGNATURES, "thumb (BE, tras fn flojo): push", "10 b5")
        )

        # Engine: LE ARM — two fillers avoid the section-start bypass for
        # the <any> ptr patterns; bx lr ends the previous function and the
        # bare stmdb tras-fn entry fires where validcode=10 rejects.
        le_blob = bytearray(0x30)
        le_blob[0:4] = bytes.fromhex("00 00 a0 e1")  # mov r0, r0 (filler)
        le_blob[4:8] = bytes.fromhex("00 00 a0 e1")  # mov r0, r0 (filler)
        le_blob[8:12] = bytes.fromhex("1e ff 2f e1")  # bx lr
        le_blob[12:16] = bytes.fromhex("00 40 2d e9")  # stmdb {r4, lr}
        for offset in range(16, 0x30, 4):
            le_blob[offset : offset + 4] = bytes.fromhex("00 00 a0 e1")
        le_image = build(bytes(le_blob), "arm")

        instructions = {
            0x1000: Instruction(0x1000, 4, bytes(4), "mov", "r0, r0"),
            0x1004: Instruction(0x1004, 4, bytes(4), "mov", "r0, r0"),
            0x1008: Instruction(
                0x1008, 4, bytes(4), "bx", "lr", groups=("jump",)
            ),
            0x100C: Instruction(0x100C, 4, bytes(4), "stmdb", "sp!, {r4, lr}"),
        }
        for index in range(8):
            address = 0x1010 + 4 * index
            instructions[address] = Instruction(
                address, 4, bytes(4), "mov", "r0, r0"
            )
        candidates = find_function_start_candidates(le_image, instructions)
        self.assertEqual([c.address for c in candidates], [0x100C])
        self.assertIn("arm (tras fn): stmdb", candidates[0].pattern)

        # Engine: BE ARM mirror — the pair entry is solid (funcstart).
        be_blob = bytearray(0x30)
        be_blob[0:4] = bytes.fromhex("e1 a0 00 00")  # mov r0, r0 (filler)
        be_blob[4:8] = bytes.fromhex("e1 a0 00 00")  # mov r0, r0 (filler)
        be_blob[8:12] = bytes.fromhex("e1 2f ff 1e")  # bx lr
        be_blob[12:16] = bytes.fromhex("e9 2d 40 00")  # stmdb {r4, lr}
        for offset in range(16, 0x30, 4):
            be_blob[offset : offset + 4] = bytes.fromhex("e1 a0 00 00")
        be_image = build(bytes(be_blob), "arm_be")
        candidates = find_function_start_candidates(be_image, instructions)
        self.assertEqual([c.address for c in candidates], [0x100C])
        self.assertIn("arm (BE, tras fn): stmdb", candidates[0].pattern)
        self.assertEqual(candidates[0].confidence, "alta")

    def test_aarch64_win_security_cookie_patterns(self) -> None:
        from types import SimpleNamespace

        from minighidra.function_starts import (
            _ARM_SIGNATURES,
            find_function_start_candidates,
        )
        from minighidra.model import Instruction, Section

        image_base = 0x1000

        def matches(name: str, hexbytes: str) -> bool:
            data = bytes.fromhex(hexbytes)
            return any(
                signature.name == name and signature.matches(data, 0)
                for signature in _ARM_SIGNATURES
            )

        push_cookie = (
            "ff 43 00 d1 11 00 00 90 31 42 40 f9 f1 63 31 cb "
            "f1 07 00 f9 c0 03 5f d6"
        )
        pop_cookie = (
            "11 00 00 90 f0 07 40 f9 31 42 40 f9 f0 63 30 cb "
            "1f 02 11 eb 01 00 00 54 ff 43 00 91 c0 03 5f d6 1f 20 03 d5"
        )
        self.assertTrue(matches("aarch64: __security_push_cookie", push_cookie))
        self.assertTrue(matches("aarch64: __security_pop_cookie", pop_cookie))
        # Near miss: a changed ldr register byte does not match.
        self.assertFalse(
            matches(
                "aarch64: __security_push_cookie",
                push_cookie.replace("31 42 40 f9", "32 42 40 f9"),
            )
        )

        # Engine: the label is surfaced for the name-fixing pass.
        image = SimpleNamespace(
            bits=64,
            architecture="aarch64",
            executable_sections=(
                Section(".text", image_base, len(push_cookie), 0,
                        bytes.fromhex(push_cookie), True),
            ),
        )
        instructions = {
            0x1000 + 4 * index: Instruction(
                0x1000 + 4 * index, 4, bytes(4), "insn", ""
            )
            for index in range(6)
        }
        candidates = find_function_start_candidates(image, instructions)
        self.assertEqual([c.address for c in candidates], [0x1000])
        self.assertEqual(candidates[0].label, "__security_push_cookie")

    def test_thumb_be_push_movs_starter_engine(self) -> None:
        from types import SimpleNamespace

        from minighidra.function_starts import (
            find_function_start_candidates,
        )
        from minighidra.model import Instruction, Section

        # BE engine mirror of the LE push;movs starter (after="defined"
        # gate: one filler instruction first, then 4+ valid ones).
        code = (
            bytes.fromhex("00 bf")  # nop (filler: "defined" before)
            + bytes.fromhex("b5 10")  # push {r4, lr}
            + bytes.fromhex("1c 00")  # adds r0, r0, #0 (movs)
        ) + bytes.fromhex("70 47") * 10
        image = SimpleNamespace(
            bits=32,
            architecture="arm_thumb_be",
            executable_sections=(
                Section(".text", 0x1000, len(code), 0, code, True),
            ),
        )
        instructions = {
            0x1000: Instruction(0x1000, 2, bytes(2), "nop", ""),
            0x1002: Instruction(0x1002, 2, bytes(2), "push", "{r4, lr}"),
            0x1004: Instruction(0x1004, 2, bytes(2), "movs", "r0, r0, #0"),
        }
        for index in range(10):
            address = 0x1006 + 2 * index
            instructions[address] = Instruction(
                address, 2, bytes(2), "bx", "lr"
            )
        candidates = find_function_start_candidates(image, instructions)
        self.assertEqual([c.address for c in candidates], [0x1002])
        # Puede salir la pareja G1' o el standalone (misma dirección).
        self.assertIn("push; movs", candidates[0].pattern)

    def test_x86_win_pattern_signatures(self) -> None:
        from types import SimpleNamespace

        from minighidra.function_starts import (
            _SIGNATURES,
            find_function_start_candidates,
        )
        from minighidra.model import Instruction, Section

        image_base = 0x1000

        def matches(name: str, hexbytes: str) -> bool:
            data = bytes.fromhex(hexbytes)
            return any(
                signature.name == name and signature.matches(data, 0)
                for signature in _SIGNATURES
            )

        # Label functions from x86win_patterns.xml.
        self.assertTrue(
            matches(
                "x86 (win): __EH_epilog3",
                "8b 4d f4 64 89 0d 00 00 00 00 59 5f 5f 5e 5b 8b e5 5d 51 c3",
            )
        )
        self.assertTrue(
            matches(
                "x86 (win): __SEH_epilog4",
                "8b 4d f0 64 89 0d 00 00 00 00 59 5f 5f 5e 5b 8b e5 5d 51 c3",
            )
        )
        self.assertTrue(
            matches(
                "x86 (win): __alloca_probe_8",
                "51 8d 4c 24 08 2b c8 83 e1 07 03 c1 1b c9 0b c1 59 e9 00 00 00 00",
            )
        )
        self.assertTrue(
            matches("x86 (win): __security_check_cookie", "3b 0d 12 34 56 78 75 01 c3 e9")
        )
        # Missing prologues.
        self.assertTrue(matches("x86 (win): SEH prologue", "6a ff 68 78 56 34 12 64 a1 00 00 00 00"))
        self.assertTrue(matches("x86 (win): mov eax,imm; call", "b8 78 56 34 12 e8"))
        self.assertTrue(matches("x86 (win): push ebx; push esi; mov esi, edx", "53 56 8b f2"))
        self.assertFalse(
            matches("x86 (win): push ebx; push esi; mov esi, edx", "53 56 8b f3")
        )

        # function_only: __break fires at a known start (label pass) but
        # never seeds a new function from INT3 padding.
        padding = bytes([0xCC]) * 0x20
        image = SimpleNamespace(
            bits=32,
            architecture="x86",
            executable_sections=(
                Section(".text", image_base, len(padding), 0, padding, True),
            ),
        )
        instructions = {
            address: Instruction(address, 1, b"\xcc", "int3", "", groups=("trap",))
            for address in range(0x1000, 0x1020)
        }
        self.assertEqual(
            find_function_start_candidates(image, instructions), []
        )
        candidates = find_function_start_candidates(
            image, instructions, known_starts=(0x1010,)
        )
        self.assertEqual([c.address for c in candidates], [0x1010])
        self.assertEqual(candidates[0].label, "__break")

    def test_x86_64_win_mark_offset_patterns(self) -> None:
        from types import SimpleNamespace

        from minighidra.function_starts import (
            _SIGNATURES,
            find_function_start_candidates,
        )
        from minighidra.model import Instruction, Section

        image_base = 0x1000

        def matches(name: str, hexbytes: str) -> bool:
            data = bytes.fromhex(hexbytes)
            return any(
                signature.name == name and signature.matches(data, 0)
                for signature in _SIGNATURES
            )

        # ``*`` in the XML data becomes mark_offset: the filler prefix is
        # required context, the candidate lives at the mark.
        self.assertTrue(
            matches("x86-64 (win): nop*3; sub rsp", "90 90 90 48 83 ec")
        )
        self.assertFalse(
            matches("x86-64 (win): nop*3; sub rsp", "90 90 90 48 83 ed")
        )
        self.assertTrue(
            matches("x86-64 (win): ret; push rbp; lea rbp,[rsp]", "c3 55 48 8d 2c 24")
        )

        # Engine: 3 nops then sub rsp.  The candidate is reported at the
        # sub (the mark), not at the first nop; the partial-tail x86 rule
        # lets the 4-byte sub overrun the 3-byte pattern ending.
        blob = bytearray(0x30)
        blob[0:3] = bytes.fromhex("90 90 90")
        blob[3:7] = bytes.fromhex("48 83 ec 20")
        for offset in range(7, 0x30):
            blob[offset] = 0x90
        image = SimpleNamespace(
            bits=64,
            architecture="x86_64",
            executable_sections=(
                Section(".text", image_base, len(blob), 0, bytes(blob), True),
            ),
        )
        instructions = {
            0x1000: Instruction(0x1000, 1, b"\x90", "nop", ""),
            0x1001: Instruction(0x1001, 1, b"\x90", "nop", ""),
            0x1002: Instruction(0x1002, 1, b"\x90", "nop", ""),
            0x1003: Instruction(0x1003, 4, bytes(4), "sub", "rsp, 0x20"),
        }
        for index in range(25):
            address = 0x1007 + index
            instructions[address] = Instruction(address, 1, b"\x90", "nop", "")
        candidates = find_function_start_candidates(image, instructions)
        self.assertEqual([c.address for c in candidates], [0x1003])
        self.assertIn("nop*3; sub rsp", candidates[0].pattern)

        # The int3-prefixed twin marks at offset 2 (cc cc | 4c 8b ...).
        twin = bytes.fromhex("cc cc 4c 8b c4 49 89") + bytes.fromhex(
            "90"
        ) * 9
        image = SimpleNamespace(
            bits=64,
            architecture="x86_64",
            executable_sections=(
                Section(".text", 0x1000, len(twin), 0, twin, True),
            ),
        )
        instructions = {
            0x1000: Instruction(0x1000, 1, b"\xcc", "int3", ""),
            0x1001: Instruction(0x1001, 1, b"\xcc", "int3", ""),
            0x1002: Instruction(0x1002, 3, bytes(3), "mov", "r12, rsp"),
            0x1005: Instruction(0x1005, 2, bytes(2), "mov", "[r9], rcx"),
        }
        for index in range(len(twin) - 7):
            address = 0x1007 + index
            instructions[address] = Instruction(
                address, 1, b"\x90", "nop", ""
            )
        candidates = find_function_start_candidates(image, instructions)
        self.assertEqual([c.address for c in candidates], [0x1002])
        self.assertIn("int3*2; mov r64,rsp", candidates[0].pattern)

    def test_aarch64_after_defined_starter_engine(self) -> None:
        from types import SimpleNamespace

        from minighidra.function_starts import (
            find_function_start_candidates,
        )
        from minighidra.model import Instruction, Section

        # after="defined" validcode=3: a filler instruction first, the
        # str/stp x30 prologue (concrete bytes of `fe .0001111 1. f8`),
        # then 8 valid instructions.
        nop = bytes.fromhex("1f 20 03 d5")
        code = nop + bytes.fromhex("fe 0f 10 f8") + nop * 8
        image = SimpleNamespace(
            bits=64,
            architecture="aarch64",
            executable_sections=(
                Section(".text", 0x1000, len(code), 0, code, True),
            ),
        )
        instructions = {
            0x1000 + 4 * index: Instruction(
                0x1000 + 4 * index, 4, bytes(4), "insn", ""
            )
            for index in range(10)
        }
        candidates = find_function_start_candidates(image, instructions)
        self.assertEqual([c.address for c in candidates], [0x1004])
        self.assertIn("str/stp x30", candidates[0].pattern)

    def test_x86_64_win_cookie_function_only(self) -> None:
        from types import SimpleNamespace

        from minighidra.function_starts import (
            find_function_start_candidates,
        )
        from minighidra.model import Instruction, Section

        cookie = bytes.fromhex(
            "48 3b 0d 12 34 56 78 75 10 48 c1 c1 10 66 f7 c1 ff ff "
            "75 01 c3 48 c1 c9 10 e9"
        )
        code = bytes.fromhex("90 90 90") + cookie + bytes.fromhex("cc") * 8
        image = SimpleNamespace(
            bits=64,
            architecture="x86_64",
            executable_sections=(
                Section(".text", 0x1000, len(code), 0, code, True),
            ),
        )
        instructions = {
            0x1003 + index: Instruction(
                0x1003 + index, 1, bytes(1), "insn", ""
            )
            for index in range(len(cookie))
        }
        # function_only: nothing is emitted at unknown addresses.
        candidates = find_function_start_candidates(image, instructions)
        self.assertEqual(candidates, [])
        # At a known start the label is attached.
        candidates = find_function_start_candidates(
            image, instructions, known_starts={0x1003}
        )
        self.assertEqual([c.address for c in candidates], [0x1003])
        self.assertEqual(candidates[0].label, "__security_check_cookie")

    def test_x86_gcc_delphi_pattern_signatures(self) -> None:
        from minighidra.function_starts import _SIGNATURES

        def matches(name: str, hexbytes: str) -> bool:
            data = bytes.fromhex(hexbytes)
            return any(
                signature.name == name and signature.matches(data, 0)
                for signature in _SIGNATURES
            )

        # x86gcc_patterns.xml.
        self.assertTrue(
            matches("x86 (gcc): frame; [1-byte]; sub esp", "55 89 e5 53 83 ec")
        )
        self.assertTrue(
            matches("x86 (gcc): frame; push; push", "55 89 e5 53 56")
        )
        self.assertTrue(
            matches(
                "x86 (gcc): push; push; sub esp", "53 56 83 ec 10"
            )
        )
        self.assertFalse(
            matches("x86 (gcc): push; push; sub esp", "53 56 80 ec 10")
        )
        # x86delphi_patterns.xml.
        self.assertTrue(
            matches("x86 (delphi): push ebx; push esi; test dl,dl", "53 56 84 d2")
        )
        self.assertTrue(
            matches("x86 (delphi, tras fn): push ebx; mov ebx,eax", "53 8b d8")
        )
        # x86-64gcc_patterns.xml.
        self.assertTrue(
            matches("x86-64 (gcc): push rbx; sub rsp,imm8", "53 48 83 ec 20")
        )
        self.assertTrue(
            matches(
                "x86-64 (gcc): push rbp; mov rbp,rsp; push rbx", "55 48 89 e5 53"
            )
        )
        self.assertTrue(
            matches("x86-64 (gcc): endbr64 + frame", "f3 0f 1e fa 55 48 89 e5")
        )
        self.assertFalse(
            matches("x86-64 (gcc): endbr64 + frame", "f3 0f 1e fa 55 48 89 e4")
        )
        # PLT stubs and __CxxThrowException@8.
        self.assertTrue(
            matches(
                "x86 (gcc): PLT thunk (jmp [GOT]; push; jmp)",
                "ff 25 12 34 56 78 68 88 77 66 00 e9 11 22 33 ff",
            )
        )
        self.assertTrue(
            matches(
                "x86-64 (gcc): PLT thunk (endbr64; bnd jmp [rip])",
                "f3 0f 1e fa f2 ff 25",
            )
        )
        cxx_throw = (
            "8b ff 55 8b ec 83 ec 20 8b 45 08 56 57 6a 08 59 be 12 34 56 78 "
            "8d 7d e0 f3 a5 89 45 f8 8b 45 0c 5f 89 45 fc 5e 85 c0 74 0c "
            "f6 00 08 74 07 c7 45 f4 11 22 33 44 8d 45 f4 50 ff 75 f0 "
            "ff 75 e4 ff 75 e0 ff 15 55 66 77 88 c9 c2 08 00"
        )
        self.assertTrue(
            matches("x86 (win): __CxxThrowException@8", cxx_throw)
        )
        self.assertFalse(
            matches("x86 (win): __CxxThrowException@8", cxx_throw[:-2] + "01")
        )

    def test_thumb_be_strong_pair_gates(self) -> None:
        from types import SimpleNamespace

        from minighidra.function_starts import (
            _ARM_BE_SIGNATURES,
            find_function_start_candidates,
        )
        from minighidra.model import Instruction, Section

        # ARM_BE_patterns.xml: the thumb pair postpatterns G1' carry a bare
        # <funcstart validcode="3"/> (strong, solid); el grupo "Loosened" G3'
        # (16/8) usa possiblefuncstart after="function" validcode="4".
        strong = [
            signature
            for signature in _ARM_BE_SIGNATURES
            if signature.name.startswith("thumb (BE, tras fn)")
        ]
        self.assertEqual(len(strong), 14)
        for signature in strong:
            self.assertEqual(signature.validcode, 3)
            self.assertTrue(signature.solid)
            self.assertEqual(signature.after, "function")
            self.assertEqual(signature.pair_flavor, "start")
        loose = [
            signature
            for signature in _ARM_BE_SIGNATURES
            if signature.name.startswith("thumb (BE, tras fn flojo)")
        ]
        self.assertEqual(len(loose), 17)
        for signature in loose:
            self.assertEqual(signature.validcode, 4)
            self.assertEqual(signature.pair_flavor, "function")
            self.assertEqual((signature.pair_total_bits, signature.pair_post_bits), (16, 8))

        # Engine: three valid instructions after the candidate satisfy
        # validcode=3 and the solid flag yields "alta" confidence.  Ojo al
        # storage BE del thumb: bx lr = `47 70` (como el pre del XML BE).
        code = (
            bytes.fromhex("47 70")  # bx lr (function end)
            + bytes.fromhex("b5 10 b0 82")  # push {r4,lr}; sub sp, #8
            + bytes.fromhex("00 bf") * 3
        ) + bytes.fromhex("47 70") * 4
        image = SimpleNamespace(
            bits=32,
            architecture="arm_thumb_be",
            executable_sections=(
                Section(".text", 0x1000, len(code), 0, code, True),
            ),
        )
        instructions = {
            0x1000: Instruction(
                0x1000, 2, bytes(2), "bx", "lr", groups=("jump",)
            ),
            0x1002: Instruction(0x1002, 2, bytes(2), "push", "{r4, lr}"),
            0x1004: Instruction(0x1004, 2, bytes(2), "sub", "sp, #8"),
        }
        for index in range(7):
            address = 0x1006 + 2 * index
            instructions[address] = Instruction(
                address, 2, bytes(2), "nop", ""
            )
        candidates = find_function_start_candidates(image, instructions)
        self.assertEqual([c.address for c in candidates], [0x1002])
        self.assertEqual(candidates[0].confidence, "alta")
        self.assertIn("thumb (BE, tras fn): push; sub", candidates[0].pattern)

    def test_compiler_scope_filter(self) -> None:
        from types import SimpleNamespace

        from minighidra.function_starts import (
            _SIGNATURES,
            find_function_start_candidates,
        )
        from minighidra.model import Instruction, Section

        # A delphi-scoped pattern (push ebx; push esi; test dl,dl).
        name = "x86 (delphi): push ebx; push esi; test dl,dl"
        signature = next(s for s in _SIGNATURES if s.name == name)
        self.assertEqual(signature.compiler, "borlanddelphi")

        code = bytes.fromhex("53 56 84 d2") + bytes.fromhex("90") * 12
        image = SimpleNamespace(
            bits=32,
            architecture="x86",
            executable_sections=(
                Section(".text", 0x1000, len(code), 0, code, True),
            ),
        )
        instructions = {
            0x1000 + index: Instruction(
                0x1000 + index, 1, bytes(1), "nop", ""
            )
            for index in range(len(code))
        }

        # No hint: every pattern eligible.
        candidates = find_function_start_candidates(image, instructions)
        self.assertEqual([c.address for c in candidates], [0x1000])
        self.assertEqual(candidates[0].pattern, name)
        # Matching scope: fires.
        candidates = find_function_start_candidates(
            image, instructions, compiler_hint="borlanddelphi"
        )
        self.assertEqual([c.address for c in candidates], [0x1000])
        # Conflicting scope: filtered out.
        candidates = find_function_start_candidates(
            image, instructions, compiler_hint="gcc"
        )
        self.assertEqual(candidates, [])

        # Detection: el hint de compilador viene EXCLUSIVAMENTE del header PE
        # (CompilerOpinion de Ghidra, PeLoader.java:878-1117).  Ghidra jamás
        # mira símbolos para el scope de patrones (comprobado con GXSCC.exe:
        # la presencia de nombres no cambia la clasificación).
        analyzer = self.analyze(bytes.fromhex("90") * 16, "x86")
        # Raw x86 sin pistas = el cspec por defecto del lenguaje, "windows"
        # (verificado: "Using Language/Compiler: x86:LE:64:default:windows").
        self.assertEqual(analyzer._detect_compiler_hint(), "windows")
        analyzer._name_by_address[0x1000] = "__gxx_personality_v0"
        self.assertEqual(analyzer._detect_compiler_hint(), "windows")
        analyzer._name_by_address[0x1000] = "__security_cookie"
        self.assertEqual(analyzer._detect_compiler_hint(), "windows")
        analyzer._name_by_address[0x1000] = "System::InitUnits"
        self.assertEqual(analyzer._detect_compiler_hint(), "windows")
        # Un PE sin datos de compilador identificables = "unknown" -> "windows"
        # (los scopes clangwindows/golang no tienen patrones y se descartan).
        # Los tests de familia por header PE viven en test_minighidra.

    def test_differential_arm32_stmdb_tras_mov_filler(self) -> None:
        # Fixture exacto del diferencial vs Ghidra 12.2 ("arm32 stmdb tras
        # mov"): el filler `mov r0,r0` (0x0000a0e1) es un prepattern de
        # ARM_LE_patterns.xml y el stmdb sp!,{lr} marca inicio de función.
        # Ghidra: FUNC 0x1004.  Antes de la corrección mini no marcaba nada.
        code = (
            bytes.fromhex("00 00 a0 e1 00 40 2d e9 1e ff 2f e1")
            + bytes.fromhex("00 00 a0 e1") * 12
        )
        analyzer = self.analyze(code, "arm")
        self.assertIn(0x1004, analyzer.functions)
        self.assertTrue(
            any(item.address == 0x1004 for item in analyzer.function_start_candidates)
        )

    def test_differential_aarch64_stp_mov_solid(self) -> None:
        # Fixture exacto del diferencial vs Ghidra 12.2 ("aarch64 stp;mov"):
        # patrón sólido `stp x29,x30,[sp,#-0x10]!; mov x29,sp` sin gates.
        # Ghidra: FUNC 0x1000 (nop de entrada, flujo varado) y 0x1004 (el
        # patrón).  El seed de entrada de mini cubre 0x1000 y el patrón debe
        # reclamar 0x1004 aunque caiga dentro de ese flujo (en raw los
        # patrones actúan como sobre un listing vacío).
        code = (
            bytes.fromhex("1f 20 03 d5 fd 7b bf a9 fd 03 00 91 c0 03 5f d6")
            + bytes.fromhex("1f 20 03 d5") * 8
        )
        analyzer = self.analyze(code, "aarch64")
        self.assertIn(0x1004, analyzer.functions)
        self.assertTrue(
            any(item.address == 0x1004 for item in analyzer.function_start_candidates)
        )
        self.assertIn(0x1000, analyzer.functions)

    def test_differential_aarch64_pacibsp_sub_sp(self) -> None:
        # Segundo lote del diferencial ("a64 pacibsp;sub sp tras ret"):
        # patrón sólido pacibsp; sub sp tras `ret`.  Ghidra y mini: 0x1004.
        code = (
            bytes.fromhex("c0 03 5f d6 7f 23 03 d5 ff 03 00 d1 c0 03 5f d6")
            + bytes.fromhex("1f 20 03 d5") * 8
        )
        analyzer = self.analyze(code, "aarch64")
        self.assertIn(0x1004, analyzer.functions)
        self.assertTrue(
            any(item.address == 0x1004 for item in analyzer.function_start_candidates)
        )

    def test_plt_section_scope(self) -> None:
        from types import SimpleNamespace

        from minighidra.function_starts import (
            find_function_start_candidates,
        )
        from minighidra.model import Instruction, Section

        stub = bytes.fromhex(
            "ff 25 12 34 56 78 68 88 77 66 00 e9 11 22 33 ff"
        )
        code = stub + bytes.fromhex("90") * 8

        def run(section_name: str):
            image = SimpleNamespace(
                bits=32,
                architecture="x86",
                executable_sections=(
                    Section(section_name, 0x1000, len(code), 0, code, True),
                ),
            )
            instructions = {
                0x1000 + index: Instruction(
                    0x1000 + index, 1, bytes(1), "nop", ""
                )
                for index in range(len(code))
            }
            return find_function_start_candidates(image, instructions)

        # Section gate from the XML (funcstart thunk section="(?i)(\.plt)").
        candidates = run(".plt")
        self.assertEqual([c.address for c in candidates], [0x1000])
        self.assertTrue(candidates[0].thunk)
        self.assertEqual(run(".text"), [])

    def test_stmdb_solid_twin_and_x64_sub_rsp_defined(self) -> None:
        from types import SimpleNamespace

        from minighidra.function_starts import (
            _ARM_SIGNATURES,
            _SIGNATURES,
            find_function_start_candidates,
        )
        from minighidra.model import Instruction, Section

        def matches(name: str, hexbytes: str) -> bool:
            data = bytes.fromhex(hexbytes)
            return any(
                signature.name == name and signature.matches(data, 0)
                for signature in _SIGNATURES
            )

        self.assertTrue(
            matches(
                "x86-64 (gcc): sub rsp,imm8 (tras definido)",
                "48 83 ec 10",
            )
        )
        self.assertFalse(
            matches(
                "x86-64 (gcc): sub rsp,imm8 (tras definido)",
                "48 83 ec 11",
            )
        )
        self.assertTrue(
            matches(
                "x86-64 (gcc): sub rsp,imm32 (tras definido)",
                "48 81 ec 80 00 00 00",
            )
        )
        self.assertFalse(
            matches(
                "x86-64 (gcc): sub rsp,imm32 (tras definido)",
                "48 81 ec 84 00 00 00",
            )
        )
        # The solid stmdb twin exists with the same bytes as the
        # possiblefuncstart entry (ARM_LE_patterns.xml L113-124).
        twins = [
            signature
            for signature in _ARM_SIGNATURES
            if signature.name
            in {
                "arm: stmdb sp!,{r0+,lr}",
                "arm: stmdb sp!,{r0+,lr} (solido)",
            }
        ]
        self.assertEqual(
            sorted(signature.solid for signature in twins), [False, True]
        )

        # Engine: the solid twin wins the dedupe at the same address.
        # Three filler instructions first (the "any N; stmdb" wildcard
        # patterns must not match across the section-start bypass).
        code = (
            bytes.fromhex("00 00 a0 e1")  # mov r0, r0
            + bytes.fromhex("00 00 a0 e1")  # mov r0, r0
            + bytes.fromhex("00 00 a0 e1")  # mov r0, r0
            + bytes.fromhex("00 40 2d e9")  # stmdb sp!,{r0, lr}
        ) + bytes.fromhex("00 00 a0 e1") * 14
        image = SimpleNamespace(
            bits=32,
            architecture="arm",
            executable_sections=(
                Section(".text", 0x1000, len(code), 0, code, True),
            ),
        )
        instructions = {
            0x1000: Instruction(0x1000, 4, bytes(4), "mov", "r0, r0"),
            0x1004: Instruction(0x1004, 4, bytes(4), "mov", "r0, r0"),
            0x1008: Instruction(0x1008, 4, bytes(4), "mov", "r0, r0"),
            0x100C: Instruction(0x100C, 4, bytes(4), "stmdb", "sp!, {r0, lr}"),
        }
        for index in range(14):
            address = 0x1010 + 4 * index
            instructions[address] = Instruction(
                address, 4, bytes(4), "mov", "r0, r0"
            )
        candidates = find_function_start_candidates(image, instructions)
        self.assertEqual([c.address for c in candidates], [0x100C])
        self.assertIn("(solido)", candidates[0].pattern)
        self.assertEqual(candidates[0].confidence, "alta")

    def test_x86_64_gcc_after_defined_variants(self) -> None:
        from types import SimpleNamespace

        from minighidra.function_starts import (
            _SIGNATURES,
            find_function_start_candidates,
        )
        from minighidra.model import Instruction, Section

        def matches(name: str, hexbytes: str) -> bool:
            data = bytes.fromhex(hexbytes)
            return any(
                signature.name == name and signature.matches(data, 0)
                for signature in _SIGNATURES
            )

        self.assertTrue(
            matches(
                "x86-64 (gcc): push r13; push r12 (tras definido)",
                "41 55 41 54",
            )
        )
        self.assertTrue(
            matches("x86-64 (gcc): frame (tras definido)", "55 48 89 e5")
        )
        self.assertFalse(
            matches("x86-64 (gcc): frame (tras definido)", "55 48 89 e4")
        )

        # Engine: a non-boundary predecessor (mov) rejects the plain
        # pair entry, while the after="defined" validcode=5 twin fires.
        code = (
            bytes.fromhex("48 89 d8")  # mov rax, rbx (defined, not ret/nop)
            + bytes.fromhex("41 55 41 54")  # push r13; push r12
        ) + bytes.fromhex("90") * 10
        image = SimpleNamespace(
            bits=64,
            architecture="x86_64",
            executable_sections=(
                Section(".text", 0x1000, len(code), 0, code, True),
            ),
        )
        instructions = {
            0x1000: Instruction(0x1000, 3, bytes(3), "mov", "rax, rbx"),
            0x1003: Instruction(0x1003, 2, bytes(2), "push", "r13"),
            0x1005: Instruction(0x1005, 2, bytes(2), "push", "r12"),
        }
        for index in range(10):
            address = 0x1007 + index
            instructions[address] = Instruction(
                address, 1, b"\x90", "nop", ""
            )
        candidates = find_function_start_candidates(image, instructions)
        self.assertEqual([c.address for c in candidates], [0x1003])
        self.assertIn("(tras definido)", candidates[0].pattern)
        self.assertEqual(candidates[0].confidence, "media")

    def test_pattern_noreturn_wiring(self) -> None:
        from types import SimpleNamespace

        from minighidra.function_starts import (
            find_function_start_candidates,
        )
        from minighidra.model import Instruction, Section

        cxx_throw = (
            "8b ff 55 8b ec 83 ec 20 8b 45 08 56 57 6a 08 59 be 12 34 56 78 "
            "8d 7d e0 f3 a5 89 45 f8 8b 45 0c 5f 89 45 fc 5e 85 c0 74 0c "
            "f6 00 08 74 07 c7 45 f4 11 22 33 44 8d 45 f4 50 ff 75 f0 "
            "ff 75 e4 ff 75 e0 ff 15 55 66 77 88 c9 c2 08 00"
        )
        body = bytes.fromhex(cxx_throw)
        code = (
            bytes.fromhex("c3")  # ret (ends the entry function)
            + bytes.fromhex("90 90")  # filler
            + body
        ) + bytes.fromhex("cc") * 16

        # Engine: the pattern candidate carries the XML's noreturn flag.
        image = SimpleNamespace(
            bits=32,
            architecture="x86",
            executable_sections=(
                Section(".text", 0x1000, len(code), 0, code, True),
            ),
        )
        instructions = {
            0x1000: Instruction(0x1000, 1, b"\xc3", "ret", "", groups=("ret",)),
            0x1001: Instruction(0x1001, 1, b"\x90", "nop", ""),
            0x1002: Instruction(0x1002, 1, b"\x90", "nop", ""),
            0x1003: Instruction(0x1003, len(body), body, "mov", "..."),
        }
        candidates = find_function_start_candidates(image, instructions)
        self.assertEqual([c.address for c in candidates], [0x1003])
        self.assertEqual(candidates[0].label, "__CxxThrowException@8")
        self.assertTrue(candidates[0].noreturn)

        # Pipeline: the seeded label reaches the no-return bookkeeping even
        # though the catalog pass runs before pattern discovery.
        analyzer = self.analyze(code, "x86")
        self.assertIn(0x1003, analyzer.no_return_addresses)
        self.assertEqual(
            analyzer.no_return_matches.get(0x1003), "__CxxThrowException@8"
        )
        labeled = [
            candidate
            for candidate in analyzer.function_start_candidates
            if candidate.address == 0x1003
        ]
        self.assertTrue(labeled and labeled[0].noreturn)

        # __break also declares noreturn="true" in x86win_patterns.xml.
        from minighidra.function_starts import _SIGNATURES

        break_signature = next(
            s for s in _SIGNATURES if s.name == "x86 (win): __break"
        )
        self.assertTrue(break_signature.noreturn)
        self.assertTrue(break_signature.function_only)

    def test_x86_16_pattern_signatures(self) -> None:
        from types import SimpleNamespace

        from minighidra.function_starts import (
            _SIGNATURES,
            find_function_start_candidates,
        )
        from minighidra.model import Instruction, Section

        def matches(name: str, hexbytes: str) -> bool:
            data = bytes.fromhex(hexbytes)
            return any(
                signature.name == name and signature.matches(data, 0)
                for signature in _SIGNATURES
            )

        # x86-16_default_patterns.xml postpatterns.
        self.assertTrue(
            matches("x86-16: push bp; mov bp,sp (8b ec)", "55 8b ec")
        )
        self.assertTrue(
            matches("x86-16: push bp; mov bp,sp (89 e5)", "55 89 e5")
        )
        self.assertTrue(matches("x86-16: enter imm,0", "c8 10 00 00"))
        self.assertFalse(matches("x86-16: enter imm,0", "c8 21 00 00"))
        self.assertFalse(matches("x86-16: enter imm,0", "c8 20 00 00"))
        self.assertTrue(
            matches("x86-16: mov ax,ds; nop; inc bp", "8c d8 90 45")
        )
        self.assertTrue(
            matches("x86-16: mov ax,ss; push bp", "8c d0 55")
        )
        self.assertFalse(
            matches("x86-16: mov ax,ss; push bp", "8c d0 56")
        )
        # The 16-bit patterns never fire on 32-bit images.
        self.assertFalse(
            matches("x86-16: push bp; mov bp,sp (8b ec)", "55 8b ed")
        )

        # Engine: two functions after `ret`/`ret;nop` endings.
        code = (
            bytes.fromhex("c3")  # ret
            + bytes.fromhex("90")  # nop (prepattern "ret; nop" filler)
            + bytes.fromhex("55 8b ec")  # push bp; mov bp,sp
            + bytes.fromhex("c3")  # ret
            + bytes.fromhex("c8 10 00 00")  # enter 0x10, 0
        ) + bytes.fromhex("90") * 6
        image = SimpleNamespace(
            bits=16,
            architecture="x86_16",
            executable_sections=(
                Section(".text", 0x1000, len(code), 0, code, True),
            ),
        )
        instructions = {
            0x1000: Instruction(0x1000, 1, b"\xc3", "ret", "", groups=("ret",)),
            0x1001: Instruction(0x1001, 1, b"\x90", "nop", ""),
            0x1002: Instruction(0x1002, 1, b"\x55", "push", "bp"),
            0x1003: Instruction(0x1003, 2, bytes(2), "mov", "bp, sp"),
            0x1005: Instruction(0x1005, 1, b"\xc3", "ret", "", groups=("ret",)),
            0x1006: Instruction(0x1006, 4, bytes(4), "enter", "0x10, 0"),
        }
        candidates = find_function_start_candidates(image, instructions)
        self.assertEqual([c.address for c in candidates], [0x1002, 0x1006])
        self.assertIn("push bp; mov bp,sp (8b ec)", candidates[0].pattern)
        self.assertIn("enter imm,0", candidates[1].pattern)

        # Loader path: --raw-arch x86_16 decodes 16-bit instructions.
        from minighidra.image import _normalize_architecture

        self.assertEqual(_normalize_architecture("x86-16"), ("x86_16", 16))
        self.assertEqual(_normalize_architecture("16"), ("x86_16", 16))
        raw = bytes.fromhex("55 8b ec 83 ec 04 5d c3") + bytes.fromhex(
            "90"
        ) * 8
        analyzer = self.analyze(raw, "x86_16")
        self.assertEqual(analyzer.image.bits, 16)
        self.assertEqual(analyzer.image.architecture, "x86_16")
        mnemonics = [insn.mnemonic for insn in analyzer.instructions.values()]
        self.assertIn("push", mnemonics)
        self.assertIn("pop", mnemonics)
        self.assertIn("ret", mnemonics)

        # Full pipeline: the pattern is discovered and seeded.
        raw2 = (
            bytes.fromhex("c3")  # ret (ends the entry function)
            + bytes.fromhex("90")  # nop (ret;nop prepattern filler)
            + bytes.fromhex("55 8b ec")  # push bp; mov bp,sp
            + bytes.fromhex("5d c3")  # pop bp; ret
        ) + bytes.fromhex("90") * 12
        analyzer = self.analyze(raw2, "x86_16")
        starts = {
            candidate.address: candidate.pattern
            for candidate in analyzer.function_start_candidates
        }
        self.assertIn(0x1002, starts)
        self.assertIn("x86-16: push bp; mov bp,sp (8b ec)", starts[0x1002])
        self.assertIn(0x1002, analyzer.functions)

    def test_arm_pattern_ptr_and_function_gates(self) -> None:
        from types import SimpleNamespace

        from minighidra.function_starts import (
            _ARM_SIGNATURES,
            find_function_start_candidates,
        )

        image_base = 0x1000

        def build(data: bytes, arch: str = "arm", bits: int = 32):
            return SimpleNamespace(
                bits=bits,
                architecture=arch,
                executable_sections=(
                    Section(".text", image_base, len(data), 0, data, True),
                ),
            )

        # after="ptr": <any>; stmdb {r4+,lr} pointed at by a pure data
        # pointer (Ghidra: pureDataReferencesOnly).  The XML pattern pins
        # the rlist high nibble at 0 (`0000....`), so {r4,lr} does not fit;
        # canonical bytes use stmdb sp!, {lr}.  Two filler words keep the
        # candidates away from the block start (where the after-check
        # bypass would pass unconditionally) and keep the wide <any 2>
        # pattern from matching at the fillers.
        data = bytearray(0x40)
        struct.pack_into("<I", data, 0x00, 0xE1A08008)  # mov r8, r8
        struct.pack_into("<I", data, 0x04, 0xE1A08008)  # mov r8, r8
        struct.pack_into("<I", data, 0x08, 0xE1A04000)  # mov r4, r0
        struct.pack_into("<I", data, 0x0C, 0xE92D4000)  # stmdb sp!, {lr}
        for index in range(10):
            struct.pack_into("<I", data, 0x10 + 4 * index, 0xE1A00000)
        image = build(bytes(data))
        instructions = {
            0x1000: Instruction(0x1000, 4, bytes(4), "mov", "r8, r8"),
            0x1004: Instruction(0x1004, 4, bytes(4), "mov", "r8, r8"),
            0x1008: Instruction(0x1008, 4, bytes(4), "mov", "r4, r0"),
            0x100C: Instruction(0x100C, 4, bytes(4), "stmdb", "sp!, {lr}"),
        }
        for index in range(10):
            address = 0x1010 + 4 * index
            instructions[address] = Instruction(address, 4, bytes(4), "mov", "r0, r0")

        candidates = find_function_start_candidates(
            image, instructions, pointer_targets=(0x1008,)
        )
        # The ptr pattern starts at the <any> instruction (0x1008); the
        # bare stmdb pattern fires alongside at 0x100C.
        self.assertEqual([c.address for c in candidates], [0x1008, 0x100C])
        self.assertIn("tras puntero", candidates[0].pattern)
        self.assertEqual(candidates[0].confidence, "alta")
        # No data pointer: only the bare stmdb candidate remains.
        candidates = find_function_start_candidates(image, instructions)
        self.assertEqual([c.address for c in candidates], [0x100C])
        # A flow reference (call/jump target) breaks purity.
        with_call = dict(instructions)
        with_call[0x1034] = Instruction(
            0x1034,
            4,
            bytes(4),
            "bl",
            "#0x1008",
            groups=("call", "jump"),
            branch_target=0x1008,
        )
        self.assertEqual(
            [
                c.address
                for c in find_function_start_candidates(
                    image, with_call, pointer_targets=(0x1008,)
                )
            ],
            [0x100C],
        )
        # A read reference (literal load) breaks purity too.
        with_read = dict(instructions)
        with_read[0x1034] = Instruction(
            0x1034, 4, bytes(4), "ldr", "r2, [pc, #..]", memory_references=(0x1008,)
        )
        self.assertEqual(
            [
                c.address
                for c in find_function_start_candidates(
                    image, with_read, pointer_targets=(0x1008,)
                )
            ],
            [0x100C],
        )

        # after="function" (grupo "Loosened" 16/8): el pre es un contexto de
        # BYTES con el filtro totalbits del grupo y el possiblefuncstart exige
        # además una función que termine justo encima (getFunctionAbove).  El
        # pre `.......0 bd` (pop) exige bit0=0 en el primer byte (reglist sin
        # r0): `02 bd` = pop {r1,pc} sí es pre; `01 bd` = pop {r0,pc} no.
        thumb = bytearray(0x20)
        thumb[0:2] = bytes.fromhex("02 bd")  # pop {r1, pc} (pre válido)
        thumb[2:4] = bytes.fromhex("10 b5")  # push {r4, lr}
        for offset in range(4, 0x20, 2):
            thumb[offset : offset + 2] = bytes.fromhex("00 bf")
        thumb_image = build(bytes(thumb), "arm", 32)

        def thumb_instructions(first):
            result = {
                0x1000: first,
                0x1002: Instruction(0x1002, 2, bytes(2), "push", "{r4, lr}"),
            }
            for index in range(14):
                address = 0x1004 + 2 * index
                result[address] = Instruction(address, 2, bytes(2), "nop", "")
            return result

        ret = Instruction(0x1000, 2, bytes(2), "pop", "{r1, pc}", "ret")
        move = Instruction(0x1000, 2, bytes(2), "mov", "r0, r0")
        bodies = ((0x1000, 0x1001),)

        candidates = find_function_start_candidates(
            thumb_image, thumb_instructions(ret), function_bodies=bodies
        )
        self.assertEqual([c.address for c in candidates], [0x1002])
        self.assertIn("tras fn", candidates[0].pattern)
        # Ramas: el pre "short branch up" (`........ 111001..`, 6 bits fijos)
        # NO arma pareja con el post "push" (9 fijos) — el filtro 16/8 exige
        # 7 de pre —; la b.w larga (8 fijos) sí.  La b.w larga ocupa 4 bytes,
        # así que el push vive en 0x1004.
        short = bytearray(thumb)
        short[0:2] = bytes.fromhex("02 e7")  # b corto hacia atrás
        short_image = build(bytes(short), "arm", 32)
        self.assertEqual(
            find_function_start_candidates(
                short_image, thumb_instructions(ret), function_bodies=bodies
            ),
            [],
        )
        long_branch = bytearray(0x20)
        long_branch[0:4] = bytes.fromhex("00 f0 00 b8")  # b.w #0 (pre largo)
        long_branch[4:6] = bytes.fromhex("10 b5")  # push {r4, lr}
        for offset in range(6, 0x20, 2):
            long_branch[offset : offset + 2] = bytes.fromhex("00 bf")
        long_image = build(bytes(long_branch), "arm", 32)

        def thumb_instructions_long(first):
            result = {
                0x1000: first,
                0x1004: Instruction(0x1004, 2, bytes(2), "push", "{r4, lr}"),
            }
            for index in range(13):
                address = 0x1006 + 2 * index
                result[address] = Instruction(address, 2, bytes(2), "nop", "")
            return result

        candidates = find_function_start_candidates(
            long_image,
            thumb_instructions_long(ret),
            function_bodies=((0x1000, 0x1003),),
        )
        self.assertEqual([c.address for c in candidates], [0x1004])
        self.assertIn("tras fn", candidates[0].pattern)
        # Sin pre válido delante (ni fin de función ni nada): rechazado.  Los
        # bytes mandan: `c0 46` (mov r0,r0) no es pre de ningún grupo.
        move_data = bytearray(0x20)
        move_data[0:2] = bytes.fromhex("c0 46")  # mov r0, r0 (no pre)
        move_data[2:4] = bytes.fromhex("10 b5")  # push {r4, lr}
        for offset in range(4, 0x20, 2):
            move_data[offset : offset + 2] = bytes.fromhex("00 bf")
        move_image = build(bytes(move_data), "arm", 32)
        self.assertEqual(
            find_function_start_candidates(
                move_image, thumb_instructions(move), function_bodies=bodies
            ),
            [],
        )

        # El pre "pop; nop" del grupo cubre un filler entre el fin y el
        # candidato, y la comprobación es sobre BYTES (Ghidra busca en
        # memoria, no en la desensamblación).
        gap_data = bytearray(0x20)
        gap_data[0:2] = bytes.fromhex("02 bd")  # pop {r1, pc}
        gap_data[2:4] = bytes.fromhex("00 bf")  # nop (gap)
        gap_data[4:6] = bytes.fromhex("10 b5")  # push {r4, lr}
        for offset in range(6, 0x20, 2):
            gap_data[offset : offset + 2] = bytes.fromhex("00 bf")
        gap_image = build(bytes(gap_data), "arm", 32)

        def thumb_instructions_gap(first, gap):
            result = {
                0x1000: first,
                0x1002: gap,
                0x1004: Instruction(0x1004, 2, bytes(2), "push", "{r4, lr}"),
            }
            for index in range(13):
                address = 0x1006 + 2 * index
                result[address] = Instruction(address, 2, bytes(2), "nop", "")
            return result

        gap_bodies = ((0x1000, 0x1003),)
        nop_gap = Instruction(0x1002, 2, bytes(2), "nop", "")
        candidates = find_function_start_candidates(
            gap_image, thumb_instructions_gap(ret, nop_gap),
            function_bodies=gap_bodies,
        )
        self.assertEqual([c.address for c in candidates], [0x1004])
        self.assertIn("tras fn", candidates[0].pattern)
        # Un gap con bytes que no son prepattern rechaza (`08 46` = mov r0,r1).
        real_gap_data = bytearray(gap_data)
        real_gap_data[2:4] = bytes.fromhex("08 46")
        real_gap_image = build(bytes(real_gap_data), "arm", 32)
        real_gap = Instruction(0x1002, 2, bytes(2), "mov", "r0, r1")
        self.assertEqual(
            find_function_start_candidates(
                real_gap_image, thumb_instructions_gap(ret, real_gap),
                function_bodies=gap_bodies,
            ),
            [],
        )
        # Los bytes del gap mandan (la instrucción fabricada da igual).
        identity_gap = Instruction(0x1002, 2, bytes(2), "movs", "r0, r0")
        candidates = find_function_start_candidates(
            gap_image, thumb_instructions_gap(ret, identity_gap),
            function_bodies=gap_bodies,
        )
        self.assertEqual([c.address for c in candidates], [0x1004])

        # Pattern table: the reversed and push.w lr forms.
        by_name = {signature.name: signature for signature in _ARM_SIGNATURES}

        def matches(name: str, hexbytes: str) -> bool:
            return by_name[name].matches(bytes.fromhex(hexbytes), 0)

        self.assertTrue(
            matches(
                "arm: <any>; stmdb {r4+,lr} (tras puntero)",
                "00 40 a0 e1 00 40 2d e9",
            )
        )
        self.assertTrue(
            matches(
                "arm: <any 2>; stmdb {r4+,lr} (tras puntero)",
                "00 40 a0 e1 00 40 a0 e1 00 40 2d e9",
            )
        )
        self.assertFalse(
            matches(
                "arm: <any>; stmdb {r4+,lr} (tras puntero)",
                "00 40 a0 e1 10 40 2d e9",
            )
        )
        self.assertTrue(matches("thumb (tras fn): sub; push", "80 b0 10 b5"))
        self.assertTrue(matches("thumb (tras fn): movs; push", "00 1c 10 b5"))
        self.assertTrue(matches("thumb (tras fn): ldr literal; push", "00 48 10 b5"))
        self.assertTrue(matches("thumb (tras fn): ldr [reg]; push", "00 68 10 b5"))
        self.assertTrue(matches("thumb (tras fn): push.w lr", "4d f8 04 ed"))
        self.assertTrue(matches("thumb (tras fn): push sin lr", "10 b4"))
        self.assertTrue(matches("thumb (tras fn): push", "10 b5"))
        self.assertFalse(matches("thumb (tras fn): push", "11 b5"))

        # A64 pattern-pair postpatterns (after ret/retab/b/brk).
        for name, hexbytes in (
            ("aarch64 (tras fn): stp x29,x30,[sp,#-0x10]!", "fd 7b bf a9"),
            ("aarch64 (tras fn): stp x30,[sp,#-0x.0]!", "fe 0f 10 f8"),
            ("aarch64 (tras fn): stp x,x,[sp,#-0x.0]!", "fd 7b bf a9"),
            ("aarch64 (tras fn): stp d,d,[sp,#-0x.0]!", "e9 23 bf 6d"),
            ("aarch64 (tras fn): sub sp,sp,#..", "ff 43 00 d1"),
            ("aarch64 (tras fn): pacibsp", "7f 23 03 d5"),
            ("aarch64 (tras fn): bti c|jc", "5f 24 03 d5"),
        ):
            self.assertTrue(matches(name, hexbytes), name)
        self.assertFalse(matches("aarch64 (tras fn): pacibsp", "7f 23 03 d6"))

        # Engine-level: el pre "brk" de A64 son los bytes literales del XML
        # (0x20 0x00 0x20 0xd4, pese al comentario "brk #1"): la pareja solo
        # arma con esos bytes.
        a64_gap = bytearray(0x18)
        a64_gap[0:4] = bytes.fromhex("20 00 20 d4")  # pre brk (bytes del XML)
        a64_gap[4:8] = bytes.fromhex("fd 7b bf a9")  # stp x29, x30, [sp, #-0x10]!
        for offset in range(8, 0x18, 4):
            a64_gap[offset : offset + 4] = bytes.fromhex("1f 20 03 d5")
        gap_a64_image = build(bytes(a64_gap), "aarch64", 64)
        gap_a64_instructions = {
            0x1000: Instruction(0x1000, 4, bytes(4), "brk", "#1"),
            0x1004: Instruction(
                0x1004, 4, bytes(4), "stp", "x29, x30, [sp, #-0x10]!"
            ),
            0x1008: Instruction(0x1008, 4, bytes(4), "nop", ""),
        }
        candidates = find_function_start_candidates(
            gap_a64_image, gap_a64_instructions
        )
        self.assertEqual([c.address for c in candidates], [0x1004])
        self.assertIn("aarch64 (tras fn): stp x29,x30", candidates[0].pattern)
        # Un brk #1 real (0x01 00 20 d4) NO es el pre del XML: rechazado.
        wrong_brk = bytearray(a64_gap)
        wrong_brk[0:4] = bytes.fromhex("01 00 20 d4")
        self.assertEqual(
            find_function_start_candidates(
                build(bytes(wrong_brk), "aarch64", 64), gap_a64_instructions
            ),
            [],
        )
        # Un pre que no es delante rechaza la pareja: los bytes mandan (una
        # instrucción fabricada distinta no cambia nada).
        not_pre = bytearray(a64_gap)
        not_pre[0:4] = bytes.fromhex("1f 20 03 d5")  # nop (no es pre del XML)
        gap_a64_instructions[0x1000] = Instruction(
            0x1000, 4, bytes(4), "mov", "x1, x2"
        )
        self.assertEqual(
            find_function_start_candidates(
                build(bytes(not_pre), "aarch64", 64), gap_a64_instructions
            ),
            [],
        )

    def test_pe_arm32_packed_exception_entries_seed_thumb_functions(self) -> None:
        image_base = 0x400000
        pdata = struct.pack("<IIII", 0x1005, (8 << 2) | 1, 0x1020, 0x300)
        sections = (
            Section(".text", image_base + 0x1000, 0x100, 0x400, bytes(0x100), True),
            Section(".pdata", image_base + 0x200, len(pdata), 0x200, pdata),
        )
        binary = SimpleNamespace(
            data_directories=[
                SimpleNamespace(type="EXCEPTION_TABLE", rva=0x200, size=len(pdata))
            ]
        )
        ranges = _collect_pe_exception_function_ranges(
            binary, "PE", 32, image_base, sections, "arm_thumb"
        )
        self.assertEqual(ranges, [(image_base + 0x1004, image_base + 0x1014)])

        self.path.write_bytes(bytes.fromhex("00bf 7047") * 32)
        image = BinaryImage.load(self.path, raw_arch="thumb", base=image_base + 0x1000)
        image.pe_exception_function_ranges = ranges
        analyzer = Analyzer(image)
        self.assertEqual(
            analyzer.function_seeds[image_base + 0x1004][1],
            "PE ARM exception directory",
        )

    def test_aarch64_windows_data_organization_matches_cspec(self) -> None:
        types = TypeDatabase(64, "PE", architecture="aarch64")
        self.assertEqual(types.get("long").size, 4)
        self.assertEqual(types.get("wchar_t").size, 2)
        self.assertEqual(types.get("long double").size, 16)
        self.assertEqual(types.get("long double").alignment, 16)

    def test_aarch64_windows_security_cookie_patterns_are_named(self) -> None:
        signatures = (
            (
                "__security_push_cookie",
                (
                    ("sub", "sp, sp, #0x10"),
                    ("adrp", "x17, #0x1000"),
                    ("ldr", "x17, [x17, #0x20]"),
                    ("sub", "x17, sp, x17"),
                    ("str", "x17, [sp, #8]"),
                    ("ret", ""),
                ),
            ),
            (
                "__security_pop_cookie",
                (
                    ("adrp", "x17, #0x1000"),
                    ("ldr", "x16, [sp, #8]"),
                    ("ldr", "x17, [x17, #0x20]"),
                    ("sub", "x16, sp, x16"),
                    ("cmp", "x16, x17"),
                    ("b.ne", "#0x2000"),
                    ("add", "sp, sp, #0x10"),
                    ("ret", ""),
                    ("nop", ""),
                ),
            ),
        )
        for expected_name, operations in signatures:
            with self.subTest(helper=expected_name):
                instructions = {
                    0x1000
                    + index
                    * 4: Instruction(
                        address=0x1000 + index * 4,
                        size=4,
                        raw=bytes(4),
                        mnemonic=mnemonic,
                        op_str=operands,
                    )
                    for index, (mnemonic, operands) in enumerate(operations)
                }
                analyzer = SimpleNamespace(
                    image=SimpleNamespace(format="PE", bits=64),
                    instructions=instructions,
                    function_seeds={},
                    _name_by_address={},
                )
                _discover_aarch64_windows_helpers(analyzer)
                self.assertEqual(analyzer._name_by_address[0x1000], expected_name)
                self.assertEqual(analyzer.function_seeds[0x1000][0], expected_name)

    def test_thumb_tbb_tbh_relative_switch_tables_are_recovered(self) -> None:
        tbb_code = bytes.fromhex(
            "0328 08d8 dfe800f0 03040506 00bf 0120 0220 0320 7047 0020 7047"
        )
        tbb = self.analyze(tbb_code, "thumb")
        self.assertEqual(len(tbb.address_tables), 1)
        self.assertEqual(
            (tbb.address_tables[0].address, tbb.address_tables[0].entry_size),
            (0x1008, 1),
        )
        self.assertEqual(
            tbb.address_tables[0].targets, (0x100E, 0x1010, 0x1012, 0x1014)
        )
        self.assertEqual(
            tbb.instructions[0x1004].computed_targets, tbb.address_tables[0].targets
        )
        self.assertFalse(
            any(0x1008 <= address < 0x100C for address in tbb.instructions)
        )

        tbh_code = bytes.fromhex(
            "0328 09d8 dfe810f0 0400050006000700 " "0120 0220 0320 0420 0020 7047"
        )
        tbh = self.analyze(tbh_code, "thumb")
        self.assertEqual(len(tbh.address_tables), 1)
        self.assertEqual(
            (tbh.address_tables[0].address, tbh.address_tables[0].entry_size),
            (0x1008, 2),
        )
        self.assertEqual(
            tbh.address_tables[0].targets, (0x1010, 0x1012, 0x1014, 0x1016)
        )

    def test_arm_vfp_register_aliases_and_preserved_banks(self) -> None:
        self.assertEqual(
            {
                _register_family(name, arm_vectors=True)
                for name in ("q0", "d0", "s0", "s3", "v0")
            },
            {"arm_vec0"},
        )
        self.assertEqual(
            {_register_family(name, arm_vectors=True) for name in ("q4", "d8", "s16")},
            {"arm_vec4"},
        )
        self.assertIn("d8", ARM_AAPCS.callee_saved_registers)
        self.assertIn("d15", ARM_AAPCS.callee_saved_registers)
        self.assertIn("d16", ARM_AAPCS.caller_saved_registers)
        self.assertEqual(
            _register_family("v8", arm_vectors=True),
            _register_family("q8", arm_vectors=True),
        )
        self.assertNotEqual(_register_family("d0"), _register_family("s0"))
        self.assertIn("v8", AARCH64_AAPCS.callee_saved_registers)

    def test_aapcs64_hfa_hva_register_assignment_and_spill(self) -> None:
        analyzer = self.analyze(bytes.fromhex("200080d2c0035fd6"), "aarch64")
        analyzer.type_database.structure(
            "FloatPair", [("first", "float"), ("second", "float")]
        )
        signature = FunctionSignature(
            "FloatPair",
            (
                FunctionParameter("pair", "FloatPair"),
                FunctionParameter("scalar", "float"),
            ),
            "inferred",
        )
        resolved = analyzer.set_prototype(0x1000, signature)
        self.assertFalse(resolved.hidden_return)
        self.assertEqual(
            [
                (location.register, location.value_offset)
                for location in resolved.parameters[0].locations
            ],
            [("v0", 0), ("v1", 4)],
        )
        self.assertEqual(resolved.parameters[1].locations[0].register, "v2")
        self.assertEqual(
            [
                (location.register, location.value_offset)
                for location in resolved.return_locations
            ],
            [("v0", 0), ("v1", 4)],
        )

        analyzer.type_database.union(
            "FloatChoice", [("single", "float"), ("alternate", "float")]
        )
        union_layout = analyzer.set_prototype(
            0x1000,
            FunctionSignature(
                "void", (FunctionParameter("choice", "FloatChoice"),), "inferred"
            ),
        )
        self.assertEqual(union_layout.parameters[0].locations[0].register, "v0")

        analyzer.type_database.structure(
            "VectorPair", [("first", "__m128"), ("second", "__m128")]
        )
        vector_layout = analyzer.set_prototype(
            0x1000,
            FunctionSignature(
                "void", (FunctionParameter("pair", "VectorPair"),), "inferred"
            ),
        )
        self.assertEqual(
            [location.register for location in vector_layout.parameters[0].locations],
            ["v0", "v1"],
        )

        float_array = analyzer.type_database.array("float", 3)
        analyzer.type_database.structure("ArrayHFA", [("samples", float_array)])
        array_hfa = analyzer.set_prototype(
            0x1000,
            FunctionSignature(
                "void", (FunctionParameter("array", "ArrayHFA"),), "inferred"
            ),
        )
        self.assertEqual(
            [
                (location.register, location.value_offset)
                for location in array_hfa.parameters[0].locations
            ],
            [("v0", 0), ("v1", 4), ("v2", 8)],
        )

        inner_hfa = analyzer.type_database.structure(
            "InnerHFA", [("first", "float"), ("second", "float")]
        )
        analyzer.type_database.structure(
            "NestedHFA", [("head", "float"), ("inner", inner_hfa)]
        )
        nested_hfa = analyzer.set_prototype(
            0x1000,
            FunctionSignature(
                "void", (FunctionParameter("nested", "NestedHFA"),), "inferred"
            ),
        )
        self.assertEqual(
            [
                (location.register, location.value_offset)
                for location in nested_hfa.parameters[0].locations
            ],
            [("v0", 0), ("v1", 4), ("v2", 8)],
        )

        double_array = analyzer.type_database.array("double", 3)
        analyzer.type_database.structure("DoubleArrayHFA", [("samples", double_array)])
        double_array_return = analyzer.set_prototype(
            0x1000, FunctionSignature("DoubleArrayHFA", (), "inferred")
        )
        self.assertFalse(double_array_return.hidden_return)
        self.assertEqual(
            [location.register for location in double_array_return.return_locations],
            ["v0", "v1", "v2"],
        )

        vector_array = analyzer.type_database.array("__m128", 2)
        analyzer.type_database.structure("VectorArrayHVA", [("items", vector_array)])
        vector_array_layout = analyzer.set_prototype(
            0x1000,
            FunctionSignature(
                "void",
                (FunctionParameter("vectors", "VectorArrayHVA"),),
                "inferred",
            ),
        )
        self.assertEqual(
            [
                location.register
                for location in vector_array_layout.parameters[0].locations
            ],
            ["v0", "v1"],
        )

        padded = analyzer.type_database.structure(
            "PaddedFloatPair",
            [("first", "float", 0), ("second", "float", 8)],
            packed=True,
            size=12,
        )
        padded_layout = analyzer.set_prototype(
            0x1000,
            FunctionSignature(
                "void", (FunctionParameter("padded", padded),), "inferred"
            ),
        )
        self.assertEqual(
            [
                (location.register, location.value_offset)
                for location in padded_layout.parameters[0].locations
            ],
            [("x0", 0), ("x1", 8)],
        )

        analyzer.type_database.structure(
            "FourDoubles",
            [(f"item{index}", "double") for index in range(4)],
        )
        long_hfa_return = analyzer.set_prototype(
            0x1000, FunctionSignature("FourDoubles", (), "inferred")
        )
        self.assertFalse(long_hfa_return.hidden_return)
        self.assertEqual(
            [location.register for location in long_hfa_return.return_locations],
            ["v0", "v1", "v2", "v3"],
        )

        spill_parameters = tuple(
            FunctionParameter(f"d{index}", "double") for index in range(7)
        ) + (
            FunctionParameter("pair", "FloatPair"),
            FunctionParameter("tail", "float"),
        )
        spill_layout = analyzer.set_prototype(
            0x1000, FunctionSignature("void", spill_parameters, "inferred")
        )
        self.assertEqual(spill_layout.parameters[7].locations[0].kind, "stack")
        self.assertEqual(spill_layout.parameters[7].locations[0].stack_offset, 0)
        self.assertEqual(spill_layout.parameters[8].locations[0].stack_offset, 8)

    def test_seeded_prototype_layouts_never_overlap_storage(self) -> None:
        rng = random.Random(0xA4A64)
        aggregate_types = {
            "Pair8": [("first", "uint32_t"), ("second", "uint32_t")],
            "Pair16": [("first", "uint64_t"), ("second", "uint64_t")],
            "Large24": [
                ("first", "uint64_t"),
                ("second", "uint64_t"),
                ("third", "uint64_t"),
            ],
            "FloatPair": [("first", "float"), ("second", "float")],
            "DoublePair": [("first", "double"), ("second", "double")],
            "VectorPair": [("first", "__m128"), ("second", "__m128")],
        }
        cases = (
            ("arm", None),
            ("arm", "soft"),
            ("arm_be", None),
            ("aarch64", None),
            ("aarch64_be", None),
        )
        for architecture, floating_abi in cases:
            with self.subTest(architecture=architecture, floating_abi=floating_abi):
                code = (
                    bytes.fromhex("200080d2c0035fd6")
                    if architecture == "aarch64"
                    else (
                        bytes.fromhex("d2800020d65f03c0")
                        if architecture == "aarch64_be"
                        else bytes.fromhex("0100a0e31eff2fe1")
                    )
                )
                self.path.write_bytes(code)
                image = BinaryImage.load(
                    self.path,
                    raw_arch=architecture,
                    base=0x1000,
                    arm_float_abi=floating_abi,
                )
                analyzer = Analyzer(image)
                for name, fields in aggregate_types.items():
                    if name == "VectorPair" and architecture.startswith("arm"):
                        continue
                    analyzer.type_database.structure(name, fields)
                type_names = [
                    "uint8_t",
                    "uint16_t",
                    "uint32_t",
                    "uint64_t",
                    "float",
                    "double",
                    "Pair8",
                    "Pair16",
                    "Large24",
                    "FloatPair",
                    "DoublePair",
                ]
                if image.bits == 64:
                    type_names.extend(("__int128", "VectorPair"))
                for _ in range(120):
                    parameter_types = [
                        rng.choice(type_names) for _ in range(rng.randrange(1, 19))
                    ]
                    signature = FunctionSignature(
                        "void",
                        tuple(
                            FunctionParameter(f"p{index}", name)
                            for index, name in enumerate(parameter_types)
                        ),
                        "inferred",
                    )
                    resolved = analyzer.set_prototype(0x1000, signature)
                    occupied_register_units = set()
                    stack_ranges = []
                    for parameter in resolved.parameters:
                        for location in parameter.locations:
                            if location.kind == "stack":
                                start = location.stack_offset
                                stack_ranges.append((start, start + location.size))
                                continue
                            register = location.register
                            if register is None:
                                continue
                            if register.startswith("d") and register[1:].isdigit():
                                number = int(register[1:])
                                units = {("vfp", number * 2), ("vfp", number * 2 + 1)}
                            elif register.startswith("s") and register[1:].isdigit():
                                units = {("vfp", int(register[1:]))}
                            else:
                                units = {(register[0], register[1:])}
                            self.assertTrue(
                                occupied_register_units.isdisjoint(units),
                                (architecture, floating_abi, parameter_types, register),
                            )
                            occupied_register_units.update(units)
                    stack_ranges.sort()
                    for previous, current in zip(stack_ranges, stack_ranges[1:]):
                        self.assertLessEqual(
                            previous[1],
                            current[0],
                            (architecture, floating_abi, parameter_types, stack_ranges),
                        )

    def test_arm_ssa_heritage_builds_for_little_and_big_endian_modes(self) -> None:
        samples = (
            ("arm", bytes.fromhex("0100a0e31eff2fe1")),
            ("armeb", bytes.fromhex("e3a00001e12fff1e")),
            ("thumb", bytes.fromhex("01207047")),
            ("aarch64", bytes.fromhex("200080d2c0035fd6")),
            ("aarch64_be", bytes.fromhex("d2800020d65f03c0")),
        )
        for architecture, code in samples:
            with self.subTest(architecture=architecture):
                analyzer = self.analyze(code, architecture)
                function = analyzer.functions[0x1000]
                heritage = analyzer.ssa(function)
                self.assertTrue(heritage.valid, heritage.diagnostics)
                self.assertTrue(heritage.complete, heritage.diagnostics)
                self.assertTrue(heritage.operations)
                self.assertTrue(heritage.return_sites)

        arm = self.analyze(bytes.fromhex("0100a0e31eff2fe1"), "arm")
        console = Console(
            arm.image, ProjectState(), self.path.with_name("arm-ssa-project.json")
        )
        output = io.StringIO()
        with redirect_stdout(output):
            console.execute("ssa 0x1000")
        self.assertIn("SSA entry @ 0x1000: válido, completo", output.getvalue())
        self.assertIn("COPY", output.getvalue())

        diamond = self.analyze(
            bytes.fromhex("000051e3 0100000a 0100a0e3 000000ea 0200a0e3 1eff2fe1"),
            "arm",
        )
        merged = diamond.ssa(0x1000)
        self.assertTrue(merged.valid, merged.diagnostics)
        r0_values = dict(merged.return_sites[0].register_values)["r0"].values
        self.assertTrue(r0_values)
        self.assertTrue(
            all(merged.value(value_id).kind == "phi" for value_id in r0_values)
        )

        callsite = self.analyze(
            bytes.fromhex("200080d2 03000094 c0035fd6 1f2003d5 c0035fd6"),
            "aarch64",
        )
        call_ssa = callsite.ssa(0x1000)
        call = next(op for op in call_ssa.operations if op.call_argument_values)
        first_argument = dict(call.call_argument_values)["param_1"]
        self.assertTrue(first_argument)
        self.assertTrue(
            all(
                call_ssa.value(value_id).opcode == "COPY" for value_id in first_argument
            )
        )
        self.assertTrue(
            any(
                call_ssa.value(value_id).kind == "call_return"
                for value_id in call.call_effect_values
            )
        )

    def test_arm_semantic_decompiler_boundaries_are_explicit(self) -> None:
        analyzer = self.analyze(bytes.fromhex("200080d2c0035fd6"), "aarch64")
        function = analyzer.functions[0x1000]
        # print_function ya está portado para ARM (arm_print.ArmArtifactsBuilder
        # produce los mismos artifacts que consume PrintC).
        printed = analyzer.print_function(function)
        # Verdad Ghidra 12.2 sobre `mov x0,#1; ret`: `undefined8 tb_mov(
        # void) { return 1; }` -- la constante pura deja el retorno sin
        # tipar y undefined8 aparece en ambas rutas de salida.
        self.assertIn("undefined8", printed)
        self.assertIn("return 1;", printed)
        self.assertIn("undefined8", analyzer.pseudocode(function))
        self.assertTrue(analyzer.infer_prototype(function).locked is False)

    def test_typesys_bitfield_members(self) -> None:
        from minighidra.typesys import CField, TypeDatabase

        types = TypeDatabase(32)
        flags = types.structure(
            "flags",
            (
                ("pad", "uint32_t"),
                ("mode", "uint32_t", 4, 3),
                CField("on", types.get("uint32_t"), 4, 1, 4),
            ),
        )
        self.assertTrue(flags.has_bitfields())
        self.assertEqual(
            [(f.name, f.offset, f.bit_size, f.bit_offset) for f in flags.fields],
            [("pad", 0, None, 0), ("mode", 4, 3, 0), ("on", 4, 1, 4)],
        )
        plain = types.structure("plain", (("a", "int"),))
        self.assertFalse(plain.has_bitfields())
        nested = types.structure("outer", (("inner", flags),))
        self.assertTrue(nested.has_bitfields())

    def test_arm_register_overlay_offsets(self) -> None:
        from minighidra.sleigh import SleighTranslator

        regs = SleighTranslator(32, "arm").registers
        self.assertEqual(regs["s0"].offset, regs["d0"].offset)
        self.assertEqual(regs["s0"].offset, regs["q0"].offset)
        self.assertEqual(
            regs["s1"].offset, regs["d0"].offset + regs["s1"].size
        )
        self.assertEqual(regs["q0"].size, regs["d0"].size * 2)
        regs64 = SleighTranslator(64, "aarch64").registers
        self.assertEqual(regs64["s0"].offset, regs64["d0"].offset)
        self.assertEqual(regs64["d0"].offset, regs64["q0"].offset)

    def test_arm_pseudocode_aggregate_member_access(self) -> None:
        from minighidra.typesys import TypeDatabase

        types = TypeDatabase(32)
        types.structure("S", (("pad", "uint32_t"), ("flags", "uint32_t")))
        pointer = types.pointer(types.get("S"))
        # ldr r1, [r0, #4] ; str r1, [r0, #4] ; bx lr
        analyzer = self.analyze(
            bytes.fromhex("041090e5 041080e5 1eff2fe1"), "arm"
        )
        analyzer.set_prototype(
            0x1000,
            FunctionSignature(
                "void",
                (
                    FunctionParameter(
                        "obj", "struct S *", data_type=pointer
                    ),
                ),
                "user",
            ),
            calling_convention="aapcs",
        )
        text = analyzer.pseudocode(analyzer.functions[0x1000])
        self.assertIn("obj->flags", text)
        self.assertNotIn("uint32_t *)", text)

    def test_arm_pseudocode_renders_ssa_statements(self) -> None:
        # r0/r1 read, [sp+0] loaded, sum returned.
        analyzer = self.analyze(
            bytes.fromhex("00209de5 010080e0 1eff2fe1"),
            "arm",
        )
        text = analyzer.pseudocode(analyzer.functions[0x1000])
        # El pseudocodigo SSA del mini muestra su propio formato; los slots
        # nunca leidos salen como undefined4 y el uso en INT_ADD tipa con
        # signo (verdad Ghidra 12.2 del blob: `int processEntry
        # tb_arm32add(int param_1)` -- Ghidra promueve menos parametros,
        # taxonomia de over-seeding en el backlog).
        self.assertIn(
            "int entry(int param_1, int param_2, undefined4 param_3, "
            "undefined4 param_4, uint32_t param_5)",
            text,
        )
        self.assertIn("entry_sp + 0", text)
        self.assertIn("*(uint32_t *)", text)
        self.assertIn("param_1 + param_2", text)
        self.assertIn("return", text)
        self.assertIn("// 0x1000: ldr", text)

        # if/else diamond keeps the phi merge explicit.
        diamond = self.analyze(
            bytes.fromhex("000050e3 0200000a 0110a0e3 010000ea 0210a0e3 0100a0e1 1eff2fe1"),
            "arm",
        )
        diamond_text = diamond.pseudocode(diamond.functions[0x1000])
        self.assertIn("if (", diamond_text)
        self.assertIn("goto code_b", diamond_text)
        self.assertIn("phi(", diamond_text)

    def test_cli_export_pseudo_uses_arm_pseudocode(self) -> None:
        from minighidra.cli import Console
        from minighidra.project import ProjectState

        analyzer = self.analyze(
            bytes.fromhex("00209de5 010080e0 1eff2fe1"),
            "arm",
        )
        output = Path(self.temp.name) / "arm-export.c"
        console = Console(
            analyzer.image,
            ProjectState(),
            Path(self.temp.name) / "arm-export.json",
        )
        console.execute(f"export-pseudo --all {output}")
        text = output.read_text(encoding="utf-8")
        self.assertIn(
            "int entry(int param_1, int param_2, undefined4 param_3, "
            "undefined4 param_4, uint32_t param_5)",
            text,
        )
        self.assertIn("param_1 + param_2", text)

    def test_aarch64_pseudocode_renders_calls(self) -> None:
        code = (
            bytes.fromhex("200080d2 210080d2 06000094 c0035fd6")
            + bytes(0x1020 - 0x1010)
            + bytes.fromhex("0000018b c0035fd6")
        )
        analyzer = self.analyze(code, "aarch64")
        caller = analyzer.pseudocode(analyzer.functions[0x1000])
        self.assertIn("call FUN_1020@0x1020", caller)
        self.assertIn("(x0, x1) = call", caller)
        self.assertIn("param_1=", caller)
        callee = analyzer.pseudocode(analyzer.functions[0x1020])
        self.assertIn("FUN_1020", callee)
        self.assertIn("param_1 +", callee)
        self.assertIn("= param_2", callee)
        self.assertIn("return", callee)

    def test_arm_infer_prototype_uses_ssa_live_in_and_stack_evidence(self) -> None:
        # r0/r1 read, [sp+0] loaded, r0 defined at the return site.
        analyzer = self.analyze(
            bytes.fromhex("00209de5 010080e0 1eff2fe1"),
            "arm",
        )
        signature = analyzer.infer_prototype(0x1000)
        # Verdad Ghidra 12.2 sobre este blob: `int processEntry tb_arm32add
        # (int param_1) { int in_r1; return param_1 + in_r1; }`.
        self.assertEqual(signature.return_type, "int")
        self.assertEqual(signature.calling_convention, "aapcs")
        self.assertFalse(signature.locked)
        self.assertEqual(
            [parameter.name for parameter in signature.parameters],
            ["param_1", "param_2", "param_3", "param_4", "param_5"],
        )
        read = signature.parameters[0]
        self.assertIn("ssa-live-in-read:r0", read.evidence)
        self.assertEqual(read.locations[0].register, "r0")
        gap = signature.parameters[2]
        self.assertIn("positional-gap-retained-for-ABI-order", gap.evidence)
        self.assertLess(gap.confidence, read.confidence)
        stack = signature.parameters[4]
        self.assertIn("ssa-stack-load:sp+0x0", stack.evidence)
        self.assertEqual(stack.locations[0].stack_offset, 0)
        self.assertIsNone(stack.locations[0].register)

        # A function that only touches lr returns void with no candidates.
        void = self.analyze(bytes.fromhex("1eff2fe1"), "arm")
        void_signature = void.infer_prototype(0x1000)
        self.assertEqual(void_signature.return_type, "void")
        self.assertEqual(void_signature.parameters, ())
        self.assertIn(
            "no-return-register-write-observed", void_signature.inference_evidence
        )

        # r0 y r1 escritos a la vez NO prueban retorno ancho: el cspec
        # ARM declara solo r0 como salida (maxsize 4) y la verdad viva
        # de Ghidra 12.2 sobre el corpus ARM32 (fib/bitmask/loadfields,
        # con r1 definido en el retorno) imprime `int`, nunca
        # `uint64_t`. Sin firma externa, r0 manda.
        wide = self.analyze(
            bytes.fromhex("0100a0e1 0210a0e1 1eff2fe1"),
            "arm",
        )
        wide_signature = wide.infer_prototype(0x1000)
        # Sin compares ni uso tipado, el passthrough queda `undefined4`
        # (nunca el par ancho): el flujo de retorno escalar manda.
        self.assertEqual(wide_signature.return_type, "undefined4")
        self.assertEqual(
            [piece.register for piece in wide_signature.return_locations],
            ["r0"],
        )
        self.assertNotIn(
            "second-return-register-defined:r1", wide_signature.inference_evidence
        )

    def test_aarch64_infer_prototype_banks_and_float_returns(self) -> None:
        # add x0, x0, x1 ; ret — verdad Ghidra 12.2: `long tb_addx(long
        # param_1,long param_2) { return param_1 + param_2; }` (el uso en
        # INT_ADD tipa los operandos y el retorno con signo).
        analyzer = self.analyze(bytes.fromhex("0000018b c0035fd6"), "aarch64")
        signature = analyzer.infer_prototype(0x1000)
        self.assertEqual(signature.return_type, "long")
        self.assertEqual(
            [parameter.name for parameter in signature.parameters],
            ["param_1", "param_2"],
        )
        self.assertEqual(
            [piece.register for piece in signature.return_locations], ["x0"]
        )

        # add x2, x2, x0 ; ret: el ADD escribe un registro que no es de
        # retorno y cuyo valor no alcanza ningun uso -- ActionDeadCode lo
        # elimina y ActionUnjustifiedParams (coreaction.cc) no justifica
        # parametro alguno (verdad Ghidra 12.2 en el corpus:
        # `void mkpair(void)` para el mismo patron con x1).
        gap = self.analyze(bytes.fromhex("4200008b c0035fd6"), "aarch64")
        gap_signature = gap.infer_prototype(0x1000)
        self.assertEqual(gap_signature.parameters, ())
        self.assertEqual(gap_signature.return_type, "void")

        # fadd s0, s0, s1 writes only the low lane: float, not double.
        single = self.analyze(bytes.fromhex("0028201e c0035fd6"), "aarch64")
        single_signature = single.infer_prototype(0x1000)
        self.assertEqual(single_signature.return_type, "float")
        self.assertEqual(
            [piece.register for piece in single_signature.return_locations], ["v0"]
        )

        double = self.analyze(bytes.fromhex("0028601e c0035fd6"), "aarch64")
        double_signature = double.infer_prototype(0x1000)
        self.assertEqual(double_signature.return_type, "double")

        # Mixed integer/vector reads flag the ambiguous bank order.
        mixed = self.analyze(
            bytes.fromhex("0000018b 0028601e c0035fd6"),
            "aarch64",
        )
        mixed_signature = mixed.infer_prototype(0x1000)
        self.assertIn(
            "aapcs-bank-order-ambiguous", mixed_signature.inference_evidence
        )
        self.assertTrue(
            all(
                (parameter.confidence or 0.0) <= 0.55
                for parameter in mixed_signature.parameters
            )
        )

    def test_arm_infer_prototype_corroborates_call_sites(self) -> None:
        # caller: mov x0, #1 ; mov x1, #2 ; bl target ; ret
        # target: add x0, x0, x1 ; ret
        code = (
            bytes.fromhex("200080d2 210080d2 06000094 c0035fd6")
            + bytes(0x1020 - 0x1010)
            + bytes.fromhex("0000018b c0035fd6")
        )
        analyzer = self.analyze(code, "aarch64")
        signature = analyzer.infer_prototype(0x1020)
        self.assertEqual(
            [parameter.name for parameter in signature.parameters],
            ["param_1", "param_2"],
        )
        for parameter in signature.parameters:
            self.assertIn("callsite-register-write:1/1", parameter.evidence)
            self.assertGreaterEqual(parameter.confidence, 0.8)
        self.assertIn("callsite-registers-checked:1", signature.inference_evidence)

        # A locked prototype is returned untouched.
        locked = analyzer.set_prototype(
            0x1020,
            FunctionSignature(
                "void", (FunctionParameter("only", "uint64_t"),), "inferred"
            ),
        )
        self.assertTrue(locked.locked)
        self.assertEqual(analyzer.infer_prototype(0x1020).return_type, "void")

    def test_arm_abi_spill_boundaries_and_unsupported_cases(self) -> None:
        arm = self.analyze(bytes.fromhex("0100a0e31eff2fe1"), "arm")
        float_args = tuple(
            FunctionParameter(f"f{index}", "float") for index in range(18)
        )
        arm_layout = arm.set_prototype(
            0x1000,
            FunctionSignature("void", float_args, "inferred"),
        )
        self.assertEqual(arm_layout.parameters[15].locations[0].register, "s15")
        self.assertEqual(arm_layout.parameters[16].locations[0].stack_offset, 0)
        self.assertEqual(arm_layout.parameters[17].locations[0].stack_offset, 4)
        # Variadic AAPCS32 prototypes resolve like non-variadic ones now.
        variadic_layout = arm.set_prototype(
            0x1000,
            FunctionSignature("void", float_args[:1], "inferred", variadic=True),
        )
        self.assertEqual(
            variadic_layout.parameters[0].locations[0].register, "s0"
        )
        partial_vfp = arm.set_prototype(
            0x1000,
            FunctionSignature(
                "void",
                tuple(FunctionParameter(f"f{index}", "float") for index in range(15))
                + (
                    FunctionParameter("wide", "double"),
                    FunctionParameter("after", "float"),
                ),
                "inferred",
            ),
        )
        self.assertEqual(partial_vfp.parameters[14].locations[0].register, "s14")
        self.assertEqual(partial_vfp.parameters[15].locations[0].stack_offset, 0)
        self.assertEqual(partial_vfp.parameters[16].locations[0].stack_offset, 8)

        aarch64 = self.analyze(bytes.fromhex("200080d2c0035fd6"), "aarch64")
        float_args = tuple(
            FunctionParameter(f"d{index}", "double") for index in range(10)
        )
        fp_layout = aarch64.set_prototype(
            0x1000, FunctionSignature("void", float_args, "inferred")
        )
        self.assertEqual(fp_layout.parameters[7].locations[0].register, "v7")
        self.assertEqual(fp_layout.parameters[8].locations[0].stack_offset, 0)
        self.assertEqual(fp_layout.parameters[9].locations[0].stack_offset, 8)

        aligned = aarch64.type_database.structure("Aligned16", [("wide", "__int128")])
        aligned_layout = aarch64.set_prototype(
            0x1000,
            FunctionSignature(
                "void",
                (
                    FunctionParameter("first", "uint64_t"),
                    FunctionParameter("wide", aligned.name),
                ),
                "inferred",
            ),
        )
        self.assertEqual(
            [piece.register for piece in aligned_layout.parameters[1].locations],
            ["x2", "x3"],
        )

        pair = aarch64.type_database.structure(
            "Pair16", [("first", "uint64_t"), ("second", "uint64_t")]
        )
        pair_return = aarch64.set_prototype(
            0x1000, FunctionSignature("Pair16", (), "inferred")
        )
        self.assertFalse(pair_return.hidden_return)
        self.assertEqual(
            [piece.register for piece in pair_return.return_locations], ["x0", "x1"]
        )
        large = aarch64.type_database.structure(
            "Large24",
            [("first", "uint64_t"), ("second", "uint64_t"), ("third", "uint64_t")],
        )
        integer_and_pair = aarch64.set_prototype(
            0x1000,
            FunctionSignature(
                "void",
                tuple(
                    FunctionParameter(f"before{index}", "uint64_t")
                    for index in range(7)
                )
                + (
                    FunctionParameter("pair", pair),
                    FunctionParameter("tail", "uint64_t"),
                ),
                "inferred",
            ),
        )
        self.assertEqual(integer_and_pair.parameters[7].locations[0].kind, "stack")
        self.assertEqual(integer_and_pair.parameters[7].locations[0].stack_offset, 0)
        self.assertEqual(integer_and_pair.parameters[8].locations[0].stack_offset, 16)

        pointer_aligned = aarch64.set_prototype(
            0x1000,
            FunctionSignature(
                "void",
                (
                    FunctionParameter("first", "uint64_t"),
                    FunctionParameter("large", large),
                ),
                "inferred",
            ),
        )
        self.assertEqual(pointer_aligned.parameters[1].locations[0].register, "x1")
        self.assertTrue(pointer_aligned.parameters[1].locations[0].indirect)

        unaligned = aarch64.type_database.structure(
            "Unaligned",
            [("tag", "uint8_t"), ("value", "uint32_t", 1)],
            packed=True,
        )
        with self.assertRaisesRegex(NotImplementedError, "unaligned aggregate"):
            aarch64.set_prototype(
                0x1000,
                FunctionSignature(
                    "void", (FunctionParameter("item", unaligned.name),), "inferred"
                ),
            )

    def test_arm32_direct_call_recovery_and_cfg(self) -> None:
        # bl 0x1008; bx lr; mov r0,#1; bx lr
        analyzer = self.analyze(
            bytes.fromhex("000000eb 1eff2fe1 0100a0e3 1eff2fe1"), "arm"
        )
        self.assertEqual(set(analyzer.functions), {0x1000, 0x1008})
        self.assertTrue(analyzer.instructions[0x1000].is_call)
        self.assertEqual(analyzer.instructions[0x1000].branch_target, 0x1008)
        self.assertEqual(analyzer.xrefs_to(0x1008)[0].kind, "call")
        self.assertTrue(analyzer.functions[0x1000].instructions[-1].is_return)
        self.assertEqual(analyzer.summary()["architecture"], "arm")
        custom_threshold = Analyzer(analyzer.image, noreturn_evidence_threshold=2)
        self.assertEqual(custom_threshold.noreturn_evidence_threshold, 2)

    def test_aarch64_direct_call_recovery_and_disassembly(self) -> None:
        # bl 0x1008; ret; mov x0,#1; ret
        analyzer = self.analyze(
            bytes.fromhex("02000094 c0035fd6 200080d2 c0035fd6"), "aarch64"
        )
        self.assertEqual(set(analyzer.functions), {0x1000, 0x1008})
        self.assertEqual(analyzer.instructions[0x1000].mnemonic, "bl")
        self.assertEqual(analyzer.instructions[0x1000].branch_target, 0x1008)
        self.assertIn("x0", analyzer.format_instruction(analyzer.instructions[0x1008]))

    def test_arm_tail_branch_and_aarch64_elf_got_stubs_are_thunks(self) -> None:
        tail_branch = self.analyze(
            bytes.fromhex("02000014 c0035fd6 200080d2 c0035fd6"), "aarch64"
        )
        thunk = tail_branch.functions[0x1000]
        self.assertTrue(thunk.is_thunk)
        self.assertEqual(thunk.thunk_target, 0x1008)
        self.assertIn(0x1008, tail_branch.functions)

        arm_tail = self.analyze(
            bytes.fromhex("000000ea 1eff2fe1 0100a0e3 1eff2fe1"), "arm"
        )
        self.assertTrue(arm_tail.functions[0x1000].is_thunk)
        self.assertEqual(arm_tail.functions[0x1000].thunk_target, 0x1008)
        self.assertIn(0x1008, arm_tail.functions)

        base = 0x400000
        slot_offset = 0xA40
        words = (
            0x90000010,  # adrp x16, page(import_slot)
            0xF9400000 | ((slot_offset // 8) << 10) | (16 << 5) | 17,
            0x91000000 | (slot_offset << 10) | (16 << 5) | 16,
            0xD61F0220,  # br x17
        )
        self.path.write_bytes(struct.pack("<4I", *words))
        image = BinaryImage.load(self.path, raw_arch="aarch64", base=base)
        image.import_slots[base + slot_offset] = "dispatch_import"
        analyzer = Analyzer(image)
        stub = analyzer.functions[base]
        self.assertTrue(stub.is_thunk)
        self.assertIsNone(stub.thunk_target)
        self.assertEqual(stub.thunk_target_name, "dispatch_import")
        self.assertIn(
            (base + 12, base + slot_offset, "thunk import"),
            {(xref.source, xref.target, xref.kind) for xref in analyzer.xrefs},
        )

    def test_ghidra_style_arm_prologue_patterns_add_conservative_seeds(self) -> None:
        # Prior RET separates two functions; the second begins with the common
        # AAPCS register-save frame and contains enough contiguous code.
        arm_code = bytes.fromhex("1eff2fe1 10402de9 0040a0e1 010084e2 1080bde8")
        arm = self.analyze(arm_code, "arm")
        self.assertIn(0x1004, arm.functions)
        self.assertEqual(
            arm.functions[0x1004].source,
            "Ghidra pattern: ARM push/stmdb stack frame saving lr",
        )
        self.assertTrue(arm.function_start_candidates)

        # str lr,[sp,#-8]! (el post solitario del XML es solo inm=-8; con
        # inm=-4 Ghidra NO marca — verificado con Ghidra 12.2).
        str_lr_code = bytes.fromhex("1eff2fe1 08e02de5 0100a0e3 011080e2 1eff2fe1")
        str_lr = self.analyze(str_lr_code, "arm")
        self.assertIn(0x1004, str_lr.functions)
        self.assertEqual(
            str_lr.functions[0x1004].source,
            "Ghidra pattern: ARM str lr,[sp,#-imm]! stack frame",
        )

        arm_alloc = self.analyze(
            bytes.fromhex("1eff2fe1 08d04de2 10402de9 0040a0e1 010084e2 1080bde8"),
            "arm",
        )
        self.assertIn(0x1004, arm_alloc.functions)
        self.assertEqual(
            arm_alloc.functions[0x1004].source,
            "Ghidra pattern: ARM sub sp; push/stmdb stack frame saving lr",
        )

        aarch64_code = bytes.fromhex(
            "c0035fd6 fd7bbfa9 fd030091 200080d2 ff430091 fd7bc1a8 c0035fd6"
        )
        aarch64 = self.analyze(aarch64_code, "aarch64")
        self.assertIn(0x1004, aarch64.functions)
        self.assertEqual(
            aarch64.functions[0x1004].source,
            "Ghidra pattern: AARCH64 stp x29,x30,[sp,#-imm]! prologue",
        )

        pac_code = bytes.fromhex(
            "c0035fd6 7f2303d5 ff8300d1 200080d2 210080d2 c0035fd6"
        )
        pac = self.analyze(pac_code, "aarch64")
        self.assertIn(0x1004, pac.functions)
        self.assertEqual(
            pac.functions[0x1004].source,
            "Ghidra pattern: AARCH64 pacibsp stack prologue",
        )

        bti_code = bytes.fromhex(
            "c0035fd6 5f2403d5 fd7bbfa9 fd030091 200080d2 210080d2 c0035fd6"
        )
        bti = self.analyze(bti_code, "aarch64")
        self.assertIn(0x1004, bti.functions)
        self.assertEqual(bti.functions[0x1004].instructions[0].mnemonic.lower(), "bti")

        alloc_code = bytes.fromhex(
            "c0035fd6 ff8300d1 fd7b01a9 fd430091 200080d2 c0035fd6"
        )
        allocated_frame = self.analyze(alloc_code, "aarch64")
        self.assertIn(0x1004, allocated_frame.functions)
        self.assertEqual(
            allocated_frame.functions[0x1004].source,
            "Ghidra pattern: AARCH64 sub sp; save x29/x30 stack prologue",
        )

    def test_aapcs32_hfa_register_assignment_return_and_spill(self) -> None:
        analyzer = self.analyze(bytes.fromhex("0100a0e31eff2fe1"), "arm")
        analyzer.type_database.structure(
            "FloatPair", [("first", "float"), ("second", "float")]
        )
        resolved = analyzer.set_prototype(
            0x1000,
            FunctionSignature(
                "FloatPair",
                (
                    FunctionParameter("pair", "FloatPair"),
                    FunctionParameter("wide", "double"),
                ),
                "inferred",
            ),
        )
        self.assertFalse(resolved.hidden_return)
        self.assertEqual(
            [location.register for location in resolved.parameters[0].locations],
            ["s0", "s1"],
        )
        self.assertEqual(resolved.parameters[1].locations[0].register, "d1")
        self.assertEqual(
            [location.register for location in resolved.return_locations],
            ["s0", "s1"],
        )

        float_array = analyzer.type_database.array("float", 3)
        analyzer.type_database.structure("FloatArray", [("samples", float_array)])
        inner_pair = analyzer.type_database.structure(
            "InnerFloatPair", [("first", "float"), ("second", "float")]
        )
        analyzer.type_database.structure(
            "NestedFloatPair", [("head", "float"), ("tail", inner_pair)]
        )
        for type_name in ("FloatArray", "NestedFloatPair"):
            with self.subTest(type_name=type_name):
                aggregate_layout = analyzer.set_prototype(
                    0x1000,
                    FunctionSignature(
                        "void",
                        (FunctionParameter("value", type_name),),
                        "inferred",
                    ),
                )
                self.assertEqual(
                    [
                        (location.register, location.value_offset)
                        for location in aggregate_layout.parameters[0].locations
                    ],
                    [("s0", 0), ("s1", 4), ("s2", 8)],
                )

        analyzer.type_database.structure(
            "DoubleQuad", [(f"item{index}", "double") for index in range(4)]
        )
        quad_return = analyzer.set_prototype(
            0x1000, FunctionSignature("DoubleQuad", (), "inferred")
        )
        self.assertFalse(quad_return.hidden_return)
        self.assertEqual(
            [location.register for location in quad_return.return_locations],
            ["d0", "d1", "d2", "d3"],
        )

        spill_parameters = tuple(
            FunctionParameter(f"f{index}", "float") for index in range(15)
        ) + (
            FunctionParameter("pair", "FloatPair"),
            FunctionParameter("tail", "float"),
        )
        spill_layout = analyzer.set_prototype(
            0x1000, FunctionSignature("void", spill_parameters, "inferred")
        )
        self.assertEqual(spill_layout.parameters[15].locations[0].kind, "stack")
        self.assertEqual(spill_layout.parameters[15].locations[0].stack_offset, 0)
        self.assertEqual(spill_layout.parameters[16].locations[0].stack_offset, 8)

    def test_aapcs32_explicit_scalar_prototype_locations(self) -> None:
        analyzer = self.analyze(bytes.fromhex("0100a0e31eff2fe1"), "arm")
        signature = FunctionSignature(
            "uint64_t",
            (
                FunctionParameter("wide", "uint64_t"),
                FunctionParameter("integer", "int"),
                FunctionParameter("fraction", "double"),
                FunctionParameter("tail", "uint32_t"),
                FunctionParameter("overflow", "uint32_t"),
            ),
            "inferred",
        )
        function = analyzer.functions[0x1000]
        self.assertEqual(calling_convention_for(analyzer, function).name, "aapcs")
        resolved = analyzer.set_prototype(0x1000, signature)
        self.assertEqual(resolved.calling_convention, "aapcs")
        self.assertEqual(analyzer.type_database.resolve("long double").size, 8)
        self.assertEqual(
            [
                (piece.register, piece.value_offset)
                for piece in resolved.parameters[0].locations
            ],
            [("r0", 0), ("r1", 4)],
        )
        self.assertEqual(resolved.parameters[1].locations[0].register, "r2")
        self.assertEqual(resolved.parameters[2].locations[0].register, "d0")
        self.assertEqual(resolved.parameters[3].locations[0].register, "r3")
        self.assertEqual(resolved.parameters[4].locations[0].stack_offset, 0)
        self.assertEqual(
            [piece.register for piece in resolved.return_locations], ["r0", "r1"]
        )

    def test_elf_arm_abi_flags_select_hard_or_softfp_profiles(self) -> None:
        code = bytes.fromhex("0100a0e31eff2fe1")
        signature = FunctionSignature(
            "double",
            (
                FunctionParameter("wide", "double"),
                FunctionParameter("fraction", "float"),
            ),
            "inferred",
        )
        # Verdad Ghidra 12.2 (sonda viva, ELF ARM con `e_entry` en 0x1000 y
        # el blob `0100a0e31eff2fe1`): `undefined4 processEntry entry(void)
        # {return 1;}`.  ElfProgramBuilder.processEntryPoints asigna el
        # prototipo `processEntry` a la funcion de entrada, asi que el nombre
        # de la convencion es `processEntry` y el perfil flotante
        # (aapcs/aapcs_softfp) se conserva debajo: los registros d0/s2 del
        # modelo hard y r0/r1/r2 del soft no cambian.
        for abi, expected_profile in (("hard", "aapcs"), ("soft", "aapcs_softfp")):
            self.path.write_bytes(_minimal_elf(32, 40, code, 0x1000, arm_float_abi=abi))
            image = BinaryImage.load(self.path)
            self.assertEqual(image.arm_float_abi, abi)
            analyzer = Analyzer(image)
            function = analyzer.functions[0x1000]
            convention = calling_convention_for(analyzer, function)
            self.assertEqual(convention.name, "processEntry")
            # El perfil flotante del modelo base se conserva debajo del
            # `processEntry`: hard -> banco vectorial, soft -> sin el.
            self.assertEqual(
                bool(convention.vector_argument_registers), abi == "hard"
            )
            self.assertEqual(
                convention.argument_registers, ("r0",) if abi == "hard" else ("r0",)
            )
            resolved = analyzer.set_prototype(0x1000, signature)
            self.assertEqual(resolved.calling_convention, "processEntry")
            if abi == "hard":
                self.assertEqual(resolved.parameters[0].locations[0].register, "d0")
                self.assertEqual(resolved.parameters[1].locations[0].register, "s2")
                self.assertEqual(resolved.return_locations[0].register, "d0")
            else:
                self.assertEqual(
                    [piece.register for piece in resolved.parameters[0].locations],
                    ["r0", "r1"],
                )
                self.assertEqual(resolved.parameters[1].locations[0].register, "r2")
                self.assertEqual(
                    [piece.register for piece in resolved.return_locations],
                    ["r0", "r1"],
                )
                analyzer.type_database.structure(
                    "FloatPair", [("first", "float"), ("second", "float")]
                )
                soft_hfa = analyzer.set_prototype(
                    0x1000,
                    FunctionSignature(
                        "void",
                        (FunctionParameter("pair", "FloatPair"),),
                        "inferred",
                    ),
                )
                self.assertEqual(
                    [piece.register for piece in soft_hfa.parameters[0].locations],
                    ["r0", "r1"],
                )
                alias_layout = analyzer.set_prototype(
                    0x1000, signature, calling_convention="__stdcall_softfp"
                )
                self.assertEqual(alias_layout.calling_convention, "aapcs_softfp")

        self.path.write_bytes(code)
        raw_soft = BinaryImage.load(
            self.path, raw_arch="arm", base=0x1000, arm_float_abi="soft"
        )
        self.assertEqual(raw_soft.arm_float_abi, "soft")
        raw_analyzer = Analyzer(raw_soft)
        self.assertEqual(
            calling_convention_for(raw_analyzer, raw_analyzer.functions[0x1000]).name,
            "aapcs_softfp",
        )

    def test_aapcs32_hidden_structure_return_and_big_endian_piece_order(self) -> None:
        analyzer = self.analyze(bytes.fromhex("e3a00001e12fff1e"), "arm_be")
        record = analyzer.type_database.structure(
            "Record8", [("low", "uint32_t"), ("high", "uint32_t")]
        )
        resolved = analyzer.set_prototype(
            0x1000,
            FunctionSignature(
                "Record8",
                (FunctionParameter("value", "uint64_t"),),
                "inferred",
            ),
        )
        self.assertTrue(resolved.hidden_return)
        self.assertEqual(resolved.hidden_return_location.register, "r0")
        self.assertEqual(resolved.parameters[0].locations[0].register, "r2")
        self.assertEqual(
            [
                (piece.register, piece.value_offset)
                for piece in resolved.parameters[0].locations
            ],
            [("r2", 4), ("r3", 0)],
        )
        self.assertEqual(analyzer.type_database.resolve("Record8"), record)
        analyzer.type_database.structure("Record4", [("value", "uint32_t")])
        small_return = analyzer.set_prototype(
            0x1000,
            FunctionSignature("Record4", (), "inferred"),
        )
        self.assertFalse(small_return.hidden_return)
        self.assertEqual(small_return.return_locations[0].register, "r0")

    def test_aapcs64_register_banks_stack_and_indirect_return(self) -> None:
        analyzer = self.analyze(bytes.fromhex("200080d2c0035fd6"), "aarch64")
        parameters = tuple(
            FunctionParameter(f"arg{index}", "uint64_t") for index in range(9)
        ) + (
            FunctionParameter("ratio", "double"),
        )
        simple = analyzer.set_prototype(
            0x1000, FunctionSignature("uint64_t", parameters, "inferred")
        )
        self.assertEqual(simple.calling_convention, "aapcs64")
        self.assertEqual(simple.parameters[7].locations[0].register, "x7")
        self.assertEqual(simple.parameters[8].locations[0].stack_offset, 0)
        self.assertEqual(simple.parameters[9].locations[0].register, "v0")

        record = analyzer.type_database.structure(
            "LargeRecord",
            [("one", "uint64_t"), ("two", "uint64_t"), ("three", "uint64_t")],
        )
        aggregate = analyzer.set_prototype(
            0x1000,
            FunctionSignature(
                "LargeRecord",
                (FunctionParameter("value", "LargeRecord"),),
                "inferred",
            ),
        )
        self.assertTrue(aggregate.hidden_return)
        self.assertEqual(aggregate.hidden_return_location.register, "x8")
        self.assertEqual(aggregate.return_locations, ())
        self.assertTrue(aggregate.parameters[0].locations[0].indirect)
        self.assertEqual(aggregate.parameters[0].locations[0].register, "x0")
        self.assertEqual(analyzer.type_database.resolve("LargeRecord"), record)

    def test_aapcs64_big_endian_join_piece_order(self) -> None:
        analyzer = self.analyze(bytes.fromhex("d2800020d65f03c0"), "aarch64_be")
        signature = FunctionSignature(
            "Pair16",
            (FunctionParameter("value", "Pair16"),),
            "inferred",
        )
        analyzer.type_database.structure(
            "Pair16", [("high", "uint64_t"), ("low", "uint64_t")]
        )
        resolved = analyzer.set_prototype(0x1000, signature)
        self.assertEqual(
            [
                (piece.register, piece.value_offset)
                for piece in resolved.parameters[0].locations
            ],
            [("x0", 8), ("x1", 0)],
        )

    def test_arm_mapping_symbol_selects_thumb_and_recovers_return(self) -> None:
        code = bytes.fromhex("00bf 0048 7047")  # Thumb NOP; LDR literal; BX LR
        section = Section(".text", 0x2000, len(code), 0, code, executable=True)
        image = BinaryImage(
            path=self.path,
            raw=code,
            format_name="ELF",
            architecture="arm",
            bits=32,
            image_base=0x2000,
            entrypoint=0x2000,
            sections=[section],
            symbols=[Symbol("$t", 0x2000, kind="mapping")],
            imports=[],
            exports=[],
            libraries=[],
        )
        analyzer = Analyzer(image)
        self.assertTrue(all(item.thumb for item in analyzer.instructions.values()))
        self.assertEqual(
            [item.mnemonic for item in analyzer.iter_instructions()],
            ["nop", "ldr", "bx"],
        )
        self.assertEqual(analyzer.instructions[0x2002].memory_references, (0x2004,))
        self.assertTrue(analyzer.functions[0x2000].instructions[-1].is_return)
        pcode = analyzer.translate_sleigh(0x2000, 1)
        self.assertTrue(pcode[0].translated, pcode[0].error)
        self.assertEqual(pcode[0].length, 2)

    def test_lief_mapping_symbols_drive_thumb_and_data_regions(self) -> None:
        self.path.write_bytes(_minimal_elf_arm_with_mappings())
        image = BinaryImage.load(self.path)
        self.assertEqual(image.arm_float_abi, "hard")
        mapping_names = [
            symbol.name for symbol in image.symbols if symbol.name in {"$t", "$d"}
        ]
        self.assertEqual(mapping_names, ["$t", "$d", "$t"])
        analyzer = Analyzer(image)
        self.assertEqual(analyzer.instruction_addresses, [0x6000, 0x6004])
        self.assertEqual(analyzer.instructions[0x6000].mnemonic, "nop")
        self.assertTrue(analyzer.instructions[0x6000].thumb)
        self.assertEqual(analyzer.instructions[0x6004].mnemonic, "bx")
        self.assertTrue(analyzer.instructions[0x6004].thumb)
        self.assertEqual(analyzer.functions[0x6004].name, "after_literal")

    def test_elf_data_mapping_symbols_skip_literal_regions(self) -> None:
        code = bytes.fromhex("00bf 7047 7047")
        section = Section(".text", 0x6000, len(code), 0, code, executable=True)
        image = BinaryImage(
            path=self.path,
            raw=code,
            format_name="ELF",
            architecture="arm",
            bits=32,
            image_base=0x6000,
            entrypoint=0x6000,
            sections=[section],
            symbols=[
                Symbol("$t", 0x6000, kind="mapping"),
                Symbol("$d", 0x6002, kind="mapping"),
                Symbol("$t", 0x6004, kind="mapping"),
                Symbol("after_literal", 0x6004, kind="function"),
            ],
            imports=[],
            exports=[],
            libraries=[],
        )
        analyzer = Analyzer(image)
        self.assertEqual(analyzer.instruction_addresses, [0x6000, 0x6004])
        self.assertEqual(analyzer.instructions[0x6000].mnemonic, "nop")
        self.assertEqual(analyzer.instructions[0x6004].mnemonic, "bx")
        self.assertEqual(analyzer.functions[0x6004].name, "after_literal")

    def test_raw_thumb_mode_and_big_endian_aliases(self) -> None:
        analyzer = self.analyze(bytes.fromhex("00bf7047"), "thumb")
        self.assertEqual(analyzer.image.architecture, "arm_thumb")
        self.assertEqual(
            [item.mnemonic for item in analyzer.iter_instructions()], ["nop", "bx"]
        )
        self.assertTrue(all(item.thumb for item in analyzer.instructions.values()))
        self.assertTrue(analyzer.translate_sleigh(0x1000, 1)[0].translated)

        self.path.write_bytes(bytes.fromhex("e3a00001e12fff1e"))
        big_endian = Analyzer(
            BinaryImage.load(self.path, raw_arch="armeb", base=0x4000)
        )
        self.assertEqual(big_endian.image.architecture, "arm_be")
        self.assertEqual(
            [item.mnemonic for item in big_endian.iter_instructions()], ["mov", "bx"]
        )

    def test_real_sleigh_translation_for_arm_thumb_and_aarch64(self) -> None:
        arm = SleighTranslator(32, "arm")
        thumb = arm.translate_instruction(
            bytes.fromhex("00bf"), 0x3000, mnemonic="nop", expected_length=2, thumb=True
        )
        self.assertTrue(thumb.translated, thumb.error)
        self.assertEqual(thumb.length, 2)

        arm_be = SleighTranslator(32, "arm_be")
        translated_be_arm = arm_be.translate_instruction(
            bytes.fromhex("e3a00001"), 0x3800, mnemonic="mov", op_str="r0, #1"
        )
        self.assertTrue(translated_be_arm.translated, translated_be_arm.error)

        aarch64 = SleighTranslator(64, "aarch64")
        translated = aarch64.translate_instruction(
            bytes.fromhex("200080d2"), 0x4000, mnemonic="mov", op_str="x0, #1"
        )
        self.assertTrue(translated.translated, translated.error)
        self.assertIn("COPY", translated.operation_names)
        self.assertIn("x0", aarch64.registers)

        big_endian = SleighTranslator(64, "aarch64_be")
        translated_be = big_endian.translate_instruction(
            bytes.fromhex("d2800020"), 0x5000, mnemonic="mov", op_str="x0, #1"
        )
        self.assertTrue(translated_be.translated, translated_be.error)

    def test_lief_machine_names_cover_arm_families(self) -> None:
        from types import SimpleNamespace
        from minighidra.image import (
            LoadError,
            _detect_architecture,
            _normalize_architecture,
        )

        self.assertEqual(_normalize_architecture("arm64-v8a"), ("aarch64", 64))
        with self.assertRaises(LoadError):
            _normalize_architecture("armv8a")
        self.assertEqual(
            _detect_architecture(
                SimpleNamespace(header=SimpleNamespace(machine_type="EM_ARM")), "ELF"
            ),
            ("arm", 32),
        )
        self.assertEqual(
            _detect_architecture(
                SimpleNamespace(header=SimpleNamespace(machine="ARMNT")), "PE"
            ),
            ("arm_thumb", 32),
        )
        self.assertEqual(
            _detect_architecture(
                SimpleNamespace(header=SimpleNamespace(machine_type="AARCH64")), "ELF"
            ),
            ("aarch64", 64),
        )
        self.assertEqual(
            _detect_architecture(
                SimpleNamespace(header=SimpleNamespace(machine="ARM64")), "PE"
            ),
            ("aarch64", 64),
        )

    def test_cli_exposes_arm_sleigh_translation(self) -> None:
        analyzer = self.analyze(bytes.fromhex("200080d2c0035fd6"), "aarch64")
        image = analyzer.image
        console = Console(image, ProjectState(), self.path.with_suffix(".json"))
        output = io.StringIO()
        with redirect_stdout(output):
            console.execute("pcode 0x1000 1")
        self.assertIn("0x1000: mov", output.getvalue())
        self.assertIn("IMARK", output.getvalue())

        self.path.write_bytes(bytes.fromhex("0100a0e31eff2fe1"))
        output = io.StringIO()
        with redirect_stdout(output):
            exit_code = main(
                [
                    str(self.path),
                    "--raw-arch",
                    "arm",
                    "--arm-float-abi",
                    "soft",
                    "--base",
                    "0x1000",
                    "--command",
                    "info",
                ]
            )
        self.assertEqual(exit_code, 0)
        self.assertIn("ABI float ARM : soft", output.getvalue())

    def test_apk_and_xapk_select_native_arm_elf_members(self) -> None:
        elf = _minimal_elf(64, 183, bytes.fromhex("200080d2c0035fd6"), 0x1000)

        def make_zip(entries: dict[str, bytes]) -> bytes:
            output = io.BytesIO()
            with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
                for name, data in entries.items():
                    archive.writestr(name, data)
            return output.getvalue()

        self.path.write_bytes(make_zip({"lib/arm64-v8a/libgame.so": elf}))
        apk_image = BinaryImage.load(self.path)
        self.assertEqual(apk_image.architecture, "aarch64")
        self.assertEqual(apk_image.container_member, "lib/arm64-v8a/libgame.so")
        self.assertEqual(len(Analyzer(apk_image).instructions), 2)

        base_apk = make_zip({"lib/arm64-v8a/libbase.so": elf})
        split_apk = make_zip({"lib/arm64-v8a/libgame.so": elf})
        self.path.write_bytes(
            make_zip(
                {
                    "base.apk": base_apk,
                    "config.arm64_v8a.apk": split_apk,
                    "manifest.json": b"{}",
                }
            )
        )
        with self.assertRaisesRegex(ValueError, "varias bibliotecas"):
            BinaryImage.load(self.path)
        split_image = BinaryImage.load(
            self.path, archive_member="config.arm64_v8a.apk!lib/arm64-v8a/libgame.so"
        )
        self.assertEqual(
            split_image.container_member,
            "config.arm64_v8a.apk!lib/arm64-v8a/libgame.so",
        )
        self.assertEqual(
            split_image.sha256,
            BinaryImage.load(self.path, archive_member="libgame.so").sha256,
        )

    def test_lief_loads_minimal_elf_arm32_and_aarch64(self) -> None:
        samples = (
            (32, 40, bytes.fromhex("0100a0e31eff2fe1"), "arm", False),
            (64, 183, bytes.fromhex("200080d2c0035fd6"), "aarch64", False),
            (32, 40, bytes.fromhex("e3a00001e12fff1e"), "arm_be", True),
            # ELF BE: el loader de Ghidra 12.2 lee las palabras de
            # codigo como little-endian en fichero (verificado en vivo:
            # con palabras ya en orden BE el resultado es
            # halt_baddata; zig emite aarch64_be asi). Por eso la
            # muestra lleva las palabras en orden LE.
            (64, 183, bytes.fromhex("200080d2c0035fd6"), "aarch64_be", True),
        )
        for bits, machine, code, expected_arch, big_endian in samples:
            with self.subTest(architecture=expected_arch):
                self.path.write_bytes(
                    _minimal_elf(bits, machine, code, 0x1000, big_endian)
                )
                image = BinaryImage.load(self.path)
                self.assertEqual(image.architecture, expected_arch)
                self.assertEqual(image.entrypoint, 0x1000)
                analyzer = Analyzer(image)
                self.assertEqual(len(analyzer.instructions), 2)
                self.assertEqual(len(analyzer.functions), 1)
                self.assertTrue(analyzer.functions[0x1000].instructions[-1].is_return)

    def test_lief_loads_armnt_pe_as_thumb_and_arm64_pe(self) -> None:
        if is_pypy_runtime():
            self.skipTest(
                "PE requiere LIEF real (sin rueda para PyPy; el shim es solo ELF)"
            )
        samples = (
            (32, 0x01C4, bytes.fromhex("00bf7047"), "arm_thumb", 0x401000),
            (64, 0xAA64, bytes.fromhex("200080d2c0035fd6"), "aarch64", 0x140001000),
        )
        for bits, machine, code, expected_arch, expected_entry in samples:
            with self.subTest(architecture=expected_arch):
                self.path.write_bytes(_minimal_pe(bits, machine, code))
                image = BinaryImage.load(self.path)
                self.assertEqual(image.architecture, expected_arch)
                self.assertEqual(image.entrypoint, expected_entry)
                if bits == 64:
                    self.assertEqual(image.pe_exception_function_ranges, [])
                analyzer = Analyzer(image)
                self.assertEqual(len(analyzer.instructions), 2)
                self.assertEqual(len(analyzer.functions), 1)
                self.assertTrue(
                    analyzer.functions[expected_entry].instructions[-1].is_return
                )
                if bits == 32:
                    self.assertTrue(
                        all(item.thumb for item in analyzer.instructions.values())
                    )


def _minimal_pe(bits: int, machine: int, code: bytes) -> bytes:
    """Build a tiny PE image sufficient to exercise LIEF's machine/section APIs."""
    optional_size = 240 if bits == 64 else 224
    image_base = 0x140000000 if bits == 64 else 0x400000
    optional = bytearray(optional_size)
    struct.pack_into("<H", optional, 0, 0x20B if bits == 64 else 0x10B)
    struct.pack_into("<II", optional, 16, 0x1000, 0x1000)
    if bits == 64:
        struct.pack_into("<Q", optional, 24, image_base)
        directories_offset = 108
    else:
        struct.pack_into("<I", optional, 28, image_base)
        directories_offset = 92
    struct.pack_into("<II", optional, 32, 0x1000, 0x200)
    struct.pack_into("<II", optional, 56, 0x2000, 0x200)
    struct.pack_into("<HH", optional, 68, 3, 0)
    struct.pack_into("<I", optional, directories_offset, 16)
    dos = bytearray(128)
    dos[:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 128)
    coff = struct.pack("<HHIIIHH", machine, 1, 0, 0, 0, optional_size, 0x22)
    section = struct.pack(
        "<8sIIIIIIHHI",
        b".text" + bytes(3),
        len(code),
        0x1000,
        len(code),
        0x200,
        0,
        0,
        0,
        0,
        0x60000020,
    )
    headers = bytes(dos) + b"PE" + bytes(2) + coff + bytes(optional) + section
    return headers + bytes(0x200 - len(headers)) + code


def _minimal_elf_arm_with_mappings() -> bytes:
    """Build ARM ELF with local $t/$d mapping symbols and a Thumb function."""
    code = bytes.fromhex("00bf70477047")
    entry = 0x6000
    ident = b"\x7fELF" + bytes((1, 1, 1)) + bytes(9)
    section_names = b"\0.text\0.strtab\0.symtab\0.shstrtab\0"
    string_table = b"\0$t\0$d\0after_literal\0"
    text_offset = 52 + 32
    string_offset = text_offset + len(code)
    symbol_offset = (string_offset + len(string_table) + 3) & ~3
    section_names_offset = symbol_offset + 5 * 16
    section_offset = (section_names_offset + len(section_names) + 3) & ~3
    header = struct.pack(
        "<16sHHIIIIIHHHHHH",
        ident,
        2,
        40,
        1,
        entry,
        52,
        section_offset,
        0x05000400,
        52,
        32,
        1,
        40,
        5,
        4,
    )
    program = struct.pack(
        "<IIIIIIII",
        1,
        text_offset,
        entry,
        entry,
        len(code),
        len(code),
        5,
        2,
    )
    symbols = [bytes(16)]
    for name_offset, address, symbol_info in (
        (1, entry, 0),
        (4, entry + 2, 0),
        (1, entry + 4, 0),
        (7, entry + 4, 0x12),
    ):
        symbols.append(
            struct.pack("<IIIBBH", name_offset, address, 0, symbol_info, 0, 1)
        )
    section_headers = b"".join(
        (
            bytes(40),
            struct.pack(
                "<IIIIIIIIII", 1, 1, 6, entry, text_offset, len(code), 0, 0, 2, 0
            ),
            struct.pack(
                "<IIIIIIIIII",
                7,
                3,
                0,
                0,
                string_offset,
                len(string_table),
                0,
                0,
                1,
                0,
            ),
            struct.pack(
                "<IIIIIIIIII",
                15,
                2,
                0,
                0,
                symbol_offset,
                len(symbols) * 16,
                2,
                1,
                4,
                16,
            ),
            struct.pack(
                "<IIIIIIIIII",
                23,
                3,
                0,
                0,
                section_names_offset,
                len(section_names),
                0,
                0,
                1,
                0,
            ),
        )
    )
    symbol_bytes = b"".join(symbols)
    result = bytearray(section_offset + len(section_headers))
    result[: len(header)] = header
    result[52 : 52 + len(program)] = program
    result[text_offset : text_offset + len(code)] = code
    result[string_offset : string_offset + len(string_table)] = string_table
    result[symbol_offset : symbol_offset + len(symbol_bytes)] = symbol_bytes
    result[section_names_offset : section_names_offset + len(section_names)] = (
        section_names
    )
    result[section_offset:] = section_headers
    return bytes(result)


def _minimal_elf(
    bits: int,
    machine: int,
    code: bytes,
    entry: int,
    big_endian: bool = False,
    arm_float_abi: str | None = None,
) -> bytes:
    """Build a tiny executable ELF with one executable .text section."""
    shstrtab = bytes.fromhex("002e74657874002e736873747274616200")
    arm_flags = 0x05000000 if machine == 40 else 0
    if arm_float_abi == "hard":
        arm_flags |= 0x400
    elif arm_float_abi == "soft":
        arm_flags |= 0x200
    elif arm_float_abi is not None:
        raise ValueError("arm_float_abi must be 'hard', 'soft', or None")
    byte_order = ">" if big_endian else "<"
    elf_data = 2 if big_endian else 1
    elf_class = 1 if bits == 32 else 2
    ident = bytes((0x7F, 0x45, 0x4C, 0x46, elf_class, elf_data, 1)) + bytes(9)
    if bits == 32:
        header_size, phdr_size, shdr_size, alignment = 52, 32, 40, 4
        text_offset = header_size + phdr_size
        names_offset = text_offset + len(code)
        shoff = (names_offset + len(shstrtab) + alignment - 1) & ~(alignment - 1)
        header = struct.pack(
            byte_order + "16sHHIIIIIHHHHHH",
            ident,
            2,
            machine,
            1,
            entry,
            header_size,
            shoff,
            arm_flags,
            header_size,
            phdr_size,
            1,
            shdr_size,
            3,
            2,
        )
        program = struct.pack(
            byte_order + "IIIIIIII",
            1,
            text_offset,
            entry,
            entry,
            len(code),
            len(code),
            5,
            4,
        )
        sections = b"".join(
            (
                bytes(shdr_size),
                struct.pack(
                    byte_order + "IIIIIIIIII",
                    1,
                    1,
                    6,
                    entry,
                    text_offset,
                    len(code),
                    0,
                    0,
                    4,
                    0,
                ),
                struct.pack(
                    byte_order + "IIIIIIIIII",
                    7,
                    3,
                    0,
                    0,
                    names_offset,
                    len(shstrtab),
                    0,
                    0,
                    1,
                    0,
                ),
            )
        )
    else:
        header_size, phdr_size, shdr_size, alignment = 64, 56, 64, 8
        text_offset = header_size + phdr_size
        names_offset = text_offset + len(code)
        shoff = (names_offset + len(shstrtab) + alignment - 1) & ~(alignment - 1)
        header = struct.pack(
            byte_order + "16sHHIQQQIHHHHHH",
            ident,
            2,
            machine,
            1,
            entry,
            header_size,
            shoff,
            0,
            header_size,
            phdr_size,
            1,
            shdr_size,
            3,
            2,
        )
        program = struct.pack(
            byte_order + "IIQQQQQQ",
            1,
            5,
            text_offset,
            entry,
            entry,
            len(code),
            len(code),
            4,
        )
        sections = b"".join(
            (
                bytes(shdr_size),
                struct.pack(
                    byte_order + "IIQQQQIIQQ",
                    1,
                    1,
                    6,
                    entry,
                    text_offset,
                    len(code),
                    0,
                    0,
                    4,
                    0,
                ),
                struct.pack(
                    byte_order + "IIQQQQIIQQ",
                    7,
                    3,
                    0,
                    0,
                    names_offset,
                    len(shstrtab),
                    0,
                    0,
                    1,
                    0,
                ),
            )
        )
    content = bytearray(shoff + len(sections))
    content[: len(header)] = header
    content[header_size : header_size + len(program)] = program
    content[text_offset : text_offset + len(code)] = code
    content[names_offset : names_offset + len(shstrtab)] = shstrtab
    content[shoff : shoff + len(sections)] = sections
    return bytes(content)


class CbranchConditionCollapseTests(unittest.TestCase):
    """ArmArtifactsBuilder._collapse_bool: Ghidra's comparison rule chain.

    ``RuleSub2Add`` + ``RuleEqual2Zero`` (``(a - b) ==/!= 0 => a ==/!= b``),
    ``RuleBoolNegate`` (``!(A < B) => B >= A``) and ``RuleLessNotEqual``
    (``BOOL_AND[(s)lessequal, notequal] => (s)less``) composed bottom-up on
    the CBRANCH condition tree.
    """

    def setUp(self):
        from minighidra.arm_print import ArmArtifactsBuilder

        self.art = object.__new__(ArmArtifactsBuilder)
        self.a = _var("a", 32)
        self.b = _var("b", 32)

    def test_rule_equal2zero_folds_sub_compare_zero(self):
        sub = _binary("sub", self.a, self.b, 32)
        node = _binary("ne", sub, _const(0, 8), 1)
        folded = self.art._collapse_bool(node)
        self.assertEqual(folded.kind, "op")
        self.assertEqual(folded.value, "ne")
        self.assertEqual(folded.args[0], self.a)
        self.assertEqual(folded.args[1], self.b)

    def test_rule_boolnegate_flips_ordered_comparison(self):
        less = _binary("ult", self.a, self.b, 1)
        node = _unary("boolnot", less, 1)
        folded = self.art._collapse_bool(node)
        self.assertEqual(folded.value, "ule")
        self.assertEqual(folded.args[0], self.b)
        self.assertEqual(folded.args[1], self.a)

    def test_rule_lessnotequal_sees_through_boolean_wrappers(self):
        le = _binary("ule", _const(97, 8), self.a, 1)
        ne = _binary("ne", self.a, _const(97, 32), 1)
        node = _binary(
            "land", _zero_extend(le, 8), _zero_extend(ne, 8), 1
        )
        folded = self.art._collapse_bool(node)
        self.assertEqual(folded.value, "ult")
        self.assertEqual(folded.args[0], _const(97, 8))
        self.assertEqual(folded.args[1], self.a)

    def test_full_bhi_flag_expansion_collapses_to_one_compare(self):
        # cmp w8, #0x61; b.hi ->  BOOL_AND(LE(0x61, x),
        #     BOOL_NEGATE(EQ(SUB(x, 0x61), 0)))  =>  0x61 < x
        inner = _binary("add", _var("param_2", 32), _const(2, 32), 32)
        le = _binary("ule", _const(97, 8), inner, 1)
        sub = _binary("sub", inner, _const(97, 32), 32)
        eq = _binary("eq", sub, _const(0, 8), 1)
        ne = _unary("boolnot", eq, 1)
        node = _binary(
            "land", _zero_extend(le, 8), _zero_extend(ne, 8), 1
        )
        folded = self.art._collapse_bool(node)
        self.assertEqual(folded.value, "ult")
        self.assertEqual(folded.args[0], _const(97, 8))
        self.assertEqual(folded.args[1], inner)

    def test_rule_lessnotequal_signed_variant(self):
        le = _binary("sle", self.a, self.b, 1)
        ne = _binary("ne", self.b, self.a, 1)
        node = _binary("land", le, ne, 1)
        folded = self.art._collapse_bool(node)
        self.assertEqual(folded.value, "slt")
        self.assertEqual(folded.args[0], self.a)
        self.assertEqual(folded.args[1], self.b)


class RuleLessNotEqualPoolTests(unittest.TestCase):
    """RuleLessNotEqual must fire on BOOL_AND (Ghidra's CPUI_BOOL_AND
    opcode list); the port used to register INT_AND and could never see a
    real boolean conjunction."""

    def test_bool_and_of_lessequal_and_notequal_becomes_less(self):
        from minighidra.paramid import PcodeLikeGraph, PcodeOp, PcodeVarnode
        from minighidra.rule import ActionPool, RuleLessNotEqual

        data = PcodeLikeGraph()
        data.nodes = [
            PcodeVarnode(0, "x", 32, "register"),
            PcodeVarnode(1, "y", 32, "register"),
            PcodeVarnode(2, "le", 1, "unique"),
            PcodeVarnode(3, "ne", 1, "unique"),
            PcodeVarnode(4, "and", 1, "unique"),
        ]
        data.ops = [
            PcodeOp("INT_LESSEQUAL", (0, 1), output=2, address=0x1000),
            PcodeOp("INT_NOTEQUAL", (1, 0), output=3, address=0x1004),
            PcodeOp("BOOL_AND", (2, 3), output=4, address=0x1008),
        ]
        data._definitions = {2: 0, 3: 1, 4: 2}
        pool = ActionPool("analysis", "test")
        pool.add_rule(RuleLessNotEqual("analysis"))
        self.assertIn("BOOL_AND", pool.rules_by_op)
        pool.apply(data)
        result = data.get_def(4)
        self.assertEqual(result.opcode, "INT_LESS")
        self.assertEqual(result.inputs, (0, 1))

    def test_rule_lessequal_or_of_less_and_equal_becomes_lessequal(self):
        from minighidra.paramid import PcodeLikeGraph, PcodeOp, PcodeVarnode
        from minighidra.rule import ActionPool, RuleLessEqual

        data = PcodeLikeGraph()
        data.nodes = [
            PcodeVarnode(0, "x", 32, "register"),
            PcodeVarnode(1, "y", 32, "register"),
            PcodeVarnode(2, "lt", 1, "unique"),
            PcodeVarnode(3, "eq", 1, "unique"),
            PcodeVarnode(4, "or", 1, "unique"),
        ]
        data.ops = [
            PcodeOp("INT_LESS", (0, 1), output=2, address=0x2000),
            PcodeOp("INT_EQUAL", (1, 0), output=3, address=0x2004),
            PcodeOp("BOOL_OR", (2, 3), output=4, address=0x2008),
        ]
        data._definitions = {2: 0, 3: 1, 4: 2}
        pool = ActionPool("analysis", "test")
        pool.add_rule(RuleLessEqual("analysis"))
        self.assertIn("BOOL_OR", pool.rules_by_op)
        pool.apply(data)
        result = data.get_def(4)
        self.assertEqual(result.opcode, "INT_LESSEQUAL")
        self.assertEqual(result.inputs, (0, 1))

    def test_rule_lessequal_or_with_notequal_collapses_to_notequal(self):
        from minighidra.paramid import PcodeLikeGraph, PcodeOp, PcodeVarnode
        from minighidra.rule import ActionPool, RuleLessEqual

        data = PcodeLikeGraph()
        data.nodes = [
            PcodeVarnode(0, "x", 32, "register"),
            PcodeVarnode(1, "y", 32, "register"),
            PcodeVarnode(2, "lt", 1, "unique"),
            PcodeVarnode(3, "ne", 1, "unique"),
            PcodeVarnode(4, "or", 1, "unique"),
        ]
        data.ops = [
            PcodeOp("INT_LESS", (0, 1), output=2, address=0x3000),
            PcodeOp("INT_NOTEQUAL", (0, 1), output=3, address=0x3004),
            PcodeOp("BOOL_OR", (3, 2), output=4, address=0x3008),
        ]
        data._definitions = {2: 0, 3: 1, 4: 2}
        pool = ActionPool("analysis", "test")
        pool.add_rule(RuleLessEqual("analysis"))
        pool.apply(data)
        result = data.get_def(4)
        self.assertEqual(result.opcode, "COPY")
        self.assertEqual(result.inputs, (3,))


class ArmSignatureWidthTests(unittest.TestCase):
    """Ghidra DataTypeAnalysis widths for ARM parameter/return slots.

    A slot only read through its w-register half is a 4-byte parameter and
    a 4-byte return, not the register-bank word.  The AArch64 bytes below
    were assembled with keystone and verified against real Ghidra 12.2
    output (``uint a64_compare_hi(int param_1)``).
    """

    def test_w_register_reads_infer_32bit_types(self):
        import sys
        import tempfile
        from pathlib import Path

        sys.path.insert(
            0, str(Path(__file__).resolve().parent.parent / "tools")
        )
        from make_elf import build_elf

        # add w8, w0, #2 ; cmp w8, #0x61 ; b.hi +0x10 ;
        # mov w0, w8 ; ret ; nop ; mov w0, #0 ; ret
        code = bytes.fromhex(
            "080800111f85017188000054e003082ac0035fd61f2003d500008052c0035fd6"
        )
        elf = build_elf("aarch64", 0x1000, [("f_hi", code, False)])
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "f.elf"
            path.write_bytes(elf)
            a = Analyzer(BinaryImage.load(path))
            fn = a.functions.get(0x1000)
            self.assertIsNotNone(fn)
            text = a.print_function(fn)
            # Verdad Ghidra 12.2: `uint a64_compare_hi(int param_1)` -- el
            # parametro usado en INT_ADD con signo es `int`, no `uint32_t`.
            self.assertIn("int f_hi(int param_1)", text)


if __name__ == "__main__":
    unittest.main()
