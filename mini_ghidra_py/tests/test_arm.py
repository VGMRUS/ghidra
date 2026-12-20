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
)
from minighidra.cli import Console, build_parser, main
from minighidra.model import Instruction, Section, Symbol
from minighidra.typesys import TypeDatabase
from minighidra.image import _collect_pe_exception_function_ranges
from minighidra.arm_backend import (
    _discover_aarch64_windows_helpers,
    _recover_functions,
    _recover_thumb_switch_callfixups,
)
from minighidra.ssa import _register_family


class ArmSupportTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "firmware.bin"

    def tearDown(self) -> None:
        self.temp.cleanup()

    def analyze(self, code: bytes, architecture: str, base: int = 0x1000) -> Analyzer:
        self.path.write_bytes(code)
        return Analyzer(BinaryImage.load(self.path, raw_arch=architecture, base=base))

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
        for operation in (
            lambda: analyzer.pseudocode(function),
            lambda: analyzer.print_function(function),
            lambda: analyzer.infer_prototype(function),
        ):
            with self.assertRaises(NotImplementedError):
                operation()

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
        with self.assertRaisesRegex(NotImplementedError, "variádicos"):
            arm.set_prototype(
                0x1000,
                FunctionSignature("void", float_args[:1], "inferred", variadic=True),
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

        str_lr_code = bytes.fromhex("1eff2fe1 04e02de5 0100a0e3 011080e2 1eff2fe1")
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
        for abi, expected_profile in (("hard", "aapcs"), ("soft", "aapcs_softfp")):
            self.path.write_bytes(_minimal_elf(32, 40, code, 0x1000, arm_float_abi=abi))
            image = BinaryImage.load(self.path)
            self.assertEqual(image.arm_float_abi, abi)
            analyzer = Analyzer(image)
            function = analyzer.functions[0x1000]
            self.assertEqual(
                calling_convention_for(analyzer, function).name, expected_profile
            )
            resolved = analyzer.set_prototype(0x1000, signature)
            self.assertEqual(resolved.calling_convention, expected_profile)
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
            (64, 183, bytes.fromhex("d2800020d65f03c0"), "aarch64_be", True),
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


if __name__ == "__main__":
    unittest.main()
