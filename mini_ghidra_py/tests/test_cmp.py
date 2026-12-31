"""Modo CMP: comparación diferencial contra la verdad de Ghidra."""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from minighidra.analysis import Analyzer
from minighidra.compare import (
    CmpCase,
    compare_texts,
    format_report,
    format_summary,
    load_reference,
    normalize,
    run_cmp,
)
from minighidra.image import BinaryImage

REPO_ROOT = Path(__file__).resolve().parent.parent
ARM_CORPUS = REPO_ROOT / "evidence" / "arm" / "corpus.elf"
ARM_LIVE = REPO_ROOT / "evidence" / "arm" / "corpus_live.json"
S32_SPEC = REPO_ROOT / "evidence" / "s32" / "s32_holdout.json"


class CompareTextsTests(unittest.TestCase):
    def test_whitespace_only_difference_is_exact(self) -> None:
        exact, sig, body = compare_texts(
            "int f(int a,int b) { return a+b; }",
            "int f(int a, int b) { return a + b; }",
        )
        self.assertTrue((exact, sig, body) == (True, True, True))

    def test_duplicated_prototype_like_arm_live(self) -> None:
        # corpus_live.json repite el prototipo: `proto; proto { body }`.
        exact, sig, body = compare_texts(
            "long add3(long param_1); long add3(long param_1) { return param_1; }",
            "long add3(long param_1) { return param_1; }",
        )
        self.assertTrue((exact, sig, body) == (True, True, True))

    def test_sig_and_body_differences_are_separate(self) -> None:
        exact, sig, body = compare_texts(
            "long f(long a) { return a; }",
            "long f(long a, long b) { return a; }",
        )
        self.assertFalse(exact)
        self.assertFalse(sig)
        self.assertTrue(body)
        exact, sig, body = compare_texts(
            "long f(long a) { return a; }",
            "long f(long a) { return a + 1; }",
        )
        self.assertFalse(exact)
        self.assertTrue(sig)
        self.assertFalse(body)

    def test_normalize_strips_comments(self) -> None:
        self.assertEqual(normalize("int /* x */ f(void) { /* y */ }"), "int f(void) { }")


class LoadReferenceTests(unittest.TestCase):
    def test_dict_of_strings(self) -> None:
        cases = load_reference({"f": "long f(void) { return 1; }"})
        self.assertEqual(cases[0].truth, "long f(void) { return 1; }")
        self.assertIsNone(cases[0].hex)

    def test_dict_of_fixture_objects(self) -> None:
        cases = load_reference(
            {"c1": {"ghidra": "int entry(void) { return 1; }", "arch": "x86",
                    "hex": "b801000000c3", "symbol": "entry"}}
        )
        self.assertEqual(cases[0].arch, "x86")
        self.assertEqual(cases[0].hex, "b801000000c3")
        self.assertEqual(cases[0].symbol, "entry")

    def test_list_format(self) -> None:
        cases = load_reference([{"name": "f", "truth": "long f(void) { return 1; }"}])
        self.assertEqual(cases[0].name, "f")


class BinaryModeTests(unittest.TestCase):
    def test_arm_corpus_all_identical(self) -> None:
        if not (ARM_CORPUS.exists() and ARM_LIVE.exists()):
            self.skipTest("corpus ARM no disponible")
        events: list[float] = []
        analyzer = Analyzer(BinaryImage.load(str(ARM_CORPUS)))
        results = run_cmp(
            load_reference(str(ARM_LIVE)),
            analyzer=analyzer,
            progress=lambda pct, phase, detail: events.append(pct),
        )
        self.assertEqual(len(results), 47)
        self.assertTrue(all(r.verdict == "IDENTICO" for r in results))
        self.assertEqual(format_summary(results), "EXACT 47/47 sig 47/47 body 47/47")
        self.assertEqual(events[-1], 100.0)
        report = format_report(results)
        self.assertIn("\tIDENTICO\t", report)
        self.assertTrue(report.rstrip().endswith("EXACT 47/47 sig 47/47 body 47/47"))

    def test_missing_symbol_is_no_func(self) -> None:
        if not ARM_CORPUS.exists():
            self.skipTest("corpus ARM no disponible")
        analyzer = Analyzer(BinaryImage.load(str(ARM_CORPUS)))
        results = run_cmp(
            [CmpCase(name="no_existe_esta", truth="long no_existe_esta(void) { return 0; }")],
            analyzer=analyzer,
        )
        self.assertEqual(results[0].verdict, "NO-FUNC")


class FixtureModeTests(unittest.TestCase):
    def test_s32_first_case_identical_and_wrong_truth_differs(self) -> None:
        if not S32_SPEC.exists():
            self.skipTest("spec s32 no disponible")
        cases = load_reference(str(S32_SPEC))[:1]
        self.assertEqual(cases[0].name, "h_add_edx_slot2")
        wrong = CmpCase(
            name="truco",
            truth="long processEntry entry(void) { return 0; }",
            arch=cases[0].arch,
            hex=cases[0].hex,
            symbol=cases[0].symbol,
        )
        results = run_cmp([cases[0], wrong])
        self.assertEqual(results[0].verdict, "IDENTICO")
        self.assertEqual(results[1].verdict, "DIFIERE")
        self.assertIn("processEntry entry", results[0].mini)


class CliCmpTests(unittest.TestCase):
    def test_main_cmp_flag_returns_zero_on_arm_corpus(self) -> None:
        if not (ARM_CORPUS.exists() and ARM_LIVE.exists()):
            self.skipTest("corpus ARM no disponible")
        from minighidra.cli import main

        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            result = main([str(ARM_CORPUS), "--cmp", str(ARM_LIVE)])
        self.assertEqual(result, 0)
        self.assertIn("EXACT 47/47", stdout.getvalue())

    def test_main_cmp_flag_returns_one_when_differs(self) -> None:
        if not (ARM_CORPUS.exists() and ARM_LIVE.exists()):
            self.skipTest("corpus ARM no disponible")
        from minighidra.cli import main

        live = json.loads(ARM_LIVE.read_text())
        first = next(iter(live))
        live[first] = "long roto(void) { return 0; }"
        with tempfile.TemporaryDirectory() as tmp:
            ref = Path(tmp) / "ref.json"
            ref.write_text(json.dumps({first: live[first]}))
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                result = main([str(ARM_CORPUS), "--cmp", str(ref)])
        self.assertEqual(result, 1)
        self.assertIn("DIFIERE", stdout.getvalue())

    def test_console_cmp_command_writes_report_file(self) -> None:
        if not (ARM_CORPUS.exists() and ARM_LIVE.exists()):
            self.skipTest("corpus ARM no disponible")
        from minighidra.cli import Console
        from minighidra.project import ProjectState

        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "informe.cmp.txt"
            image = BinaryImage.load(str(ARM_CORPUS))
            console = Console(image, ProjectState(), Path(tmp) / "proj.json")
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                console.execute(f"cmp {ARM_LIVE} --output {out}")
            self.assertIn("EXACT 47/47", stdout.getvalue())
            report = out.read_text()
            self.assertIn("IDENTICO", report)
            self.assertIn("ghidra:", report)
            self.assertIn("mini  :", report)


if __name__ == "__main__":
    unittest.main()
