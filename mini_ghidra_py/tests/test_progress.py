"""Informes de progreso porcentual para procesos largos."""

from __future__ import annotations

import io
import unittest
from pathlib import Path

from minighidra.analysis import Analyzer
from minighidra.image import BinaryImage
from minighidra.progress import (
    ProgressTracker,
    StderrProgress,
    coerce_progress,
    iter_progress,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
ARM_CORPUS = REPO_ROOT / "evidence" / "arm" / "corpus.elf"


class TrackerMathTests(unittest.TestCase):
    def test_weighted_phases_and_finish(self) -> None:
        events: list[tuple[float, str, str]] = []
        tracker = ProgressTracker(
            lambda pct, phase, detail: events.append((pct, phase, detail)),
            {"a": 1.0, "b": 3.0},
            min_interval=0.0,
        )
        tracker.begin("a")
        tracker.update(0.5)
        tracker.begin("b")
        tracker.update(0.5)
        tracker.finish()
        percents = [event[0] for event in events]
        self.assertEqual(percents[0], 0.0)
        self.assertIn(12.5, percents)
        self.assertIn(62.5, percents)
        self.assertEqual(percents[-1], 100.0)
        self.assertEqual(percents, sorted(percents))

    def test_emissions_dedupe_and_stay_monotonic(self) -> None:
        events: list[float] = []
        tracker = ProgressTracker(
            lambda pct, phase, detail: events.append(pct),
            {"fase": 1.0},
            min_interval=0.0,
        )
        tracker.begin("fase")
        for step in range(1001):
            tracker.update(step / 1000.0)
        tracker.finish()
        self.assertEqual(events, sorted(events))
        self.assertLessEqual(len(events), 102)
        self.assertEqual(events[-1], 100.0)

    def test_unknown_phase_and_fraction_clamping(self) -> None:
        events: list[tuple[float, str]] = []
        tracker = ProgressTracker(
            lambda pct, phase, detail: events.append((pct, phase)),
            min_interval=0.0,
        )
        tracker.begin("nueva")
        tracker.update(2.5)
        tracker.update(-1.0)
        tracker.finish()
        self.assertEqual(events[-1][0], 100.0)
        self.assertTrue(all(pct <= 100.0 for pct, _ in events))

    def test_coerce_progress(self) -> None:
        self.assertIsNone(coerce_progress(None).callback)
        tracker = ProgressTracker()
        self.assertIs(coerce_progress(tracker), tracker)
        callback_events: list[float] = []
        coerced = coerce_progress(lambda pct, phase, detail: callback_events.append(pct))
        coerced.begin("x")
        coerced.finish()
        self.assertEqual(callback_events[-1], 100.0)


class IterProgressTests(unittest.TestCase):
    def test_iter_progress_yields_all_and_finishes(self) -> None:
        events: list[float] = []
        items = list(
            iter_progress(
                range(10),
                lambda pct, phase, detail: events.append(pct),
                "barrido",
            )
        )
        self.assertEqual(items, list(range(10)))
        self.assertEqual(events[-1], 100.0)
        self.assertEqual(events, sorted(events))


class StderrProgressTests(unittest.TestCase):
    def test_non_tty_lines_include_milestones_and_100(self) -> None:
        stream = io.StringIO()
        progress = StderrProgress(stream)
        tracker = ProgressTracker(progress, {"fase": 1.0}, min_interval=0.0)
        tracker.begin("fase")
        for step in range(0, 101, 5):
            tracker.update(step / 100.0)
        tracker.finish()
        text = stream.getvalue()
        self.assertIn("100.0%", text)
        self.assertIn("fase", text)


class AnalyzerProgressTests(unittest.TestCase):
    def _collect(self, analyzer_events: list) -> object:
        return lambda pct, phase, detail: analyzer_events.append((pct, phase, detail))

    def test_arm_analysis_reports_phases_to_100(self) -> None:
        if not ARM_CORPUS.exists():
            self.skipTest("evidence/arm/corpus.elf no disponible")
        events: list[tuple[float, str, str]] = []
        analyzer = Analyzer(
            BinaryImage.load(str(ARM_CORPUS)), progress=self._collect(events)
        )
        percents = [event[0] for event in events]
        phases = {event[1] for event in events}
        self.assertEqual(percents, sorted(percents))
        self.assertEqual(percents[-1], 100.0)
        self.assertIn("desensamblado", phases)
        self.assertIn("funciones", phases)
        self.assertGreater(len(analyzer.functions), 40)

    def test_x86_raw_analysis_reports_to_100(self) -> None:
        events: list[tuple[float, str, str]] = []
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "tiny.bin"
            # mov rax, rbx; ret
            path.write_bytes(bytes.fromhex("4889d8c3"))
            analyzer = Analyzer(
                BinaryImage.load(str(path), raw_arch="x86_64", base=0x1000),
                progress=self._collect(events),
            )
        percents = [event[0] for event in events]
        phases = {event[1] for event in events}
        self.assertEqual(percents[-1], 100.0)
        self.assertIn("desensamblado", phases)
        self.assertTrue(analyzer.instructions)

    def test_cli_progress_flag_writes_percent_to_stderr(self) -> None:
        if not ARM_CORPUS.exists():
            self.skipTest("evidence/arm/corpus.elf no disponible")
        from minighidra.cli import main

        import contextlib

        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            result = main(["--progress", str(ARM_CORPUS), "-c", "info"])
        self.assertEqual(result, 0)
        self.assertIn("%", stderr.getvalue())
        self.assertIn("100.0%", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
