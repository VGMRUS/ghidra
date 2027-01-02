"""Limpieza tras interrupciones de build/emision (barridos largos).

Si un timeout (alarma) o cualquier BaseException interrumpe la
construccion de una funcion, el builder y el grafo SSA a medio
construir quedan como basura ciclica retenida por los frames del
traceback.  `_print_function_body` severa las referencias y
recolecta antes de propagar; el camino normal no recolecta.
"""

from __future__ import annotations

import gc
import unittest
from pathlib import Path
from unittest import mock

from minighidra.analysis import Analyzer
from minighidra.arm_print import ArmArtifactsBuilder
from minighidra.image import BinaryImage

REPO_ROOT = Path(__file__).resolve().parent.parent
ARM_CORPUS = REPO_ROOT / "evidence" / "arm" / "corpus.elf"


class InterruptCleanupTests(unittest.TestCase):
    def _analyzer_and_function(self):
        image = BinaryImage.load(ARM_CORPUS)
        analyzer = Analyzer(image, progress=False)
        function = next(iter(analyzer.functions.values()))
        return analyzer, function

    def test_build_interrupt_releases_builder_and_collects(self) -> None:
        analyzer, function = self._analyzer_and_function()
        recorded = []

        def fake_build(self):
            recorded.append(self)
            raise KeyboardInterrupt

        with (
            mock.patch.object(ArmArtifactsBuilder, "build", fake_build),
            mock.patch.object(gc, "collect", return_value=0) as collect,
        ):
            with self.assertRaises(KeyboardInterrupt):
                analyzer.print_function(function, progress=False)
        self.assertEqual(len(recorded), 1)
        # Referencias severadas: el grafo SSA ya no cuelga del builder.
        self.assertEqual(recorded[0].__dict__, {})
        self.assertGreaterEqual(collect.call_count, 1)

    def test_successful_print_does_not_collect(self) -> None:
        analyzer, function = self._analyzer_and_function()
        with mock.patch.object(gc, "collect", return_value=0) as collect:
            result = analyzer.print_function(function, progress=False)
        self.assertTrue(result)
        self.assertEqual(collect.call_count, 0)


if __name__ == "__main__":
    unittest.main()
