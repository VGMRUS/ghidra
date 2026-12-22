"""``Funcdata::installSwitchDefaults`` (funcdata_block.cc:706) portado.

La arista *default* de un switch es la que la tabla de saltos referencia más
veces (``JumpTable::switchOver``, jumptable.cc:2572: máximo estricto con al
menos dos entradas; los huecos sin caso suelen repetir la dirección del caso
por omisión). La bandera ``f_defaultswitch_edge`` se marca antes del colapso y
``BlockSwitch::addCase`` (block.cc:3638) la traslada a ``CaseOrder.isdefault``,
que es lo que imprime ``default:`` en lugar de ``case 0x...:``.
"""
from __future__ import annotations

import unittest
from types import SimpleNamespace

from minighidra.block import BlockGraph, switch_default_position
from minighidra.decompiler import SemanticDecompiler


def _raw(start: int, successors, last=None) -> SimpleNamespace:
    instructions = () if last is None else (last,)
    return SimpleNamespace(
        start=start, successors=tuple(successors), instructions=instructions
    )


def _branchind(address: int, targets) -> SimpleNamespace:
    return SimpleNamespace(
        address=address, computed_targets=tuple(targets), is_jump=True
    )


def _by_address(graph: BlockGraph, address: int):
    for block in graph.blocks:
        if getattr(block, "start_addr", None) == address:
            return block
    raise AssertionError(f"sin bloque en {address:#x}")


class TestSwitchOverDefault(unittest.TestCase):
    """``JumpTable::switchOver`` (jumptable.cc:2572): elección de la arista."""

    def test_target_repeated_twice_wins(self) -> None:
        # Tabla [0x20, 0x20, 0x30]: 0x20 aparece dos veces -> su arista es el
        # default (el primer maxcount>1 en orden de aristas).
        self.assertEqual(switch_default_position([0x20, 0x20, 0x30], [0x20, 0x30]), 0)

    def test_all_targets_unique_has_no_default(self) -> None:
        # Sin repeticiones no se supera maxcount=1 -> defaultBlock=-1.
        self.assertEqual(switch_default_position([0x20, 0x30], [0x20, 0x30]), -1)

    def test_tie_keeps_first_edge_in_order(self) -> None:
        # Empate 2/2: el strict ``>`` de switchOver conserva la primera arista.
        self.assertEqual(
            switch_default_position([0x20, 0x20, 0x30, 0x30], [0x20, 0x30]), 0
        )

    def test_unknown_targets_are_ignored(self) -> None:
        # 0x99 no es salida del bloque: no cuenta.
        self.assertEqual(switch_default_position([0x20, 0x20, 0x99], [0x20, 0x30]), 0)

    def test_second_edge_position(self) -> None:
        self.assertEqual(switch_default_position([0x30, 0x30, 0x20], [0x20, 0x30]), 1)

    def test_single_edge_repeated(self) -> None:
        self.assertEqual(switch_default_position([0x20, 0x20], [0x20]), 0)

    def test_empty_table(self) -> None:
        self.assertEqual(switch_default_position([], [0x20, 0x30]), -1)


class TestInstallAndAddCase(unittest.TestCase):
    """``installSwitchDefaults`` sobre el grafo + ``BlockSwitch::addCase``."""

    def _build(self):
        raws = [
            _raw(
                0x1000,
                (0x1010, 0x1020, 0x1030),
                last=_branchind(0x1000, (0x1010, 0x1020, 0x1030)),
            ),
            _raw(0x1010, ()),  # isexit = False (size_out == 0)
            _raw(0x1020, (0x1040,)),  # isexit = True (size_out == 1)
            _raw(0x1030, ()),  # el default: la tabla lo repite
            _raw(0x1040, ()),
        ]
        table = SimpleNamespace(
            address=0x2000,
            targets=(0x1030, 0x1010, 0x1030),
            jump_sources=(0x1000,),
        )
        analyzer = SimpleNamespace(address_tables=[table])
        stub = SimpleNamespace(_blocks=raws, analyzer=analyzer)
        graph = BlockGraph()
        graph.build_copy(raws)
        SemanticDecompiler._install_switch_defaults(stub, graph)
        return raws, graph

    def test_default_edge_flag_is_set(self) -> None:
        _, graph = self._build()
        sw = _by_address(graph, 0x1000)
        # Aristas: 0 -> 0x1010, 1 -> 0x1020, 2 -> 0x1030; la tabla repite
        # 0x1030 (dos de tres entradas) -> arista 2 es el default.
        self.assertFalse(sw.is_default_branch(0))
        self.assertFalse(sw.is_default_branch(1))
        self.assertTrue(sw.is_default_branch(2))

    def test_unique_table_sets_no_flag(self) -> None:
        raws = [
            _raw(
                0x1000,
                (0x1010, 0x1020),
                last=_branchind(0x1000, (0x1010, 0x1020)),
            ),
            _raw(0x1010, ()),
            _raw(0x1020, ()),
        ]
        table = SimpleNamespace(
            address=0x2000, targets=(0x1010, 0x1020), jump_sources=(0x1000,)
        )
        stub = SimpleNamespace(
            _blocks=raws, analyzer=SimpleNamespace(address_tables=[table])
        )
        graph = BlockGraph()
        graph.build_copy(raws)
        SemanticDecompiler._install_switch_defaults(stub, graph)
        sw = _by_address(graph, 0x1000)
        self.assertFalse(any(sw.is_default_branch(i) for i in range(sw.size_out())))

    def test_addcase_reads_the_default_flag(self) -> None:
        _, graph = self._build()
        sw = _by_address(graph, 0x1000)
        cases = [sw.get_out(i) for i in range(sw.size_out())]
        ret = graph.new_block_switch([sw] + cases, has_exit=False)
        self.assertEqual(ret.case_outindex, [0, 1, 2])
        self.assertEqual(ret.case_isdefault, [False, False, True])
        self.assertEqual(ret.case_isexit, [False, True, False])


if __name__ == "__main__":
    unittest.main()
