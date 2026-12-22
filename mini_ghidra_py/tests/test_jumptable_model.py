"""Modelo ``JumpBasic``: normalización no identidad, ``buildAddresses``
sembrando ``norm_vn`` y ``buildLabels`` vía ``backup2Switch``.

Ghidra (jumptable.cc): ``buildAddresses`` siembra la variable normalizada y
emula sólo el cálculo de dirección (la op que define ``norm_vn`` NO se
re-ejecuta); ``buildLabels`` recupera el valor original de la variable del
switch con ``backup2Switch`` sobre la cadena de normalización
(``findUnnormalized``).
"""
from __future__ import annotations

import unittest
from types import SimpleNamespace

from minighidra.block import BlockGraph
from minighidra.decompiler import SemanticDecompiler
from minighidra.jumptable import JumpBasic, JumpTable


class StubNode:
    def __init__(self, size_bits: int = 32) -> None:
        self.size_bits = size_bits


class StubOp:
    def __init__(self, opcode: str, inputs, output: int) -> None:
        self.opcode = opcode
        self.inputs = tuple(inputs)
        self.output = output


class StubGraph:
    def __init__(self, sizes, constants) -> None:
        self.nodes = [StubNode(bits) for bits in sizes]
        self.constants = dict(constants)
        self.defs: dict[int, StubOp] = {}

    def add(self, op: StubOp) -> StubOp:
        self.defs[op.output] = op
        return op

    def get_def(self, vn_id: int):
        return self.defs.get(vn_id)

    def get_uses(self, vn_id: int):
        return [op for op in self.defs.values() if vn_id in op.inputs]

    def is_constant(self, vn_id: int) -> bool:
        return vn_id in self.constants

    def get_constant_value(self, vn_id: int) -> int:
        return self.constants[vn_id]


def _model(graph: StubGraph, indop_vn: int, norm_vn: int, max_cases: int):
    indop = StubOp("BRANCHIND", (indop_vn,), None)
    model = JumpBasic(graph, indop)
    model.norm_vn = norm_vn
    model.max_cases = max_cases
    return model


class BuildAddressesTests(unittest.TestCase):
    """La emulación siembra ``norm_vn`` sin re-ejecutar la normalización."""

    def test_normalization_op_does_not_overwrite_the_seeded_value(self) -> None:
        # v1 = v0 - 5 (normalización); v2 = v1 * 4 (cálculo de dirección).
        const5 = 9
        graph = StubGraph([32] * 16, {const5: 5})
        graph.add(StubOp("INT_SUB", (0, const5), 1))
        graph.add(StubOp("INT_MULT", (1, const5), 2))  # * 5 para distinguir
        model = _model(graph, indop_vn=2, norm_vn=1, max_cases=3)
        model.path_ops = [graph.defs[2], graph.defs[1]]  # orden inverso (indop→raíz)
        addresses = model.build_addresses(SimpleNamespace(image=None))
        # idx en v1 → v2 = idx * 5 (si la INT_SUB se re-ejecutara daría -25).
        self.assertEqual(addresses, [0, 5, 10])


class LabelsTests(unittest.TestCase):
    """``buildLabels`` = ``backup2Switch`` por posición."""

    def test_identity_chain_yields_positions(self) -> None:
        graph = StubGraph([32] * 16, {})
        model = _model(graph, indop_vn=5, norm_vn=1, max_cases=4)
        self.assertEqual(model.labels(), [0, 1, 2, 3])

    def test_sub_normalization_recovers_original_values(self) -> None:
        # switch(x - 5): v1 = v0 - 5; etiqueta = índice + 5.
        const5 = 9
        graph = StubGraph([32] * 16, {const5: 5})
        graph.add(StubOp("INT_SUB", (0, const5), 1))
        model = _model(graph, indop_vn=5, norm_vn=1, max_cases=3)
        self.assertEqual(model.labels(), [5, 6, 7])

    def test_two_step_chain_walks_in_reverse(self) -> None:
        # x -> sub(x,5) -> add(t,10) = x+5; etiqueta = índice - 5 (uint32).
        c5, c10 = 9, 10
        graph = StubGraph([32] * 16, {c5: 5, c10: 10})
        graph.add(StubOp("INT_SUB", (0, c5), 1))
        graph.add(StubOp("INT_ADD", (1, c10), 2))
        model = _model(graph, indop_vn=5, norm_vn=2, max_cases=3)
        self.assertEqual(
            model.labels(), [0xFFFFFFFB, 0xFFFFFFFC, 0xFFFFFFFD]  # -5..-3
        )

    def test_non_invertible_deeper_op_stops_the_chain(self) -> None:
        # v2 = v1 + 10 con v1 = v0 * v0 (no invertible): el walker se queda
        # en la ADD y la etiqueta es el valor en v1.
        c10 = 9
        graph = StubGraph([32] * 16, {c10: 10})
        graph.add(StubOp("INT_MULT", (0, 0), 1))
        graph.add(StubOp("INT_ADD", (1, c10), 2))
        model = _model(graph, indop_vn=5, norm_vn=2, max_cases=2)
        self.assertEqual(model.labels(), [0xFFFFFFF6, 0xFFFFFFF7])  # -10..-9

    def test_failed_recovery_yields_no_label(self) -> None:
        # INT_LEFT con desplazamiento >= bits: EvaluationError -> None.
        c40 = 9
        graph = StubGraph([32] * 16, {c40: 40})
        graph.add(StubOp("INT_LEFT", (0, c40), 1))
        model = _model(graph, indop_vn=5, norm_vn=1, max_cases=2)
        self.assertEqual(model.labels(), [None, None])


class JumpTableWiringTests(unittest.TestCase):
    """``JumpTable`` empareja direcciones y etiquetas por índice de caso."""

    def test_labels_stay_aligned_when_emulation_skips_a_case(self) -> None:
        # La emulación falla para el caso 1 (LOAD imposible): las etiquetas
        # deben quedar emparejadas con las direcciones SOBRREVIVIENTES.
        from types import SimpleNamespace

        from minighidra.jumptable import JumpTable

        c5 = 9
        graph = StubGraph([32] * 16, {c5: 5})
        graph.add(StubOp("INT_SUB", (0, c5), 1))
        # Camino de dirección: LOAD cuya dirección es v1 (= idx sembrado).
        load = StubOp("LOAD", (2, 1), 3)
        graph.add(load)
        indop = StubOp("BRANCHIND", (3,), None)
        model = JumpBasic(graph, indop)
        model.path_ops = [load, graph.defs[1]]
        model.norm_vn = 1
        model.max_cases = 3

        class _FakeTable(JumpTable):
            def recover_model(self, analyzer) -> bool:
                self.model = model
                return True

        class _Image:
            def read_memory(self, addr, size):
                if addr == 1:  # el caso 1 falla
                    raise OSError("fuera")
                return (addr & 0xFF).to_bytes(size, "little")

        table = _FakeTable(graph, indop)
        self.assertTrue(table.recover_model(None))
        table.build_addresses(SimpleNamespace(image=_Image()))
        self.assertEqual(table.addresses, [0, 2])  # casos 0 y 2
        # Etiquetas: backup2Switch(idx) = idx + 5, emparejadas por caso.
        self.assertEqual(table.label, [5, 7])

    def test_install_switch_defaults_prefers_model_labels(self) -> None:
        from types import SimpleNamespace

        from minighidra.block import BlockGraph, switch_default_position
        from minighidra.decompiler import SemanticDecompiler

        raws = [
            SimpleNamespace(
                start=0x1000,
                successors=(0x1010, 0x1020),
                instructions=(
                    SimpleNamespace(
                        address=0x1000,
                        next_address=0x1004,
                        computed_targets=(0x1020, 0x1010),
                        is_jump=True,
                    ),
                ),
            ),
            SimpleNamespace(start=0x1010, successors=(), instructions=()),
            SimpleNamespace(start=0x1020, successors=(), instructions=()),
        ]
        table = SimpleNamespace(
            address=0x2000, targets=(0x1020, 0x1010), jump_sources=(0x1000,)
        )
        analyzer = SimpleNamespace(
            address_tables=[table],
            # backup2Switch: las etiquetas del switch son 5 y 7 (x-3).
            _switch_label_by_target={0x1000: {0x1020: [5], 0x1010: [7]}},
        )
        stub = _make_stub(raws, analyzer)
        graph = BlockGraph()
        graph.build_copy(raws)
        SemanticDecompiler._install_switch_defaults(stub, graph)
        sw = next(
            b for b in graph.blocks if getattr(b, "start_addr", None) == 0x1000
        )
        # new_block_switch lee el mapa adjunto por bloque contenedor.
        cases = [sw.get_out(i) for i in range(sw.size_out())]
        switch = BlockGraph().new_block_switch([sw] + cases, False)
        self.assertEqual(switch.case_labels, [(7,), (5,)])


def _make_stub(raws, analyzer):
    stub = SimpleNamespace(_blocks=raws, analyzer=analyzer)
    stub._block_start_for = lambda address: SemanticDecompiler._block_start_for(
        stub, address
    )
    return stub


if __name__ == "__main__":
    unittest.main()
