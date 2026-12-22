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

from minighidra.jumptable import JumpBasic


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


if __name__ == "__main__":
    unittest.main()
