"""``ActionFinalStructure`` (blockaction.cc:2195): ``orderBlocks`` +
``scopeBreak`` + ``markUnstructured``.

``scopeBreak`` convierte en ``break`` los gotos que apuntan al final del
bucle actual (``BlockGoto::scopeBreak``, block.cc:2928: ``curloopexit ==
gototarget->getIndex()``). Los bucles abren un ámbito nuevo: el exit del
bucle actual pasa a ser el ``curexit`` de sus hijos (``BlockWhileDo`` /
``BlockDoWhile`` / ``BlockInfLoop``). ``compareFinalOrder`` (block.cc:718)
coloca el bloque de entrada primero y los ``return`` al final.
"""
from __future__ import annotations

import unittest
from types import SimpleNamespace

from minighidra.block import (
    BlockBasic,
    BlockDoWhile,
    BlockGoto,
    BlockGraph,
    BlockIfGoto,
    BlockWhileDo,
    F_BREAK_GOTO,
    F_GOTO_GOTO,
    compare_final_order,
    prune_dead_ops,
    statement_complexity,
)


def _basic(index: int, is_return: bool = False) -> BlockBasic:
    bl = BlockBasic(0x1000 + index * 0x10)
    bl.index = index
    if is_return:
        bl.last_instruction = SimpleNamespace(is_return=True)
    return bl


class TestScopeBreak(unittest.TestCase):
    def test_goto_to_loop_exit_becomes_break(self) -> None:
        # while(cond) { goto after; } after:
        after = _basic(3)
        goto = BlockGoto(target=after)
        goto.index = 2
        cond = _basic(1)
        loop = BlockWhileDo(cond, goto)
        loop.index = 1
        graph = BlockGraph()
        graph.blocks = [loop, after]
        graph.scope_break(-1, -1)
        self.assertEqual(goto.gototype, F_BREAK_GOTO)

    def test_goto_elsewhere_stays_goto(self) -> None:
        other = _basic(4)
        after = _basic(3)
        goto = BlockGoto(target=other)
        goto.index = 2
        cond = _basic(1)
        loop = BlockWhileDo(cond, goto)
        loop.index = 1
        graph = BlockGraph()
        graph.blocks = [loop, after, other]
        graph.scope_break(-1, -1)
        self.assertEqual(goto.gototype, F_GOTO_GOTO)

    def test_ifgoto_to_loop_exit_becomes_break(self) -> None:
        after = _basic(3)
        ifgoto = BlockIfGoto(_basic(2), target=after)
        ifgoto.index = 2
        cond = _basic(1)
        loop = BlockWhileDo(cond, ifgoto)
        loop.index = 1
        graph = BlockGraph()
        graph.blocks = [loop, after]
        graph.scope_break(-1, -1)
        self.assertEqual(ifgoto.gototype, F_BREAK_GOTO)

    def test_dowhile_opens_loop_scope(self) -> None:
        # do { goto after; } while(...); after:
        after = _basic(3)
        goto = BlockGoto(target=after)
        goto.index = 2
        loop = BlockDoWhile(goto)
        loop.index = 1
        graph = BlockGraph()
        graph.blocks = [loop, after]
        graph.scope_break(-1, -1)
        self.assertEqual(goto.gototype, F_BREAK_GOTO)

    def test_inner_loop_exit_is_break_of_inner(self) -> None:
        # while(c1) { while(c2) { goto inner_after; } inner_after: } after:
        # El cuerpo del bucle exterior es una BlockList [inner, inner_after]:
        # el hermano posterior marca la salida del bucle interior.
        from minighidra.block import BlockList

        inner_after = _basic(4)
        goto = BlockGoto(target=inner_after)
        goto.index = 3
        inner = BlockWhileDo(_basic(2), goto)
        inner.index = 2
        body = BlockList([inner, inner_after])
        outer = BlockWhileDo(_basic(1), body)
        outer.index = 1
        after = _basic(5)
        graph = BlockGraph()
        graph.blocks = [outer, after]
        graph.scope_break(-1, -1)
        self.assertEqual(goto.gototype, F_BREAK_GOTO)


class TestOrderBlocks(unittest.TestCase):
    def test_entry_first_returns_last(self) -> None:
        entry = _basic(0)
        ret1 = _basic(2, is_return=True)
        middle = _basic(3)
        ret2 = _basic(1, is_return=True)
        graph = BlockGraph()
        graph.blocks = [middle, ret1, entry, ret2]
        graph.order_blocks()
        self.assertIs(graph.blocks[0], entry)
        self.assertTrue(
            all(getattr(b.last_op(), "is_return", False) for b in graph.blocks[2:])
        )

    def test_compare_final_order_direct(self) -> None:
        entry = _basic(0)
        ret = _basic(1, is_return=True)
        other = _basic(2)
        self.assertLess(compare_final_order(entry, other), 0)
        self.assertGreater(compare_final_order(ret, other), 0)
        self.assertLess(compare_final_order(other, ret), 0)


class TestMarkUnstructured(unittest.TestCase):
    def test_goto_marks_target_leaf(self) -> None:
        # gotoPrints (block.cc:2943) necesita padre: sin padre no se imprime
        # el goto y el destino no se marca (semántica de Ghidra).
        target = _basic(2)
        goto = BlockGoto(target=target)
        graph = BlockGraph()
        graph.blocks = [goto]
        goto.parent = graph
        graph.mark_unstructured()
        self.assertTrue(target.is_unstructured_target())

    def test_break_goto_does_not_mark(self) -> None:
        target = _basic(2)
        goto = BlockGoto(target=target)
        goto.gototype = F_BREAK_GOTO
        graph = BlockGraph()
        graph.blocks = [goto]
        goto.parent = graph
        graph.mark_unstructured()
        self.assertFalse(target.is_unstructured_target())


class TestNextFlowAfter(unittest.TestCase):
    def test_goto_prints_suppressed_on_fallthrough(self) -> None:
        # gotoPrints (block.cc:2943): el destino es lo que sigue en flujo.
        target = _basic(2)
        goto = BlockGoto(target=target)
        graph = BlockGraph()
        graph.blocks = [goto, target]
        goto.parent = graph
        target.parent = graph
        self.assertFalse(goto.goto_prints())

    def test_goto_prints_when_target_is_not_next(self) -> None:
        target = _basic(2)
        goto = BlockGoto(target=target)
        other = _basic(3)
        graph = BlockGraph()
        graph.blocks = [goto, other, target]
        goto.parent = graph
        self.assertTrue(goto.goto_prints())

    def test_container_next_flow_is_next_sibling_leaf(self) -> None:
        first = _basic(1)
        second = _basic(2)
        graph = BlockGraph()
        graph.blocks = [first, second]
        first.parent = graph
        second.parent = graph
        self.assertIs(graph.next_flow_after(first), second)


class TestPruneDeadOps(unittest.TestCase):
    """``ActionDeadCode`` (coreaction.cc:3753): ops puros sin consumo fuera."""

    def test_imark_and_dead_helpers_are_pruned(self) -> None:
        # IMARK: fuera (la traducción de Ghidra lo tira). POPCOUNT sin
        # consumidores: fuera. INT_ADD consumido por un STORE: se queda.
        imark = SimpleNamespace(
            opcode="IMARK", output_value=None, instruction_address=0x100, inputs=()
        )
        pop = SimpleNamespace(
            opcode="POPCOUNT", output_value=2, instruction_address=0x100, inputs=()
        )
        add = SimpleNamespace(
            opcode="INT_ADD",
            output_value=3,
            instruction_address=0x104,
            inputs=(SimpleNamespace(values=(9,)),),
        )
        store = SimpleNamespace(
            opcode="STORE",
            output_value=None,
            instruction_address=0x108,
            inputs=(SimpleNamespace(values=(3,)),),
        )
        live, uses = prune_dead_ops([imark, pop, add, store])
        self.assertEqual([op.opcode for op in live], ["INT_ADD", "STORE"])
        # El índice de usos se reconstruye sólo con los ops vivos.
        self.assertEqual(uses.get(3, []), [store])

    def test_chain_of_dead_ops_is_pruned_to_fixpoint(self) -> None:
        # POPCOUNT -> INT_ADD sin consumidores finales: todo el chain fuera.
        pop = SimpleNamespace(
            opcode="POPCOUNT", output_value=2, instruction_address=0x100, inputs=()
        )
        add = SimpleNamespace(
            opcode="INT_ADD",
            output_value=3,
            instruction_address=0x104,
            inputs=(SimpleNamespace(values=(2,)),),
        )
        live, _ = prune_dead_ops([pop, add])
        self.assertEqual(live, [])

    def test_calls_are_never_pruned(self) -> None:
        call = SimpleNamespace(
            opcode="CALL", output_value=2, instruction_address=0x100, inputs=()
        )
        live, _ = prune_dead_ops([call])
        self.assertEqual([op.opcode for op in live], ["CALL"])


class TestStatementComplexity(unittest.TestCase):
    """``BlockBasic::isComplex`` (block.cc:2417): más de dos sentencias."""

    def _op(self, opcode, out=None, addr=0x100, uses=()):
        return SimpleNamespace(
            opcode=opcode, output_value=out, instruction_address=addr
        )

    def _uses(self, entries):
        # entries: value -> [ops que lo usan]
        return entries

    def test_branch_alone_is_not_complex(self) -> None:
        ops = [self._op("INT_LESS", out=1), self._op("CBRANCH")]
        uses = {1: [self._op("CBRANCH", addr=0x104)]}
        self.assertFalse(statement_complexity(ops, uses, 0x100, 0x108, 2))

    def test_three_calls_are_complex(self) -> None:
        ops = [self._op("CALL", addr=a) for a in (0x100, 0x104, 0x108)]
        self.assertTrue(statement_complexity(ops, {}, 0x100, 0x10C, 2))

    def test_markers_are_skipped(self) -> None:
        ops = [
            self._op("MULTIEQUAL", out=1),
            self._op("INDIRECT", out=2),
            self._op("CBRANCH"),
        ]
        self.assertFalse(statement_complexity(ops, {}, 0x100, 0x108, 2))

    def test_store_counts_as_statement(self) -> None:
        ops = [self._op("STORE", addr=a) for a in (0x100, 0x104, 0x108)]
        self.assertTrue(statement_complexity(ops, {}, 0x100, 0x10C, 2))

    def test_local_use_below_maxref_is_not_statement(self) -> None:
        # Valores usados sólo dentro del bloque, a lo sumo maxref=2 veces:
        # ninguna definición cuenta como sentencia.
        add = self._op("INT_ADD", out=7, addr=0x108)
        mult = self._op("INT_MULT", out=8, addr=0x10C)
        cbr = self._op("CBRANCH", addr=0x110)
        ops = [self._op("LOAD", out=5, addr=0x100), add, mult, cbr]
        uses = {5: [add], 7: [mult], 8: [cbr]}
        self.assertFalse(statement_complexity(ops, uses, 0x100, 0x114, 2))

    def test_use_outside_block_is_statement(self) -> None:
        # Dos LOAD usados fuera del bloque: 1 (salto) + 2 = 3 > 2.
        outside1 = self._op("INT_ADD", out=9, addr=0x200)
        outside2 = self._op("INT_ADD", out=10, addr=0x204)
        ops = [
            self._op("LOAD", out=5, addr=0x100),
            self._op("LOAD", out=6, addr=0x104),
            self._op("CBRANCH"),
        ]
        uses = {5: [outside1], 6: [outside2]}
        self.assertTrue(statement_complexity(ops, uses, 0x100, 0x108, 2))

    def test_use_by_marker_is_statement(self) -> None:
        phi1 = self._op("MULTIEQUAL", out=9, addr=0x104)
        phi2 = self._op("MULTIEQUAL", out=10, addr=0x108)
        ops = [
            self._op("LOAD", out=5, addr=0x100),
            self._op("LOAD", out=6, addr=0x104),
            self._op("CBRANCH"),
        ]
        uses = {5: [phi1], 6: [phi2]}
        self.assertTrue(statement_complexity(ops, uses, 0x100, 0x108, 2))

    def test_more_than_maxref_local_uses_is_statement(self) -> None:
        # Un LOAD usado 3 veces dentro del bloque (> maxref) cuenta como
        # sentencia; con otro más se pasa del límite.
        cbr = self._op("CBRANCH", addr=0x120)
        users = [self._op("INT_ADD", out=20 + i, addr=0x104 + i) for i in range(3)]
        users2 = [self._op("INT_ADD", out=30 + i, addr=0x110 + i) for i in range(3)]
        ops = (
            [self._op("LOAD", out=5, addr=0x100)]
            + users
            + [self._op("LOAD", out=6, addr=0x10C)]
            + users2
            + [cbr]
        )
        # Los resultados intermedios se usan una vez dentro del bloque: no
        # cuentan como sentencia; sólo los dos LOAD (por maxref) lo hacen.
        uses = {
            5: users,
            6: users2,
            **{20 + i: [cbr] for i in range(3)},
            **{30 + i: [cbr] for i in range(3)},
        }
        self.assertTrue(statement_complexity(ops, uses, 0x100, 0x124, 2))


if __name__ == "__main__":
    unittest.main()
