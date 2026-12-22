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


if __name__ == "__main__":
    unittest.main()
