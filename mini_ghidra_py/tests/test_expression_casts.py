"""``castStandard`` (cast.cc:300) aplicado a la ruta C AST del decompiler.

Los operandos de comparación (``TypeOp*::getInputCast``, typeop.cc:944-1128),
el cast interno de zext y el cast de la parte baja del concat sólo se
imprimen cuando la conversión C cambia la semántica (tipo efectivo
distinto al pedido).  Las variables/cargas de esta ruta imprimen
``uintN_t``, así que unsigned-mismo-ancho no lleva cast.
"""
from __future__ import annotations

import unittest

from minighidra.c_ast import CBinary, CCast, CIdentifier, CInteger
from minighidra.decompiler import SemanticDecompiler, _Expr


def _v(name: str, bits: int = 32) -> _Expr:
    return _Expr("var", name, bits=bits)


def _ld(bits: int = 32) -> _Expr:
    return _Expr("load", args=(_v("p", 32),), bits=bits)


def _cst(value: int, bits: int = 32) -> _Expr:
    return _Expr("const", value, bits=bits)


class CastStandardTests(unittest.TestCase):
    def setUp(self) -> None:
        self.decompiler = object.__new__(SemanticDecompiler)
        # El motor necesita el tamano de palabra para escoger `int`/`long` y
        # `uint`/`ulong` como Ghidra (verdad Ghidra 12.2: `return (int)*in_RDI;`,
        # `long processEntry entry(void){long in_RDI; return in_RDI + 1;}`).
        self.decompiler.bits = 64
        self.decompiler._variable_type_names = {}

    def _ast(self, expression: _Expr):
        return self.decompiler._expression_ast(expression)

    def test_unsigned_compare_of_same_width_loads_has_no_casts(self) -> None:
        compare = _Expr("op", "ule", (_ld(), _ld()), bits=1)
        node = self._ast(compare)
        self.assertIsInstance(node, CBinary)
        self.assertNotIsInstance(node.left, CCast)
        self.assertNotIsInstance(node.right, CCast)

    def test_signed_compare_of_loads_keeps_the_sign_casts(self) -> None:
        # Verdad Ghidra 12.2 (sonda viva x86_64, ELF `processEntry entry`):
        # `8b073b370f9cc0c3` -> `undefined4 processEntry entry(void){int in_ESI;
        # int *in_RDI; return CONCAT31((int3)((uint)*in_RDI >> 8),in_ESI <
        # *in_RDI);}`.  Ghidra tipa el puntero/variable por el uso y NO mete
        # cast de operando en la comparacion.
        compare = _Expr("op", "slt", (_ld(), _ld()), bits=1)
        node = self._ast(compare)
        self.assertIsInstance(node, CBinary)
        self.assertNotIsInstance(node.left, CCast)
        self.assertNotIsInstance(node.right, CCast)

    def test_unsigned_compare_casts_only_the_narrow_operand(self) -> None:
        compare = _Expr("op", "ule", (_ld(8), _ld(32)), bits=1)
        node = self._ast(compare)
        self.assertIsInstance(node.left, CCast)
        self.assertEqual(node.left.type_name, "uint")
        self.assertNotIsInstance(node.right, CCast)

    def test_signed_compare_positive_literal_needs_no_cast(self) -> None:
        # Verdad Ghidra 12.2: `bool processEntry entry(void){int in_ESI; int
        # in_EDI; return in_EDI < in_ESI;}` -- ni el operando ni el literal
        # positivo llevan cast.
        compare = _Expr("op", "sgt", (_ld(), _cst(10)), bits=1)
        node = self._ast(compare)
        self.assertNotIsInstance(node.left, CCast)
        self.assertIsInstance(node.right, CInteger)

    def test_signed_compare_high_bit_literal_keeps_the_cast(self) -> None:
        compare = _Expr("op", "sgt", (_ld(), _cst(0x80000000)), bits=1)
        node = self._ast(compare)
        self.assertIsInstance(node.right, CCast)

    def test_eq_same_width_needs_no_casts(self) -> None:
        # TypeOpEqual (false,false): int↔uint del mismo tamaño sin cast.
        compare = _Expr("op", "eq", (_ld(), _cst(0)), bits=1)
        node = self._ast(compare)
        self.assertNotIsInstance(node.left, CCast)
        self.assertNotIsInstance(node.right, CCast)

    def test_eq_casts_only_the_narrow_operand(self) -> None:
        compare = _Expr("op", "eq", (_ld(8), _ld(32)), bits=1)
        node = self._ast(compare)
        self.assertIsInstance(node.left, CCast)
        self.assertEqual(node.left.type_name, "uint")
        self.assertNotIsInstance(node.right, CCast)

    def test_zext_of_load_prints_a_single_outer_cast(self) -> None:
        zext = _Expr("zext", args=(_ld(8),), bits=32)
        node = self._ast(zext)
        self.assertIsInstance(node, CCast)
        self.assertEqual(node.type_name, "uint")
        # Sin cast interno: la carga ya imprime `undefined1` (verdad Ghidra
        # 12.2: `undefined1 processEntry entry(void){undefined1 *in_RDI; return
        # *in_RDI;}`).
        self.assertNotIsInstance(node.value, CCast)

    def test_zext_of_narrow_arithmetic_keeps_the_inner_truncation(self) -> None:
        sub = _Expr("op", "sub", (_v("a", 8), _v("b", 8)), bits=8)
        zext = _Expr("zext", args=(sub,), bits=32)
        node = self._ast(zext)
        self.assertIsInstance(node, CCast)
        self.assertEqual(node.type_name, "uint")
        self.assertIsInstance(node.value, CCast)
        self.assertEqual(node.value.type_name, "uchar")

    def test_sext_of_load_prints_a_single_signed_cast(self) -> None:
        # Verdad Ghidra 12.2: `0fbe07c3` -> `int processEntry entry(void){char
        # *in_RDI; return (int)*in_RDI;}`.  Un solo cast exterior sobre la
        # carga, nunca un cast interior adicional.
        sext = _Expr("sext", args=(_ld(32),), bits=64)
        node = self._ast(sext)
        self.assertIsInstance(node, CCast)
        self.assertEqual(node.type_name, "long")
        self.assertNotIsInstance(node.value, CCast)

    def test_identity_zext_prints_no_cast(self) -> None:
        zext = _Expr("zext", args=(_v("x", 32),), bits=32)
        node = self._ast(zext)
        self.assertIsInstance(node, CIdentifier)

    def test_concat_low_same_width_load_needs_no_cast(self) -> None:
        concat = _Expr("concat", 32, args=(_ld(32), _ld(32)), bits=64)
        node = self._ast(concat)
        self.assertIsInstance(node, CBinary)
        self.assertEqual(node.operator, "|")
        self.assertNotIsInstance(node.right, CCast)

    def test_concat_low_wider_value_keeps_the_truncating_cast(self) -> None:
        concat = _Expr("concat", 32, args=(_ld(32), _ld(64)), bits=64)
        node = self._ast(concat)
        self.assertIsInstance(node.right, CCast)
        self.assertEqual(node.right.type_name, "uint")


if __name__ == "__main__":
    unittest.main()
