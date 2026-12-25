from __future__ import annotations
from typing import Any
import struct

from .paramid import PcodeLikeGraph, PcodeOp
from .analysis import Analyzer

class JumpTable:
    """Manager for full recovery of a single switch statement / jump table."""
    def __init__(self, data: PcodeLikeGraph, indop: PcodeOp) -> None:
        self.data = data
        self.indop = indop
        self.addresses: list[int] = []
        self.model: JumpBasic | None = None
        self.label = []
        self.loadpoints = []

    def recover_model(self, analyzer: Analyzer) -> bool:
        model = JumpBasic(self.data, self.indop)
        if model.recover_model(analyzer):
            self.model = model
            return True
        return False

    def build_addresses(self, analyzer: Analyzer) -> None:
        if not self.model: return
        self.addresses = self.model.build_addresses(analyzer)
        # ``JumpTable::buildLabels``: emparejar cada dirección con su
        # etiqueta por índice de caso (la emulación puede saltar casos).
        all_labels = self.model.labels()
        self.label = [all_labels[i] for i in self.model.built_indices]

    def is_labelled(self) -> bool:
        return len(self.addresses) > 0


class JumpBasic:
    """Basic jump model: index -> bounds check -> calculation -> BRANCHIND."""
    def __init__(self, data: PcodeLikeGraph, indop: PcodeOp) -> None:
        self.data = data
        self.indop = indop
        self.path_ops: list[PcodeOp] = []
        self.norm_vn: int | None = None
        self.max_cases: int = 0
        self.guard_op: PcodeOp | None = None
        self.built_indices: list[int] = []

    def _trace_path(self) -> bool:
        """Trace backward from BRANCHIND to find the switch variable."""
        # Current node is the input to BRANCHIND
        if not self.indop.inputs: return False
        curr_vn = self.indop.inputs[0]
        
        while True:
            def_op = self.data.get_def(curr_vn)
            if not def_op:
                self.norm_vn = curr_vn
                break
            
            self.path_ops.append(def_op)
            
            if def_op.opcode in ("INT_ADD", "INT_MULT", "PTRADD", "INT_ZEXT", "INT_SEXT", "INT_AND"):
                # Pick the non-constant side
                non_consts = [vn for vn in def_op.inputs if not self.data.is_constant(vn)]
                if len(non_consts) == 1:
                    curr_vn = non_consts[0]
                    continue
                elif len(non_consts) == 2:
                    # Prefer the one with a guard or smaller size? We just pick 0 for now.
                    # In a full pathmeld we trace all, but for JumpBasic linear trace is often enough.
                    curr_vn = non_consts[0]
                    continue
                else:
                    self.norm_vn = curr_vn
                    break
            elif def_op.opcode == "LOAD":
                # We stop at the load output, since the index is used to load from the table.
                # Actually, the index is used to compute the address for the load!
                # So we continue tracing into the pointer calculation.
                curr_vn = def_op.inputs[1]
                continue
            elif def_op.opcode in ("COPY", "CAST"):
                curr_vn = def_op.inputs[0]
                continue
            else:
                self.norm_vn = curr_vn
                break
                
        return self.norm_vn is not None

    def _find_guard(self) -> bool:
        """Find CBRANCH guarding the switch variable."""
        if self.norm_vn is None: return False
        
        # Look at uses of the switch variable
        descend = self.data.nodes[self.norm_vn]
        # In minighidra, we don't store descend on nodes. We have to iterate over all ops or use def-use chains.
        # Let's iterate all ops that use norm_vn
        uses = self.data.get_uses(self.norm_vn)
                
        for use_op in uses:
            if use_op.opcode in ("INT_LESS", "INT_SLESS", "INT_LESSEQUAL", "INT_SLESSEQUAL"):
                if self.data.is_constant(use_op.inputs[1]):
                    limit = self.data.get_constant_value(use_op.inputs[1])
                    if use_op.opcode.endswith("EQUAL"): limit += 1
                    
                    # Ensure limit is reasonable
                    if 0 < limit <= 1024:
                        self.max_cases = limit
                        self.guard_op = use_op
                        return True
                        
        return False

    def recover_model(self, analyzer: Analyzer) -> bool:
        if not self._trace_path(): return False
        if not self._find_guard(): return False
        return True

    # -- etiquetas: backup2Switch (jumptable.cc:1549) --------------------

    _RECOVERABLE = frozenset(
        {
            "COPY", "INT_ZEXT", "INT_SEXT",
            "INT_ADD", "INT_SUB",
            "INT_2COMP", "INT_NEGATE",
            "INT_LEFT", "INT_RIGHT", "INT_SRIGHT",
        }
    )

    def normalization_steps(self) -> list[NormStep] | None:
        """``JumpBasic::findUnnormalized`` (jumptable.cc:1504): la cadena de
        normalización desde ``switchvn`` hasta ``norm_vn``, en orden directo
        (switchvn → normalvn), como ``NormStep`` invertibles.  ``None`` si
        algún paso no es recuperable (sin constante conocida)."""
        steps: list[NormStep] = []
        curr = self.norm_vn
        for _ in range(8):
            def_op = self.data.get_def(curr)
            if def_op is None:
                break
            if def_op.opcode not in self._RECOVERABLE:
                break
            inputs: list[NormInput] = []
            for vn in def_op.inputs:
                if self.data.is_constant(vn):
                    inputs.append(
                        NormInput(self.data.get_constant_value(vn),
                                  max(1, self.data.nodes[vn].size_bits // 8))
                    )
                else:
                    inputs.append(NormInput(None, max(1, self.data.nodes[vn].size_bits // 8)))
            # El walker necesita que la entrada NO recuperada sea conocida;
            # si no, la cadena termina aquí (findUnnormalized hace break).
            unknown = [i for i, inp in enumerate(inputs) if inp.value is None]
            if len(unknown) > 1:
                break
            out_size = max(1, self.data.nodes[def_op.output].size_bits // 8)
            steps.append(NormStep(def_op.opcode, tuple(inputs), out_size))
            curr = def_op.inputs[unknown[0]] if unknown else def_op.inputs[0]
        steps.reverse()  # orden switchvn → normalvn
        return steps

    def labels(self) -> list[int | None]:
        """``JumpBasic::buildLabels`` (jumptable.cc:1549): la etiqueta del
        caso ``i`` es ``backup2Switch(i)`` — el valor original de la
        variable del switch.  ``None`` = ``NO_LABEL`` (el cálculo falló o la
        cadena no es invertible; el caso puede ser el default)."""
        steps = self.normalization_steps()
        if steps is None:
            return [None] * self.max_cases
        out: list[int | None] = []
        for index in range(self.max_cases):
            try:
                out.append(backup2_switch(steps, index))
            except EvaluationError:
                out.append(None)
        return out

    def build_addresses(self, analyzer: Analyzer) -> list[int]:
        """``JumpBasic::buildAddresses`` (jumptable.cc:1477): siembra la
        variable normalizada y emula sólo el cálculo de dirección (la
        normalización NO se re-ejecuta: su op define ``norm_vn``)."""
        addresses = []
        # Reverse path ops to execute from root to indop; se excluye la op de
        # normalización (la que define norm_vn) — Ghidra siembra
        # ``jrange->getStartVarnode()`` = normalvn.
        exec_path = [
            op for op in reversed(self.path_ops) if op.output != self.norm_vn
        ]
        
        for case_idx in range(self.max_cases):
            env = {self.norm_vn: case_idx}
            addr = self._emulate(exec_path, env, analyzer)
            if addr is not None:
                addresses.append(addr)
                self.built_indices.append(case_idx)
                
        return addresses
        
    def _emulate(self, path: list[PcodeOp], env: dict[int, int], analyzer: Analyzer) -> int | None:
        def get_val(vn: int) -> int:
            if self.data.is_constant(vn): return self.data.get_constant_value(vn)
            return env.get(vn, 0)
            
        for op in path:
            out_vn = op.output
            if out_vn is None: continue
            
            if op.opcode == "INT_ADD":
                env[out_vn] = get_val(op.inputs[0]) + get_val(op.inputs[1])
            elif op.opcode == "INT_MULT":
                env[out_vn] = get_val(op.inputs[0]) * get_val(op.inputs[1])
            elif op.opcode == "PTRADD":
                env[out_vn] = get_val(op.inputs[0]) + get_val(op.inputs[1]) * get_val(op.inputs[2])
            elif op.opcode == "INT_ZEXT" or op.opcode == "INT_SEXT":
                env[out_vn] = get_val(op.inputs[0])
            elif op.opcode == "INT_AND":
                env[out_vn] = get_val(op.inputs[0]) & get_val(op.inputs[1])
            elif op.opcode == "COPY" or op.opcode == "CAST":
                env[out_vn] = get_val(op.inputs[0])
            elif op.opcode == "LOAD":
                addr = get_val(op.inputs[1])
                # Read from analyzer.image
                sz = self.data.nodes[out_vn].size_bits // 8
                try:
                    data = analyzer.image.read_memory(addr, sz)
                    env[out_vn] = int.from_bytes(data, "little")
                except Exception:
                    return None
            else:
                return None
                
            # Truncate to size
            sz_mask = (1 << self.data.nodes[out_vn].size_bits) - 1
            env[out_vn] &= sz_mask
            
        return env.get(self.indop.inputs[0])


# ---------------------------------------------------------------------------
# Inversión de la normalización del switch (opbehavior.cc:152-488)
# ---------------------------------------------------------------------------


class EvaluationError(RuntimeError):
    """``EvaluationError`` de Ghidra: la salida no está en el rango de la
    operación inversa."""


def _calc_mask(size_bytes: int) -> int:
    """``calc_mask(size)``: máscara de ``size`` bytes."""
    return (1 << (size_bytes * 8)) - 1


def _uintb_negate(value: int, size_bytes: int) -> int:
    """``uintb_negate``: negación bit a bit truncada a ``size`` bytes."""
    return (~value) & _calc_mask(size_bytes)


def recover_input_unary(opcode: str, sizeout: int, out: int, sizein: int) -> int:
    """``OpBehavior::recoverInputUnary`` (opbehavior.cc): dados el tamaño de
    salida, el valor de salida y el tamaño de entrada, recupera el valor de
    entrada de una operación unaria.  Sólo ``COPY``/``INT_ZEXT``/``INT_SEXT``/
    ``INT_2COMP``/``INT_NEGATE`` son reversibles (opbehavior.cc:178/258/274/
    370/384); el resto lanza ``EvaluationError`` como la base de Ghidra."""
    if opcode == "COPY":
        return out & _calc_mask(sizeout)
    if opcode == "INT_ZEXT":
        mask = _calc_mask(sizein)
        if (mask & out) != out:
            raise EvaluationError("Output is not in range of zext operation")
        return out
    if opcode == "INT_SEXT":
        masklong = _calc_mask(sizeout)
        maskshort = _calc_mask(sizein)
        if (out & (maskshort ^ (maskshort >> 1))) == 0:  # entrada positiva
            if (out & maskshort) != out:
                raise EvaluationError("Output is not in range of sext operation")
        else:  # entrada negativa
            if (out & (masklong ^ maskshort)) != (masklong ^ maskshort):
                raise EvaluationError("Output is not in range of sext operation")
        return out & maskshort
    if opcode == "INT_2COMP":
        return _uintb_negate((out - 1) & _calc_mask(sizeout), sizein)
    if opcode == "INT_NEGATE":
        return _uintb_negate(out, sizein)
    raise EvaluationError(
        "Cannot recover input parameter without loss of information"
    )


def recover_input_binary(
    opcode: str, slot: int, sizeout: int, out: int, sizein: int, other: int
) -> int:
    """``OpBehavior::recoverInputBinary`` (opbehavior.cc): recupera el valor
    de la entrada ``slot`` conociendo la salida y la otra entrada.  Sólo
    ``INT_ADD``/``INT_SUB``/``INT_LEFT``/``INT_RIGHT``/``INT_SRIGHT`` son
    reversibles (opbehavior.cc:298/312/422/443/475)."""
    if opcode == "INT_ADD":
        return (out - other) & _calc_mask(sizeout)
    if opcode == "INT_SUB":
        if slot == 0:
            res = other + out
        else:
            res = other - out
        return res & _calc_mask(sizeout)
    if opcode == "INT_LEFT":
        if slot != 0 or other >= sizeout * 8:
            raise EvaluationError(
                "Cannot recover input parameter without loss of information"
            )
        sa = other
        if ((out << (8 * sizeout - sa)) & _calc_mask(sizeout)) != 0:
            raise EvaluationError("Output is not in range of left shift operation")
        return out >> sa
    if opcode == "INT_RIGHT":
        if slot != 0 or other >= sizeout * 8:
            raise EvaluationError(
                "Cannot recover input parameter without loss of information"
            )
        sa = other
        if (out >> (8 * sizein - sa)) != 0:
            raise EvaluationError("Output is not in range of right shift operation")
        return out << sa
    if opcode == "INT_SRIGHT":
        if slot != 0 or other >= sizeout * 8:
            raise EvaluationError(
                "Cannot recover input parameter without loss of information"
            )
        sa = other
        testval = out >> (sizein * 8 - sa - 1)
        count = 0
        for _ in range(sa + 1):
            if (testval & 1) != 0:
                count += 1
            testval >>= 1
        if count != sa + 1:
            raise EvaluationError("Output is not in range of right shift operation")
        return (out << sa) & _calc_mask(sizeout)
    raise EvaluationError(
        "Cannot recover input parameter without loss of information"
    )


class NormInput:
    """Entrada de un op de normalización: valor conocido (constante o
    memoria resuelta) o incógnita (``value is None``)."""

    __slots__ = ("value", "size")

    def __init__(self, value: int | None, size: int) -> None:
        self.value = value
        self.size = size

    @property
    def is_constant(self) -> bool:
        return self.value is not None


class NormStep:
    """Operación de normalización del switch (un paso de la cadena
    ``switchvn -> normalvn``) con sus tamaños en bytes."""

    __slots__ = ("opcode", "inputs", "out_size")

    def __init__(self, opcode: str, inputs: tuple[NormInput, ...], out_size: int) -> None:
        self.opcode = opcode
        self.inputs = inputs
        self.out_size = out_size


def backup2_switch(steps: Sequence[NormStep], output: int) -> int:
    """``JumpBasic::backup2Switch`` (jumptable.cc:472): emulación inversa a
    lo largo de la cadena de normalización, ``switchvn -> normalvn`` en
    ``steps``, invirtiendo cada op con ``recover_input_unary``/
    ``recover_input_binary``.  Devuelve el valor original de la variable del
    switch."""
    for step in reversed(steps):
        slot = 0
        while slot < len(step.inputs) and step.inputs[slot].is_constant:
            slot += 1
        if slot >= len(step.inputs):
            raise EvaluationError("Bad switch normalization op")
        in_size = step.inputs[slot].size
        if len(step.inputs) == 2:
            other = step.inputs[1 - slot]
            if other.value is None:
                raise EvaluationError("Bad switch normalization op")
            output = recover_input_binary(
                step.opcode, slot, step.out_size, output, in_size, other.value
            )
        elif len(step.inputs) == 1:
            output = recover_input_unary(step.opcode, step.out_size, output, in_size)
        else:
            raise EvaluationError("Bad switch normalization op")
    return output
