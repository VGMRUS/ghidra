"""PrintC artifacts (``DecompileArtifacts``) for ARM32/AArch64 from p-code SSA.

Ghidra's ``PrintC`` is architecture-neutral: it consumes ``Funcdata``
artifacts (statements, terminators, call sites, prototype, structure)
produced by the decompiler.  For x86 the :class:`~minighidra.decompiler.
SemanticDecompiler` backend builds those artifacts during its symbolic
execution; for ARM this module builds the same artifacts directly from the
SLEIGH p-code SSA that ``Analyzer.ssa`` produces.

Faithfulness notes (the printer and the recovered semantics stay upstream
ports, not new heuristics):

* One statement per surviving p-code operation, operands referenced as
  varnode names / constants / address nodes — the same statement granularity
  Ghidra's ``PcodeOp``-per-statement printing has.  ``COPY`` outputs are
  aliased away (Ghidra's decompiler propagates copy varnodes).
* A boolean varnode consumed only by one ``CBRANCH`` is condensed into the
  branch condition and its defining compare statement is dropped — the
  presentation of Ghidra's branch-condition merge.
* ``RETURN`` prints the value from ``SSAReturnSite`` (the candidate ABI
  return-register versions the heritage already recorded).

Everything downstream is reused unchanged: the ``_Expr`` expression IR, the
typed C AST rendering (``_expression_ast`` / ``castStandard``), the
control-flow structurer (``CollapseStructure`` / ``ActionFinalStructure``)
and the ``printdoc``/``PrintC`` emission engine.
"""

from __future__ import annotations

from .arm_decompiler import _ArmRenderer
from .decompiler import (
    CallRecord,
    DecompileArtifacts,
    SemanticDecompiler,
    StatementRecord,
    _c_identifier,
    _parameter_declaration,
    _Expr,
)
from .model import Function, FunctionSignature

# P-code opcode -> _Expr "op" operator (SemanticDecompiler._BINARY_OPERATORS).
_BINARY_OPS = {
    "INT_ADD": "add",
    "INT_SUB": "sub",
    "INT_MULT": "mul",
    "INT_DIV": "udiv",
    "INT_SDIV": "sdiv",
    "INT_REM": "urem",
    "INT_SREM": "srem",
    "INT_AND": "and",
    "INT_OR": "or",
    "INT_XOR": "xor",
    "INT_LEFT": "shl",
    "INT_RIGHT": "lshr",
    "INT_SRIGHT": "ashr",
    "INT_EQUAL": "eq",
    "INT_NOTEQUAL": "ne",
    "INT_LESS": "ult",
    "INT_LESSEQUAL": "ule",
    "INT_SLESS": "slt",
    "INT_SLESSEQUAL": "sle",
    "BOOL_AND": "land",
    "BOOL_OR": "lor",
    "BOOL_XOR": "ne",
}

_UNARY_OPS = {
    "INT_NEGATE": "neg",
    "INT_NOT": "bitnot",
    "BOOL_NEGATE": "boolnot",
}

_COMPARE_OPS = {
    "INT_EQUAL",
    "INT_NOTEQUAL",
    "INT_LESS",
    "INT_LESSEQUAL",
    "INT_SLESS",
    "INT_SLESSEQUAL",
    "BOOL_AND",
    "BOOL_OR",
    "BOOL_XOR",
}


def _unsigned_type(width: int) -> str:
    if width <= 8:
        return "uint8_t"
    if width <= 16:
        return "uint16_t"
    if width <= 32:
        return "uint32_t"
    if width <= 64:
        return "uint64_t"
    return "unsigned __int128"


class ArmArtifactsBuilder:
    """Recover one ARM function into printer-ready ``DecompileArtifacts``."""

    def __init__(
        self,
        analyzer,
        function: Function,
        *,
        ssa=None,
        signature: FunctionSignature | None = None,
    ) -> None:
        from .arm_infer import infer_arm_signature

        self.analyzer = analyzer
        self.function = function
        self.ssa = ssa if ssa is not None else analyzer.ssa(function)
        if signature is None:
            signature = (
                function.signature
                if function.signature is not None and function.signature.locked
                else infer_arm_signature(analyzer, function, ssa=self.ssa)
            )
        self.signature = signature
        self.bits = analyzer.image.bits
        self.pointer_size = self.bits // 8
        self.renderer = _ArmRenderer(analyzer, function, self.ssa, signature)
        # Expression/structure engine: only its typed rendering, catalog and
        # CollapseStructure plumbing are used; the x86 execution engine is
        # never entered.
        self.engine = SemanticDecompiler(analyzer)
        self.engine._function = function
        self.engine._render_catalog = {}
        self.engine._terminators = {}
        self.engine._blocks = sorted(function.blocks, key=lambda block: block.start)
        self.engine._block_by_start = {b.start: b for b in self.engine._blocks}
        self.calls: dict[int, list[CallRecord]] = {}
        self._alias: dict[str, str] = {}
        self._defs: dict[int, object] = {}
        self._uses: dict[int, list[tuple]] = {}
        for block in self.ssa.blocks:
            for operation in block.operations:
                if operation.output_value is not None:
                    self._defs.setdefault(operation.output_value, operation)
                for operand in operation.inputs:
                    for value_id in operand.values:
                        self._uses.setdefault(value_id, []).append(operation)
        self._phis = [
            phi
            for block in self.ssa.blocks
            for phi in self.ssa.phi_by_block.get(block.identifier, ())
        ]
        for phi in self._phis:
            for _block_id, value_id in phi.incoming:
                self._uses.setdefault(value_id, []).append(phi)
        self._dropped_statements: set[int] = set()
        self._condensed_chain: set[int] = set()
        self._collect_condensed_conditions()
        self._collect_dead_code()

    # -- branch-condition condensation -----------------------------------

    def _collect_condensed_conditions(self) -> None:
        """Merge compare-only boolean varnodes into their CBRANCH condition.

        Ghidra's decompiler prints one ``if (a < b)`` rather than a boolean
        temporary plus ``if (flag)``; the merge applies when the boolean is
        defined once and consumed only by one ``CBRANCH``, following any
        single-use ``COPY`` chain the flag lowering inserts.
        """
        self._condition_by_cbranch: dict[tuple[int, int], int] = {}
        for block in self.ssa.blocks:
            for operation in block.operations:
                if operation.opcode != "CBRANCH" or len(operation.inputs) < 2:
                    continue
                cond_ids = operation.inputs[1].values
                if len(cond_ids) != 1:
                    continue
                value_id = cond_ids[0]
                chain = []
                while True:
                    uses = self._uses.get(value_id, ())
                    if len(uses) != 1:
                        break
                    defining = self._defs.get(value_id)
                    if defining is None:
                        break
                    chain.append(defining)
                    if defining.opcode == "COPY" and len(defining.inputs) == 1:
                        sources = defining.inputs[0].values
                        if len(sources) != 1:
                            break
                        value_id = sources[0]
                        continue
                    break
                defining = chain[-1] if chain else None
                if defining is None or defining.opcode not in _BINARY_OPS:
                    continue
                self._condition_by_cbranch[
                    (operation.block_id, operation.sequence)
                ] = value_id
                self._condensed_chain.update(item.index for item in chain)
                self._dropped_statements.update(item.index for item in chain)

    def _collect_dead_code(self) -> None:
        """Drop pure p-code ops whose outputs no surviving statement needs.

        The ``cmp`` lowering fans out into flag computations (carry, borrow,
        sign, ...) that only the branch condition consumes; Ghidra's
        dead-code elimination keeps them out of the printed statements.
        """
        pure = {
            "COPY",
            "SUBPIECE",
            "PIECE",
            "MULTIEQUAL",
            "INT_ADD",
            "INT_SUB",
            "INT_MULT",
            "INT_DIV",
            "INT_SDIV",
            "INT_REM",
            "INT_SREM",
            "INT_AND",
            "INT_OR",
            "INT_XOR",
            "INT_LEFT",
            "INT_RIGHT",
            "INT_SRIGHT",
            "INT_EQUAL",
            "INT_NOTEQUAL",
            "INT_LESS",
            "INT_LESSEQUAL",
            "INT_SLESS",
            "INT_SLESSEQUAL",
            "INT_ZEXT",
            "INT_SEXT",
            "INT_NEGATE",
            "INT_NOT",
            "BOOL_AND",
            "BOOL_OR",
            "BOOL_XOR",
            "BOOL_NEGATE",
            "INT_CARRY",
            "INT_SCARRY",
            "INT_SBORROW",
            "LOAD",
        }
        used: set[int] = set()
        for site in self.ssa.return_sites:
            for _name, operand in site.register_values:
                used.update(operand.values)
        for block in self.ssa.blocks:
            for operation in block.operations:
                if operation.index in self._condensed_chain:
                    # The merged condition text references these values.
                    for operand in operation.inputs:
                        used.update(operand.values)
        fixed = set(used)
        changed = True
        while changed:
            changed = False
            live = set(fixed)
            for block in self.ssa.blocks:
                for operation in block.operations:
                    if operation.index in self._dropped_statements:
                        continue
                    for operand in operation.inputs:
                        live.update(operand.values)
            for phi in self._phis:
                if phi.output_value in live:
                    live.update(value_id for _block_id, value_id in phi.incoming)
            for block in self.ssa.blocks:
                for operation in block.operations:
                    if operation.index in self._dropped_statements:
                        continue
                    if operation.opcode not in pure:
                        continue
                    outputs = set(operation.output_parts)
                    if operation.output_value is not None:
                        outputs.add(operation.output_value)
                    if not outputs or outputs & live:
                        continue
                    self._dropped_statements.add(operation.index)
                    changed = True

    # -- value -> _Expr ---------------------------------------------------

    def _resolve_alias(self, name: str) -> str:
        seen: set[str] = set()
        while name in self._alias and name not in seen:
            seen.add(name)
            name = self._alias[name]
        return name

    def _value_ref(self, value_id: int) -> _Expr:
        """Reference an SSA value the way Ghidra references a varnode: by name.

        Statement expressions stay one p-code op deep (operands are varnode
        references, constants or address nodes); only byte slices add an
        ``extract`` wrapper around their source reference.
        """
        value = self.ssa.value(value_id)
        bits = value.size_bits or self.bits
        if value.kind == "slice":
            source = self._value_ref(value.source)
            if value.offset_bits == 0 and (source.bits or bits) == bits:
                return source
            return _Expr(
                "extract",
                None,
                (source, _Expr("const", value.offset_bits, (), 32)),
                bits,
            )
        return _Expr(
            "var", self._resolve_alias(self.renderer.name_of(value_id)), (), bits
        )

    def _operand_expr(self, operand, bits: int) -> _Expr:
        if operand.kind == "constant":
            return _Expr("const", int(operand.constant or 0), (), bits)
        if operand.kind == "address":
            return _Expr("address", ("ram", int(operand.address or 0)), (), bits)
        if operand.kind == "memory":
            return _Expr("const", int(operand.address or 0), (), bits)
        ids = operand.values
        if not ids:
            return _Expr("var", f"unk_{bits}", (), bits)
        if len(ids) == 1:
            return self._value_ref(ids[0])
        return self._pieces_expr(ids, bits)

    def _pieces_expr(self, ids, bits: int) -> _Expr:
        folded = self._folded_pieces(ids)
        if folded is not None:
            return folded
        current = self._value_ref(ids[0])
        accumulated = current.bits or 8
        for value_id in ids[1:]:
            nxt = self._value_ref(value_id)
            low_bits = accumulated
            accumulated += nxt.bits or 8
            current = _Expr(
                "concat", low_bits, (nxt, current), max(accumulated, bits)
            )
        return current

    def _folded_pieces(self, ids) -> _Expr | None:
        """Fold a whole-value byte reassembly into the value's own reference.

        The heritage models register/memory writes at byte granularity, so a
        move of ``x29`` arrives as the eight byte values of ``x29``; the C
        print of the reassembling ``PIECE`` chain is algebraically just
        ``x29``.  Applies to full coverage only (all slices of one source, or
        a full-span run of one register's input bytes).
        """
        first = self.ssa.value(ids[0])
        if first.kind == "slice":
            source = self.ssa.value(first.source)
            if first.offset_bits == 0:
                collected = 0
                for value_id in ids:
                    value = self.ssa.value(value_id)
                    if (
                        value.kind != "slice"
                        or value.source != first.source
                        or value.offset_bits != collected
                    ):
                        return None
                    collected += value.size_bits or 8
                if collected >= (source.size_bits or 0):
                    return self._value_ref(first.source)
                # Contiguous low-byte run of one source: truncation, which the
                # typed C AST prints as a narrowing cast.
                return _Expr(
                    "extract",
                    None,
                    (self._value_ref(first.source), _Expr("const", 0, (), 32)),
                    collected,
                )
            return None
        names = {self._resolve_alias(self.renderer.name_of(item)) for item in ids}
        if len(names) != 1:
            return None
        offsets: list[int] = []
        for value_id in ids:
            value = self.ssa.value(value_id)
            storage = value.storage
            if (
                value.kind not in {"input", "memory_input"}
                or storage is None
                or storage.space != "register"
            ):
                return None
            offsets.append(storage.offset)
        offsets.sort()
        if offsets != list(range(offsets[0], offsets[0] + len(offsets))):
            return None
        span = getattr(self.renderer, "byte_register", {}).get(offsets[0])
        if span is None or span[1] != len(offsets):
            return None
        return _Expr("var", names.pop(), (), self.ssa.value(ids[0]).size_bits * len(ids))

    def _operation_expr(self, operation, bits: int) -> _Expr:
        """One-deep ``_Expr`` for the operation's right-hand side."""
        opcode = operation.opcode
        inputs = operation.inputs
        if opcode == "COPY" and inputs:
            return self._operand_expr(inputs[-1], bits)
        if opcode in _BINARY_OPS and len(inputs) >= 2:
            left = self._operand_expr(inputs[0], bits)
            right = self._operand_expr(inputs[1], bits)
            return _Expr("op", _BINARY_OPS[opcode], (left, right), bits)
        if opcode in _UNARY_OPS and inputs:
            return _Expr(
                "unary",
                _UNARY_OPS[opcode],
                (self._operand_expr(inputs[0], bits),),
                bits,
            )
        if opcode == "INT_ZEXT" and inputs:
            source = self._operand_expr(inputs[0], 0)
            return _Expr("zext", None, (source,), bits)
        if opcode == "INT_SEXT" and inputs:
            source = self._operand_expr(inputs[0], 0)
            return _Expr("sext", None, (source,), bits)
        if opcode == "SUBPIECE" and len(inputs) >= 2:
            source = self._operand_expr(inputs[0], 0)
            offset = self._operand_expr(inputs[1], 32)
            return _Expr("extract", None, (source, offset), bits)
        if opcode == "PIECE" and len(inputs) >= 2:
            high = self._operand_expr(inputs[0], 0)
            low = self._operand_expr(inputs[1], 0)
            return _Expr("concat", low.bits or 0, (high, low), bits)
        if opcode == "LOAD" and inputs:
            address = self._operand_expr(inputs[-1], self.bits)
            return _Expr("load", None, (address,), bits)
        if opcode in {"INT_CARRY", "INT_SCARRY", "INT_SBORROW"} and len(inputs) >= 2:
            left = self._operand_expr(inputs[0], bits)
            right = self._operand_expr(inputs[1], bits)
            return _Expr("op", "add", (left, right), bits)
        name = self.renderer.name_of(operation.output_value)
        return _Expr("var", self._resolve_alias(name), (), bits)

    # -- statements ------------------------------------------------------

    def _render_expr(self, expression: _Expr) -> str:
        return self.engine._render(expression)

    def _append_statement(self, block_lines: list, address: int, text: str) -> None:
        block_lines.append(f"/* {address:#x} */ {text}")

    def _call_statement(self, operation, block_lines: list, records: list) -> None:
        opcode = operation.opcode
        inputs = operation.inputs
        indirect = opcode == "CALLIND"
        target_text = ""
        target_address = None
        target_expr = None
        if indirect and inputs:
            target_expr = self._operand_expr(inputs[0], self.bits)
            target_text = self._render_expr(target_expr)
        elif inputs:
            operand = inputs[0]
            if operand.kind == "address" and operand.address is not None:
                target_address = int(operand.address)
                target = self.analyzer.functions.get(target_address)
                if target is not None:
                    target_text = _c_identifier(target.name)
                else:
                    target_text = _c_identifier(
                        self.analyzer.name_at(target_address)
                        or f"loc_{target_address:X}"
                    )
            elif operand.values:
                target_expr = self._operand_expr(operand, self.bits)
                target_text = self._render_expr(target_expr)
                indirect = True
            else:
                target_text = f"sub_{int(operand.constant or 0):X}"
        arguments: list[_Expr] = []
        for _name, value_ids in getattr(operation, "call_argument_values", ()) or ():
            if value_ids:
                arguments.append(self._pieces_expr(value_ids, self.bits))
        result = None
        result_name = None
        if operation.output_value is not None:
            result_name = self._resolve_alias(
                self.renderer.name_of(operation.output_value)
            )
            result = _Expr("var", result_name, (), self.bits)
        no_return = False
        if target_address is not None:
            target_function = self.analyzer.functions.get(target_address)
            if target_function is not None:
                no_return = bool(target_function.no_return)
        rendered_arguments = ", ".join(self._render_expr(a) for a in arguments)
        if result_name is not None:
            text = f"{result_name} = {target_text}({rendered_arguments});"
        else:
            text = f"{target_text}({rendered_arguments});"
        address = operation.instruction_address
        self._append_statement(block_lines, address, text)
        records.append(
            CallRecord(
                address=address,
                target_text=target_text,
                target_address=target_address,
                arguments=tuple(arguments),
                result=result,
                no_return=no_return,
                indirect=indirect,
                target_expr=target_expr,
            )
        )

    def _operation_lines(self, operation, block_lines: list, call_records: list) -> None:
        opcode = operation.opcode
        if opcode in {"IMARK", "MULTIEQUAL", "BRANCH", "CBRANCH", "BRANCHIND"}:
            return
        if operation.index in self._dropped_statements:
            return
        address = operation.instruction_address
        if opcode == "RETURN":
            self._append_statement(
                block_lines, address, self._return_statement(operation)
            )
            return
        if opcode in {"CALL", "CALLIND"}:
            self._call_statement(operation, block_lines, call_records)
            return
        if opcode == "COPY" and operation.inputs and operation.output_value is not None:
            source = operation.inputs[-1]
            output_name = self.renderer.name_of(operation.output_value)
            if source.values and len(source.values) == 1:
                self._alias[output_name] = self._resolve_alias(
                    self.renderer.name_of(source.values[0])
                )
                return
            if source.values and len(source.values) > 1:
                folded = self._folded_pieces(source.values)
                if folded is not None and folded.kind == "var":
                    self._alias[output_name] = self._resolve_alias(str(folded.value))
                    return
            expression = self._operand_expr(source, self.ssa.value(operation.output_value).size_bits or self.bits)
            if expression.kind == "var":
                self._alias[output_name] = str(expression.value)
                return
            self._append_statement(
                block_lines,
                address,
                f"{output_name} = {self._render_expr(expression)};",
            )
            return
        if opcode == "STORE":
            inputs = operation.inputs
            if len(inputs) >= 3:
                pointer = self._operand_expr(inputs[1], self.bits)
                value = self._operand_expr(inputs[2], 0)
                text = (
                    f"*({_unsigned_type(value.bits or 8)} *)"
                    f"{self._render_expr(pointer)} = {self._render_expr(value)};"
                )
            else:
                text = "/* store */;"
            self._append_statement(block_lines, address, text)
            return
        if operation.output_value is not None:
            output = self._resolve_alias(self.renderer.name_of(operation.output_value))
            expression = self._operation_expr(
                operation,
                self.ssa.value(operation.output_value).size_bits or self.bits,
            )
            self._append_statement(
                block_lines,
                address,
                f"{output} = {self._render_expr(expression)};",
            )
            return
        arguments = [self._operand_expr(item, 0) for item in operation.inputs]
        rendered = ", ".join(self._render_expr(item) for item in arguments)
        if opcode == "CALLOTHER":
            self._append_statement(
                block_lines, address, f"pcode_callother({rendered});"
            )
        else:
            self._append_statement(
                block_lines, address, f"pcode_{opcode.lower()}({rendered});"
            )

    # -- terminators -----------------------------------------------------

    def _branch_label(self, target: int, block_starts: set[int]) -> str:
        if target in block_starts:
            return f"loc_{target:X}"
        name = self.analyzer.name_at(target)
        return _c_identifier(name) if name else f"loc_{target:X}"

    def _cbranch_condition(self, operation) -> _Expr:
        condensed = self._condition_by_cbranch.get(
            (operation.block_id, operation.sequence)
        )
        if condensed is not None:
            defining = self._defs[condensed]
            return self._operation_expr(defining, defining.inputs[0].size_bits or 1)
        return self._operand_expr(operation.inputs[1], 1)

    def _block_terminator(
        self,
        ssa_blocks: list,
        body: list,
        block_starts: set[int],
        next_start: int | None,
    ) -> None:
        if not ssa_blocks:
            return
        start = ssa_blocks[0].machine_block_start
        internal = {item.identifier for item in ssa_blocks}
        chosen = None
        for ssa_block in ssa_blocks:
            operations = ssa_block.operations
            if not operations:
                continue
            last = operations[-1]
            if last.opcode in {"RETURN", "CBRANCH", "BRANCHIND"}:
                chosen = ssa_block
                break
            if last.opcode == "BRANCH" and last.inputs:
                target = int(last.inputs[0].address or 0)
                external = [
                    self.ssa.block_by_id[item].machine_block_start
                    for item in ssa_block.successors
                    if item not in internal and item in self.ssa.block_by_id
                ]
                if target not in internal and (
                    not external or target not in external or target != next_start
                ):
                    if target != next_start and target != start:
                        chosen = ssa_block
                        break
        if chosen is None:
            chosen = ssa_blocks[-1]

        def external_fallthrough(ssa_block) -> int | None:
            # Walk through internal siblings (the p-code CFG materialises the
            # fall-through edge of a conditional as its own SSA block).
            seen: set[int] = set()
            queue = list(ssa_block.successors)
            while queue:
                item = queue.pop(0)
                if item in seen or item not in self.ssa.block_by_id:
                    continue
                seen.add(item)
                candidate = self.ssa.block_by_id[item].machine_block_start
                if candidate != start:
                    if candidate in block_starts:
                        return candidate
                    continue
                queue.extend(self.ssa.block_by_id[item].successors)
            return None

        operations = chosen.operations
        if not operations:
            return
        last = operations[-1]
        opcode = last.opcode
        if opcode == "RETURN":
            # The `return ...;` line is a statement (rendered with the ops);
            # the terminator record only marks the block end, like the x86
            # backend does.
            self.engine._record_terminator(start, "return", text=())
            return
        if opcode == "CBRANCH":
            condition = self._cbranch_condition(last)
            target = int(last.inputs[0].address or 0)
            text = (
                f"if ({self._render_expr(condition)}) "
                f"goto {self._branch_label(target, block_starts)};"
            )
            lines = [text]
            fallthrough = external_fallthrough(chosen)
            if fallthrough is not None and fallthrough != target:
                pass
            else:
                fallthrough = None
            if fallthrough is not None:
                lines.append(f"goto loc_{fallthrough:X};")
            body.extend(lines)
            self.engine._record_terminator(
                start,
                "cbranch",
                condition=condition,
                true_target=target if target in block_starts else None,
                fallthrough=fallthrough,
                targets=(target,) + ((fallthrough,) if fallthrough is not None else ()),
                text=tuple(lines),
            )
            return
        if opcode == "BRANCH":
            target = int(last.inputs[0].address or 0) if last.inputs else None
            if target is not None and target in self.analyzer.functions:
                target_function = self.analyzer.functions[target]
                if target_function.address != self.function.address:
                    name = _c_identifier(target_function.name)
                    if target_function.no_return:
                        lines = [f"{name}(); /* tail jump; no retorna */"]
                        body.extend(lines)
                        self.engine._record_terminator(
                            start,
                            "tail_call",
                            tail_call=name,
                            tail_call_address=target_function.address,
                            tail_call_no_return=True,
                            text=tuple(lines),
                        )
                    else:
                        lines = [
                            f"return {name}(/* argumentos reenviados, firma desconocida */);"
                        ]
                        body.extend(lines)
                        self.engine._record_terminator(
                            start,
                            "tail_call",
                            tail_call=name,
                            tail_call_address=target_function.address,
                            text=tuple(lines),
                        )
                    return
            if target is None:
                target = external_fallthrough(chosen)
            label = self._branch_label(target, block_starts) if target is not None else "?"
            if target == next_start or target == start:
                self.engine._record_terminator(start, "fallthrough", text=())
                return
            lines = [f"goto {label};"]
            body.extend(lines)
            self.engine._record_terminator(
                start,
                "branch",
                true_target=target,
                targets=(target,) if target is not None else (),
                text=tuple(lines),
            )
            return
        if opcode == "BRANCHIND":
            indirect = (
                self._operand_expr(last.inputs[0], self.bits)
                if last.inputs
                else _Expr("var", "computed_target", (), self.bits)
            )
            lines = [f"goto *({self._render_expr(indirect)});"]
            body.extend(lines)
            self.engine._record_terminator(
                start,
                "branch_indirect",
                indirect=indirect,
                text=tuple(lines),
            )
            return
        # Fallthrough into the layout successor.
        target = external_fallthrough(chosen)
        if target is not None:
            if target == next_start:
                self.engine._record_terminator(start, "fallthrough", text=())
                return
            lines = [f"goto loc_{target:X};"]
            body.extend(lines)
            self.engine._record_terminator(
                start,
                "fallthrough",
                true_target=target,
                targets=(target,),
                text=tuple(lines),
            )

    def _return_statement(self, operation) -> str:
        site = None
        for candidate in self.ssa.return_sites:
            if candidate.block_id == operation.block_id:
                site = candidate
                break
        if (
            site is not None
            and self.signature.return_type not in {"", "void"}
            and site.register_values
        ):
            _name, operand = site.register_values[0]
            expression = self._operand_expr(operand, self.bits)
            return f"return {self._render_expr(expression)};"
        return "return;"

    # -- body assembly ---------------------------------------------------

    def _ssa_block_start(self, ssa_block) -> int | None:
        start = getattr(ssa_block, "machine_block_start", None)
        if start in self.engine._block_by_start:
            return start
        for operation in ssa_block.operations:
            if operation.instruction_address in self.engine._block_by_start:
                return operation.instruction_address
        return None

    def build(self) -> DecompileArtifacts:
        order = self.renderer._rpo_order()
        block_starts = set(self.engine._block_by_start)
        body: list[str] = []
        statements_by_block: dict[int, list[StatementRecord]] = {}
        # The p-code CFG splits machine blocks at internal branch-ish ops
        # (e.g. the RETURN of `ret` becomes its own SSA block sharing the
        # machine block start); the printer works on machine blocks, so group
        # the SSA blocks back and keep only the last one's terminator.
        grouped: dict[int, list] = {}
        for block_id in order:
            ssa_block = self.ssa.block_by_id[block_id]
            start = self._ssa_block_start(ssa_block)
            if start is None:
                continue
            grouped.setdefault(start, []).append(ssa_block)
        ordered_starts = sorted(grouped)
        for position, start in enumerate(ordered_starts):
            ssa_blocks = sorted(
                grouped[start],
                key=lambda item: (
                    getattr(item, "instruction_address", None)
                    if getattr(item, "instruction_address", None) is not None
                    else item.operations[0].instruction_address
                    if item.operations
                    else 0
                ),
            )
            next_start = (
                ordered_starts[position + 1]
                if position + 1 < len(ordered_starts)
                else None
            )
            body.append(f"loc_{start:X}:")
            block_lines: list[str] = []
            call_records: list[CallRecord] = []
            for ssa_block in ssa_blocks:
                for phi in self.ssa.phi_by_block.get(ssa_block.identifier, ()):
                    name = self._resolve_alias(self.renderer.name_of(phi.output_value))
                    rendered = ", ".join(
                        self._resolve_alias(self.renderer.name_of(value))
                        for _source, value in phi.incoming
                    )
                    block_lines.append(f"{name} = phi({rendered});")
                for operation in ssa_block.operations:
                    self._operation_lines(operation, block_lines, call_records)
            if call_records:
                self.calls.setdefault(start, []).extend(call_records)
            body.extend(block_lines)
            self._block_terminator(ssa_blocks, body, block_starts, next_start)
            statements_by_block[start] = [
                StatementRecord(
                    text=text.split("*/ ", 1)[1] if "*/ " in text else text,
                    address=(
                        int(text.split("*/", 1)[0].strip("/* "), 16)
                        if text.startswith("/* 0x")
                        else None
                    ),
                )
                for text in block_lines
            ]
        body = self.engine._structure_control_flow(body)
        function = self.function
        parameters = tuple(self.signature.parameters)
        parameter_declarations = [
            _parameter_declaration(parameter) for parameter in parameters
        ]
        if self.signature.variadic:
            parameter_declarations.append("...")
        return_type = self.signature.return_type
        function.signature = self.signature
        function.calling_convention = self.signature.calling_convention or ""
        statement_texts = [
            record.text
            for records in statements_by_block.values()
            for record in records
        ]
        for terminator in self.engine._terminators.values():
            statement_texts.extend(terminator.text)
        local_declarations = self._local_declarations(statement_texts)
        return DecompileArtifacts(
            function=function,
            analyzer=self.analyzer,
            text="\n".join(body) + "\n",
            bits=self.bits,
            calling_convention=self.engine._calling_convention,
            signature=self.signature,
            return_type=return_type,
            parameters=parameters,
            parameter_declarations=tuple(parameter_declarations),
            local_declarations=tuple(local_declarations),
            blocks=tuple(self.engine._blocks),
            statements_by_block={
                start: tuple(records)
                for start, records in getattr(
                    self.engine, "_block_lines", statements_by_block
                ).items()
            },
            terminators=dict(self.engine._terminators),
            calls={address: tuple(records) for address, records in self.calls.items()},
            render_catalog=dict(self.engine._render_catalog or {}),
            structure=getattr(self.engine, "_structured_graph", None),
            structured_body=tuple(body),
            is_thunk=False,
        )

    def _local_declarations(self, texts: list[str]) -> list[tuple[str, str]]:
        import re as _re

        declared = {parameter.name for parameter in self.signature.parameters}
        used: set[str] = set()
        token = _re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
        for text in texts:
            used.update(token.findall(text))
        widths: dict[str, int] = {}
        for value in self.ssa.values:
            name = self._resolve_alias(self.renderer.name_of(value.identifier))
            if name in declared or name not in used:
                continue
            if value.kind in {"input", "memory_input"}:
                continue
            if not name.startswith("v") and not name.endswith("_in"):
                continue
            widths[name] = max(widths.get(name, 0), value.size_bits or self.bits)
        return [(name, _unsigned_type(width)) for name, width in sorted(widths.items())]
