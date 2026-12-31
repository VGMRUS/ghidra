"""First-cut semantic pseudocode for ARM32/AArch64 from the p-code SSA graph.

The x86 ``SemanticDecompiler`` lifts instructions through its own symbolic
propagation; that layer is architecture-specific.  For ARM this first cut
renders the *real* SLEIGH p-code SSA that ``Analyzer.ssa`` already builds:
one C-like statement per p-code operation, named parameters from the AAPCS
candidate inference, phi nodes at block heads, and ``if``/``goto``/``return``
terminators.  It is a readable projection of the SSA, not the ``PrintC``
engine and not Ghidra's ``HighFunction``: no type propagation, no CSE, no
structured-loop recovery beyond what the block graph provides, and unknown
opcodes stay explicit as ``pcode_<OP>(...)`` calls.
"""

from __future__ import annotations

import re

from .abi import calling_convention_for
from .ssa import SSAFunction, SSAOperand, SSAOperation, SSAValue

_OP_BINARY = {
    "INT_ADD": "+",
    "INT_SUB": "-",
    "INT_MULT": "*",
    "INT_AND": "&",
    "INT_OR": "|",
    "INT_XOR": "^",
    "INT_LEFT": "<<",
    "INT_RIGHT": ">>",
    "INT_SRIGHT": ">>",
    "INT_EQUAL": "==",
    "INT_NOTEQUAL": "!=",
    "INT_SLESS": "<",
    "INT_SLESSEQUAL": "<=",
    "INT_LESS": "<",
    "INT_LESSEQUAL": "<=",
    "BOOL_AND": "&&",
    "BOOL_OR": "||",
    "BOOL_XOR": "!=",
}

_OP_UNARY = {
    "INT_NEGATE": "-",
    "INT_NOT": "~",
    "BOOL_NEGATE": "!",
}

_OP_FUNCTIONAL = {
    "INT_CARRY": "carry",
    "INT_SCARRY": "scarry",
    "INT_SBORROW": "sborrow",
    "INT_SDIV": "sdiv",
    "INT_UDIV": "udiv",
    "INT_SREM": "srem",
    "INT_UREM": "urem",
    "INT_ZEXT": "zext",
    "INT_SEXT": "sext",
    "SUBPIECE": "subpiece",
    "PIECE": "concat",
    "FLOAT_ADD": "fadd",
    "FLOAT_SUB": "fsub",
    "FLOAT_MULT": "fmul",
    "FLOAT_DIV": "fdiv",
    "FLOAT_SQRT": "fsqrt",
    "FLOAT_EQUAL": "feq",
    "FLOAT_NOTEQUAL": "fne",
    "FLOAT_LESS": "flt",
    "FLOAT_LESSEQUAL": "fle",
    "FLOAT_INT2FLOAT": "i2f",
    "FLOAT_FLOAT2FLOAT": "f2f",
    "FLOAT_TRUNC": "ftrunc",
    "FLOAT_CEIL": "fceil",
    "FLOAT_FLOOR": "ffloor",
    "FLOAT_ROUND": "fround",
    "MULTIEQUAL": "phi",
}

_TYPE_BY_BITS = {
    1: "bool",
    8: "uint8_t",
    16: "uint16_t",
    32: "uint32_t",
    64: "uint64_t",
    128: "unsigned __int128",
}


def decompile_arm(analyzer, function, *, ssa=None, signature=None) -> str:
    """Render experimental pseudocode for one recovered ARM function."""
    from .arm_infer import infer_arm_signature

    if ssa is None:
        ssa = analyzer.ssa(function)
    if signature is None:
        signature = (
            function.signature
            if function.signature is not None and function.signature.locked
            else infer_arm_signature(analyzer, function, ssa=ssa)
        )
    renderer = _ArmRenderer(analyzer, function, ssa, signature)
    renderer.convention = calling_convention_for(analyzer, function)
    return renderer.render()


class _ArmRenderer:
    def __init__(self, analyzer, function, ssa: SSAFunction, signature) -> None:
        self.convention = calling_convention_for(analyzer, function)
        self.analyzer = analyzer
        self.function = function
        self.ssa = ssa
        self.signature = signature
        self.registers = None
        self.names: dict[int, str] = {}
        self.declared: set[str] = set()
        self.lines: list[str] = []
        self._param_types: dict[str, object] = {}
        for parameter in self.signature.parameters:
            if getattr(parameter, "data_type", None) is not None:
                self._param_types[parameter.name] = parameter.data_type
        self._defs: dict[int, object] = {}
        for block in self.ssa.blocks:
            for operation in block.operations:
                if operation.output_value is not None:
                    self._defs.setdefault(operation.output_value, operation)
        self._prepare_names()

    # -- naming ------------------------------------------------------------

    def _prepare_names(self) -> None:
        from .sleigh import SleighTranslator

        architecture = self.analyzer.image.architecture.removesuffix("_be")
        self.registers = SleighTranslator(
            self.analyzer.image.bits,
            "x86" if architecture == "x86_64" else architecture,
            big_endian=self.analyzer.image.architecture.endswith("_be"),
        ).registers
        self.byte_register: dict[int, tuple[str, int]] = {}
        for name, span in self.registers.items():
            for byte in range(span.size):
                current = self.byte_register.get(span.offset + byte)
                # Prefer the widest alias covering the byte (x0 over w0).
                if current is None or span.size > current[1]:
                    self.byte_register[span.offset + byte] = (name, span.size)

        param_by_byte: dict[int, str] = {}
        for parameter in self.signature.parameters:
            for location in parameter.locations:
                if location.register:
                    reg_name = location.register.lower()
                    span = self.registers.get(reg_name)
                    if span is None and reg_name[:1] == "v" and reg_name[1:].isdigit():
                        # Los parametros vectoriales se localizan en
                        # `vN`, pero el registro SLEIGH no tiene esa
                        # clave: los aliases q/d/s/zN comparten offset.
                        idx = reg_name[1:]
                        for alias in (f"q{idx}", f"d{idx}", f"s{idx}", f"z{idx}"):
                            span = self.registers.get(alias)
                            if span is not None:
                                break
                    if span is not None:
                        # Vectores: solo los bytes del tamano del
                        # parametro (un float en v0 no nombra los lanes
                        # superiores); enteros: span completo (legado).
                        if reg_name[:1] == "v" and location.size:
                            count = location.size
                        else:
                            count = span.size
                        for byte in range(count):
                            param_by_byte.setdefault(
                                span.offset + (location.register_offset or 0) + byte,
                                parameter.name,
                            )
        self.param_by_byte = param_by_byte

        for value in self.ssa.values:
            self.names[value.identifier] = self._value_name(value)

    def _value_name(self, value: SSAValue) -> str:
        if value.kind in {"input", "memory_input"}:
            storage = value.storage
            if storage is not None and storage.space == "register":
                param = self.param_by_byte.get(storage.offset)
                if param is not None:
                    return param
                register = self.byte_register.get(storage.offset)
                if register is not None:
                    name = register[0]
                    return "entry_sp" if name == "sp" else f"{name}_in"
            return f"mem_in_{value.identifier}"
        return f"v{value.identifier}"

    def name_of(self, value_id: int) -> str:
        return self.names.get(value_id, f"v{value_id}")

    # -- operands ----------------------------------------------------------

    def render_operand(self, operand: SSAOperand) -> str:
        if operand.kind == "constant":
            value = operand.constant or 0
            return f"0x{value:x}" if value > 9 else str(value)
        if operand.kind == "address":
            address = operand.address or 0
            named = self.analyzer.functions.get(address)
            label = named.name if named is not None else None
            if label is None:
                label = self.analyzer._name_by_address.get(address)
            return f"{label}@0x{address:x}" if label else f"0x{address:x}"
        if operand.kind == "memory":
            return f"0x{operand.address or 0:x}"
        ids = operand.values
        if not ids:
            return "?"
        if len(ids) == 1:
            return self._byte_name(ids[0])
        pieces = self._grouped_pieces(ids)
        return pieces[0] if len(pieces) == 1 else f"concat({', '.join(pieces)})"

    def _grouped_pieces(self, ids) -> list[str]:
        """Join consecutive byte values of one source/register into one name."""
        pieces: list[str] = []
        current = None  # [group_key, name, width, low, count]
        for value_id in ids:
            value = self.ssa.value(value_id)
            if value.kind == "slice":
                base = self.ssa.value(value.source)
                name = self.name_of(value.source)
                width = max(1, (base.size_bits or 8) // 8)
                low = value.offset_bits // 8
                group_key = name
            elif value.kind == "call_return" and (
                value.storage is not None and value.storage.space == "register"
            ):
                name = self.byte_register.get(value.storage.offset, ("?", 0))[0]
                span = self.byte_register.get(value.storage.offset, ("?", 0))[1]
                width = max(1, span)
                low = value.storage.offset - self.registers[name].offset
                group_key = name
            elif value.kind in {"input", "memory_input"}:
                name = self.name_of(value_id)
                width = 0  # register/param byte runs collapse to one name
                low = value.storage.offset if value.storage is not None else 0
                group_key = name
            else:
                name = self.name_of(value_id)
                width = 1
                low = 0
                group_key = name
            if (
                current is not None
                and current[0] == group_key
                and current[3] + current[4] == low
            ):
                current[4] += 1
                continue
            if current is not None:
                pieces.append(self._finish_group(*current[1:]))
            current = [group_key, name, width, low, 1]
        if current is not None:
            pieces.append(self._finish_group(*current[1:]))
        return pieces

    @staticmethod
    def _finish_group(name: str, width: int, low: int, count: int) -> str:
        if width <= 1 or (low == 0 and count == width):
            return name
        return f"{name}[{low}:{low + count}]"

    def _byte_name(self, value_id: int) -> str:
        value = self.ssa.value(value_id)
        if value.kind == "slice":
            base = self.ssa.value(value.source)
            name = self.name_of(value.source)
            width = max(1, (base.size_bits or 8) // 8)
            if value.offset_bits == 0 and width == 1:
                return name
            low = value.offset_bits // 8
            return name if width == 1 else f"{name}[{low}:{low + 1}]"
        return self.name_of(value_id)

    # -- statements --------------------------------------------------------

    def render(self) -> str:
        signature = self.signature
        def _param_text(parameter) -> str:
            # Puntero a array: Ghidra lo imprime con el nombre dentro
            # del declarador (`undefined1 (*param_1) [16]`), no con el
            # tipo canonico abstracto (`undefined1[16] * param_1`).
            _tn = parameter.type_name or ""
            _m = re.match(r"^(.+)\[(\d+)\] \*$", _tn)
            if _m:
                return f"{_m.group(1)} (*{parameter.name}) [{_m.group(2)}]"
            return f"{_tn} {parameter.name}"

        parameters = ", ".join(
            _param_text(parameter)
            for parameter in signature.parameters
            if not parameter.implicit
        )
        # Verdad Ghidra 12.2: la funcion de entrada de un ELF ARM se imprime
        # `processEntry <nombre>` (ARM.cspec:288), igual que en x86.
        prefix = (
            "processEntry "
            if getattr(self.convention, "print_name", False)
            and getattr(self.convention, "name", "") == "processEntry"
            else ""
        )
        head = f"{signature.return_type} {prefix}{self.function.name}({parameters or 'void'})"
        body = self._render_body()
        lines = [head, "{"]
        lines.extend(f"    {line}" for line in body)
        lines.append("}")
        return "\n".join(lines) + "\n"

    def _render_body(self) -> list[str]:
        blocks = list(self.ssa.blocks)
        order = self._rpo_order()
        block_ids = {block.identifier for block in blocks}
        terminator_blocks = self._terminator_uses(blocks, order)
        lines: list[str] = []
        for position, block_id in enumerate(order):
            block = self.ssa.block_by_id[block_id]
            next_block = order[position + 1] if position + 1 < len(order) else None
            lines.append(f"code_b{block_id}:")
            for phi, incoming in self._block_phis(block_id):
                rendered = ", ".join(
                    (
                        f"{self.name_of(value)}"
                        f"{'' if source is None else f' /* code_b{source} */'}"
                    )
                    for source, value in incoming
                )
                lines.append(
                    f"{self.name_of(phi)} = phi({rendered});"
                )
            last_instruction = None
            for operation in block.operations:
                if operation.instruction_address != last_instruction:
                    if operation.instruction_mnemonic:
                        lines.append(
                            f"// 0x{operation.instruction_address:x}: "
                            f"{operation.instruction_mnemonic}"
                        )
                    last_instruction = operation.instruction_address
                lines.extend(
                    self._render_operation(operation, block_ids, next_block)
                )
            if block.identifier not in terminator_blocks:
                successors = [
                    successor
                    for successor in block.successors
                    if successor in block_ids
                ]
                if len(successors) == 1:
                    if successors[0] != next_block:
                        lines.append(f"goto code_b{successors[0]};")
                elif len(successors) > 1:
                    lines.append(
                        "goto /* unresolved: "
                        + ", ".join(f"code_b{item}" for item in successors)
                        + " */;"
                    )
        return lines

    def _rpo_order(self) -> list[int]:
        order: list[int] = []
        visited: set[int] = set()
        entry = list(self.ssa.entry_blocks) or (
            [self.ssa.blocks[0].identifier] if self.ssa.blocks else []
        )
        stack = list(reversed(entry))
        while stack:
            block_id = stack.pop()
            if block_id in visited:
                continue
            visited.add(block_id)
            order.append(block_id)
            successors = [
                successor
                for successor in self.ssa.block_by_id[block_id].successors
                if successor not in visited
            ]
            stack.extend(reversed(successors))
        for block in self.ssa.blocks:
            if block.identifier not in visited:
                order.append(block.identifier)
        return order

    def _terminator_uses(self, blocks, order) -> set[int]:
        used: set[int] = set()
        for block in blocks:
            for operation in block.operations:
                if operation.opcode in {
                    "BRANCH",
                    "BRANCHIND",
                    "CBRANCH",
                    "RETURN",
                }:
                    used.add(block.identifier)
        return used

    def _block_phis(self, block_id: int):
        result = []
        for phi in self.ssa.phi_by_block.get(block_id, ()):
            result.append((phi.output_value, phi.incoming))
        return result

    def _output_name(self, operation: SSAOperation) -> str:
        if operation.output_value is not None:
            return self.name_of(operation.output_value)
        if operation.output_parts:
            return self._byte_name(operation.output_parts[0])
        return "?"

    def _render_operation(
        self, operation: SSAOperation, block_ids: set[int], next_block=None
    ) -> list[str]:
        opcode = operation.opcode
        if opcode == "IMARK":
            return []
        if opcode == "MULTIEQUAL":
            return []
        if opcode == "RETURN":
            return self._render_return(operation)
        if opcode == "BRANCH":
            return self._emit_goto(operation, block_ids, next_block)
        if opcode == "BRANCHIND":
            target = (
                self.render_operand(operation.inputs[0]) if operation.inputs else "?"
            )
            return [f"goto *{target};"]
        if opcode == "CBRANCH":
            condition = (
                self.render_operand(operation.inputs[1])
                if len(operation.inputs) > 1
                else "?"
            )
            label = self._branch_label(operation, block_ids)
            return [f"if ({condition}) goto {label};"]
        if opcode in {"CALL", "CALLIND"}:
            return self._render_call(operation)
        if opcode == "STORE":
            return self._render_store(operation)
        if opcode == "LOAD":
            return self._render_load(operation)
        if opcode == "CALLOTHER":
            return self._render_callother(operation)

        output = self._output_name(operation)
        arguments = [
            self.render_operand(operand)
            for index, operand in enumerate(operation.inputs)
            if not (
                index == 0
                and operand.kind == "constant"
                and opcode in {"LOAD", "STORE"}
            )
        ]
        if output == "?":
            return [f"pcode_{opcode.lower()}({', '.join(arguments)});"]
        if opcode == "COPY" and arguments:
            return [f"{output} = {arguments[-1]};"]
        if opcode in _OP_BINARY and len(arguments) >= 2:
            text = f"{output} = {arguments[0]} {_OP_BINARY[opcode]} {arguments[1]}"
        elif opcode in _OP_UNARY and arguments:
            text = f"{output} = {_OP_UNARY[opcode]}{arguments[0]}"
        elif opcode in _OP_FUNCTIONAL:
            text = f"{output} = {_OP_FUNCTIONAL[opcode]}({', '.join(arguments)})"
        else:
            text = f"{output} = pcode_{opcode.lower()}({', '.join(arguments)})"
        return [f"{text};"]

    def _emit_goto(
        self, operation: SSAOperation, block_ids: set[int], next_block
    ) -> list[str]:
        label = self._branch_label(operation, block_ids)
        if next_block is not None and label == f"code_b{next_block}":
            return []
        return [f"goto {label};"]

    def _branch_label(self, operation: SSAOperation, block_ids: set[int]) -> str:
        if operation.inputs and operation.inputs[0].kind == "address":
            address = operation.inputs[0].address or 0
            for block in self.ssa.blocks:
                if block.machine_block_start == address:
                    return f"code_b{block.identifier}"
            return f"0x{address:x}"
        return "?"

    def _render_return(self, operation: SSAOperation) -> list[str]:
        site = next(
            (
                site
                for site in self.ssa.return_sites
                if site.block_id == operation.block_id
                and site.operation_sequence == operation.sequence
            ),
            None,
        )
        if site is None or not site.register_values:
            return ["return;"]
        rendered = []
        families = []
        for family, operand in site.register_values:
            defined = [
                value_id
                for value_id in operand.values
                if self.ssa.value(value_id).kind != "input"
            ]
            if not defined:
                continue
            rendered.append(self.render_operand(operand))
            families.append(family)
        if not rendered:
            return ["return;"]
        if len(rendered) == 1:
            return [f"return {rendered[0]};"]
        return [
            f"return ({', '.join(rendered)});  /* wide return: "
            + ", ".join(families)
            + " */"
        ]

    def _render_call(self, operation: SSAOperation) -> list[str]:
        if operation.opcode == "CALL" and operation.inputs:
            target = self.render_operand(operation.inputs[0])
        elif operation.inputs:
            target = f"*{self.render_operand(operation.inputs[0])}"
        else:
            target = "?"
        arguments = []
        for name, values in operation.call_argument_values:
            joined = ", ".join(self._grouped_pieces(values))
            arguments.append(f"{name}={joined}")
        returns = [
            value
            for value in operation.call_effect_values
            if self.ssa.value(value).kind == "call_return"
        ]
        text = f"call {target}({', '.join(arguments)})"
        if returns:
            assigned = self._grouped_pieces(returns)
            if len(assigned) == 1:
                return [f"{assigned[0]} = {text};"]
            return [f"({', '.join(assigned)}) = {text};"]
        return [f"{text};"]

    def _member_access(self, operand: SSAOperand, width_bytes: int):
        """Recognize ``base->field``/``base.field`` patterns in load/store addresses.

        Handles a typed aggregate parameter read at a constant field offset
        (optionally through one ``INT_ADD``). SSA values are per-byte, so
        composite operands unify through their slice sources or the grouped
        run name. Returns ``(base_name, field_name, arrow)`` or None for flat
        rendering.
        """
        from .typesys import TypeKind

        if not operand.values:
            return None
        offset = 0
        base_operand: SSAOperand = operand
        sources = set()
        for value_id in operand.values:
            value = self.ssa.value(value_id)
            if value.kind == "slice" and value.source is not None:
                sources.add(value.source)
            else:
                sources.add(value_id)
        if len(sources) == 1:
            operation = self._defs.get(next(iter(sources)))
            if operation is not None and operation.opcode == "INT_ADD":
                left, right = operation.inputs[0], operation.inputs[1]
                if right.kind == "constant" and left.values:
                    base_operand, offset = left, right.constant or 0
                elif left.kind == "constant" and right.values:
                    base_operand, offset = right, left.constant or 0
                else:
                    return None
        base_name = self.render_operand(base_operand)
        base_type = self._param_types.get(base_name)
        if base_type is None:
            return None
        base = base_type.unwrapped()
        arrow = base.kind == TypeKind.POINTER
        if arrow:
            if base.target is None:
                return None
            base = base.target.unwrapped()
        if base.kind not in {TypeKind.STRUCT, TypeKind.UNION}:
            return None
        for field in base.fields:
            if field.offset == offset and field.type.size == width_bytes:
                return base_name, field.name, arrow
        return None

    def _render_load(self, operation: SSAOperation) -> list[str]:
        output = self._output_name(operation)
        width = 32
        if operation.output_value is not None:
            width = self.ssa.value(operation.output_value).size_bits or 32
        if operation.inputs:
            member = self._member_access(operation.inputs[-1], max(1, width // 8))
            if member is not None:
                base_name, field_name, arrow = member
                access = f"{base_name}{'->' if arrow else '.'}{field_name}"
                return [f"{output} = {access};"]
        address = (
            self.render_operand(operation.inputs[-1]) if operation.inputs else "?"
        )
        type_name = _TYPE_BY_BITS.get(width, "uint64_t")
        return [f"{output} = *({type_name} *){address};"]

    def _render_store(self, operation: SSAOperation) -> list[str]:
        operands = [
            operand
            for index, operand in enumerate(operation.inputs)
            if not (index == 0 and operand.kind == "constant")
        ]
        if len(operands) < 2:
            return [f"pcode_store({', '.join(self.render_operand(o) for o in operands)});"]
        width = operation.memory_write_bits or operands[1].size_bits or 32
        member = self._member_access(operands[0], max(1, width // 8))
        if member is not None:
            base_name, field_name, arrow = member
            access = f"{base_name}{'->' if arrow else '.'}{field_name}"
            return [f"{access} = {self.render_operand(operands[1])};"]
        address = self.render_operand(operands[0])
        value = self.render_operand(operands[1])
        type_name = _TYPE_BY_BITS.get(width, "uint64_t")
        return [f"*({type_name} *){address} = {value};"]

    def _render_callother(self, operation: SSAOperation) -> list[str]:
        output = (
            self._output_name(operation)
            if operation.output_value is not None or operation.output_parts
            else None
        )
        arguments = [
            self.render_operand(operand) for operand in operation.inputs[1:]
        ]
        call = f"callother({', '.join(arguments)})"
        return [f"{output} = {call};" if output else f"{call};"]
