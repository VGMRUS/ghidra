"""Heuristic AAPCS parameter/return candidates from SSA live-in evidence.

This mirrors the *spirit* of Ghidra's ``paramid``/``resolveprototype``
discovery for the ARM languages, but not its trial machine: parameters are
positional candidates justified by p-code SSA evidence, not recovered source
formals.  Evidence sources:

- register ``input`` values (bytes read before written) in AAPCS argument
  registers become parameter candidates; unread earlier slots are retained as
  low-confidence positional gaps, like the x86 inference;
- ``LOAD`` operations whose address provably traces to the entry ``sp`` plus a
  constant offset become stack-parameter candidates (offsets below the entry
  stack pointer are locals); stack arguments number after the exhausted
  register bank, except on softfp where floats stack from the first parameter;
- p-code ``RETURN`` sites show which ABI return registers the body defines;
- recovered call sites that write an argument register before the call
  corroborate (or supply) that slot.

Unread formals can never be ruled out, source types are conservative integer
widths, and the relative order of the integer and vector banks is not revealed
by register reads alone (the same limitation as the x86 SysV GP/SSE banks).
The result is an *unlocked* candidate signature; ``set_prototype`` remains the
way to lock an authoritative prototype.  Frame-pointer-relative argument
access, aggregates-by-value, hidden sret detection and variadic promotion are
out of scope.
"""

from __future__ import annotations

from dataclasses import replace
from bisect import bisect_right

from .abi import calling_convention_for
from .arm_abi import ArmPrototypeResolver
from .arm_backend import _register_writes
from .model import Function, FunctionParameter, FunctionSignature
from .sleigh import SleighTranslator, SleighVarnode
from .ssa import SSAFunction, SSAOperand, SSAOperation

_MAX_STACK_SPAN = 64
_MAX_STACK_PARAMS = 8
_TRACE_DEPTH = 8
_CALLSITE_WINDOW = 16


def _known_arm_helper_signature(
    bits: int, convention_name: str, name: str
) -> FunctionSignature | None:
    """Fixed prototypes for common ARM runtime helpers (MSVC, GCC, EABI).

    Leading underscores in the name are ignored.  The pointer arguments of
    the ``__aeabi_mem*`` helpers are approximated as unsigned integers of the
    pointer width; the shape (arity and widths) is what inference needs.
    """
    normalized = name.strip().lower().lstrip("_")
    word = "uint32_t" if bits == 32 else "uint64_t"
    signed_word = "int32_t" if bits == 32 else "int64_t"

    def signature(
        return_type: str, *parameters: tuple[str, str]
    ) -> FunctionSignature:
        return FunctionSignature(
            return_type,
            tuple(FunctionParameter(name, type_name) for name, type_name in parameters),
            convention_name,
            source="known-helper",
            locked=False,
            inference_confidence=0.9,
            inference_evidence=("known-runtime-helper",),
        )

    if normalized.startswith("chkstk") or normalized.startswith("alloca_probe"):
        # MSVC stack probes: take the allocation size, return it probed.
        return signature(word, ("size", word))
    if normalized == "security_check_cookie":
        # MSVC /GS cookie check (ARM32 and AArch64 Windows).
        return signature("void", ("cookie", word))
    if normalized in {"security_push_cookie", "security_pop_cookie"}:
        # AARCH64_win.cspec callfixups: sp -= 16 / sp += 16, no arguments.
        return signature("void")
    if normalized in {
        "report_gsfailure",
        "report_rangecheckfailure",
        "report_securityfailure",
    }:
        # MSVC failure reporters do not return.
        return signature("void")
    if normalized == "stack_chk_fail":
        # Stack canary failure handler (Linux/BSD); does not return.
        return signature("void")
    # libgcc soft-float primitives (non-EABI spellings, common on Linux
    # ARM softfp): arithmetic, conversions and comparisons.
    softfp_binary = {
        "addsf3": ("float", "float"),
        "subsf3": ("float", "float"),
        "mulsf3": ("float", "float"),
        "divsf3": ("float", "float"),
        "adddf3": ("double", "double"),
        "subdf3": ("double", "double"),
        "muldf3": ("double", "double"),
        "divdf3": ("double", "double"),
    }
    if normalized in softfp_binary:
        type_name, return_type = softfp_binary[normalized]
        return signature(return_type, ("a", type_name), ("b", type_name))
    softfp_convert = {
        "extendsfdf2": (("f", "float"), "double"),
        "truncdfsf2": (("d", "double"), "float"),
        "fixsfsi": (("f", "float"), "int32_t"),
        "fixdfsi": (("d", "double"), "int32_t"),
        "fixunssfsi": (("f", "float"), "uint32_t"),
        "fixunsdfsi": (("d", "double"), "uint32_t"),
        "floatsisf": (("n", "int32_t"), "float"),
        "floatsidf": (("n", "int32_t"), "double"),
        "floatunssisf": (("n", "uint32_t"), "float"),
        "floatunssidf": (("n", "uint32_t"), "double"),
    }
    if normalized in softfp_convert:
        (argument, type_name), return_type = softfp_convert[normalized]
        return signature(return_type, (argument, type_name))
    softfp_compare = {
        "eqsf2", "ltsf2", "lesf2", "gtsf2", "gesf2", "nesf2", "unordsf2",
        "eqdf2", "ltdf2", "ledf2", "gtdf2", "gedf2", "nedf2", "unorddf2",
    }
    if normalized in softfp_compare:
        type_name = "float" if normalized.endswith("sf2") else "double"
        return signature("int32_t", ("a", type_name), ("b", type_name))
    bit_helpers = {
        "clzsi2": ("uint32_t", "int32_t"),
        "ctzsi2": ("uint32_t", "int32_t"),
        "ffssi2": ("uint32_t", "int32_t"),
        "paritysi2": ("uint32_t", "int32_t"),
        "popcountsi2": ("uint32_t", "int32_t"),
        "clzdi2": ("uint64_t", "int32_t"),
        "ctzdi2": ("uint64_t", "int32_t"),
        "ffsdi2": ("uint64_t", "int32_t"),
        "bswapsi2": ("uint32_t", "uint32_t"),
        "bswapdi2": ("uint64_t", "uint64_t"),
        "absvsi2": ("int32_t", "int32_t"),
        "negvsi2": ("int32_t", "int32_t"),
    }
    if normalized in bit_helpers:
        argument_type, return_type = bit_helpers[normalized]
        return signature(return_type, ("a", argument_type))
    if normalized == "assert_fail":
        # glibc __assert_fail(assertion, file, line, function): no return.
        return signature(
            "void",
            ("assertion", word),
            ("file", word),
            ("line", word),
            ("function", word),
        )
    # C++ runtime exception helpers (Itanium __cxa_*), frequent in C++
    # ARM binaries.  Pointers travel as words.
    cxa_helpers = {
        "cxa_throw": (("exception", "typeinfo", "destructor"), "void"),
        "cxa_rethrow": ((), "void"),
        "cxa_pure_virtual": ((), "void"),
        "cxa_begin_catch": (("exception",), word),
        "cxa_end_catch": ((), "void"),
        "cxa_allocate_exception": (("size",), word),
        "cxa_free_exception": (("exception",), "void"),
        "cxa_increment_exception_refcount": (("exception",), "void"),
        "cxa_decrement_exception_refcount": (("exception",), "void"),
        "cxa_begin_cleanup": (("ucbp",), "int32_t"),
        "cxa_type_match": (("ucbp", "typeinfo", "is_reference", "matched"), "int32_t"),
        "cxa_call_unexpected": (("exception",), "void"),
        "cxa_deleted_virtual": ((), "void"),
        "cxa_get_globals": ((), word),
        "cxa_get_globals_fast": ((), word),
    }
    if normalized in cxa_helpers:
        names, return_type = cxa_helpers[normalized]
        return signature(
            return_type, *((name, word) for name in names)
        )
    if normalized == "cxa_atexit":
        return signature(
            "int32_t",
            ("function", word),
            ("argument", word),
            ("dso", word),
        )
    if normalized == "cxa_finalize":
        return signature("void", ("dso", word))
    if normalized in ("gxx_personality_v0", "gcc_personality_v0"):
        # Itanium personality routine (LSB §6.2): the exception_class word
        # arrives as one 64-bit argument pair on 32-bit targets.
        return signature(
            "int32_t",
            ("version", "int32_t"),
            ("actions", "int32_t"),
            ("exception_class", "uint64_t"),
            ("exception", word),
            ("context", word),
        )
    if normalized in {"unwind_resume", "unwind_resume_or_rethrow"}:
        return signature("void", ("exception", word))
    # GCC unwinder API (_Unwind_* in libgcc): word-sized context accessors.
    unwind_helpers = {
        "unwind_getip": (("context",), word),
        "unwind_getcfa": (("context",), word),
        "unwind_getlanguagespecificdata": (("context",), word),
        "unwind_getregionstart": (("context",), word),
        "unwind_getipinfo": (("context", "ip_before"), "int32_t"),
        "unwind_setip": (("context", "value"), "void"),
        "unwind_getgr": (("context", "index"), word),
        "unwind_setgr": (("context", "index", "value"), "void"),
    }
    if normalized in unwind_helpers:
        names, return_type = unwind_helpers[normalized]
        return signature(return_type, *((name, word) for name in names))
    if normalized == "emutls_get_address":
        return signature("void *", ("control", "void *"))
    if normalized in ("emutls_register_common", "emutls_register"):
        return signature(
            "void",
            ("object", "void *"),
            ("size", word),
            ("align", word),
            ("init", "void *"),
        )
    if normalized in ("register_frame_info", "deregister_frame_info"):
        return signature(
            "void *", ("begin", "void *"), ("object", "void *")
        )
    if normalized in (
        "register_frame_info_bases",
        "deregister_frame_info_bases",
    ):
        return signature(
            "void *",
            ("begin", "void *"),
            ("tbase", "void *"),
            ("dbase", "void *"),
            ("object", "void *"),
        )
    if normalized == "sync_synchronize":
        return signature("void")
    # GCC/Clang __atomic_* (libatomic ABI): sized operations with the
    # uniform pointer-based shape for load/store/exchange.
    atomic_sizes = {
        "1": "uint8_t",
        "2": "uint16_t",
        "4": "uint32_t",
        "8": "uint64_t",
        "16": "__int128",
    }
    for size, type_name in atomic_sizes.items():
        if normalized == f"atomic_load_{size}":
            return signature(
                "void",
                ("ptr", "void *"),
                ("ret", "void *"),
                ("memorder", "int32_t"),
            )
        if normalized == f"atomic_store_{size}":
            return signature(
                "void",
                ("ptr", "void *"),
                ("val", "void *"),
                ("memorder", "int32_t"),
            )
        if normalized == f"atomic_exchange_{size}":
            return signature(
                "void",
                ("ptr", "void *"),
                ("val", "void *"),
                ("ret", "void *"),
                ("memorder", "int32_t"),
            )
        if normalized == f"atomic_compare_exchange_{size}":
            return signature(
                "uint8_t",
                ("ptr", "void *"),
                ("expected", "void *"),
                ("desired", "void *"),
                ("weak", "int32_t"),
                ("success_memorder", "int32_t"),
                ("failure_memorder", "int32_t"),
            )
        for operation in ("add", "sub", "and", "or", "xor"):
            if normalized == f"atomic_fetch_{operation}_{size}":
                return signature(
                    type_name,
                    ("ptr", "void *"),
                    ("val", type_name),
                    ("memorder", "int32_t"),
                )
    # GCC __sync_* atomic builtins (ARM cores without LDXR/STXR); the
    # _4/_8 suffix is the operand size.
    sync_bases = {
        "sync_fetch_and_add": ("ptr", "value"),
        "sync_fetch_and_sub": ("ptr", "value"),
        "sync_fetch_and_or": ("ptr", "value"),
        "sync_fetch_and_and": ("ptr", "value"),
        "sync_fetch_and_xor": ("ptr", "value"),
        "sync_lock_test_and_set": ("ptr", "value"),
        "sync_val_compare_and_swap": ("ptr", "expected", "desired"),
        "sync_bool_compare_and_swap": ("ptr", "expected", "desired"),
    }
    for base, argument_names in sync_bases.items():
        if not normalized.startswith(base):
            continue
        suffix = normalized[len(base) :]
        if suffix not in {"_4", "_8"}:
            break
        slot = word if suffix == "_8" else "uint32_t"
        return_type = (
            "uint32_t"
            if base == "sync_bool_compare_and_swap"
            else slot
        )
        return signature(
            return_type, *((name, slot) for name in argument_names)
        )
    if normalized.startswith("aeabi_memclr"):
        return signature("void", ("dst", word), ("size", word))
    if normalized.startswith("aeabi_memset"):
        # RTABI (IHI0043): __aeabi_memset(dest, n, c) — n before c, the
        # opposite of the ISO memset(dest, c, n) order.
        return signature(
            "void", ("dst", word), ("size", word), ("value", word)
        )
    if normalized.startswith("aeabi_mem"):
        return signature(
            "void", ("dst", word), ("src", word), ("size", word)
        )
    if normalized == "aeabi_uidiv":
        return signature(word, ("a", word), ("b", word))
    if normalized == "aeabi_idiv":
        return signature(signed_word, ("a", signed_word), ("b", signed_word))
    if normalized == "aeabi_uidivmod":
        # RTABI: resultado {quotient, remainder} — struct de dos words
        # devuelta en el par r0:r1; modelado con el entero ABI-equivalente.
        return signature("uint64_t", ("a", word), ("b", word))
    if normalized == "aeabi_idivmod":
        return signature("uint64_t", ("a", signed_word), ("b", signed_word))
    if normalized in {"aeabi_ldivmod", "aeabi_uldivmod"}:
        # RTABI 64-bit: {quotient, remainder} de dos long long devuelto
        # en r0-r3; modelado con el entero ABI-equivalente de 128 bits.
        signed = normalized == "aeabi_ldivmod"
        wide = "int64_t" if signed else "uint64_t"
        return signature(
            "__int128" if signed else "unsigned __int128",
            ("a", wide),
            ("b", wide),
        )
    if normalized == "aeabi_lcmp":
        return signature(
            "int32_t", ("a", "int64_t"), ("b", "int64_t")
        )
    if normalized == "aeabi_ulcmp":
        return signature(
            "int32_t", ("a", "uint64_t"), ("b", "uint64_t")
        )
    if normalized == "aeabi_lmul":
        # RTABI 64-bit multiply: par r0:r1 en ambos operandos y resultado.
        return signature("int64_t", ("a", "int64_t"), ("b", "int64_t"))
    if normalized == "aeabi_llsl":
        return signature(
            "uint64_t", ("value", "uint64_t"), ("shift", "uint32_t")
        )
    if normalized == "aeabi_llsr":
        return signature(
            "uint64_t", ("value", "uint64_t"), ("shift", "uint32_t")
        )
    if normalized == "aeabi_lasr":
        return signature(
            "int64_t", ("value", "int64_t"), ("shift", "uint32_t")
        )
    # RTABI thread-safe unaligned access helpers (ARMv4/v5 targets).
    uread_helpers = {
        "aeabi_uread8": "uint8_t",
        "aeabi_uread16": "uint16_t",
        "aeabi_uread32": "uint32_t",
    }
    if normalized in uread_helpers:
        return signature(uread_helpers[normalized], ("ptr", "void *"))
    uwrite_helpers = {
        "aeabi_uwrite8": "uint8_t",
        "aeabi_uwrite16": "uint16_t",
        "aeabi_uwrite32": "uint32_t",
    }
    if normalized in uwrite_helpers:
        return signature(
            "void", ("value", uwrite_helpers[normalized]), ("ptr", "void *")
        )
    # libgcc/compiler-rt arithmetic helpers (frequent on Thumb-1 targets
    # without hardware divide/multiply).
    arithmetic_helpers = {
        "divsi3": ("int32_t", "int32_t"),
        "modsi3": ("int32_t", "int32_t"),
        "udivsi3": ("uint32_t", "uint32_t"),
        "umodsi3": ("uint32_t", "uint32_t"),
        "mulsi3": ("int32_t", "int32_t"),
        "ashlsi3": ("int32_t", "int32_t"),
        "ashrsi3": ("int32_t", "int32_t"),
        "lshrsi3": ("uint32_t", "uint32_t"),
    }
    if normalized in arithmetic_helpers:
        type_name, return_type = arithmetic_helpers[normalized]
        return signature(return_type, ("a", type_name), ("b", type_name))
    if normalized == "negsi2":
        return signature("int32_t", ("a", "int32_t"))
    double_helpers = {
        "divdi3": ("int64_t", "int64_t"),
        "moddi3": ("int64_t", "int64_t"),
        "udivdi3": ("uint64_t", "uint64_t"),
        "umoddi3": ("uint64_t", "uint64_t"),
        "muldi3": ("int64_t", "int64_t"),
    }
    if normalized in double_helpers:
        type_name, return_type = double_helpers[normalized]
        return signature(return_type, ("a", type_name), ("b", type_name))
    # 64-bit shift/compare helpers (one shift count or pair operand).
    shift64_helpers = {
        "ashldi3": ("int64_t", "int64_t"),
        "ashrdi3": ("int64_t", "int64_t"),
        "lshrdi3": ("uint64_t", "uint64_t"),
    }
    if normalized in shift64_helpers:
        type_name, return_type = shift64_helpers[normalized]
        return signature(return_type, ("value", type_name), ("count", "int32_t"))
    if normalized == "negdi2":
        return signature("int64_t", ("a", "int64_t"))
    if normalized == "cmpdi2":
        return signature("int32_t", ("a", "int64_t"), ("b", "int64_t"))
    if normalized == "ucmpdi2":
        return signature("int32_t", ("a", "uint64_t"), ("b", "uint64_t"))
    # Soft-float helper families (ARM EABI): conversions and floating-point
    # arithmetic/comparisons with fixed shapes.
    conversions = {
        "aeabi_f2d": (("f", "float"), "double"),
        "aeabi_d2f": (("d", "double"), "float"),
        "aeabi_f2iz": (("f", "float"), "int32_t"),
        "aeabi_f2uiz": (("f", "float"), "uint32_t"),
        "aeabi_d2iz": (("d", "double"), "int32_t"),
        "aeabi_d2uiz": (("d", "double"), "uint32_t"),
        "aeabi_i2f": (("n", "int32_t"), "float"),
        "aeabi_ui2f": (("n", "uint32_t"), "float"),
        "aeabi_i2d": (("n", "int32_t"), "double"),
        "aeabi_ui2d": (("n", "uint32_t"), "double"),
        "aeabi_f2lz": (("f", "float"), "int64_t"),
        "aeabi_f2ulz": (("f", "float"), "uint64_t"),
        "aeabi_d2lz": (("d", "double"), "int64_t"),
        "aeabi_d2ulz": (("d", "double"), "uint64_t"),
        "aeabi_l2f": (("n", "int64_t"), "float"),
        "aeabi_ul2f": (("n", "uint64_t"), "float"),
        "aeabi_l2d": (("n", "int64_t"), "double"),
        "aeabi_ul2d": (("n", "uint64_t"), "double"),
        "aeabi_fneg": (("f", "float"), "float"),
        "aeabi_fabs": (("f", "float"), "float"),
        "aeabi_dneg": (("d", "double"), "double"),
        "aeabi_dabs": (("d", "double"), "double"),
    }
    if normalized in conversions:
        (argument, type_name), return_type = conversions[normalized]
        return signature(return_type, (argument, type_name))
    binary_helpers = {
        "aeabi_fadd": ("float", "float"),
        "aeabi_fsub": ("float", "float"),
        "aeabi_frsub": ("float", "float"),
        "aeabi_fmul": ("float", "float"),
        "aeabi_fdiv": ("float", "float"),
        "aeabi_dadd": ("double", "double"),
        "aeabi_dsub": ("double", "double"),
        "aeabi_drsub": ("double", "double"),
        "aeabi_dmul": ("double", "double"),
        "aeabi_ddiv": ("double", "double"),
        "aeabi_fcmpeq": ("float", "int32_t"),
        "aeabi_fcmplt": ("float", "int32_t"),
        "aeabi_fcmpge": ("float", "int32_t"),
        "aeabi_fcmpgt": ("float", "int32_t"),
        "aeabi_fcmple": ("float", "int32_t"),
        "aeabi_dcmpeq": ("double", "int32_t"),
        "aeabi_dcmplt": ("double", "int32_t"),
        "aeabi_dcmpge": ("double", "int32_t"),
        "aeabi_dcmpgt": ("double", "int32_t"),
        "aeabi_dcmple": ("double", "int32_t"),
        "aeabi_fcmpun": ("float", "int32_t"),
        "aeabi_dcmpun": ("double", "int32_t"),
        "aeabi_lcmp": ("int64_t", "int32_t"),
        "aeabi_ulcmp": ("uint64_t", "int32_t"),
    }
    if normalized in binary_helpers:
        type_name, return_type = binary_helpers[normalized]
        return signature(
            return_type, ("a", type_name), ("b", type_name)
        )
    return None


def infer_arm_signature(
    analyzer,
    function: Function,
    *,
    ssa: SSAFunction | None = None,
    _tail_depth: int = 0,
) -> FunctionSignature:
    """Return an unlocked AAPCS candidate signature for one function."""
    convention = calling_convention_for(analyzer, function)
    big_endian = analyzer.image.architecture.endswith("_be")
    known = _known_arm_helper_signature(
        analyzer.image.bits, convention.name, function.name
    )
    registers = _translator_registers(analyzer, big_endian)
    if known is not None:
        # La tabla canonica RTABI solo manda cuando el cuerpo no aporta
        # evidencia (fixtures de dos instrucciones): con lecturas vivas
        # de registros de argumento, la verdad Ghidra 12.2 es la firma
        # derivada del cuerpo (`undefined4 __aeabi_dadd(void)` con
        # in_d0/in_d1, `void __aeabi_idivmod(int,int,int *)`), no la
        # canonica de la tabla.
        _probe = ssa
        if _probe is None:
            try:
                _probe = analyzer.ssa(function)
            except Exception:
                _probe = None
        _informative = False
        if _probe is not None:
            _arg_offsets: set[int] = set()
            for _reg in (convention.argument_registers or ()) + (
                getattr(convention, "vector_argument_registers", ()) or ()
            ):
                _span = registers.get(_reg)
                if _span is not None:
                    _arg_offsets.update(
                        range(_span.offset, _span.offset + _span.size)
                    )
            _int_offsets = {
                _off
                for _reg in (convention.argument_registers or ())
                for _span in (registers.get(_reg),)
                if _span is not None
                for _off in range(_span.offset, _span.offset + _span.size)
            }
            try:
                _read = _live_read_value_ids(
                    _probe, convention, _int_offsets or None
                )
            except Exception:
                _read = set()
            _informative = any(
                _val.identifier in _read
                and _val.kind == "input"
                and _val.storage is not None
                and _val.storage.space == "register"
                and _val.storage.offset in _arg_offsets
                for _val in _probe.values
            )
            if not _informative and not _probe.return_sites:
                # Cuerpo de tail-branch puro (`b` sin RETURN): la
                # inferencia generica decide (void si el destino es la
                # propia funcion: `__aeabi_idiv` -> `void(void)` en
                # Ghidra); la tabla daria la firma canonica falsa.
                _informative = any(
                    _op.opcode == "BRANCH"
                    and _op.inputs
                    and _op.inputs[0].kind == "address"
                    for _op in _probe.operations
                )
            if ssa is None:
                ssa = _probe
        if not _informative:
            return ArmPrototypeResolver(
                analyzer.type_database,
                analyzer.image.bits,
                analyzer.image.architecture,
                big_endian=big_endian,
            ).resolve(known, convention).signature
    if ssa is None:
        try:
            ssa = analyzer.ssa(function)
        except Exception as exc:  # pragma: no cover - defensive translation errors
            raise RuntimeError(
                f"No se pudo construir la SSA para inferir el prototipo: {exc}"
            ) from exc

    # Tail-branch puro (`b ext_fn` sin retorno propio): los argumentos y
    # el retorno atraviesan el salto, asi que la firma es la inferida del
    # destino (verdad Ghidra 12.2: `long tail_wrap(long param_1)` con el
    # cuerpo desplegado de ext_fn).  Acotado a un unico BRANCH sin return
    # sites y a un destino que no sea la propia funcion.
    if _tail_depth < 4 and not ssa.return_sites:
        _real_ops = [op for op in ssa.operations if op.opcode != "IMARK"]
        if (
            len(_real_ops) == 1
            and _real_ops[0].opcode == "BRANCH"
            and _real_ops[0].inputs
            and _real_ops[0].inputs[0].kind == "address"
            and isinstance(_real_ops[0].inputs[0].address, int)
            and _real_ops[0].inputs[0].address != function.address
        ):
            try:
                _target = analyzer.function_at(_real_ops[0].inputs[0].address)
            except Exception:
                _target = None
            if _target is not None and _target.address != function.address:
                try:
                    return infer_arm_signature(
                        analyzer, _target, _tail_depth=_tail_depth + 1
                    )
                except Exception:
                    pass

    global_evidence = {
        "parameters-from-ssa-live-in-evidence",
        f"ssa-operations:{len(ssa.operations)}",
    }
    if not ssa.valid:
        global_evidence.add("ssa-invalid")
    if not ssa.complete:
        global_evidence.add("ssa-incomplete-cfg")

    # Register inputs created only by the ABI return-register snapshots do not
    # prove a source read, and neither do reads by dead computations:
    # upstream's ActionDeadCode runs before ActionUnjustifiedParams
    # (coreaction.cc), so only values read by surviving operations justify
    # parameters (verdad Ghidra 12.2: `void mkpair(void)` -- el ADD a x1 es
    # codigo muerto y el x0 del retorno es passthrough).
    _int_arg_offsets = {
        _off
        for _reg in (convention.argument_registers or ())
        for _span in (registers.get(_reg),)
        if _span is not None
        for _off in range(_span.offset, _span.offset + _span.size)
    }
    read_ids = _live_read_value_ids(ssa, convention, _int_arg_offsets or None)

    def _input_bytes_for(ids: set[int]) -> set[int]:
        return {
            value.storage.offset
            for value in ssa.values
            if value.kind == "input"
            and value.identifier in ids
            and value.storage is not None
            and value.storage.space == "register"
        }

    input_bytes = _input_bytes_for(read_ids)

    is_aarch64 = analyzer.image.bits == 64
    # AAPCS64: una lectura de ``[sp, #off]`` a la entrada es un slot de
    # stack local (``in_stack_00000008`` en Ghidra 12.2), no un parametro
    # de stack; inventarlos ademas disparaba la extension de banco entero
    # (9 parametros fantasma en `str x0,[sp,#8]; ldr x0,[sp,#8]; ret`).
    # En ARM32 los argumentos de stack si son parametros reales.
    # La precondicion de sp intacto de _stack_parameters usa lecturas
    # totales (no solo vivas): el modelo SSA del mini puede no encadenar
    # el resultado de un LOAD de stack a su uso (la version en el sitio de
    # uso sigue siendo el input de entrada), y la deteccion de slots es
    # sintactica sobre los LOAD, no sobre la cascada de vivacidad.
    if is_aarch64:
        stack_specs = []
    else:
        _all_read_ids: set[int] = set()
        for _operation in ssa.operations:
            for _operand in _operation.inputs:
                _all_read_ids.update(_operand.values)
            for _name, _values in _operation.call_argument_values:
                _all_read_ids.update(_values)
        stack_specs = _stack_parameters(
            ssa, registers, _input_bytes_for(_all_read_ids)
        )
    parameter_specs: list[dict] = _integer_register_parameters(
        registers,
        input_bytes,
        convention,
        extend_full_bank=bool(stack_specs) and convention.name != "aapcs_softfp",
        ssa=ssa,
        forwarded_types=_forwarded_param_types(
            analyzer, function, ssa, convention, _tail_depth
        ),
    )
    parameter_specs.extend(
        _vector_register_parameters(
            registers, input_bytes, convention, is_aarch64, ssa=ssa
        )
    )
    parameter_specs.extend(stack_specs)

    parameters, global_evidence = _build_parameters(
        analyzer, function, convention, parameter_specs, global_evidence
    )
    return_type, return_confidence, return_evidence = _infer_return_type(
        ssa,
        convention,
        registers,
        parameter_types={
            spec["register"]: spec["type_name"]
            for spec in parameter_specs
            if spec.get("register") and str(spec.get("type_name", "")).endswith(" *")
        }
        or None,
    )
    confidences = [parameter.confidence or 0.0 for parameter in parameters]
    confidences.append(return_confidence)
    global_evidence.update(return_evidence)

    signature = FunctionSignature(
        return_type,
        tuple(parameters),
        convention.name,
        source="inferred",
        locked=False,
        inference_confidence=round(min(confidences) if confidences else 0.35, 2),
        inference_evidence=tuple(sorted(global_evidence)),
    )
    layout = ArmPrototypeResolver(
        analyzer.type_database,
        analyzer.image.bits,
        analyzer.image.architecture,
        big_endian=big_endian,
    ).resolve(signature, convention)

    # Parametro fusionado con el retorno (mismo registro primario):
    # si el input del slot atraviesa solo COPY/phi hasta un RETURN y
    # el retorno es un entero mas ancho que la lectura tipada del
    # slot, Ghidra le da al parametro el tipo del retorno (early_ret
    # PE: `ulonglong param_1` pese al compare de 4 bytes
    # `(int)param_1 != 0`).  En LE el retorno es `undefined8` (no
    # entero) y no hay adopcion: el parametro queda `long`.  Va tras
    # el layout porque las locations se asignan en el resolver.
    _resolved = layout.signature
    if convention.integer_return_registers and _resolved.parameters:
        _primary_reg = convention.integer_return_registers[0]
        try:
            _ret_ctype = analyzer.type_database.resolve(return_type)
        except Exception:
            _ret_ctype = None
        if (
            _ret_ctype is not None
            and getattr(_ret_ctype.kind, "name", "") == "INTEGER"
            and _ret_ctype.size
        ):
            _span = registers.get(_primary_reg) if registers else None
            if _span is not None:
                _slot_ids = {
                    _v.identifier
                    for _v in ssa.values
                    if _v.kind == "input"
                    and _v.storage is not None
                    and _v.storage.space == "register"
                    and _span.offset <= _v.storage.offset < _span.offset + _span.size
                }
                if _slot_ids and _passthrough_to_return(ssa, _slot_ids):
                    _new_params = []
                    _changed = False
                    for _param in _resolved.parameters:
                        if not any(
                            getattr(_loc, "kind", None) == "register"
                            and getattr(_loc, "register", None) == _primary_reg
                            for _loc in _param.locations
                        ):
                            _new_params.append(_param)
                            continue
                        try:
                            _p_ctype = analyzer.type_database.resolve(
                                _param.type_name
                            )
                        except Exception:
                            _new_params.append(_param)
                            continue
                        if (
                            getattr(_p_ctype.kind, "name", "") == "INTEGER"
                            and _p_ctype.size
                            and _ret_ctype.size > _p_ctype.size
                        ):
                            _changed = True
                            _new_params.append(
                                FunctionParameter(
                                    name=_param.name,
                                    type_name=_ret_ctype.name,
                                    data_type=_ret_ctype,
                                    locations=_param.locations,
                                    implicit=_param.implicit,
                                    fixed=_param.fixed,
                                    confidence=_param.confidence,
                                    evidence=_param.evidence,
                                )
                            )
                        else:
                            _new_params.append(_param)
                    if _changed:
                        return replace(
                            _resolved,
                            parameters=tuple(_new_params),
                            inference_evidence=tuple(
                                sorted(
                                    set(_resolved.inference_evidence or ())
                                    | {"parameter-merged-with-return"}
                                )
                            ),
                        )
    return layout.signature


_TRANSLATOR_REGISTERS_CACHE: dict[tuple[str, int, bool], dict] = {}


def _translator_registers(analyzer, big_endian: bool) -> dict[str, SleighVarnode]:
    # Los registros son propiedad de la traduccion (arquitectura/bits/
    # endian), no de la funcion: cache por clave con copia superficial.
    architecture = analyzer.image.architecture.removesuffix("_be")
    key = (architecture, analyzer.image.bits, bool(big_endian))
    hit = _TRANSLATOR_REGISTERS_CACHE.get(key)
    if hit is not None:
        return dict(hit)
    registers = SleighTranslator(
        analyzer.image.bits,
        "x86" if architecture == "x86_64" else architecture,
        big_endian=big_endian,
    ).registers
    _TRANSLATOR_REGISTERS_CACHE[key] = registers
    return dict(registers)


def _span_read(span: SleighVarnode | None, input_bytes: set[int]) -> int:
    """How many entry-live bytes overlap one register span."""
    if span is None:
        return 0
    return sum(
        1
        for offset in range(span.offset, span.offset + span.size)
        if offset in input_bytes
    )


def _defs_by_output(ssa: SSAFunction) -> dict[int, object]:
    defs: dict[int, object] = {}
    for operation in ssa.operations:
        outputs = list(operation.output_parts or ())
        if operation.output_value is not None:
            outputs.append(operation.output_value)
        for part in outputs:
            if part is None:
                continue
            defs.setdefault(part, operation)
    return defs


def _store_only_width(ssa, span, input_bytes, users, primary_family=None) -> tuple[int | None, bool]:
    """Ancho del parametro si todo byte leido del registro termina en un
    STORE (tras COPYs/slices), o None si algun uso escapa a otra cosa.

    Verdad Ghidra 12.2 (DataTypeAnalysis: el parametro se recorta al ancho
    que sobrevive): `strb w1, [x0, #3]; ret` -> `undefined1 param_2`, no
    `int`, aunque el registro se lea como w1 de 32 bits. El ancho es el
    del store destino (memory_write_bits), maximo sobre los bytes.

    Si ningun camino trunca por debajo de la clase de cobertura (todo
    store y toda SUBPIECE al ancho de cobertura), no hay recorte que
    imponer: el parametro conserva el tipo firmado/sin signo de la
    cobertura (`stlxr w2` de atomic_cas -> `int param_3`, no
    `undefined4`); el recorte `undefinedN` solo aparece con truncacion
    real (storefields: strh/strb sobre el mismo parametro).
    """
    if span is None or ssa is None:
        return (None, False)
    _cov = _span_read(span, input_bytes)
    cov_class = (
        1 if _cov <= 1 else 2 if _cov == 2 else 4 if _cov <= 4 else span.size
    )
    truncated = False
    byte_ids = [
        value.identifier
        for value in ssa.values
        if value.kind == "input"
        and value.storage is not None
        and value.storage.space == "register"
        and span.offset <= value.storage.offset < span.offset + span.size
        and value.storage.offset in input_bytes
    ]
    if not byte_ids:
        return (None, False)
    def _snapshot_dead(value_id: int, seen: frozenset) -> bool:
        # True si el valor solo muere en copias de snapshot (flags NZCV
        # de pypcode sin uso semantico: ninguna rama llega a un STORE,
        # RETURN o a un op con significado).
        if value_id in seen:
            return True
        seen = seen | {value_id}
        for user in users.get(value_id, ()):
            if hasattr(user, "source") and hasattr(user, "identifier"):
                if not _snapshot_dead(user.identifier, seen):
                    return False
            elif getattr(user, "opcode", None) in {
                "COPY",
                "SUBPIECE",
                "INT_ZEXT",
                "INT_SEXT",
            } and user.output_value is not None:
                if not _snapshot_dead(user.output_value, seen):
                    return False
            else:
                return False
        return True

    size_of = {
        value.identifier: getattr(value, "size_bits", 0) or 0
        for value in ssa.values
    }
    # Un valor derivado por aritmetica que llega al snapshot del
    # registro de retorno primario escapa del patron store-only
    # aunque la cadena muera en copias de snapshot sin op usuario
    # (`add w8,w1,...; stlxr ...; mov x0,w8; ret`: el tipado manda la
    # cobertura aritmetica, `int param_2` en atomic_add).  El byte del
    # parametro tal cual en su propio snapshot (storefields: x1 al
    # salir) no aborta: solo cuenta la familia primaria y solo tras
    # un hop aritmetico/ZEXT/SUBPIECE.
    sites = list(getattr(ssa, "return_sites", ()) or ())
    if primary_family is None and sites and sites[0].register_values:
        primary_family = sites[0].register_values[0][0]
    return_ids: set[int] = set()
    for site in sites:
        for family, operand in site.register_values:
            if family == primary_family:
                return_ids.update(operand.values)
    widths: set[int] = set()
    for start in byte_ids:
        # Aportado: bytes que el parametro realmente suministra por
        # este camino.  Nace en el span del registro (un store directo
        # de los bytes de entrada aporta el ancho del store:
        # storefields) y lo recortan las COPYs de snapshot por byte
        # (operando de 1 byte) hasta que una COPY/arimetica de
        # operando ancho completo lo restaura.  Una SUBPIECE lo
        # recorta a su salida y un ZEXT/SEXT a su entrada: un
        # `dup v0.16b,w1` (SUBPIECE de 1 byte + ZEXT a 128 hasta un
        # store de 16 bytes) tipa el parametro `undefined1`, no
        # `undefined16` (verdad 12.2 sobre memset_fwd, donde ademas
        # el store vectorial consume las copias de snapshot por byte
        # del x1 sin pasar por la SUBPIECE).
        stack = [(start, span.size, False)]
        best: dict[tuple[int, bool], int] = {}
        reached_store = False
        while stack:
            value_id, aportado, derived = stack.pop()
            if derived and value_id in return_ids:
                return (None, False)
            if best.get((value_id, derived), -1) >= aportado:
                continue
            best[(value_id, derived)] = aportado
            for user in users.get(value_id, ()):
                # Slice que referencia al valor via `source`.
                if hasattr(user, "source") and hasattr(user, "identifier"):
                    stack.append((user.identifier, aportado, derived))
                elif getattr(user, "opcode", None) == "STORE":
                    written = user.memory_write_value
                    if written is None or value_id not in written.values:
                        return (None, False)
                    store_bytes = max(1, (user.memory_write_bits or 8) // 8)
                    if store_bytes < cov_class:
                        truncated = True
                    widths.add(min(store_bytes, aportado))
                    reached_store = True
                elif getattr(user, "opcode", None) == "SUBPIECE" and (
                    user.output_value is not None
                ):
                    out_bits = size_of.get(user.output_value, 0)
                    if out_bits and out_bits // 8 < cov_class:
                        truncated = True
                    stack.append(
                        (
                            user.output_value,
                            min(aportado, max(1, out_bits // 8))
                            if out_bits
                            else aportado,
                            True,
                        )
                    )
                elif getattr(user, "opcode", None) == "COPY" and (
                    user.output_value is not None
                ):
                    # La COPY fija el aportado al ancho de su operando:
                    # snapshot por byte -> 1 (memset_fwd); snapshot
                    # w/x completo -> restaura el ancho del registro.
                    widened = aportado
                    if user.inputs and user.inputs[0].size_bits and not derived:
                        widened = min(span.size, user.inputs[0].size_bits // 8)
                    # Con `derived` (ya truncado por SUBPIECE/ZEXT) una
                    # COPY ancha posterior (replicacion del byte en
                    # memset_fwd) no resucita el ancho del parametro.
                    stack.append((user.output_value, widened, derived))
                elif getattr(user, "opcode", None) in {
                    "INT_ADD",
                    "INT_SUB",
                    "INT_MULT",
                    "INT_2COMP",
                    "INT_NEGATE",
                    "INT_CARRY",
                    "INT_SCARRY",
                    "INT_SBORROW",
                } and user.output_value is not None:
                    # Aritmetica simple camino al STORE: el valor no
                    # escapa a ningun uso semantico adicional
                    # (`add w8,w1,#1; strh w8,[x0,#0x10]` con el
                    # `str w1,[x0]` directo -> `undefined4 param_2`).
                    widened = aportado
                    if user.inputs and user.inputs[0].size_bits:
                        widened = max(
                            aportado,
                            min(span.size, user.inputs[0].size_bits // 8),
                        )
                    stack.append((user.output_value, widened, True))
                elif getattr(user, "opcode", None) in {
                    "INT_LEFT",
                    "INT_RIGHT",
                    "INT_OR",
                    "INT_AND",
                    "INT_XOR",
                } and derived and user.output_value is not None:
                    # Replicacion del byte ya truncado hacia el store
                    # (`zext; shl/or` de memset_fwd en ARM32): la
                    # contribucion no crece; sin `derived` el paseo
                    # sigue abortando como hasta ahora.
                    stack.append((user.output_value, aportado, True))
                elif getattr(user, "opcode", None) in {
                    "INT_ZEXT",
                    "INT_SEXT",
                } and user.output_value is not None:
                    # El ancho de entrada es el del operando completo del
                    # ZEXT/SEXT, no el del slice por el que se llego: un
                    # ADD de 4 bytes consumido por slices de byte a traves
                    # de su ZEXT a x8 aporta 4 (`atomic_add`: el param_2
                    # del ADD viaja a un stlxr de 4 bytes -> `int`, no
                    # `undefined1` por el slice de 8 bits).
                    in_bits = (
                        user.inputs[0].size_bits
                        if user.inputs and user.inputs[0].size_bits
                        else size_of.get(value_id, 0)
                    )
                    stack.append(
                        (
                            user.output_value,
                            min(aportado, max(1, in_bits // 8))
                            if in_bits
                            else aportado,
                            True,
                        )
                    )
                elif getattr(user, "opcode", None) in {
                    "INT_EQUAL",
                    "INT_NOTEQUAL",
                    "INT_LESS",
                    "INT_SLESS",
                    "INT_LESSEQUAL",
                    "INT_SLESSEQUAL",
                    "INT_GREATER",
                    "INT_SGREATER",
                } and user.output_value is not None and _snapshot_dead(
                    user.output_value, frozenset()
                ):
                    # Compare de flags (resultflags del ADD) cuyo output
                    # solo muere en el snapshot NZCV: plomeria sin uso
                    # semantico, no aborta el rastreo al STORE.  Un
                    # compare con uso real (condicion, retorno) no es
                    # snapshot-dead y sigue abortando via el else.
                    continue
                else:
                    return (None, False)
        if not reached_store:
            return (None, False)
    return (max(widths) if widths else None, truncated)


def _sext_only_width(ssa, span, input_bytes, users) -> int | None:
    """Ancho de entrada del INT_SEXT si todo byte leido del registro termina
    alimentando un único INT_SEXT (tras COPYs/slices/SUBPIECE), o None.

    Verdad Ghidra 12.2: `sxtb x0, w0; ret` -> `long fn(char param_1)`
    (el parametro se estrecha al ancho de entrada del sext, no a los 4
    bytes del registro w0 leido); `sxth w0, w0; ret` -> `short param_1`.
    """
    if span is None or ssa is None:
        return None
    byte_ids = [
        value.identifier
        for value in ssa.values
        if value.kind == "input"
        and value.storage is not None
        and value.storage.space == "register"
        and span.offset <= value.storage.offset < span.offset + span.size
        and value.storage.offset in input_bytes
    ]
    if not byte_ids:
        return None
    widths: set[int] = set()
    for start in byte_ids:
        stack = [start]
        seen: set[int] = set()
        reached = False
        while stack:
            value_id = stack.pop()
            if value_id in seen:
                continue
            seen.add(value_id)
            for user in users.get(value_id, ()):
                if hasattr(user, "source") and hasattr(user, "identifier"):
                    stack.append(user.identifier)
                elif getattr(user, "opcode", None) == "INT_SEXT":
                    if not user.inputs or value_id not in user.inputs[0].values:
                        return None
                    widths.add(max(1, (user.inputs[0].size_bits or 8) // 8))
                    reached = True
                elif getattr(user, "opcode", None) in {"COPY", "SUBPIECE"} and (
                    user.output_value is not None
                ):
                    stack.append(user.output_value)
                else:
                    return None
        if not reached:
            return None
    return max(widths) if widths else None


def _entry_sp_offset(ssa, defs, operand, sp_span) -> int | None:
    # Memo por operando (objeto del SSA; el cache vive en el propio
    # SSA): la funcion es pura respecto a (ssa, defs) y defs siempre
    # deriva de ssa.operations (_defs_by_output o construccion
    # equivalente en _infer_return_type).
    if sp_span is None or operand is None or not operand.values:
        return None
    _memo = _infer_cache(ssa).setdefault("sp_offset", {})
    _key = (id(operand), sp_span.offset, sp_span.size)
    if _key in _memo:
        return _memo[_key]
    _result = _entry_sp_offset_uncached(ssa, defs, operand, sp_span)
    _memo[_key] = _result
    return _result


def _entry_sp_offset_uncached(ssa, defs, operand, sp_span) -> int | None:
    """Offset neto desde el SP de entrada de un operando de direccion, o
    None. Espejo SSA del tracer del builder (arm_print): slices a su
    source, COPYs y INT_ADD/INT_SUB con constante; la raiz es cualquier
    byte de entrada del registro sp."""
    if sp_span is None or operand is None or not operand.values:
        return None

    def const_of(op) -> int | None:
        if op.kind != "constant" or op.constant is None:
            return None
        value = int(op.constant)
        return value - (1 << 64) if value >= (1 << 63) else value

    def trace_value(value_id: int, depth: int = 0) -> int | None:
        if depth > 8:
            return None
        value = ssa.value(value_id)
        if (
            value.kind == "input"
            and value.storage is not None
            and value.storage.space == "register"
            and sp_span.offset <= value.storage.offset < sp_span.offset + sp_span.size
        ):
            return 0
        if value.kind == "slice" and value.source is not None:
            return trace_value(value.source, depth + 1)
        operation = defs.get(value_id)
        if operation is None or not operation.inputs:
            return None
        if operation.opcode == "COPY":
            return trace_operand(operation.inputs[0], depth + 1)
        if operation.opcode in {"INT_ADD", "INT_SUB"} and len(operation.inputs) >= 2:
            first, second = operation.inputs[0], operation.inputs[1]
            first_const, second_const = const_of(first), const_of(second)
            if operation.opcode == "INT_ADD":
                if second_const is not None:
                    base = trace_operand(first, depth + 1)
                    return None if base is None else base + second_const
                if first_const is not None:
                    base = trace_operand(second, depth + 1)
                    return None if base is None else base + first_const
            elif second_const is not None:
                base = trace_operand(first, depth + 1)
                return None if base is None else base - second_const
        return None

    def trace_operand(op, depth: int = 0) -> int | None:
        if op is None or not op.values:
            return None
        offsets = set()
        for value_id in op.values:
            offset = trace_value(value_id, depth)
            if offset is None:
                return None
            offsets.add(offset)
        return offsets.pop() if len(offsets) == 1 else None

    return trace_operand(operand)


def _slot_load_key(ssa, operation, defs, sp_span) -> tuple[int, int] | None:
    if operation.opcode != "LOAD" or len(operation.inputs) < 1:
        return None
    address = (
        operation.inputs[1]
        if len(operation.inputs) > 1 and operation.inputs[0].kind == "constant"
        else operation.inputs[0]
    )
    offset = _entry_sp_offset(ssa, defs, address, sp_span)
    if offset is None or operation.output_value is None:
        return None
    width = (ssa.value(operation.output_value).size_bits or 0) // 8
    return (offset, width) if width > 0 else None


def _slot_store_key(ssa, operation, defs, sp_span) -> tuple[int, int] | None:
    if operation.opcode != "STORE":
        return None
    offset = _entry_sp_offset(ssa, defs, operation.memory_write_address, sp_span)
    width = (operation.memory_write_bits or 0) // 8
    return (offset, width) if offset is not None and width > 0 else None


def _reaching_store_ssa(ssa, defs, sp_span, load_operation):
    """STORE de slot que alcanza la carga (orden plano hacia atras, sin
    llamadas/saltos/stores solapantes). Espejo de arm_print."""
    key = _slot_load_key(ssa, load_operation, defs, sp_span)
    if key is None:
        return None
    off, width = key
    candidate = None
    for operation in reversed(ssa.operations):
        if operation.index >= load_operation.index:
            continue
        if operation.opcode in {
            "CALL", "CALLIND", "CALLOTHER", "CBRANCH", "BRANCH", "RETURN",
        }:
            return None
        if operation.opcode != "STORE":
            continue
        store_key = _slot_store_key(ssa, operation, defs, sp_span)
        if store_key is None:
            return None
        soff, swidth = store_key
        if soff == off:
            if candidate is not None:
                return None
            if swidth >= width:
                return operation
            candidate = operation
            continue
        if soff < off + width and off < soff + swidth:
            return None
    return candidate


def _slot_reaching_stores(ssa, defs, sp_span) -> dict[int, set[int]]:
    """Reaching definitions por slot de pila, conscientes del CFG.

    A diferencia de `_reaching_store_ssa` (escaneo plano que aborta en
    el primer salto), corre un dataflow clasico sobre los bloques SSA:
    por cada offset sp, el conjunto de STOREs que pueden alcanzar cada
    LOAD.  En un bucle el conjunto incluye el store de entrada y el del
    cuerpo (strchr2 -O0: el puntero se guarda, se recarga en el bucle y
    se re-guarda incrementado; el escaneo plano no veia ninguno).  Una
    CALL o un STORE de direccion desconocida envenenan todos los
    offsets: el slot deja de conocerse hasta el proximo store
    explicito.  Devuelve load.index -> indices de stores candidatos.
    """
    if sp_span is None:
        return {}
    blocks = list(ssa.blocks)
    if not blocks:
        return {}
    ops_by_block: dict[int, list] = {}
    for operation in ssa.operations:
        ops_by_block.setdefault(operation.block_id, []).append(operation)
    for _ops in ops_by_block.values():
        _ops.sort(key=lambda _o: _o.index)
    block_ids = [b.identifier for b in blocks]
    block_set = set(block_ids)
    preds: dict[int, list[int]] = {bid: [] for bid in block_ids}
    for _b in blocks:
        for _succ in (_b.successors or ()):
            if _succ in block_set:
                preds[_succ].append(_b.identifier)
    store_keys: dict[int, tuple[int, int]] = {}
    load_keys: dict[int, tuple[int, int]] = {}
    for operation in ssa.operations:
        if operation.opcode == "STORE":
            _k = _slot_store_key(ssa, operation, defs, sp_span)
            if _k is not None:
                store_keys[operation.index] = _k
        elif operation.opcode == "LOAD":
            _k = _slot_load_key(ssa, operation, defs, sp_span)
            if _k is not None:
                load_keys[operation.index] = _k
    if not load_keys:
        return {}

    def _transfer(bid, in_state, record=None):
        state = {off: set(v) for off, v in in_state.items()}
        for operation in ops_by_block.get(bid, ()):
            if operation.opcode == "LOAD" and record is not None:
                _lk = load_keys.get(operation.index)
                if _lk is not None:
                    record[operation.index] = set(state.get(_lk[0], ()))
            if operation.opcode == "STORE":
                _k = store_keys.get(operation.index)
                if _k is None:
                    state.clear()
                else:
                    state[_k[0]] = {operation.index}
            elif operation.opcode in {"CALL", "CALLIND", "CALLOTHER"}:
                state.clear()
        return state

    in_states: dict[int, dict[int, set[int]]] = {bid: {} for bid in block_ids}
    out_states: dict[int, dict[int, set[int]]] = {bid: {} for bid in block_ids}
    for _round in range(len(block_ids) + 2):
        changed = False
        for bid in block_ids:
            pred_list = preds.get(bid, [])
            # Join de analisis may (reaching definitions): union de
            # los candidatos de todos los predecesores.  Con
            # interseccion la definicion de entrada moria en el
            # back-edge del bucle (el OUT del predecesor de retorno
            # aun no la tenia en la primera ronda y nunca se
            # recuperaba: strchr2 -O0 perdia el forwarding de
            # param_2 en la recarga del bucle).
            merged: dict[int, set[int]] = {}
            for _pred in pred_list:
                for _off, _vals in out_states.get(_pred, {}).items():
                    merged.setdefault(_off, set()).update(_vals)
            if merged != in_states[bid]:
                in_states[bid] = merged
                changed = True
            new_out = _transfer(bid, merged)
            if new_out != out_states[bid]:
                out_states[bid] = new_out
                changed = True
        if not changed:
            break
    result: dict[int, set[int]] = {}
    for bid in block_ids:
        _transfer(bid, in_states[bid], record=result)
    return result


def _forwarded_param_types(analyzer, function, ssa, convention, depth: int) -> dict[int, str]:
    """Tipos adoptados para slots cuyo unico uso es fluir al snapshot
    de argumentos de una llamada directa, solo bajo `arm64_win`.

    En Ghidra, los prototipos que el analisis PE almacena en la DB
    declaran parametros para las funciones definidas (`int __cdecl
    sink2(int,int)`); al evaluar los pentries de entrada de la callee
    en el CALL, los varnodes de entrada del caller quedan justificados
    y tipados con el tipo del parametro de la callee.  Con callee
    indefinida el slot muere (`int fwd2u(void)`), y en ELF/AAPCS64 los
    prototipos almacenados no declaran parametros (`undefined
    sink2(void)` en DB; sonda en vivo 12.2), asi que solo aplica en el
    win64.  Verdad: `int call_ext(int param_1)` en PE frente a
    `long call_ext(void)` en LE para el mismo cuerpo.
    """
    if convention.name != "arm64_win" or depth >= 2 or ssa is None:
        return {}
    slots = convention.argument_registers or ()
    adopted: dict[int, str] = {}
    for op in ssa.operations:
        if op.opcode != "CALL" or not op.inputs:
            continue
        tgt = op.inputs[0]
        if tgt.kind != "address" or not isinstance(tgt.address, int):
            continue
        if tgt.address == function.address:
            continue
        try:
            callee = analyzer.function_at(tgt.address)
        except Exception:
            continue
        if callee is None or callee.address == function.address:
            continue
        try:
            csig = infer_arm_signature(analyzer, callee, _tail_depth=depth + 1)
        except Exception:
            continue
        for param in csig.parameters:
            for loc in param.locations:
                if getattr(loc, "kind", None) != "register":
                    continue
                reg = getattr(loc, "register", None)
                if reg in slots:
                    adopted.setdefault(slots.index(reg), param.type_name)
    return adopted


def _integer_register_parameters(
    registers: dict[str, SleighVarnode],
    input_bytes: set[int],
    convention,
    *,
    extend_full_bank: bool,
    ssa: SSAFunction | None = None,
    forwarded_types: dict[int, str] | None = None,
) -> list[dict]:
    specs: list[dict] = []
    slots = convention.argument_registers
    observed = [
        _span_read(registers.get(register), input_bytes) > 0 for register in slots
    ]
    highest = max((index for index, seen in enumerate(observed) if seen), default=-1)
    if extend_full_bank and highest >= 0:
        # Stack arguments only exist after the register bank is exhausted:
        # unread register slots before them are existing positional gaps.
        highest = len(slots) - 1
    # Valores SSA de entrada vivos en el span de cada registro de argumento.
    value_ids_by_register: dict[str, set[int]] = {}
    if ssa is not None:
        for value in ssa.values:
            if (
                value.kind == "input"
                and value.storage is not None
                and value.storage.space == "register"
            ):
                for register in slots:
                    span = registers.get(register)
                    if span is None:
                        continue
                    if span.offset <= value.storage.offset < span.offset + span.size:
                        value_ids_by_register.setdefault(register, set()).add(
                            value.identifier
                        )
                        break
    # Registros escritos por la propia funcion (ids de operacion/phi en
    # su span): un slot final sin ids de entrada pero escrito antes de
    # leerse no es parametro (`mov r2,r0; blx r2`); uno nunca escrito se
    # retiene como hueco ABI (fixture ldr/add/bx: param_4/param_5).
    # Primer registro (orden del dict) que contiene un offset:
    # spans ordenados por offset + bisect (ventana acotada por el
    # tamano maximo) y memo por offset; el escaneo lineal de todo
    # el banco por valor dominaba el coste.
    _reg_first_cache: dict[int, str | None] = {}
    _reg_spans_sorted = sorted(
        (span.offset, _idx, reg_name, span.offset + span.size)
        for _idx, (reg_name, span) in enumerate(registers.items())
    )
    _reg_starts = [_s[0] for _s in _reg_spans_sorted]
    _reg_max_size = max((span.size for span in registers.values()), default=0)

    def _first_register_at(_off: int):
        if _off in _reg_first_cache:
            return _reg_first_cache[_off]
        _found = None
        _best_idx = len(_reg_spans_sorted)
        _j = bisect_right(_reg_starts, _off) - 1
        _limit = _off - _reg_max_size
        while _j >= 0 and _reg_spans_sorted[_j][0] > _limit:
            _o, _idx, _rn, _end = _reg_spans_sorted[_j]
            if _idx < _best_idx and _o <= _off < _end:
                _found = _rn
                _best_idx = _idx
                if _best_idx == 0:
                    break
            _j -= 1
        _reg_first_cache[_off] = _found
        return _found

    written_registers: set[str] = set()
    load_written_registers: set[str] = set()
    if ssa is not None:
        for _wv in ssa.values:
            if _wv.kind == "slice" and _wv.source is not None:
                # Las partes de un LOAD reciben storage del espacio de
                # registros por alocacion del builder (temporales), no
                # son una escritura del registro: no cuentan.  Pero un
                # `ldr x1,[sp,#8]` si sobrescribe x1 de verdad: si el
                # slot nunca tuvo ids de entrada (el builder ni los
                # crea) la recarga es la unica evidencia de escritura
                # (_start -O0: x1/x2 se recargan del slot de `a` antes
                # del CALL y no son parametros fantasma).
                _src_v = ssa.value(_wv.source)
                if (
                    _src_v is not None
                    and getattr(_src_v, "opcode", None) == "LOAD"
                    and _wv.storage is not None
                    and _wv.storage.space == "register"
                ):
                    _lrn = _first_register_at(_wv.storage.offset)
                    if _lrn is not None:
                        load_written_registers.add(_lrn)
                if (
                    _src_v is None
                    or _src_v.kind not in {"operation", "phi"}
                    or getattr(_src_v, "opcode", None) == "LOAD"
                ):
                    continue
            elif _wv.kind not in {"operation", "phi"}:
                continue
            _wst = getattr(_wv, "storage", None)
            if _wst is None or _wst.space != "register":
                continue
            _wrn = _first_register_at(_wst.offset)
            if _wrn is not None:
                written_registers.add(_wrn)
    defs_by_output = _defs_by_output(ssa) if ssa is not None else {}
    ssa_users = _value_users(ssa) if ssa is not None else {}
    ssa_return_ids: set[int] = set()
    if ssa is not None:
        for site in ssa.return_sites:
            for _family, operand in site.register_values:
                ssa_return_ids.update(operand.values)
    # Plegado store->load de slots (espejo del builder): cargas cuyo valor
    # viene de un STORE alcanzante se atribuyen al registro almacenado
    # para tipar el parametro (`str x0,[sp,#8]; ldr x1,[sp,#8]; add x0,
    # x1,#1` -> `long param_1`, verdad Ghidra 12.2), y un parametro cuyo
    # unico uso es un store a un slot sin cargas no es parametro
    # (`str x0,[sp,#8]; ret` -> `void fn(void)`).
    forwarded_load_ids: dict[int, set[int]] = {}
    forwarded_load_widths: dict[int, set[int]] = {}
    dead_store_indexes: set[int] = set()
    sp_span = None
    if ssa is not None:
        sp_span = registers.get("sp")
        if sp_span is not None:
            slice_children: dict[int, list[int]] = {}
            for value in ssa.values:
                if value.kind == "slice" and value.source is not None:
                    slice_children.setdefault(value.source, []).append(
                        value.identifier
                    )
            loads_by_key: dict[tuple[int, int], list] = {}
            slot_stores: list[tuple[tuple[int, int], object]] = []
            for operation in ssa.operations:
                if operation.opcode == "LOAD":
                    key = _slot_load_key(ssa, operation, defs_by_output, sp_span)
                    if key is not None:
                        loads_by_key.setdefault(key, []).append(operation)
                elif operation.opcode == "STORE":
                    key = _slot_store_key(ssa, operation, defs_by_output, sp_span)
                    if key is not None:
                        slot_stores.append((key, operation))
            phi_incoming_ids: set[int] = set()
            for operation in ssa.operations:
                if operation.opcode == "MULTIEQUAL":
                    for operand in operation.inputs:
                        phi_incoming_ids.update(operand.values)

            # Snapshots de argumentos de llamada: una recarga cuyo
            # valor (o slice) solo alimenta el snapshot de un CALL no
            # tiene usuarios formales, pero esta viva (call_ext -O0:
            # `str x0,[sp]; ldr x0,[sp]; bl ext_fn` tipa el parametro).
            call_snapshot_ids: set[int] = set()
            for operation in ssa.operations:
                for _snap_name, _snap_vals in (
                    operation.call_argument_values or ()
                ):
                    call_snapshot_ids.update(_snap_vals)

            return_register_ids: set[int] = set()
            if slots:
                for site in ssa.return_sites:
                    for family, operand in site.register_values:
                        if family == slots[0]:
                            return_register_ids.update(operand.values)

            def _load_value_live(output_id: int) -> bool:
                # Viva si un uso no-RETURN (siguiendo COPYs de registro y
                # slices) la consume, o si llega al registro de retorno
                # (primer slot): el snapshot RETURN de otros registros
                # no cuenta (`ldr x1,[sp]; ret` es carga muerta;
                # `ldr x0,[sp,#8]; ret` es el valor devuelto).
                seen = {output_id}
                stack = [output_id]
                while stack:
                    current = stack.pop()
                    if (
                        current in phi_incoming_ids
                        or current in return_register_ids
                        or current in call_snapshot_ids
                    ):
                        return True
                    for user in ssa_users.get(current, ()):
                        if isinstance(user, int) or hasattr(
                            user, "identifier"
                        ):
                            continue
                        opcode = getattr(user, "opcode", None)
                        if opcode == "RETURN":
                            continue
                        if opcode in {"COPY", "SUBPIECE"} and (
                            user.output_value is not None
                        ):
                            if user.output_value not in seen:
                                seen.add(user.output_value)
                                stack.append(user.output_value)
                            continue
                        return True
                    for child in slice_children.get(current, ()):
                        if child not in seen:
                            seen.add(child)
                            stack.append(child)
                return False

            # Alcance por carga (mismo offset, anchos compatibles) y
            # stores muertos: sin cargas vivas que lo alcancen.  El
            # alcance es por CFG (conjuntos de stores candidatos): el
            # escaneo plano abortaba en el primer salto del bucle y
            # perdia el forwarding de strchr2/popcnt -O0.
            loads_by_offset: dict[int, list] = {}
            reaching: dict[int, set[int]] = _slot_reaching_stores(
                ssa, defs_by_output, sp_span
            )
            for loads in loads_by_key.values():
                for load in loads:
                    load_key = _slot_load_key(ssa, load, defs_by_output, sp_span)
                    if load_key is None:
                        continue
                    loads_by_offset.setdefault(load_key[0], []).append(load)
            for key, operation in slot_stores:
                offset_loads = loads_by_offset.get(key[0], [])
                sole_loads = [
                    load
                    for load in offset_loads
                    if reaching.get(load.index, frozenset())
                    == frozenset((operation.index,))
                ]
                if sole_loads and all(
                    not _load_value_live(load.output_value)
                    for load in sole_loads
                ):
                    # La unica carga del slot alimenta un valor
                    # muerto (p.ej. `str x0,[sp]; ldr x1,[sp]; ret`).
                    dead_store_indexes.add(operation.index)
                    continue
                if not any(
                    operation.index
                    in reaching.get(load.index, frozenset())
                    for load in offset_loads
                ) and (
                    not offset_loads
                    or all(
                        reaching.get(load.index) for load in offset_loads
                    )
                ):
                    # Sin cargas, o sobreescrito antes de cualquier
                    # lectura conocida.
                    dead_store_indexes.add(operation.index)
            for loads in loads_by_key.values():
                for load in loads:
                    candidate_indexes = reaching.get(load.index)
                    if not candidate_indexes:
                        continue
                    seeds = {load.output_value} | set(load.output_parts or ())
                    frontier = list(seeds)
                    while frontier:
                        current = frontier.pop()
                        for child in slice_children.get(current, ()):
                            if child not in seeds:
                                seeds.add(child)
                                frontier.append(child)
                    load_key = _slot_load_key(
                        ssa, load, defs_by_output, sp_span
                    )
                    for store_index in candidate_indexes:
                        forwarded_load_ids.setdefault(
                            store_index, set()
                        ).update(seeds)
                        if load_key is not None:
                            forwarded_load_widths.setdefault(
                                store_index, set()
                            ).add(load_key[1])

    def _consuming_stores(seed_ids):
        """(stores que consumen los valores tras COPYs/slices, escapa)."""
        seen = set(seed_ids)
        stack = list(seed_ids)
        stores: set[int] = set()
        escape = False
        while stack:
            value_id = stack.pop()
            for user in ssa_users.get(value_id, ()):
                if isinstance(user, int):
                    continue
                if hasattr(user, "source") and hasattr(user, "identifier"):
                    if user.identifier not in seen:
                        seen.add(user.identifier)
                        stack.append(user.identifier)
                    continue
                opcode = getattr(user, "opcode", None)
                if opcode == "STORE":
                    if user.memory_write_value is not None and any(
                        v in seen for v in user.memory_write_value.values
                    ):
                        stores.add(user.index)
                    else:
                        escape = True
                elif opcode in {"COPY", "SUBPIECE"} and (
                    user.output_value is not None
                ):
                    if user.output_value not in seen:
                        seen.add(user.output_value)
                        stack.append(user.output_value)
                else:
                    escape = True
        return stores, escape

    dead_only_flags: dict[int, bool] = {}
    if ssa is not None:
        for reg_index, register in enumerate(slots):
            ids = value_ids_by_register.get(register, set())
            if not ids:
                continue
            stores_hit, escaped = _consuming_stores(ids)
            dead_only_flags[reg_index] = bool(
                stores_hit
                and not escaped
                and stores_hit <= dead_store_indexes
            )
    # Slot sin ningun uso en ops reales: los snapshots de argumentos de
    # llamada del banco completo (call_argument_values) no aparecen
    # como usuarios formales en ssa_users, asi que un input que solo
    # vive en un snapshot residual —nunca leido por ninguna op— no es
    # parametro (`bl f; add x0,x0,#1` -> `call_ext(void)`; en call_fp
    # los slots 2..7 solo existen en el snapshot).  Cualquier otro
    # uso (COPY de snapshot entre bloques, slice, aritmetica) cuenta
    # como vivo: el modelo SSA de mini renombra valores por bloque y
    # un analisis mas fino (DCE de lecturas muertas como en mkpair)
    # requeriria seguir esas cadenas sin romper casos reales.
    # (Reintentado con vivacidad inversa desde ops observables, con y
    # sin cruce explicito de phis: las firmas del censo caen 40 -> 26
    # porque los snapshots por bloque no enlazan en el grafo con los
    # valores de entrada.  No reintentar sin reparar antes esos
    # enlaces entre bloques.)
    rescued_slots: set[int] = set()
    if ssa is not None:
        for reg_index, register in enumerate(slots):
            if dead_only_flags.get(reg_index):
                continue
            ids = value_ids_by_register.get(register, set())
            if not ids:
                continue
            has_real_use = False
            for value_id in ids:
                for user in ssa_users.get(value_id, ()):
                    if isinstance(user, int):
                        continue
                    if hasattr(user, "source") and hasattr(user, "identifier"):
                        has_real_use = True
                        break
                    if getattr(user, "opcode", None) != "RETURN":
                        has_real_use = True
                        break
                if has_real_use:
                    break
            if not has_real_use:
                # Entrante de un phi cuya salida se usa (la escritura
                # predicada `subhs r3,...` deja el input de r3 solo como
                # entrante del phi de merge, sin usuarios en ops):
                # el slot es parametro (`uint param_4` en memcpy_fwd).
                for _phi in ssa.phis:
                    if not any(_inc in ids for _blk, _inc in _phi.incoming):
                        continue
                    if ssa_users.get(_phi.output_value) or any(
                        ssa_users.get(_sid)
                        for _sid in slice_children.get(_phi.output_value, ())
                    ):
                        has_real_use = True
                        break
            if not has_real_use and forwarded_types and reg_index in forwarded_types:
                # Unico uso: fluir a una llamada directa a funcion
                # definida (win64).  El slot se conserva y adopta el
                # tipo del parametro de la callee (`int call_ext(int)`
                # en PE; en LE el mismo cuerpo cae a `void`).
                has_real_use = True
                rescued_slots.add(reg_index)
            if not has_real_use:
                dead_only_flags[reg_index] = True
    last_kept_slot = max(
        (
            i
            for i, seen_slot in enumerate(observed)
            if seen_slot and not dead_only_flags.get(i, False)
        ),
        default=-1,
    )
    for index, register in enumerate(slots):
        if index > highest:
            break
        coverage = _span_read(registers.get(register), input_bytes)
        span = registers.get(register)
        slot_bytes = span.size if span is not None else (8 if any(
            name.startswith("x") for name in slots) else 4)
        # Defaults de la iteracion: la rama no-observada no los fija y
        # la puerta de puntero (fuera de la rama) los necesita ligados.
        width = slot_bytes
        unsigned = False
        if dead_only_flags.get(index, False) and index > last_kept_slot:
            # Parametro cuyo unico uso es un store muerto a un slot sin
            # cargas: Ghidra no lo declara (solo slots finales; un hueco
            # intermedio se conserva por orden ABI).
            continue
        value_ids = value_ids_by_register.get(register, set())
        users = (
            _user_opcodes(ssa, value_ids, ssa_users, ssa_return_ids)
            if ssa is not None
            else set()
        )
        # Usos efectivos a traves del plegado store->load del slot.
        forwarded_ids: set[int] = set()
        forwarded_semantic: set[str] = set()
        if ssa is not None and value_ids:
            consuming, _escaped = _consuming_stores(value_ids)
            for store_index in consuming:
                forwarded_ids.update(forwarded_load_ids.get(store_index, set()))
            forwarded_ids -= value_ids
            if forwarded_ids:
                forwarded_semantic = _user_opcodes(
                    ssa, forwarded_ids, ssa_users, ssa_return_ids
                ) - {"STORE", "RETURN", "LOAD"}
        if (
            not value_ids
            and not users
            and not forwarded_ids
            and index > last_kept_slot
            and (
                register in written_registers
                or (register in load_written_registers and not extend_full_bank)
            )
        ):
            # Slot final sin ids de entrada ni usos (call_fp: r2 se
            # sobrescribe con el puntero antes de `blx r2`; el slot de
            # entrada nunca se lee): no es parametro.  Un hueco intermedio
            # (index <= last_kept_slot) se conserva por orden ABI.
            continue
        if ssa is not None and value_ids:
            # Consumidores de los phis cuyo entrante es este slot
            # (escritura predicada `subhs r3,...; cmphs r3`: el input
            # de r3 solo llega al compare via el phi de merge y sin
            # estos opcodes el slot cae a undefined4; con ellos tipa
            # `uint param_4` como en Ghidra).
            for _phi in ssa.phis:
                if any(_inc in value_ids for _blk, _inc in _phi.incoming):
                    _phi_ids = {_phi.output_value} | set(
                        slice_children.get(_phi.output_value, ())
                    )
                    users |= _user_opcodes(
                        ssa, _phi_ids, ssa_users, ssa_return_ids
                    )
        coverage_width = (
            1
            if coverage <= 1
            else 2
            if coverage == 2
            else 4
            if coverage <= 4
            else slot_bytes
        )
        if not observed[index] or (
            ssa is not None and not users and not forwarded_semantic
        ):
            # Ghidra tipa un slot nunca leido como undefinedN (verdad Ghidra
            # 12.2: `int a64_loop(undefined8 param_1, int param_2)`).  El
            # ancho es el de la primera lectura directa del slot (el
            # snapshot de llamada ensancha a registro entero, pero la
            # lectura real manda: `mov w0,w1` + zext en PE da
            # `undefined4 param_2` en call_fp, no undefined8).
            read_width = slot_bytes
            if ssa is not None and value_ids:
                direct_ops = []
                seen_ops = set()
                for _vid in value_ids:
                    for _user in ssa_users.get(_vid, ()):
                        _oi = getattr(_user, "index", None)
                        if _oi is None or _oi in seen_ops:
                            continue
                        if getattr(_user, "opcode", None) in (None, "IMARK"):
                            continue
                        seen_ops.add(_oi)
                        direct_ops.append(_user)
                for _user in sorted(direct_ops, key=lambda u: u.index):
                    _sizes = [
                        _operand.size_bits
                        for _operand in _user.inputs
                        if _operand.size_bits
                        and value_ids.intersection(_operand.values)
                    ]
                    if _sizes:
                        read_width = min(slot_bytes, max(1, min(_sizes) // 8))
                        break
            slot_type = f"undefined{read_width}"
        else:
            # Ghidra's DataTypeAnalysis: el ancho del parametro es el ancho al
            # que se lee el valor (un slot leido solo por su mitad w es de 4
            # bytes), y la signosidad sale de los metatypes de los ops que lo
            # consumen (typeop.cc): INT_LESS/AND/OR/CARRY/... -> uint/ulong,
            # resto -> int/long.  Spelling del BuiltInDataTypeManager.
            if coverage <= 1:
                width = 1
            elif coverage == 2:
                width = 2
            elif coverage <= 4:
                width = 4
            else:
                width = slot_bytes
            unsigned = _value_is_unsigned(
                ssa,
                value_ids,
                defs_by_output,
                compare_precedence=_sign_compare_precedence(convention),
                sp_span=sp_span,
            )
            slot_type = _signed_type_name(width, not unsigned, convention)
            if width >= 8 and ssa is not None and value_ids:
                # Estrechado a la primera lectura semantica: si el primer
                # uso no-COPY del slot lee menos bytes que el registro
                # (p. ej. el `smull x8,w0,w8` de divconst frente al
                # `add x8,x0,...` posterior, cuyo resultado solo se
                # consume truncado a 32 bits), DataTypeAnalysis tipa el
                # parametro al ancho de esa lectura (`int param_1`),
                # aunque la cobertura por bytes sea de 8.  Las lecturas
                # posteriores mas anchas no ensanchan: sus bytes altos
                # mueren en la truncacion siguiente.
                direct_ops = []
                seen_ops = set()
                for value_id in value_ids:
                    for user_op in ssa_users.get(value_id, ()):
                        op_index = getattr(user_op, "index", None)
                        if op_index is None or op_index in seen_ops:
                            continue
                        seen_ops.add(op_index)
                        direct_ops.append(user_op)
                for user_op in sorted(direct_ops, key=lambda item: item.index):
                    if user_op.opcode in {
                        "COPY",
                        "SUBPIECE",
                        "RETURN",
                        "IMARK",
                    }:
                        continue
                    read_sizes = [
                        operand.size_bits
                        for operand in user_op.inputs
                        if operand.size_bits
                        and value_ids.intersection(operand.values)
                    ]
                    if read_sizes and min(read_sizes) // 8 < width:
                        width = min(read_sizes) // 8
                        slot_type = _signed_type_name(width, not unsigned, convention)
                    break
            if users and users <= {"LZCOUNT", "POPCOUNT"}:
                # Solo consumidores de conteo de bits: sin evidencia de
                # signo en ninguna aritmetica, Ghidra deja el parametro
                # `undefined8` (clz2: `long clz2(undefined8 param_1)`).
                slot_type = f"undefined{width}"
            if (
                users <= {"STORE"}
                and forwarded_semantic
                and forwarded_semantic & {"LZCOUNT", "POPCOUNT"}
                and forwarded_semantic <= {"LZCOUNT", "POPCOUNT", "INT_ZEXT"}
            ):
                # -O0: el conteo de bits consume la recarga del slot
                # derramado, no el registro directo (clz2 -O0).  Un
                # forwarded_semantic de solo INT_ZEXT no basta: es la
                # recarga `ldr w`+zext de paso hacia el siguiente store
                # (atomic_cas -O0: x2 -> slot -> recarga -> slot ->
                # stlxr; el tipo firmado por cobertura manda).
                slot_type = f"undefined{width}"
            folded_unsigned = (
                _value_is_unsigned(
                    ssa,
                    forwarded_ids,
                    defs_by_output,
                    compare_precedence=_sign_compare_precedence(convention),
                    sp_span=sp_span,
                )
                if forwarded_ids
                else unsigned
            )
            # Ancho del store calculado antes de los bloques que lo
            # consultan (el bloque forwarded de abajo lo recorta; antes
            # se asignaba despues de su uso y petaba con
            # UnboundLocalError cuando la rama forwarded se tomaba).
            store_width, store_truncated = (
                _store_only_width(
                    ssa,
                    span,
                    input_bytes,
                    ssa_users,
                    primary_family=(
                        convention.integer_return_registers[0]
                        if convention.integer_return_registers
                        else None
                    ),
                )
                if ssa is not None
                else (None, False)
            )
            forwarded_typed = False
            if forwarded_semantic and forwarded_semantic <= {
                "INT_ADD", "INT_SUB", "INT_MULT", "INT_NEGATE", "COPY", "SUBPIECE",
                # La recarga -O0 es `ldr w` + INT_ZEXT: el ensanchado es
                # parte de la recarga, no un uso semantico nuevo
                # (clampi/divconst -O0: el signo lo fija VIU sobre los
                # consumidores del valor recargado).
                "INT_ZEXT", "INT_SEXT",
            }:
                # El valor llega al slot y se consume como numerico
                # directo: tipo firmado del ancho leido (el span de la
                # lectura, no el tamano del registro: `str x0,[sp,#8];
                # ldr w1,[sp,#8]; ...` tipa `int param_1`), recortado
                # por el ancho del store si es menor.
                read_width = _span_read(span, input_bytes)
                effective = (
                    1
                    if read_width <= 1
                    else 2
                    if read_width == 2
                    else 4
                    if read_width <= 4
                    else slot_bytes
                )
                if store_width is not None:
                    effective = min(effective, store_width)
                slot_type = _signed_type_name(effective, not folded_unsigned, convention)
                forwarded_typed = True
            if (
                not forwarded_typed
                and forwarded_ids
                and folded_unsigned
                and slot_type
                == _signed_type_name(width, True, convention)
            ):
                # El bloque forwarded no tipa (consumidores fuera del
                # conjunto aritmetico directo: INT_EQUAL de strchr2
                # -O0), pero la evidencia de signo a traves del slot
                # (VIU con forwarding) es unsigned: se adopta sobre el
                # tipo firmado por cobertura.  El veto de compares
                # firmados de VIU ya protegio signum.
                slot_type = _signed_type_name(width, False, convention)
            if store_width is not None and store_truncated and not forwarded_typed:
                # Recorte al ancho del store (ver _store_only_width):
                # solo con truncacion real; sin ella manda el tipo por
                # cobertura (atomic_cas: `int param_3`).
                slot_type = f"undefined{store_width}"
            sext_width = (
                _sext_only_width(ssa, span, input_bytes, ssa_users)
                if ssa is not None
                else None
            )
            if sext_width is not None:
                # Estrechado al ancho de entrada del sext (ver
                # _sext_only_width): `sxtb x0,w0` -> `char param_1`.
                slot_type = _signed_type_name(sext_width, True, convention)
            if (
                sext_width is None
                and forwarded_ids
                and forwarded_semantic <= {"INT_ZEXT", "SUBPIECE"}
                and ssa is not None
                and value_ids
            ):
                # Passthrough por el slot: el valor almacenado vuelve sin
                # transformarse (solo COPY/RETURN). Ghidra tipa el
                # parametro con el ancho efectivo min(store, load) sin
                # signo (`str x0,[sp,#8]; ldr w0,[sp,#8]; ret` ->
                # `undefined4 param_1`; `str w0,...; ldr x0,...` ->
                # `undefined4 param_1`).
                # Se expande a traves del ensanchado de la recarga
                # (INT_ZEXT/INT_SEXT de `ldr w`): si el valor ensanchado
                # alimenta compares/aritmetica (clampi/divconst -O0:
                # recarga + INT_LESSEQUAL) no hay passthrough, por mucho
                # que el unico op directo sea el ZEXT.
                _expanded = set(forwarded_ids)
                _phi_forward_p = {}
                for _phi_p in getattr(ssa, "phis", ()) or ():
                    for _blk_p, _inc_p in (_phi_p.incoming or ()):
                        _incs_p = (
                            _inc_p
                            if isinstance(_inc_p, (list, tuple))
                            else (_inc_p,)
                        )
                        for _iv_p in _incs_p:
                            if _iv_p is not None:
                                _phi_forward_p.setdefault(_iv_p, []).append(
                                    _phi_p.output_value
                                )
                _frontier = list(_expanded)
                while _frontier:
                    _cur = _frontier.pop()
                    # Phis SSA (sin arista en _value_users): la cadena
                    # de la recarga del bucle CAS cruza el phi del
                    # valor deseado antes del SUB del compare.
                    for _po in _phi_forward_p.get(_cur, ()):
                        if _po not in _expanded:
                            _expanded.add(_po)
                            _frontier.append(_po)
                    for _u in ssa_users.get(_cur, ()):
                        if isinstance(_u, int):
                            continue
                        if hasattr(_u, "identifier") and hasattr(_u, "source"):
                            if _u.identifier not in _expanded:
                                _expanded.add(_u.identifier)
                                _frontier.append(_u.identifier)
                            continue
                        if getattr(_u, "opcode", None) in {
                            "COPY", "SUBPIECE", "INT_ZEXT", "INT_SEXT",
                            # El bucle CAS mergea la recarga en un phi
                            # de bloque: sin cruzar el phi la expansion
                            # no ve el SUB posterior (atomic_cas p3).
                            "MULTIEQUAL",
                        } and _u.output_value is not None:
                            if _u.output_value not in _expanded:
                                _expanded.add(_u.output_value)
                                _frontier.append(_u.output_value)
                        elif (
                            getattr(_u, "opcode", None) == "STORE"
                            and sp_span is not None
                            and _u.memory_write_value is not None
                            and set(_u.memory_write_value.values) & _expanded
                        ):
                            # Cadena por slots (atomic_add -O0: recarga
                            # -> store -> recarga -> ADD): las recargas
                            # del slot tambien son consumidores
                            # potenciales del valor.
                            _sk = _slot_store_key(
                                ssa, _u, defs_by_output, sp_span
                            )
                            if _sk is not None:
                                for _ld in ssa.operations:
                                    if _ld.opcode != "LOAD":
                                        continue
                                    _lk = _slot_load_key(
                                        ssa, _ld, defs_by_output, sp_span
                                    )
                                    if (
                                        _lk is not None
                                        and _lk[0] == _sk[0]
                                        and _ld.output_value is not None
                                    ):
                                        for _nv in {_ld.output_value} | set(
                                            _ld.output_parts or ()
                                        ):
                                            if _nv not in _expanded:
                                                _expanded.add(_nv)
                                                _frontier.append(_nv)
                # Estructural, sin filtro semantico: un ADD cuyo
                # resultado solo alcanza un STORE (el ldadd de
                # atomic_add) no es "semantico" para _user_opcodes,
                # pero rompe el passthrough igual que un compare
                # (clampi); el valor verbatim a un STORE (memset_fwd/
                # storefields) si es passthrough.
                raw_users = {
                    _u.opcode
                    for _vid in _expanded
                    for _u in ssa_users.get(_vid, ())
                    if not isinstance(_u, int)
                    and not hasattr(_u, "source")
                    and getattr(_u, "opcode", None)
                }
                # INT_ZEXT aqui es el ensanchado w->x de la escritura del
                # registro (la carga de 4 bytes alimenta x0), no un uso
                # semantico nuevo.
                if raw_users <= {
                    "RETURN",
                    "COPY",
                    "SUBPIECE",
                    "INT_ZEXT",
                    "STORE",
                }:
                    consuming_now, _esc = _consuming_stores(value_ids)
                    load_widths: set[int] = set()
                    for store_index in consuming_now:
                        load_widths.update(
                            forwarded_load_widths.get(store_index, set())
                        )
                    if load_widths:
                        base_width = (
                            store_width if store_width is not None else slot_bytes
                        )
                        effective = min(base_width, min(load_widths))
                        # El valor solo se almacena a traves de un
                        # puntero (memset_fwd `strb` de 1B, storefields
                        # `str w` de 4B): el ancho efectivo es el del
                        # store desreferenciado mas estrecho
                        # (`undefined1`/`undefined4` en Ghidra).
                        _deref_stores = [
                            _u
                            for _vid in _expanded
                            for _u in ssa_users.get(_vid, ())
                            if getattr(_u, "opcode", None) == "STORE"
                            and _u.memory_write_value is not None
                            and (_u.memory_write_bits or 0) > 0
                            and set(_u.memory_write_value.values) & _expanded
                            and _slot_store_key(ssa, _u, defs_by_output, sp_span)
                            is None
                        ]
                        _deref_widths = {
                            (_u.memory_write_bits or 0) // 8 for _u in _deref_stores
                        }
                        if _deref_widths:
                            effective = min(effective, min(_deref_widths))
                        # El store desreferenciado escribe a traves de
                        # un puntero que tambien se CARGA en la funcion
                        # (atomic_cas: el mismo valor recargado de `p`
                        # es direccion del ldaxr y del stlxr): el
                        # pointee queda tipado por la carga (`int *`) y
                        # el valor almacenado hereda `int`.  En
                        # storefields/memset_fwd el puntero solo se
                        # escribe: el passthrough undefined manda.
                        _deref_addrs = {
                            _vid
                            for _u in _deref_stores
                            if _u.memory_write_address is not None
                            for _vid in _u.memory_write_address.values
                        }
                        _loaded_deref = bool(_deref_addrs) and any(
                            _op2.opcode == "LOAD"
                            and any(
                                set(_inp.values) & _deref_addrs
                                for _inp in (_op2.inputs or ())
                            )
                            for _op2 in ssa.operations
                        )
                        if not _loaded_deref:
                            slot_type = f"undefined{effective}"
        if (
            ssa is not None
            and value_ids
            and slot_bytes == 4
            and _sign_compare_precedence(convention)
        ):
            # `vcvt.s32.f32` es un CALLOTHER en Ghidra ARM
            # (VectorSignedToFloat): el operando no recibe constraint
            # de signo y queda `undefined4 param_1` (i2f ARM32/Thumb);
            # el SEXT es el ensanchado del modelo SSA hacia la
            # conversion, no evidencia firmada.  Se camina COPY/SEXT
            # desde el slot hasta los ops terminales; manda sobre el
            # estrechado por sext de arriba.
            _conv_users: set[str] = set()
            _frontier_c = list(value_ids)
            _seen_c: set[int] = set(value_ids)
            _users_c = _value_users(ssa)
            while _frontier_c:
                _vc = _frontier_c.pop()
                for _uc in _users_c.get(_vc, ()):
                    if isinstance(_uc, SSAOperation):
                        if _uc.opcode in {
                            "COPY",
                            "INT_SEXT",
                        } and _uc.output_value is not None:
                            if _uc.output_value not in _seen_c:
                                _seen_c.add(_uc.output_value)
                                _frontier_c.append(_uc.output_value)
                        else:
                            _conv_users.add(_uc.opcode)
                    elif (
                        hasattr(_uc, "identifier")
                        and hasattr(_uc, "source")
                        and _uc.identifier not in _seen_c
                    ):
                        _seen_c.add(_uc.identifier)
                        _frontier_c.append(_uc.identifier)
            if _conv_users == {"FLOAT_INT2FLOAT"}:
                slot_type = "undefined4"
        # Ghidra tipa un parametro usado como puntero directo de un LOAD
        # (tambien fuera de la rama observed: un parametro que solo entra
        # por el borde de un phi de direccion, fsum, no esta observado
        # pero su carga a offset 0 lo tipa puntero)
        # (sin aritmetica previa: solo COPYs de por medio, que es lo que
        # _value_users sigue) como puntero al tipo del ancho del load
        # (verdad Ghidra 12.2 capturada sobre a64_load_store:
        # `void a64_load_store(undefined8 *param_1,long param_2)` para
        # `ldr x8,[x0]` -- el ancho del load de 8 bytes da `undefined8 *`;
        # un parametro usado solo con offsets como `[x1,#0x18]` queda
        # `long`, como param_2 en esa misma verdad).
        if ssa is not None:
            ptr_seeds = value_ids
            direct_load = _direct_load_bytes(ssa, value_ids, ssa_users)
            if direct_load is None:
                direct_store = _direct_store_bytes(ssa, value_ids, ssa_users)
                if direct_store is not None:
                    slot_type = f"undefined{direct_store} *"
                    direct_load = direct_store
            if direct_load is None and forwarded_ids:
                # -O0: el parametro puntero se derrama a slot y la
                # recarga es la que desreferencia (`str x0,[sp]; ldr
                # x8,[sp]; ldr x8,[x8]` en loadfields/arrmax/strchr2):
                # la deteccion sigue el forwarding por slot.
                _fwd_ptr = _direct_load_bytes(ssa, forwarded_ids, ssa_users)
                if _fwd_ptr is not None:
                    direct_load = _fwd_ptr
                    ptr_seeds = forwarded_ids
                else:
                    _fwd_store = _direct_store_bytes(
                        ssa, forwarded_ids, ssa_users
                    )
                    if _fwd_store is not None:
                        slot_type = f"undefined{_fwd_store} *"
                        direct_load = _fwd_store
                        ptr_seeds = forwarded_ids
            _slot_base = slot_type[:-2] if slot_type.endswith(" *") else slot_type
            if direct_load is not None and _slot_base in (
                _signed_type_name(width, not unsigned, convention),
                f"undefined{width}",
                f"undefined{slot_bytes}",
            ):
                pointee = _pointer_pointee_type(
                    ssa, ptr_seeds, ssa_users, direct_load, sp_span=sp_span
                )
                if pointee == "byte" and getattr(convention, "name", None) == "arm64_win":
                    # El tipo de 1 byte por defecto del gestor win64 es
                    # `char` (`char *param_1` en strchr2/strlen2 PE);
                    # el gcc usa `byte`.  Sin evidencia de signo ambos
                    # gestores difieren en el nombre por defecto.
                    pointee = "char"
                if pointee is not None and pointee.endswith("[16]"):
                    # Puntero a array ya completo (`undefined1 (*)[16]`):
                    # no lleva el ` *` de pointee escalar.
                    slot_type = pointee
                else:
                    slot_type = f"{pointee or f'undefined{direct_load}'} *"
        if (
            ssa is not None
            and value_ids
            and locals().get("width", slot_bytes) < slot_bytes
            and "slot_type" in locals()
            and not slot_type.endswith(" *")
            and not slot_type.startswith("undefined")
            and _param_cover_widened_undefined(
                ssa, ssa_users, value_ids, slot_bytes * 8
            )
        ):
            # Cover disjunta mayor que la pieza leida: el parametro se
            # tipa con el rango del registro (`undefined8` en bitmask),
            # no con el ancho de las lecturas tipadas.
            slot_type = f"undefined{slot_bytes}"
        if ssa is not None and value_ids and (
            _reaches_call_target(ssa, value_ids, ssa_users)
            or (
                forwarded_ids
                and _reaches_call_target(ssa, forwarded_ids, ssa_users)
            )
        ):
            # El slot alimenta el blanco de una llamada indirecta:
            # Ghidra lo tipa `code *` (verdad 12.2: `code *param_1`
            # en call_fp para `mov x8,x0; blr x8`).  Bajo arm64_win el
            # gestor win64 no propaga `code` al parametro y lo deja
            # `undefined *` (cast en el uso: `(*(code *)param_1)(...)`;
            # verificado en corpus PE y sonda sintetica callfp2).
            slot_type = (
                "undefined *" if getattr(convention, "name", None) == "arm64_win" else "code *"
            )
        if index in rescued_slots and forwarded_types:
            slot_type = forwarded_types[index]
        specs.append(
            {
                "name": f"param_{index + 1}",
                "type_name": slot_type,
                "register": register,
                "read": observed[index],
                "evidence": (
                    (f"ssa-live-in-read:{register}",) if observed[index] else ()
                ),
            }
        )
    return specs


def _vector_register_parameters(
    registers: dict[str, SleighVarnode],
    input_bytes: set[int],
    convention,
    is_aarch64: bool,
    ssa=None,
) -> list[dict]:
    if not convention.vector_argument_registers:
        return []
    specs: list[dict] = []
    if is_aarch64:
        coverages = [
            _span_read(registers.get(f"q{index}"), input_bytes) for index in range(8)
        ]
        highest = max(
            (index for index, coverage in enumerate(coverages) if coverage), default=-1
        )
        for index in range(highest + 1):
            coverage = coverages[index]
            if not coverage:
                specs.append(
                    {
                        "name": f"float_param_{index + 1}",
                        "type_name": "double",
                        "register": f"v{index}",
                        "read": False,
                        "evidence": (),
                    }
                )
                continue
            if coverage <= 4:
                type_name, confidence = "float", 0.65
            elif coverage <= 8:
                type_name, confidence = "double", 0.65
            else:
                type_name, confidence = "double", 0.5
            evidence = [f"ssa-live-in-read:q{index}"]
            if coverage > 8:
                evidence.append("wide-vector-read-approximated")
            specs.append(
                {
                    "name": f"float_param_{index + 1}",
                    "type_name": type_name,
                    "register": f"v{index}",
                    "read": True,
                    "confidence": confidence,
                    "evidence": tuple(evidence),
                }
            )
        return specs

    # AAPCS32: dN spans s2N/s2N+1. Dos trampas verificadas en vivo
    # (corpus ARM32): (1) los bytes del snapshot vectorial del RETURN
    # entran en read_ids sin ningun consumidor (`call_ext` inventaba
    # 8 doubles); solo cuenta lo consumido por un op no-RETURN.
    # (2) s0+s1 leidos por un FLOAT_ADD de 4B son dos floats, no un
    # double: el par solo es `double` si un operando unico de 8B lo
    # cruza (faddf/fsel vs un verdadero argumento double).
    consumed_offsets: set[int] = set()
    wide_pairs: set[int] = set()
    _conversion_pairs: set[int] = set()
    _arithmetic_pairs: set[int] = set()
    _consumed_ids: set[int] = set()
    _phi_select_offsets: set[int] = set()
    if ssa is not None:
        for operation in ssa.operations:
            if operation.opcode == "RETURN":
                continue
            for operand in operation.inputs or ():
                _consumed_ids.update(operand.values or ())
                offsets = []
                for value_id in operand.values or ():
                    value = ssa.value(value_id)
                    if (
                        value is not None
                        and value.storage is not None
                        and value.storage.space == "register"
                    ):
                        offsets.append(value.storage.offset)
                        consumed_offsets.add(value.storage.offset)
                if (operand.size_bits or 0) == 64 and len(set(offsets)) > 4:
                    pair_base = registers.get("s0")
                    if pair_base is not None:
                        rel = min(offsets) - pair_base.offset
                        if rel % 8 == 0 and rel // 8 < 8:
                            wide_pairs.add(rel // 8)
                            if operation.opcode == "FLOAT_FLOAT2FLOAT":
                                _conversion_pairs.add(rel // 8)
                            elif operation.opcode.startswith("FLOAT_"):
                                _arithmetic_pairs.add(rel // 8)
    if ssa is not None:
        # Phi de seleccion (vmov condicional): los entrantes son
        # parametros que solo entran por el borde del phi (s2 en fsel
        # ARM32). Solo si TODOS los entrantes raizan en inputs (sin
        # produccion interna: el acumulador NEON de arrsum no cuenta).
        _defs_local = _defs_by_output(ssa)

        def _roots_to_input(vid: int, _seen=None) -> bool:
            _seen = _seen or set()
            if vid in _seen:
                return False
            _seen.add(vid)
            _val = ssa.value(vid)
            if _val is None:
                return False
            if _val.kind == "input":
                return True
            if _val.kind == "slice" and _val.source is not None:
                return _roots_to_input(_val.source, _seen)
            _node = _defs_local.get(vid)
            if _node is not None and _node.opcode == "COPY" and _node.inputs:
                return all(
                    _roots_to_input(_iv, _seen)
                    for _inp in _node.inputs
                    for _iv in (_inp.values or ())
                )
            return False

        _phi_select_offsets: set[int] = set()
        _slice_kids: dict[int, list[int]] = {}
        for _v in ssa.values:
            if _v.kind == "slice" and _v.source is not None:
                _slice_kids.setdefault(_v.source, []).append(_v.identifier)
        for _phi in getattr(ssa, "phis", ()) or ():
            if _phi.output_value not in _consumed_ids and not any(
                _sid in _consumed_ids for _sid in _slice_kids.get(_phi.output_value, ())
            ):
                continue
            _incoming_ids = [
                _iid
                for _blk, _inc in (_phi.incoming or ())
                for _iid in (_inc if isinstance(_inc, (list, tuple)) else (_inc,))
                if _iid is not None
            ]
            if _incoming_ids and all(_roots_to_input(_iid) for _iid in _incoming_ids):
                for _iid in _incoming_ids:
                    _val = ssa.value(_iid)
                    _src = _val
                    while _src is not None and _src.kind == "slice" and _src.source is not None:
                        _src = ssa.value(_src.source)
                    if _src is not None and _src.storage is not None and _src.storage.space == "register":
                        base = _src.storage.offset
                        for _off in range(base, base + max(1, (_src.size_bits or 8) // 8)):
                            _phi_select_offsets.add(_off)
    effective_bytes = (
        (input_bytes | _phi_select_offsets) & consumed_offsets
        if ssa is not None
        else input_bytes
    ) | _phi_select_offsets
    starts: dict[int, tuple[str, str]] = {}
    consumed: set[int] = set()
    highest = -1
    for index in range(8):
        coverage = _span_read(registers.get(f"d{index}"), effective_bytes)
        if coverage == 0:
            continue
        if index in wide_pairs and coverage >= 5:
            # Bajo processEntry (verdad del corpus ARM32) los registros
            # dN nunca se promueven a parametros `double`: quedan como
            # in_dN libres (`undefined4 __aeabi_dadd(void)`); ni las
            # mitades s tampoco se inventan como floats.  Excepcion:
            # un par consumido solo por FLOAT_FLOAT2FLOAT (vcvt de
            # d2f) entra como dos piezas `undefined4` (`CONCAT44` en
            # vivo), sin consumo aritmetico FP de 64 bits.
            if index in _conversion_pairs and index not in _arithmetic_pairs:
                for half in (0, 1):
                    s_index = 2 * index + half
                    starts[s_index] = ("undefined4", f"s{s_index}")
                    highest = max(highest, s_index)
            continue
        for half in (0, 1):
            s_index = 2 * index + half
            if _span_read(registers.get(f"s{s_index}"), effective_bytes):
                starts[s_index] = ("float", f"s{s_index}")
                highest = max(highest, s_index)
    for slot in range(highest + 1):
        if slot in consumed:
            continue
        found = starts.get(slot)
        if found is None:
            specs.append(
                {
                    "name": f"float_param_{slot + 1}",
                    "type_name": "float",
                    "register": f"s{slot}",
                    "read": False,
                    "evidence": (),
                }
            )
            continue
        type_name, register = found
        specs.append(
            {
                "name": f"float_param_{slot + 1}",
                "type_name": type_name,
                "register": register,
                "read": True,
                "evidence": (f"ssa-live-in-read:{register}",),
            }
        )
    return specs


class _StackTracer:
    """Trace address operands back to ``entry_sp + constant``."""

    def __init__(self, ssa: SSAFunction, sp_offsets: set[int]) -> None:
        self.ssa = ssa
        self.sp_offsets = sp_offsets
        self.sp_base = min(sp_offsets) if sp_offsets else None
        self.op_by_output: dict[int, object] = {}
        for operation in ssa.operations:
            if operation.output_value is not None:
                self.op_by_output.setdefault(operation.output_value, operation)
        self.cache: dict[tuple[int, ...], int | None] = {}

    def offset_of(self, operand: SSAOperand) -> int | None:
        key = tuple(operand.values)
        if not key or key in self.cache:
            return self.cache.get(key)
        self.cache[key] = None
        result = self._offset_of(operand)
        self.cache[key] = result
        return result

    def _offset_of(self, operand: SSAOperand) -> int | None:
        direct = self._direct_inputs(operand.values)
        if direct is not None:
            return direct
        whole = self._whole_value(operand.values)
        if whole is None:
            return None
        return self._walk(whole, 0)

    def _direct_inputs(self, ids: tuple[int, ...]) -> int | None:
        values = [self.ssa.value(value_id) for value_id in ids]
        if any(value.kind != "input" or value.storage is None for value in values):
            return None
        offsets = [value.storage.offset for value in values]
        if self.sp_base is None or offsets[0] != self.sp_base:
            return None
        if offsets != list(range(offsets[0], offsets[0] + len(offsets))):
            return None
        if not set(offsets) <= self.sp_offsets:
            return None
        return 0

    def _whole_value(self, ids: tuple[int, ...]) -> int | None:
        sources: set[int] = set()
        for value_id in ids:
            value = self.ssa.value(value_id)
            if value.kind == "slice":
                sources.add(value.source)
            elif value.kind == "operation" and value.size_bits == 8:
                sources.add(value_id)
            else:
                return None
        return sources.pop() if len(sources) == 1 else None

    def _walk(self, whole: int, depth: int) -> int | None:
        if depth > _TRACE_DEPTH:
            return None
        value = self.ssa.value(whole)
        if value.kind == "slice":
            return self._walk(value.source, depth + 1)
        if value.kind != "operation":
            return None
        operation = self.op_by_output.get(whole)
        if operation is None:
            return None
        if operation.opcode == "COPY" and operation.inputs:
            return self.offset_of(operation.inputs[0])
        if operation.opcode in {"INT_ADD", "INT_SUB"} and len(operation.inputs) >= 2:
            left, right = operation.inputs[0], operation.inputs[1]
            if right.kind == "constant" and right.constant is not None:
                base = self.offset_of(left)
                if base is None:
                    return None
                delta = right.constant
                if right.size_bits and delta >= 1 << (right.size_bits - 1):
                    delta -= 1 << right.size_bits
                return base + delta if operation.opcode == "INT_ADD" else base - delta
            if (
                operation.opcode == "INT_ADD"
                and left.kind == "constant"
                and left.constant is not None
            ):
                base = self.offset_of(right)
                return None if base is None else base + left.constant
        return None


def _stack_parameters(
    ssa: SSAFunction,
    registers: dict[str, SleighVarnode],
    input_bytes: set[int],
) -> list[dict]:
    sp_span = registers.get("sp")
    if sp_span is None:
        return []
    sp_offsets = {
        offset
        for offset in range(sp_span.offset, sp_span.offset + sp_span.size)
        if offset in input_bytes
    }
    if len(sp_offsets) != sp_span.size:
        # The entry stack pointer is rewritten before any read: stack-argument
        # coordinates are not recoverable from this SSA.
        return []
    tracer = _StackTracer(ssa, sp_offsets)
    loads: list[tuple[int, int]] = []
    for operation in ssa.operations:
        if operation.opcode != "LOAD" or len(operation.inputs) < 2:
            continue
        address = (
            operation.inputs[1]
            if operation.inputs[0].kind == "constant"
            else operation.inputs[0]
        )
        offset = tracer.offset_of(address)
        if offset is None or not 0 <= offset < _MAX_STACK_SPAN:
            continue
        width = 8
        if operation.output_value is not None:
            width = max(1, (ssa.value(operation.output_value).size_bits or 8) // 8)
        _load_ids = set(operation.output_parts or ())
        if operation.output_value is not None:
            _load_ids.add(operation.output_value)
        loads.append((offset, width, _load_ids))

    merged: list[list] = []
    for offset, width, load_ids in sorted(loads, key=lambda item: item[0]):
        if merged and offset < merged[-1][0] + merged[-1][1]:
            previous = merged[-1]
            previous[1] = max(previous[1], offset + width - previous[0])
            previous[2] |= load_ids
        else:
            merged.append([offset, width, set(load_ids)])
    _stack_users = _value_users(ssa)
    specs: list[dict] = []
    for offset, width, load_ids in merged[:_MAX_STACK_PARAMS]:
        type_name = {1: "uint8_t", 2: "uint16_t", 4: "uint32_t"}.get(
            width, "uint64_t"
        )
        # Un slot de stack usado como direccion (offset neto 0) es un
        # parametro puntero, igual que los de registro (`int *param_5`
        # en __aeabi_ldivmod: el slot se carga y se almacena a traves
        # de el); sin esto caia a uint32_t por el ancho del LOAD.
        _ptr_bytes = _direct_store_bytes(ssa, load_ids, _stack_users)
        if _ptr_bytes is None:
            _ptr_bytes = _direct_load_bytes(ssa, load_ids, _stack_users)
        if _ptr_bytes is not None:
            _pointee = _pointer_pointee_type(
                ssa, load_ids, _stack_users, _ptr_bytes
            )
            if _pointee is not None and _pointee.endswith("[16]"):
                type_name = _pointee
            else:
                type_name = f"{_pointee or f'undefined{_ptr_bytes}'} *" 
        specs.append(
            {
                "name": f"stack@{offset}",
                "type_name": type_name,
                "register": None,
                "read": True,
                "evidence": (
                    f"ssa-stack-load:sp+{offset:#x}",
                    f"stack-slot-width:{width}",
                ),
            }
        )
    return specs


def _build_parameters(
    analyzer,
    function: Function,
    convention,
    specs: list[dict],
    global_evidence: set[str],
) -> tuple[list[FunctionParameter], set[str]]:
    call_sites = [
        xref for xref in analyzer.xrefs_to(function.address) if xref.kind == "call"
    ]
    registers = {
        spec["register"]: spec["name"]
        for spec in specs
        if spec.get("register") and spec.get("read")
    }
    writes_by_register = (
        _callsite_register_supplies(analyzer, call_sites, registers)
        if call_sites and registers
        else {}
    )
    if call_sites:
        global_evidence.add(f"callsite-registers-checked:{len(call_sites)}")
    else:
        global_evidence.add("no-resolved-callsite-corroboration")
    if any(spec["name"].startswith("stack@") for spec in specs):
        if convention.name == "aapcs_softfp":
            global_evidence.add("softfp-stack-slot-order-approximated")

    integer_index = sum(1 for spec in specs if spec["name"].startswith("param_"))
    # Ghidra numera los parametros float/vectores de AAPCS64 como
    # param_N secuencial junto a los enteros (verdad Ghidra 12.2:
    # `float fn(float param_1,float param_2)` para `fadd s0,s0,s1`),
    # no float_param_N. Se renombra al construir respetando el orden
    # de specs (enteros primero, despues vectores).
    has_vector_specs = any(
        spec["name"].startswith("float_param_") for spec in specs
    )
    has_integer_specs = any(
        spec["name"].startswith("param_") and spec.get("read")
        for spec in specs
    )
    param_counter = integer_index
    parameters: list[FunctionParameter] = []
    for spec in specs:
        evidence = set(spec.get("evidence", ()))
        confidence = spec.get("confidence")
        name = spec["name"]
        if name.startswith("float_param_"):
            param_counter += 1
            name = f"param_{param_counter}"
        if name.startswith("stack@"):
            param_counter += 1
            name = f"param_{param_counter}"
            confidence = 0.6 if confidence is None else confidence
        elif not spec.get("read"):
            confidence = 0.2 if confidence is None else confidence
            evidence.add("positional-gap-retained-for-ABI-order")
        else:
            confidence = 0.65 if confidence is None else confidence

        register = spec.get("register")
        supplied = writes_by_register.get(register, set()) if register else set()
        if call_sites and supplied:
            ratio = len(supplied) / len(call_sites)
            evidence.add(f"callsite-register-write:{len(supplied)}/{len(call_sites)}")
            if spec.get("read"):
                confidence = min(0.97, confidence + (0.15 if ratio >= 0.5 else 0.04))
            else:
                evidence.add("callsite-supplies-unread-positional-slot")
                confidence = max(confidence, 0.45 if ratio >= 0.5 else 0.3)
        elif spec.get("read") and call_sites and register:
            evidence.add("callsite-register-write-not-observed")
            confidence = max(0.55, confidence - 0.11)
        elif spec.get("read") and not call_sites and register:
            evidence.add("no-callsite-corroboration")
        parameters.append(
            FunctionParameter(
                name,
                spec["type_name"],
                implicit=False,
                fixed=False,
                confidence=round(confidence, 2),
                evidence=tuple(sorted(evidence)),
            )
        )

    # Calculados desde los specs previos al renombrado float_param_->param_
    # (tras renombrar, todo parametro empieza por param_).
    has_integer = has_integer_specs
    has_vector = has_vector_specs
    has_stack = any(
        "ssa-stack-load" in evidence for evidence in (parameter.evidence for parameter in parameters)
    )
    if (has_integer or has_stack) and has_vector:
        global_evidence.add("aapcs-bank-order-ambiguous")
        parameters = [
            replace(
                parameter,
                confidence=min(parameter.confidence or 0.0, 0.55),
                evidence=tuple(
                    sorted(set(parameter.evidence) | {"aapcs-bank-order-ambiguous"})
                ),
            )
            for parameter in parameters
        ]
    return parameters, global_evidence


def _callsite_register_supplies(
    analyzer, call_sites, registers: dict[str, str]
) -> dict[str, set[int]]:
    """Map candidate register -> call-site addresses that write it first."""
    translator = _translator_registers(
        analyzer, analyzer.image.architecture.endswith("_be")
    )
    spans = {
        name: (
            (translator[lowered].offset, translator[lowered].size)
            if (lowered := name.lower()) in translator
            else None
        )
        for name in registers
    }
    result: dict[str, set[int]] = {name: set() for name in registers}
    for xref in call_sites:
        try:
            caller = analyzer.function_at(xref.source)
        except ValueError:
            continue
        if caller is None:
            continue
        index = next(
            (
                position
                for position, instruction in enumerate(caller.instructions)
                if instruction.address == xref.source
            ),
            None,
        )
        if index is None:
            continue
        found: set[str] = set()
        for instruction in reversed(
            caller.instructions[max(0, index - _CALLSITE_WINDOW) : index]
        ):
            writes = _register_writes(analyzer, instruction)
            for name, span in spans.items():
                if name in found or span is None:
                    continue
                if any(
                    _ranges_overlap(span, _write_span(translator, written))
                    for written in writes
                ):
                    found.add(name)
                    result[name].add(xref.source)
            if len(found) == len(registers):
                break
            if instruction.is_call or instruction.is_return:
                break
    return result


def _write_span(
    translator: dict[str, SleighVarnode], name: str
) -> tuple[int, int] | None:
    span = translator.get(name)
    return (span.offset, span.size) if span is not None else None


def _ranges_overlap(left: tuple[int, int], right: tuple[int, int] | None) -> bool:
    if right is None:
        return False
    return left[0] < right[0] + right[1] and right[0] < left[0] + left[1]


# Metatipos de entrada de los ops de Ghidra (typeop.cc, constructores
# TypeOpBinary/Unary/Func): el tipo por defecto de los operandos de cada op.
# El primer metatipo es el de salida, el segundo el de entrada.
#   INT_LESS/LESSEQUAL/CARRY/AND/OR/XOR/NEGATE/RIGHT/DIV/REM/ZEXT -> in=TYPE_UINT
#   INT_EQUAL/NOTEQUAL/SLESS/SLESSEQUAL/SCARRY/SBORROW/ADD/SUB/MULT/LEFT/
#   SRIGHT/SDIV/SREM/SEXT/2COMP -> in=TYPE_INT
_UINT_INPUT_OPCODES = {
    "INT_LESS", "INT_LESSEQUAL", "INT_CARRY", "INT_AND", "INT_OR",
    "INT_XOR", "INT_NEGATE", "INT_RIGHT", "INT_DIV", "INT_REM", "INT_ZEXT",
}
_UINT_OUTPUT_OPCODES = {
    "INT_AND", "INT_OR", "INT_XOR", "INT_NEGATE", "INT_RIGHT", "INT_DIV",
    "INT_REM", "INT_ZEXT",
}
_BOOL_OUTPUT_OPCODES = {
    "INT_EQUAL", "INT_NOTEQUAL", "INT_SLESS", "INT_SLESSEQUAL", "INT_LESS",
    "INT_LESSEQUAL", "INT_CARRY", "INT_SCARRY", "INT_SBORROW",
    "BOOL_AND", "BOOL_OR", "BOOL_XOR", "BOOL_NEGATE",
}
# Spelling de los enteros recien inferidos en Ghidra (BuiltInDataTypeManager):
# con signo `char`/`short`/`int`/`long`, sin signo `uchar`/`ushort`/`uint`/`ulong`.
_SIGNED_TYPE_NAMES = {1: "char", 2: "short", 4: "int", 8: "long"}
_UNSIGNED_TYPE_NAMES = {1: "uchar", 2: "ushort", 4: "uint", 8: "ulong"}


_POINTEE_SIGNED = {1: "char", 2: "short", 4: "int", 8: "long"}
_POINTEE_UNSIGNED = {1: "byte", 2: "ushort", 4: "uint", 8: "ulong"}
_COMPARISON_OPS = {
    "INT_EQUAL", "INT_NOTEQUAL", "INT_LESS", "INT_LESSEQUAL", "INT_GREATER",
    "INT_GREATEREQUAL", "INT_SLESS", "INT_SLESSEQUAL", "INT_SGREATER",
    "INT_SGREATEREQUAL",
}
_ARITHMETIC_OPS = {
    "INT_ADD", "INT_SUB", "INT_MULT", "INT_NEGATE", "INT_2COMP",
    "INT_AND", "INT_OR", "INT_XOR", "INT_LEFT", "INT_RIGHT", "INT_SRIGHT",
    "INT_DIV", "INT_SDIV", "INT_REM", "INT_SREM",
}


def _reaches_call_target(ssa, value_ids, users) -> bool:
    """True si los ids alcanzan el blanco de un CALLIND/BRANCHIND a
    traves de COPYs, slices y ANDs de alineacion (`mov r2,r0;
    blx r2`: el blanco llega como `r0 & ~1` y `_user_opcodes` se
    detiene en el INT_AND, call_fp ARM32)."""
    closure = set(value_ids)
    stack = list(value_ids)
    while stack:
        vid = stack.pop()
        for user in users.get(vid, ()):
            if hasattr(user, "source") and hasattr(user, "identifier"):
                if user.identifier not in closure:
                    closure.add(user.identifier)
                    stack.append(user.identifier)
                continue
            opcode = getattr(user, "opcode", None)
            if opcode in {"CALLIND", "BRANCHIND"}:
                for inp in (getattr(user, "inputs", None) or ()):
                    if closure.intersection(getattr(inp, "values", None) or ()):
                        return True
            elif opcode in {"COPY", "INT_AND"}:
                out = getattr(user, "output_value", None)
                if out is not None and out not in closure:
                    closure.add(out)
                    stack.append(out)
    return False


def _value_resolves_constant(ssa, defs, vid, seen=None) -> bool:
    """True si el valor se reduce a una constante siguiendo slices y
    COPY/SUBPIECE (el operando 0 materializado del fixture AArch64 es un
    slice de un COPY constante). Un ciclo sin phi no existe; ante la
    duda, False (no constante)."""
    if seen is None:
        seen = set()
    if vid in seen:
        return False
    seen.add(vid)
    value = ssa.value(vid)
    if value is None:
        return False
    if value.kind == "constant":
        return True
    if value.kind == "slice" and value.source is not None:
        return _value_resolves_constant(ssa, defs, value.source, seen)
    _definition0 = defs.get(vid)
    if (
        _definition0 is not None
        and _definition0.opcode in {"COPY", "SUBPIECE"}
        and _definition0.inputs
        and _definition0.inputs[0].kind == "constant"
    ):
        return True
    definition = defs.get(vid)
    if (
        definition is not None
        and definition.opcode in {"COPY", "SUBPIECE"}
        and definition.inputs
        and definition.inputs[0].values
    ):
        return all(
            _value_resolves_constant(ssa, defs, item, seen)
            for item in definition.inputs[0].values
        )
    return False


def _value_reaches_cbranch(ssa, users, vid) -> bool:
    """True si el valor alcanza la condicion de un CBRANCH siguiendo
    COPY/SUBPIECE, booleanos, EQUAL/NOTEQUAL y slices/phis (sin cruzar
    aritmetica): el compare del byte de strchr2 corpus llega al salto
    del bucle; el del fixture (`cmp #0; cset`) solo al RETURN."""
    seen: set[int] = set()
    stack = [vid]
    while stack:
        current = stack.pop()
        if current in seen:
            continue
        seen.add(current)
        for user in users.get(current, ()):
            if isinstance(user, int):
                continue
            if hasattr(user, "source") and hasattr(user, "identifier"):
                stack.append(user.identifier)
                continue
            opcode = getattr(user, "opcode", None)
            if opcode == "CBRANCH":
                return True
            if opcode in {
                "COPY",
                "SUBPIECE",
                "BOOL_AND",
                "BOOL_OR",
                "BOOL_NEGATE",
                "BOOL_XOR",
                "INT_EQUAL",
                "INT_NOTEQUAL",
            } and user.output_value is not None:
                stack.append(user.output_value)
    return False


def _pointer_pointee_type(ssa, value_ids, users, width_bytes, sp_span=None) -> str | None:
    """Tipo del pointee de un parametro puntero segun el uso de las cargas.

    Espejo acotado de la resolucion de uniones de DataTypeAnalysis
    (verdad Ghidra 12.2, sondas s34): comparacion -> signo del ancho
    (`char`/`short`); aritmetica sobre carga con signo (sext) -> signo;
    aritmetica sobre carga zext -> `byte`/`ushort`/`uint`; aritmetica a
    64 bits -> `long`; solo retorno/store -> None (queda `undefinedN`).
    """
    if ssa is None or width_bytes not in _POINTEE_SIGNED:
        return None
    # Cierre hacia adelante: copias y direcciones base+const del puntero.
    _phi_forward: dict[int, list[int]] = {}
    for _phi in getattr(ssa, "phis", ()) or ():
        for _blk, _inc in _phi.incoming or ():
            _incs = _inc if isinstance(_inc, (list, tuple)) else (_inc,)
            for _iid in _incs:
                if _iid is not None:
                    _phi_forward.setdefault(_iid, []).append(_phi.output_value)
    closure = set(value_ids)
    stack = list(value_ids)
    while stack:
        value_id = stack.pop()
        for _phi_out in _phi_forward.get(value_id, ()):
            if _phi_out not in closure:
                closure.add(_phi_out)
                stack.append(_phi_out)
        for user in users.get(value_id, ()):
            if hasattr(user, "source") and hasattr(user, "identifier"):
                if user.identifier not in closure:
                    closure.add(user.identifier)
                    stack.append(user.identifier)
            elif getattr(user, "opcode", None) in {"COPY", "INT_ADD", "INT_SUB"} or (
                getattr(user, "opcode", None) == "INT_LEFT"
                and len(getattr(user, "inputs", ()) or ()) >= 2
                and getattr(user.inputs[1], "kind", None) == "constant"
                and (getattr(user.inputs[1], "constant", None) or 0) == 0
            ):
                # `INT_LEFT(x, 0)` es el shift de escala del offset de una
                # carga (`param_1 + idx<<0` en strlen2): no es aritmetica
                # semantica del puntero, solo propaga la derivacion de
                # direccion hacia el LOAD.
                out = user.output_value
                if out is not None and out not in closure:
                    closure.add(out)
                    stack.append(out)
    for value in ssa.values:
        if value.kind == "slice" and value.source in closure:
            closure.add(value.identifier)
    loads = []
    for operation in ssa.operations:
        if operation.opcode != "LOAD" or len(operation.inputs) < 1:
            continue
        address = (
            operation.inputs[1]
            if len(operation.inputs) > 1 and operation.inputs[0].kind == "constant"
            else operation.inputs[0]
        )
        if any(v in closure for v in address.values):
            loads.append(operation)
    if not loads:
        # Sin cargas: pointee por el valor almacenado (mkpair ARM32:
        # `*param_1 = param_2` con param_2 `int` -> `int *`).  Un store
        # truncado (SUBPIECE) del mismo valor raiz deja el pointee
        # `undefinedN` (storefields: param_2 guardado tambien como
        # short/char -> `undefined4 *`, como su propio tipo undefined4).
        _defs: dict[int, object] = {}
        for _op in ssa.operations:
            if _op.output_value is not None:
                _defs[_op.output_value] = _op
            for _part in (_op.output_parts or ()):
                _defs.setdefault(_part, _op)

        def _root_id(_vid):
            _seen_r: set[int] = set()
            while _vid not in _seen_r:
                _seen_r.add(_vid)
                _node = _defs.get(_vid)
                if (
                    _node is not None
                    and _node.opcode in {"COPY", "SUBPIECE"}
                    and _node.inputs
                    and _node.inputs[0].values
                ):
                    _vid = _node.inputs[0].values[0]
                    continue
                _val = ssa.value(_vid)
                if _val is not None and _val.source is not None:
                    _vid = _val.source
                    continue
                break
            return _vid

        _truncated_roots: set[int] = set()
        _full_stored: list[set[int]] = []
        for _op in ssa.operations:
            if _op.opcode != "STORE" or _op.memory_write_value is None:
                continue
            _addr = _op.memory_write_address
            if _addr is None or not any(v in closure for v in _addr.values):
                continue
            _svals = set(_op.memory_write_value.values)
            if any(
                (_defs.get(_v) is not None and _defs[_v].opcode == "SUBPIECE")
                for _v in _svals
            ):
                for _v in _svals:
                    _truncated_roots.add(_root_id(_v))
            else:
                _full_stored.append(_svals)
        for _svals in _full_stored:
            if any(_root_id(_v) in _truncated_roots for _v in _svals):
                continue
            if _value_is_unsigned(
                ssa, set(_svals), _defs, compare_precedence=(width_bytes == 4)
            ):
                return _POINTEE_UNSIGNED[width_bytes]
            return _POINTEE_SIGNED[width_bytes]
        return None
    has_zext = has_sext = False
    zext_candidates: list[int] = []
    terminals: set[str] = set()
    _ret_ids = _return_value_ids(ssa)
    _nonconst_partner = False
    _cbranch_evidence = False
    _walk_defs: dict[int, object] = {}
    for _op in ssa.operations:
        if _op.output_value is not None:
            _walk_defs[_op.output_value] = _op
        for _part in (_op.output_parts or ()):
            _walk_defs.setdefault(_part, _op)
    for load in loads:
        if load.output_value is None:
            continue
        walk = [load.output_value]
        seen: set[int] = set()
        while walk:
            value_id = walk.pop()
            if value_id in seen:
                continue
            seen.add(value_id)
            for user in users.get(value_id, ()):
                if hasattr(user, "source") and hasattr(user, "identifier"):
                    walk.append(user.identifier)
                    continue
                opcode = getattr(user, "opcode", None)
                if opcode == "INT_ZEXT":
                    # Un ZEXT de palabra completa (32 bits) hacia el
                    # registro x es el ensanchado w->x del modelo SSA,
                    # no un zext semantico de carga estrecha (`ldaxr
                    # w8,[x0]` + `add w8,...`: sin evidencia unsigned,
                    # el pointee es `int *` en vivo).  Los zext de
                    # byte/half si son semanticos (`ldrb` -> `byte *`).
                    in_bits = (
                        user.inputs[0].size_bits
                        if user.inputs and user.inputs[0].size_bits
                        else 0
                    )
                    if in_bits < 32:
                        has_zext = True
                    elif in_bits == width_bytes * 8 and user.output_value is not None:
                        zext_candidates.append(user.output_value)
                    if user.output_value is not None:
                        walk.append(user.output_value)
                elif opcode == "INT_SEXT":
                    has_sext = True
                    if user.output_value is not None:
                        walk.append(user.output_value)
                elif opcode in {"COPY", "SUBPIECE"}:
                    # SUBPIECE es el truncado al ancho del store
                    # (`ldrb w8,[x0]; strb w8,[x1]`: el zext alimenta un
                    # SUBPIECE hacia el STORE, no debe contar como uso
                    # aritmetico).
                    if user.output_value is not None:
                        walk.append(user.output_value)
                elif (
                    opcode == "STORE"
                    and sp_span is not None
                    and user.memory_write_value is not None
                    and value_id
                    in (user.memory_write_value.values or ())
                ):
                    # El valor cargado se guarda en un slot y las
                    # recargas alimentan los consumidores reales
                    # (arrmax -O0: elemento -> store al slot resultado
                    # -> recarga -> SLESS del maximo): se sigue el
                    # slot en vez de cerrar en el STORE.  Sin recargas
                    # el STORE queda como terminal normal.
                    _sk = _slot_store_key(ssa, user, _walk_defs, sp_span)
                    _pushed = False
                    if _sk is not None:
                        for _ld in ssa.operations:
                            if _ld.opcode != "LOAD":
                                continue
                            _lk = _slot_load_key(
                                ssa, _ld, _walk_defs, sp_span
                            )
                            if (
                                _lk is not None
                                and _lk[0] == _sk[0]
                                and _ld.output_value is not None
                            ):
                                walk.append(_ld.output_value)
                                walk.extend(_ld.output_parts or ())
                                _pushed = True
                    if _pushed:
                        continue
                    terminals.add("STORE")
                elif opcode is not None:
                    # Partner no constante: el valor de la carga se
                    # unifica (SUB/EQUAL) con una variable tipada
                    # (param_2 en strchr2) frente a solo constantes
                    # (fixture `ldrb;cmp #0;cset`: pointee `char`).
                    for _inp in (user.inputs or ()):
                        if value_id in (_inp.values or ()):
                            continue
                        if _inp.values and not all(
                            _value_resolves_constant(ssa, _walk_defs, _v)
                            for _v in _inp.values
                        ):
                            _nonconst_partner = True
                    if (
                        user.output_value is not None
                        and _value_reaches_cbranch(ssa, users, user.output_value)
                    ):
                        _cbranch_evidence = True
                    # Solo cuentan los ops con uso semantico: los
                    # paquetes de flags muertos del SLEIGH (el
                    # LESSEQUAL/SUB del `cmp` tras el ldrb en strchr2
                    # ARM32) no deben tipar el pointee `char` si su
                    # salida muere en el snapshot NZCV.
                    if user.output_value is None or _output_has_semantic_use(
                        user.output_value, users, _ret_ids, ssa
                    ):
                        terminals.add(opcode)
    if width_bytes == 8 and not has_sext:
        # La carga alcanza el retorno solo a traves de phi/copias/zext/
        # subpieces y ningun sext la toca: el varnode cargado se unifica
        # con el valor devuelto y, si este no lleva signo en ninguna
        # otra parte, Ghidra lo deja `ulong` (arrmax: `*param_1`
        # alimenta el acumulador que retorna `ulong`, pese a los
        # compares con signo del tail escalar, que castean en el uso).
        _phi_forward: dict[int, list[int]] = {}
        for _phi in getattr(ssa, "phis", ()) or ():
            for _blk, _inc in (_phi.incoming or ()):
                _incs = _inc if isinstance(_inc, (list, tuple)) else (_inc,)
                for _iv in _incs:
                    _phi_forward.setdefault(_iv, []).append(_phi.output_value)
        _returned_ids = _return_value_ids(ssa)
        # El retorno debe estar tipado: si sus productores son solo
        # LOADs y constantes, el retorno es `undefined8` y el pointee
        # no hereda signo (early_ret: `phi(0, *p)` -> `undefined8 *`).
        _defs_r: dict[int, object] = {}
        for _op in ssa.operations:
            if _op.output_value is not None:
                _defs_r[_op.output_value] = _op
            for _part in (_op.output_parts or ()):
                _defs_r.setdefault(_part, _op)
        _phi_incoming: dict[int, list[int]] = {}
        for _phi in getattr(ssa, "phis", ()) or ():
            for _blk, _inc in (_phi.incoming or ()):
                _incs = _inc if isinstance(_inc, (list, tuple)) else (_inc,)
                _phi_incoming.setdefault(_phi.output_value, []).extend(_incs)
        _typed_return = False
        _bstack = list(_returned_ids)
        _bseen: set[int] = set()
        while _bstack and not _typed_return:
            _cur = _bstack.pop()
            if _cur in _bseen:
                continue
            _bseen.add(_cur)
            _val = ssa.value(_cur)
            if _val is None:
                continue
            if _val.kind == "phi":
                _bstack.extend(_phi_incoming.get(_cur, ()))
                continue
            if _val.kind == "slice" and _val.source is not None:
                _bstack.append(_val.source)
                continue
            _op = _defs_r.get(_cur)
            if _op is None:
                continue
            if _op.opcode in ("COPY", "INT_ZEXT", "SUBPIECE") and _op.inputs:
                for _inp in _op.inputs:
                    _bstack.extend(_inp.values or ())
                continue
            if _op.opcode == "LOAD":
                continue
            _typed_return = True
        if _returned_ids and _typed_return:
            for load in loads:
                if load.output_value is None:
                    continue
                _stack = [load.output_value]
                _seen_r: set[int] = set()
                while _stack:
                    _cur = _stack.pop()
                    if _cur in _seen_r:
                        continue
                    _seen_r.add(_cur)
                    if _cur in _returned_ids:
                        return "ulong"
                    _stack.extend(_phi_forward.get(_cur, ()))
                    for _user in users.get(_cur, ()):
                        if hasattr(_user, "source") and hasattr(
                            _user, "identifier"
                        ):
                            _stack.append(_user.identifier)
                        elif getattr(_user, "opcode", None) in {
                            "COPY",
                            "INT_ZEXT",
                            "SUBPIECE",
                        }:
                            if _user.output_value is not None:
                                _stack.append(_user.output_value)
    if not terminals and not has_sext and zext_candidates:
        # La carga se ensancha con zext de su ancho exacto y el valor
        # ancho solo llega al RETURN por COPY/SUBPIECE/phi (early_ret
        # PE: `ldr w0,[x1]` -> zext -> phi -> return): el pointee
        # hereda la evidencia unsigned del zext (`uint *`), sin signo
        # en ninguna otra parte.  En LE la carga es de 8 bytes sin zext
        # y el pointee queda `undefined8 *`.
        _phi_fwd2: dict[int, list[int]] = {}
        for _phi in getattr(ssa, "phis", ()) or ():
            for _blk, _inc in (_phi.incoming or ()):
                _incs2 = _inc if isinstance(_inc, (list, tuple)) else (_inc,)
                for _iv in _incs2:
                    _phi_fwd2.setdefault(_iv, []).append(_phi.output_value)
        for _zc in zext_candidates:
            _stk = [_zc]
            _seen2: set[int] = set()
            while _stk:
                _cur = _stk.pop()
                if _cur in _seen2:
                    continue
                _seen2.add(_cur)
                if _cur in _ret_ids:
                    break
                _stk.extend(_phi_fwd2.get(_cur, ()))
                for _user in users.get(_cur, ()):
                    if hasattr(_user, "source") and hasattr(_user, "identifier"):
                        _stk.append(_user.identifier)
                    elif getattr(_user, "opcode", None) in {
                        "COPY",
                        "SUBPIECE",
                    } and _user.output_value is not None:
                        _stk.append(_user.output_value)
                        _stk.extend(_user.output_parts or ())
            if _ret_ids & _seen2:
                return _POINTEE_UNSIGNED[width_bytes]
    _float_terminals = {
        t for t in terminals if t.startswith("FLOAT_") and t not in _COMPARISON_OPS
    }
    if _float_terminals:
        # La carga alimenta aritmetica float: el pointee es el tipo
        # float del ancho del load (`float *param_1` en fsum ARM32:
        # vldmia + vadd.f32 en bucle).
        if width_bytes == 4:
            return "float"
        if width_bytes == 8:
            return "double"
    comparison_terminals = terminals & _COMPARISON_OPS
    _byte_load = width_bytes == 1 and any(
        len(load.output_parts or ()) == 1 for load in loads
    )
    if (
        comparison_terminals
        and comparison_terminals <= {"INT_EQUAL", "INT_NOTEQUAL"}
        and (has_zext or _byte_load)
        and not has_sext
    ):
        # Igualdad contra el valor zero-extendido: sin compares de
        # orden, el signo lo fija el ZEXT (`ldrb` comparado con `==`
        # tipa `byte *`, verdad 12.2 sobre strchr2).
        return _POINTEE_UNSIGNED[width_bytes]
    if comparison_terminals:
        return _POINTEE_SIGNED[width_bytes]
    if has_sext:
        return _POINTEE_SIGNED[width_bytes]
    if terminals & _ARITHMETIC_OPS:
        if width_bytes >= 8:
            if "CALLOTHER" in terminals and not has_sext:
                # Carga vectorial ancha consumida por CALLOTHER
                # (VectorAdd/VectorMult): el pointee no lleva signo.
                # 16+ bytes vectoriales por carga(s) forman el vector
                # de 128 bits que Ghidra tipa puntero a array
                # (`undefined1 (*)[16]` en arrsum/dotp ARM32); 8 bytes
                # quedan `undefined8 *` (u16sum).  Sin carga vectorial
                # ancha no aplica (escalar: `long`, arrmax LE).
                _vec_bytes = 0
                for _load in loads:
                    for _part in (_load.output_parts or ()):
                        _pv = ssa.value(_part)
                        if _pv is not None and _pv.size_bits:
                            _vec_bytes += _pv.size_bits // 8
                if _vec_bytes >= 16:
                    return "undefined1 (*)[16]"
                if _vec_bytes >= 8:
                    return None
            return "long"
        if has_zext and (
            width_bytes != 1 or _nonconst_partner or _cbranch_evidence
        ):
            return _POINTEE_UNSIGNED[width_bytes]
        return _POINTEE_SIGNED[width_bytes]
    if has_zext and terminals - {"STORE", "RETURN"}:
        return _POINTEE_UNSIGNED[width_bytes]
    return None


def _param_cover_widened_undefined(ssa, users, value_ids, reg_bits) -> bool:
    """True si el cover del parametro cubre el registro entero.

    Espejo acotado de `ActionInputPrototype` (coreaction.cc:5073) con
    `findDisjointCover` (funcdata_varnode.cc:1643): cuando los
    resultados de las lecturas del parametro se ensanchan al ancho del
    registro (INT_ZEXT/INT_SEXT) y los valores anchos solo se consumen
    recortados (COPY/SUBPIECE hacia ops de computo, nunca a ancho
    completo ni solo hacia el RETURN), el rango disjunto del cover
    supera a la pieza leida y el trial se tipa `undefinedN` del
    registro (bitmask: lecturas w32 ensanchadas a x64 en la cadena
    BFI -> `undefined8 param_1`, pese a los usos unsigned).
    """

    def op_users(vid):
        return [
            u
            for u in users.get(vid, ())
            if hasattr(u, "opcode") and hasattr(u, "output_value")
        ]

    def slice_children(vid):
        return [
            u.identifier
            for u in users.get(vid, ())
            if hasattr(u, "identifier") and hasattr(u, "source")
        ]

    consumers: set[int] = set()
    widened_direct = False
    seen = set(value_ids)
    stack = list(value_ids)
    while stack:
        current = stack.pop()
        for user in op_users(current):
            if user.opcode in {"INT_ZEXT", "INT_SEXT"}:
                widened_direct = True
                continue
            if (
                user.opcode in {"COPY", "SUBPIECE"}
                and user.output_value is not None
                and user.output_value not in seen
            ):
                seen.add(user.output_value)
                stack.append(user.output_value)
                continue
            if user.opcode == "RETURN" or user.output_value is None:
                continue
            consumers.add(user.output_value)
            consumers.update(user.output_parts or ())
    if widened_direct or not consumers:
        return False
    wide: set[int] = set()
    seen2 = set(consumers)
    stack = list(consumers)
    while stack:
        current = stack.pop()
        for user in users.get(current, ()):
            if hasattr(user, "identifier") and hasattr(user, "source"):
                if user.identifier not in seen2:
                    seen2.add(user.identifier)
                    stack.append(user.identifier)
                continue
            if (
                hasattr(user, "opcode")
                and hasattr(user, "output_value")
                and user.output_value is not None
            ):
                if user.opcode in {"COPY", "SUBPIECE"}:
                    if user.output_value not in seen2:
                        seen2.add(user.output_value)
                        stack.append(user.output_value)
                elif user.opcode in {"INT_ZEXT", "INT_SEXT"}:
                    out = user.output_value
                    value = ssa.value(out)
                    if value is not None and (value.size_bits or 0) >= reg_bits:
                        wide.add(out)
                    if out not in seen2:
                        seen2.add(out)
                        stack.append(out)
    if not wide:
        return False
    wide_all = set(wide)
    stack = list(wide)
    while stack:
        current = stack.pop()
        for child in slice_children(current):
            if child not in wide_all:
                wide_all.add(child)
                stack.append(child)
    passthrough: set[int] = set()
    for wid in wide_all:
        for user in op_users(wid):
            if user.opcode not in {"COPY", "SUBPIECE"}:
                return False
            if user.output_value is not None:
                passthrough.add(user.output_value)
    seen3 = set(passthrough)
    stack = list(passthrough)
    while stack:
        current = stack.pop()
        for child in slice_children(current):
            if child not in seen3:
                seen3.add(child)
                stack.append(child)
        for user in op_users(current):
            if (
                user.opcode in {"COPY", "SUBPIECE"}
                and user.output_value is not None
                and user.output_value not in seen3
            ):
                seen3.add(user.output_value)
                stack.append(user.output_value)
                continue
            if user.opcode != "RETURN":
                return True
    return False


def _direct_store_bytes(ssa: SSAFunction, value_ids: set[int], users: dict[int, list]) -> int | None:
    """Bytes del primer STORE cuya direccion es el parametro con
    offset neto 0 (cadena COPY/slice/phi/+const desde ``value_ids``).
    Espejo de ``_direct_load_bytes`` para el destino: verdad Ghidra 12.2
    (`ldrb w8,[x0]; strb w8,[x1]; ret` -> `void fn(undefined1
    *param_1,undefined1 *param_2)`; con offset `[x1,#3]` el parametro
    queda `long`, como en `str_b_off3`)."""
    # El STORE consume tambien el VALOR almacenado: solo cuenta el
    # operando de DIRECCION (inputs[1] tras el espacio constante).
    result = _offset_zero_access(ssa, value_ids, users, "STORE")
    return result


def _offset_zero_access(ssa, value_ids, users, wanted_opcode):
    """Ancho del primer LOAD/STORE alcanzado desde ``value_ids`` con
    offset neto 0, siguiendo COPYs, slices, phis y INT_ADD/INT_SUB de
    constante (el offset se acumula; solo 0 cuenta como acceso directo
    a la base: `[x1,#24]` no tipa puntero, `[x0]` si, y el bucle
    `vldmia r0!, {...}` de fsum entra por el entrante phi = parametro).
    BFS por profundidades con offsets acotados (ciclos phi+incremento).
    """
    from collections import deque

    # Mapa phi-forward cacheado por SSA (puro; se reconstruia en
    # cada llamada).
    _oz_cache = _infer_cache(ssa)
    phi_forward = _oz_cache.get("phi_forward")
    if phi_forward is None:
        phi_forward = {}
        for phi in getattr(ssa, "phis", ()) or ():
            for _blk, inc in phi.incoming or ():
                inc_ids = inc if isinstance(inc, (list, tuple)) else (inc,)
                for iid in inc_ids:
                    if iid is not None:
                        phi_forward.setdefault(iid, []).append(phi.output_value)
        _oz_cache["phi_forward"] = phi_forward

    def _const_of(operand):
        return (
            operand.constant
            if getattr(operand, "kind", None) == "constant"
            and getattr(operand, "constant", None) is not None
            else None
        )

    seen: dict[int, set[int]] = {}
    queue: deque[tuple[int, int]] = deque()
    for vid in value_ids:
        queue.append((vid, 0))
        seen.setdefault(vid, set()).add(0)
    visits = 0
    while queue and visits < 20000:
        vid, offset = queue.popleft()
        visits += 1

        def _enqueue(nvid, noffset):
            if nvid is None or abs(noffset) > 8192:
                return
            bucket = seen.setdefault(nvid, set())
            if noffset not in bucket:
                bucket.add(noffset)
                queue.append((nvid, noffset))

        for out_id in phi_forward.get(vid, ()):
            _enqueue(out_id, offset)
        for user in users.get(vid, ()):
            if isinstance(user, int):
                continue
            is_operation = hasattr(user, "inputs") and hasattr(user, "output_value")
            if not is_operation:
                # SSAValue (slice): el operando del acceso usa slices
                identifier = getattr(user, "identifier", None)
                if identifier is not None:
                    _enqueue(identifier, offset)
                continue
            opcode = getattr(user, "opcode", None)
            if opcode == "LOAD" and wanted_opcode == "LOAD":
                if offset == 0:
                    parts = getattr(user, "output_parts", ()) or ()
                    if parts:
                        return len(parts)
                    output = getattr(user, "output_value", None)
                    value = ssa.value(output) if output is not None else None
                    if value is not None:
                        size = getattr(value, "size_bits", None)
                        if size:
                            return size // 8
                continue
            if opcode == "STORE" and wanted_opcode == "STORE":
                inputs = getattr(user, "inputs", ()) or ()
                addr_values = inputs[1].values if len(inputs) > 1 else ()
                if offset == 0 and vid in addr_values:
                    return max(1, (user.memory_write_bits or 8) // 8)
                continue
            if opcode == "COPY":
                _enqueue(getattr(user, "output_value", None), offset)
                continue
            if opcode in ("INT_ADD", "INT_SUB"):
                inputs = getattr(user, "inputs", ()) or ()
                if len(inputs) != 2:
                    continue
                first, second = inputs
                out = getattr(user, "output_value", None)
                if vid in (first.values or ()) and _const_of(second) is not None:
                    delta = _const_of(second)
                    _enqueue(out, offset + delta if opcode == "INT_ADD" else offset - delta)
                elif (
                    opcode == "INT_ADD"
                    and vid in (second.values or ())
                    and _const_of(first) is not None
                ):
                    _enqueue(out, offset + _const_of(first))
                continue
    return None



def _direct_load_bytes(ssa: SSAFunction, value_ids: set[int], users: dict[int, list]) -> int | None:
    """Bytes del primer LOAD cuyo puntero es el parametro con offset
    neto 0 (ver ``_offset_zero_access``)."""
    return _offset_zero_access(ssa, value_ids, users, "LOAD")



_SEMANTIC_TAINT = [0]


def _infer_cache(ssa: SSAFunction) -> dict:
    """Cache perezoso por SSA (mapas de inferencia reutilizados)."""
    cache = ssa._infer_cache
    if cache is None:
        cache = {}
        object.__setattr__(ssa, "_infer_cache", cache)
    return cache


def _phi_users_for(ssa: SSAFunction) -> dict[int, list[int]]:
    if ssa is None:
        return {}
    cache = _infer_cache(ssa)
    phi_users = cache.get("phi_users")
    if phi_users is None:
        phi_users = {}
        for phi in getattr(ssa, "phis", ()) or ():
            for _blk, inc in phi.incoming:
                phi_users.setdefault(inc, []).append(phi.output_value)
        cache["phi_users"] = phi_users
    return phi_users


def _value_users(ssa: SSAFunction) -> dict[int, list]:
    """Mapa valor -> lista de usuarios (ops que lo consumen + slices que lo
    referencian via source), transitivo a traves de COPYs."""
    # Cacheado en el SSA: funcion pura de (operations, values)
    # inmutables; se pedia miles de veces por funcion (incluso en
    # bucles por valor) y nadie muta el mapa devuelto.
    cache = _infer_cache(ssa)
    users = cache.get("users")
    if users is None:
        users = {}
        for operation in ssa.operations:
            for operand in operation.inputs:
                for value_id in operand.values:
                    users.setdefault(value_id, []).append(operation)
        for value in ssa.values:
            if value.source is not None:
                users.setdefault(value.source, []).append(value)
        cache["users"] = users
    return users


def _output_has_semantic_use(
    value_id: int,
    users: dict[int, list],
    return_value_ids: set[int],
    ssa: SSAFunction,
    seen: set[int] | None = None,
    _phi_users: dict[int, list[int]] | None = None,
) -> bool:
    # Memo con taint: True es siempre cacheable (alcanzabilidad a una
    # raiz semantica, independiente del camino); False solo si ningun
    # corte por `seen` toco el subarbol.  El mapa phi->usuarios se
    # comparte por SSA (antes se reconstruia en cada llamada raiz).
    if _phi_users is None:
        _phi_users = _phi_users_for(ssa)
    _memo = None
    _key = None
    if ssa is not None:
        _cache = _infer_cache(ssa)
        if users is _cache.get("users"):
            _memo = _cache.setdefault("semantic_use", {})
            _key = (id(return_value_ids), value_id)
            if _key in _memo:
                return _memo[_key]
    if seen is None:
        seen = set()
    if value_id in seen:
        _SEMANTIC_TAINT[0] += 1
        return False
    _gen = _SEMANTIC_TAINT[0]
    seen.add(value_id)
    _result = _output_has_semantic_use_body(
        value_id, users, return_value_ids, ssa, seen, _phi_users
    )
    if _memo is not None and (_result or _SEMANTIC_TAINT[0] == _gen):
        _memo[_key] = _result
    return _result


def _output_has_semantic_use_body(
    value_id: int,
    users: dict[int, list],
    return_value_ids: set[int],
    ssa: SSAFunction,
    seen: set[int] | None = None,
    _phi_users: dict[int, list[int]] | None = None,
) -> bool:
    """Ghidra 12.2 funde los flags en su SLEIGH (el p-code va directo a
    INT_SLESS/INT_LESS), mientras que el IR del mini emite ops de flag para
    los snapshots NZCV: un op solo restringe el tipo de sus entradas si su
    salida alcanza un uso semantico -- una op real (no COPY) o el return
    site (verdad Ghidra 12.2 sobre 25 fixtures: `cmp x0,x1; cset w0,lt` ->
    `long,long` aunque el INT_LESSEQUAL del flag C exista en el IR)."""
    if value_id in return_value_ids:
        return True
    for out_id in _phi_users.get(value_id, ()):
        if _output_has_semantic_use(
            out_id, users, return_value_ids, ssa, seen, _phi_users
        ):
            return True
    value = ssa.value(value_id)
    if value is not None and value.source is not None and value_id in return_value_ids:
        return True
    for user in users.get(value_id, ()):
        if isinstance(user, int):
            continue
        if isinstance(user, SSAOperation):
            # Usuario op: cuenta solo si es una raiz semantica (RETURN,
            # STORE, CALL, salto condicional) o si su propia salida
            # alcanza un uso semantico.  El corte anterior (cualquier
            # op no-COPY) dejaba pasar paquetes de flags muertos de
            # SLEIGH-ARM: el carry del shifter (INT_RIGHT de `lsl`)
            # alimenta un INT_AND de flags cuyo resultado muere en un
            # SUBPIECE, y tipaba `uint` parametros firmados en ARM32
            # (submix/ext_fn/shifts).  Transitivo hasta la raiz.
            if user.opcode in {
                "RETURN",
                "STORE",
                "CALL",
                "CALLIND",
                "CALLOTHER",
                "CBRANCH",
                "BRANCHIND",
            }:
                return True
            if user.output_value is not None and _output_has_semantic_use(
                user.output_value, users, return_value_ids, ssa, seen, _phi_users
            ):
                return True
        else:
            # slice: sigue hacia arriba.
            if _output_has_semantic_use(
                user.identifier, users, return_value_ids, ssa, seen, _phi_users
            ):
                return True
    return False


def _user_opcodes(
    ssa: SSAFunction,
    value_ids: set[int],
    users: dict[int, list] | None = None,
    return_value_ids: set[int] | None = None,
    excluded_ops: set[int] | None = None,
) -> set[str]:
    """Opcodes de los ops que consumen los valores, atravesando las cadenas
    de COPY y slices del IR hasta los ops reales.  Solo cuentan los ops cuya
    salida tiene uso semantico: los calculos de flags muertos del SLEIGH no
    restringen el tipo (ver _output_has_semantic_use)."""
    opcodes: set[str] = set()
    if users is None:
        users = _value_users(ssa)
    if return_value_ids is None:
        return_value_ids = _return_value_ids(ssa)
    excluded_ops = excluded_ops or set()
    seen: set[int] = set(value_ids)
    frontier: list[int] = list(value_ids)
    while frontier:
        value_id = frontier.pop()
        for user in users.get(value_id, ()):
            if isinstance(user, int):
                continue
            if isinstance(user, SSAOperation):
                if user.output_value is not None and user.output_value in excluded_ops:
                    # Cadena de ensanchado del registro de retorno: es un
                    # artefacto del modelado, no un uso semantico.
                    continue
                if user.opcode == "COPY":
                    if (
                        user.output_value is not None
                        and user.output_value not in seen
                    ):
                        seen.add(user.output_value)
                        frontier.append(user.output_value)
                else:
                    if user.output_value is None or _output_has_semantic_use(
                        user.output_value, users, return_value_ids, ssa
                    ):
                        opcodes.add(user.opcode)
            else:
                # slice: el valor fluye hacia el usuario del slice.
                if user.identifier not in seen:
                    seen.add(user.identifier)
                    frontier.append(user.identifier)
    return opcodes


def _signed_type_name(width_bytes: int, signed: bool, convention=None) -> str:
    # En el gestor win64 (`arm64_win`, LLP64) el entero de 8 bytes es
    # `longlong`/`ulonglong` (`long` mide 4): el nombre del datatype de
    # 8 bytes en ese compiler spec, igual que `long`/`ulong` en AAPCS64.
    if width_bytes == 8 and getattr(convention, "name", None) == "arm64_win":
        return "longlong" if signed else "ulonglong"
    table = _SIGNED_TYPE_NAMES if signed else _UNSIGNED_TYPE_NAMES
    return table.get(width_bytes, "long" if width_bytes > 4 else "int")


def _sign_compare_precedence(convention) -> bool:
    """La precedencia de signo ante compares (subs ARM32) solo aplica
    en 32 bits: en AArch64 el SLESS hermano del cmp no manda sobre el
    LESS semantico (`arrmax`: param_2 sigue `ulong`)."""
    name = str(getattr(convention, "name", "") or "")
    return not name.startswith(("aapcs64", "arm64"))


def _value_is_unsigned(
    ssa: SSAFunction,
    value_ids: set[int],
    defs_by_output,
    excluded_ops: set[int] | None = None,
    compare_precedence: bool = False,
    sp_span=None,
) -> bool:
    """Ghidra's DataTypeAnalysis: un valor es sin signo si alguno de los ops
    que lo consumen tiene metatypeIn=TYPE_UINT, o si el op que lo produce
    tiene metatypeOut=TYPE_UINT (verdad Ghidra 12.2 sobre 25 fixtures:
    `and w0,w0,w1` -> `uint t_andw(uint,uint)`; `cmp x0,x1; cset w0,lo`
    -> `ulong`; `adds x0,x0,x1; cset w0,cs` -> `ulong` aunque el ADD sea
    con signo; `add w0,w0,#2` -> `int`).  El valor por defecto es con signo."""
    # Phi de bucle: la entrada del bucle y la salida de su phi son el
    # mismo varnode en Ghidra (en popcnt el parametro alimenta el phi
    # del contador y los consumidores reales, AND/RIGHT, cuelgan de la
    # salida del phi).  Solo se cruzan phis con arista de retroceso
    # (la cabeza alcanza al bloque entrante): los de diamante no
    # cruzan (clampi conservaria su signo por los INT_SLESS).
    blocks_by_id = {bl.identifier: bl for bl in ssa.blocks}

    _reaches_cache_inf: dict[tuple, bool] = {}

    def _reaches(src, dst):
        # Memo por par sobre el grafo de bloques del SSA (estatico).
        _rkey = (src, dst)
        _rhit = _reaches_cache_inf.get(_rkey)
        if _rhit is not None:
            return _rhit
        seen_blocks = set()
        stack = [src]
        _found = False
        while stack:
            current = stack.pop()
            if current == dst:
                _found = True
                break
            if current in seen_blocks:
                continue
            seen_blocks.add(current)
            block = blocks_by_id.get(current)
            if block is not None:
                stack.extend(block.successors)
        _reaches_cache_inf[_rkey] = _found
        return _found

    phi_forward: dict[int, list[int]] = {}
    for phi in getattr(ssa, "phis", ()) or ():
        head = phi.block_id
        if any(blk == head or _reaches(head, blk) for blk, _inc in phi.incoming):
            for _blk, inc in phi.incoming:
                phi_forward.setdefault(inc, []).append(phi.output_value)
    # Cierre: phis de bucle (arriba), COPYs/slices intermedios y
    # forwarding por slot de stack: en ARM32 el parametro derramado
    # (`str r0,[sp,#x]`) se consume en el bucle via LOADs del slot, y
    # sin cruzar el slot la evidencia uint de AND/RIGHT del bucle se
    # perdia (popcnt/collatz_steps: `uint` en Ghidra, `int` aqui).
    _users_all = _value_users(ssa)
    _slice_children: dict[int, list[int]] = {}
    for _val in ssa.values:
        if getattr(_val, "kind", None) == "slice" and _val.source is not None:
            _slice_children.setdefault(_val.source, []).append(_val.identifier)
    _reach_of_load: dict[int, set[int]] = {}
    if sp_span:
        _reach_of_load = _slot_reaching_stores(ssa, defs_by_output, sp_span)
    _store_value_ids: dict[int, set[int]] = {}
    if _reach_of_load:
        for _st in ssa.operations:
            if _st.opcode != "STORE":
                continue
            _addr_vals = (
                set(_st.memory_write_address.values)
                if getattr(_st, "memory_write_address", None) is not None
                else set()
            )
            _vals: set[int] = set()
            for _inp in (_st.inputs or ()):
                _vals |= set(_inp.values or ())
            _store_value_ids[_st.index] = _vals - _addr_vals
    def _value_rooted_in_load(_vid: int) -> bool:
        # La raiz del valor (siguiendo slices) es la salida de un LOAD.
        _cur = _vid
        _seen_v = set()
        while _cur not in _seen_v:
            _seen_v.add(_cur)
            _val = ssa.value(_cur)
            if (
                _val is not None
                and getattr(_val, "kind", None) == "slice"
                and _val.source is not None
            ):
                _cur = _val.source
                continue
            break
        _def = defs_by_output.get(_cur)
        return _def is not None and _def.opcode == "LOAD"

    def _zext_from_load(_op) -> bool:
        # El valor de entrada del ZEXT desciende (por slices) de la
        # salida de un LOAD: es la recarga `ldr w` de un slot, no el
        # ensanchado w->x del propio registro de entrada.
        if not _op.inputs:
            return False
        for _vid in _op.inputs[0].values:
            _cur = _vid
            _seen_v = set()
            while _cur not in _seen_v:
                _seen_v.add(_cur)
                _val = ssa.value(_cur)
                if getattr(_val, "kind", None) == "slice" and _val.source is not None:
                    _cur = _val.source
                    continue
                break
            _def = defs_by_output.get(_cur)
            if _def is not None and _def.opcode == "LOAD":
                return True
        return False

    check_ids = set(value_ids)
    for _round in range(8):
        _new_ids: set[int] = set()
        for _vid in check_ids:
            _new_ids.update(phi_forward.get(_vid, ()))
            _new_ids.update(_slice_children.get(_vid, ()))
            for _u in _users_all.get(_vid, ()):
                if (
                    isinstance(_u, SSAOperation)
                    and _u.opcode == "COPY"
                    and _u.output_value is not None
                ):
                    _new_ids.add(_u.output_value)
                elif (
                    isinstance(_u, SSAOperation)
                    and _u.opcode == "INT_ZEXT"
                    and _u.output_value is not None
                    and _zext_from_load(_u)
                ):
                    # Solo si el ZEXT nace de una recarga de slot
                    # (`ldr w` + INT_ZEXT en -O0): el ZEXT directo del
                    # registro (`mov x0,w0` de mkpair PE) no propaga
                    # (su salida alimenta INT_OR y LIVE tipa `int`).
                    # el ensanchado la evidencia de los consumidores
                    # reales (INT_DIV/INT_RIGHT tras el zext de udivf/
                    # bswap32 -O0) nunca alcanza al valor recargado.
                    # El ZEXT en si no es evidencia en 64b (el pool lo
                    # filtra); solo aporta los ids de su salida.
                    _new_ids.add(_u.output_value)
        if _reach_of_load:
            _live_stores = {
                idx
                for idx, vals in _store_value_ids.items()
                if vals & check_ids
            }
            if _live_stores:
                for _ld in ssa.operations:
                    if _reach_of_load.get(_ld.index, frozenset()) & _live_stores:
                        if _ld.output_value is not None:
                            _new_ids.add(_ld.output_value)
                        _new_ids.update(_ld.output_parts or ())
        if _new_ids <= check_ids:
            break
        check_ids |= _new_ids
    # Precedencia de signo: SLEIGH ARM emite CARRY/LESS junto al
    # SLESS del mismo `subs; bge`, y el SLESS consume valores derivados
    # (la resta del cmp, el phi del bucle), no el parametro directo.
    # Si la unica evidencia uint es de compares y algun derivado
    # cercano se compara con signo, el valor es con signo
    # (fib/absdiff ARM32: `int`, no `uint`). La evidencia uint de
    # datos (AND/RIGHT/DIV/...) sigue mandando, y el ensanchado del
    # propio valor del bucle (INT_ZEXT w->x) no cuenta (fib).
    def _has_signed_compare_evidence() -> bool:
        users_map = _value_users(ssa)
        reached: set[int] = set(check_ids)
        # Derivados "limpios": alcanzados sin pasar por un INT_SUB de
        # flags (`subs param,#c` del cmp, con operando constante): su
        # SLESS es el compare de la torre, no evidencia de signo del
        # parametro (probe111: __clzsi2/__clzdi2 van por ese SUB y
        # LIVE los tipa uint; absdiff va por SUB var-var y fib
        # conserva la via INT_ADD, ambos int en LIVE).
        clean: set[int] = set(check_ids)
        frontier = [(vid, True) for vid in check_ids]
        for _depth in range(3):
            nxt: list[tuple[int, bool]] = []
            for vid, is_clean in frontier:
                for user in users_map.get(vid, ()):
                    if isinstance(user, int):
                        continue
                    if isinstance(user, SSAOperation) and user.opcode in {
                        "COPY",
                        "INT_ADD",
                        "INT_SUB",
                        "INT_NEGATE",
                    }:
                        out = user.output_value
                        if out is None:
                            continue
                        _flags_sub = user.opcode == "INT_SUB" and any(
                            getattr(i, "kind", None) == "constant"
                            for i in (user.inputs or ())
                        )
                        out_clean = is_clean and not _flags_sub
                        if out not in reached:
                            reached.add(out)
                            nxt.append((out, out_clean))
                            if out_clean:
                                clean.add(out)
                        elif out_clean and out not in clean:
                            clean.add(out)
                            nxt.append((out, True))
                    elif hasattr(user, "identifier") and hasattr(user, "source"):
                        # slice del valor derivado: sus usuarios son los
                        # del propio valor
                        if user.identifier not in reached:
                            reached.add(user.identifier)
                            nxt.append((user.identifier, is_clean))
                            if is_clean:
                                clean.add(user.identifier)
                        elif is_clean and user.identifier not in clean:
                            clean.add(user.identifier)
                            nxt.append((user.identifier, True))
            frontier = nxt
            if not frontier:
                break
        # Sin el filtro ciego de _user_opcodes: el SLESS del latch
        # de fib llega por BOOL_AND de flags (filtrado), pero es
        # evidencia firmada real sobre el derivado limpio.  Sobre un
        # derivado de flags (`subs param,#c`) el SLESS solo cuenta
        # segun `_sless_is_real`: byte muerto del cmp#0, >=2 tests
        # EQUAL/NOTEQUAL sobre el byte, o uso de datos; el hermano
        # vivo hacia un solo CBRANCH de la torre no cuenta.
        _excl = excluded_ops or set()

        _by_out: dict[int, SSAOperation] = {}
        for _blk_p in ssa.blocks:
            for _op_p in _blk_p.operations or ():
                if _op_p.output_value is not None:
                    _by_out[_op_p.output_value] = _op_p

        def _parent_flags_sub(in_vid, zero_only: bool = True) -> bool:
            # Padre del valor comparado: un INT_SUB de flags
            # (`subs param,#0` del cmp de signo) cuyo operando no
            # constante toca el parametro.  signum/early_ret/
            # nested_if cuelgan de ese SUB con constante cero; los
            # SLESS de __clzsi2 cuelgan de ADD/COPY de contador y
            # los de collatz_steps (Thumb) de SUB(param,#1) del
            # exit del bucle, cuyo hermano SLESS no tipa.
            _val_p = ssa.value(in_vid)
            _src_p = getattr(_val_p, "source", None) if _val_p is not None else None
            _pop = _by_out.get(_src_p) if _src_p is not None else None
            if _pop is None or _pop.opcode != "INT_SUB":
                return False
            _const_val = None
            _touches = False
            for _inp_p in _pop.inputs or ():
                if getattr(_inp_p, "kind", None) == "constant":
                    _const_val = _inp_p.constant
                elif set(_inp_p.values or ()) & check_ids:
                    _touches = True
            return (
                _const_val is not None
                and (not zero_only or _const_val == 0)
                and _touches
            )

        def _sless_is_real(in_vid, out_vid) -> bool:
            # El SLESS de flags sobre un derivado de flags solo es
            # evidencia firmada real si su byte se materializa como
            # valor: la cadena atraviesa COPY/slices/BOOL_*/EQUAL/
            # NOTEQUAL y alcanza una op de datos, o un INT_EQUAL/
            # INT_NOTEQUAL sobre un SUB cuyo operando es el parametro
            # (signum: `subs param,#0` y tests del byte LT; en
            # __clzsi2 el SLESS hermano de la torre solo alimenta
            # BOOL_AND/CBRANCH y el de @103 cuelga de un ADD de
            # contador ajeno al parametro).
            _frontier = [out_vid]
            _seen_d: set[int] = set()
            _equal_hits = 0
            _saw_non_copy = False
            for _ in range(6):
                _nxt_d: list[int] = []
                for _v_d in _frontier:
                    if _v_d in _seen_d:
                        continue
                    _seen_d.add(_v_d)
                    for _u_d in users_map.get(_v_d, ()):
                        if not isinstance(_u_d, SSAOperation):
                            if hasattr(_u_d, "identifier") and hasattr(_u_d, "source"):
                                _nxt_d.append(_u_d.identifier)
                            continue
                        if _u_d.opcode != "COPY":
                            _saw_non_copy = True
                        if _u_d.opcode in {"INT_EQUAL", "INT_NOTEQUAL"}:
                            _equal_hits += 1
                        if _u_d.opcode in {
                            "COPY", "INT_EQUAL", "INT_NOTEQUAL",
                            "BOOL_AND", "BOOL_OR", "BOOL_XOR", "BOOL_NEGATE",
                        } and _u_d.output_value is not None:
                            _nxt_d.append(_u_d.output_value)
                        elif _u_d.opcode in {
                            "INT_ZEXT", "INT_SEXT", "INT_ADD", "INT_SUB",
                            "INT_AND", "INT_OR", "INT_XOR", "INT_LEFT",
                            "INT_RIGHT", "INT_MULT", "INT_DIV", "INT_REM",
                            "RETURN", "STORE",
                        }:
                            return True
                _frontier = _nxt_d
                if not _frontier:
                    break
            # >=2 tests de igualdad sobre el byte: el byte se
            # materializa como valor (signum: EQUAL+NOTEQUAL en ARM32,
            # 4 en Thumb); un solo test es extraccion de condicion de
            # rama (la torre de __clzsi2 en Thumb: NOTEQUAL@20 /
            # EQUAL@88 unicos).
            if not _saw_non_copy:
                # Byte muerto: solo COPYs/slices sin consumidores
                # reales.  El hermano SLESS del paquete de flags del
                # `cmp param,#0` tipa firmado en LIVE (early_ret/
                # nested_if); en __clzsi2 los bytes muertos cuelgan
                # de ADD/COPY de contador ajenos a este SUB de flags.
                return _parent_flags_sub(in_vid)
            # La via EQUAL admite cualquier constante del SUB de
            # flags: fsum (`cmp param_2,#1` + guard firmado) golpea
            # el byte con 2 NOTEQUAL en ARM32 / EQUAL+2 NOTEQUAL en
            # Thumb; la via muerta sigue exigiendo cero (collatz).
            return _equal_hits >= 2 and _parent_flags_sub(in_vid, zero_only=False)

        for _vid_s in reached:
            for _u_s in users_map.get(_vid_s, ()):
                if (
                    isinstance(_u_s, SSAOperation)
                    and _u_s.opcode in ("INT_SLESS", "INT_SLESSEQUAL")
                    and _u_s.output_value not in _excl
                    and (_vid_s in clean or _sless_is_real(_vid_s, _u_s.output_value))
                ):
                    return True
        return False

    def _load_rooted_signed_compare() -> bool:
        # Compare firmado semantico descendiendo (COPY/ADD/SUB/NEGATE +
        # slices, profundidad 3) de valores cuya raiz es un LOAD de
        # slot: la recarga del parametro se compara con signo en alguna
        # ruta (signum -O0: `subs x,0; b.le` sobre la primera recarga,
        # mientras el `tbz` de la segunda aporta el INT_RIGHT uint).
        _seeds = {v for v in check_ids if _value_rooted_in_load(v)}
        if not _seeds:
            return False
        users_map = _value_users(ssa)
        reached: set[int] = set(_seeds)
        frontier = list(_seeds)
        for _depth in range(3):
            nxt: list[int] = []
            for vid in frontier:
                for user in users_map.get(vid, ()):
                    if isinstance(user, int):
                        continue
                    if isinstance(user, SSAOperation) and user.opcode in {
                        "COPY",
                        "INT_ADD",
                        "INT_SUB",
                        "INT_NEGATE",
                    }:
                        out = user.output_value
                        if out is not None and out not in reached:
                            reached.add(out)
                            nxt.append(out)
                    elif hasattr(user, "identifier") and hasattr(user, "source"):
                        if user.identifier not in reached:
                            reached.add(user.identifier)
                            nxt.append(user.identifier)
            frontier = nxt
            if not frontier:
                break
        return bool(
            _user_opcodes(ssa, reached, excluded_ops=excluded_ops)
            & {"INT_SLESS", "INT_SLESSEQUAL"}
        )

    _direct_ops = _user_opcodes(ssa, value_ids, excluded_ops=excluded_ops)
    _extra_ids = check_ids - set(value_ids)
    _extra_ops = (
        _user_opcodes(ssa, _extra_ids, excluded_ops=excluded_ops)
        if _extra_ids
        else set()
    )
    # INT_ZEXT como consumidor cuenta solo en 32 bits
    # (compare_precedence): `x/7` en ARM32 cero-extiende el parametro
    # a 64 bits para el smmla (`(ulonglong)param_1 << 32` en Ghidra ->
    # `uint param_1`); en 64 bits el ZEXT w->x es artefacto del
    # snapshot del registro y no debe tipar (divconst ARM32).
    _uint_pool = _UINT_INPUT_OPCODES if compare_precedence else (_UINT_INPUT_OPCODES - {"INT_ZEXT"})
    _uint_ops = (_direct_ops | _extra_ops) & _uint_pool
    if compare_precedence and not _uint_ops:
        # Evidencia uint dos niveles abajo (memcpy_fwd param_4: el input
        # de r3 entra por el phi de la escritura predicada y el CARRY
        # del `cmphs` cuelga del SUB sobre el phi): descenso acotado por
        # COPY/ADD/SUB/NEGATE + slices, espejo de la evidencia firmada.
        _users_d = _value_users(ssa)
        # `_value_users` no registra las aristas de phi: un input
        # predicado solo llega a sus consumidores atravesando el phi
        # (`subhs r3,...`): registro entrante -> salida como borde.
        _phi_out_d: dict[int, int] = {}
        for _phi_d in ssa.phis:
            for _blk_d, _inc_d in _phi_d.incoming:
                _phi_out_d.setdefault(_inc_d, []).append(_phi_d.output_value)  # type: ignore[attr-defined]
        _orig_get_d = _users_d.get
        _reached_d = set(check_ids)
        _frontier_d = list(check_ids)
        for _depth_d in range(2):
            _nxt_d: list[int] = []
            for _vid_d in _frontier_d:
                for _po_d in _phi_out_d.get(_vid_d, ()):
                    if _po_d not in _reached_d:
                        _reached_d.add(_po_d)
                        _nxt_d.append(_po_d)
                for _u_d in _users_d.get(_vid_d, ()):
                    if isinstance(_u_d, SSAOperation) and _u_d.opcode in {
                        "COPY",
                        "INT_ADD",
                        "INT_SUB",
                        "INT_NEGATE",
                    }:
                        if _u_d.output_value is not None and _u_d.output_value not in _reached_d:
                            _reached_d.add(_u_d.output_value)
                            _nxt_d.append(_u_d.output_value)
                    elif hasattr(_u_d, "identifier") and hasattr(_u_d, "source"):
                        if _u_d.identifier not in _reached_d:
                            _reached_d.add(_u_d.identifier)
                            _nxt_d.append(_u_d.identifier)
            _frontier_d = _nxt_d
            if not _frontier_d:
                break
        _uint_ops = _user_opcodes(ssa, _reached_d, excluded_ops=excluded_ops) & _uint_pool
        if not _uint_ops:
            # Compares de torre con constante (INT_LESSEQUAL@17 de
            # __clzsi2: [0, param]) que _user_opcodes filtra por uso
            # semantico (su salida solo alimenta flags): cuentan
            # como evidencia uint aqui; con ambos operandos
            # variables (absdiff) no cuentan.
            for _vid_c in _reached_d:
                for _u_c in _users_d.get(_vid_c, ()):
                    if (
                        isinstance(_u_c, SSAOperation)
                        and _u_c.opcode in ("INT_LESS", "INT_LESSEQUAL")
                        and any(
                            getattr(_i_c, "kind", None) == "constant"
                            for _i_c in (_u_c.inputs or ())
                        )
                    ):
                        _uint_ops.add(_u_c.opcode)
                        break
                if _uint_ops:
                    break
    if _uint_ops and _load_rooted_signed_compare():
        # La recarga de slot se compara con signo: Ghidra deja el
        # parametro firmado aunque otra recarga aporte evidencia uint
        # de datos (signum -O0 `long`, pese al INT_RIGHT del tbz).
        return False
    if _uint_ops:
        if not (
            compare_precedence
            and _uint_ops <= {"INT_CARRY", "INT_LESS", "INT_LESSEQUAL"}
            and not (_direct_ops & _uint_pool)
            and (
                _has_signed_compare_evidence()
                or excluded_ops is not None
            )
        ):
            return True
    # Conjunto para las secciones de igualdad: las semillas mas sus
    # slices y las salidas de los INT_ZEXT que las consumen cuando el
    # ZEXT nace de una recarga de slot.  El cierre completo de VIU es
    # demasiado ancho (regresiones de signo en el censo); basta el
    # ensanchado de la recarga de -O0 (`ldr w` + ZEXT -> EQUAL/SUB).
    _eq_ids: set[int] = set(value_ids)
    for _round_eq in range(3):
        _new_eq: set[int] = set()
        for _vid in list(_eq_ids):
            _new_eq.update(_slice_children.get(_vid, ()))
            for _u in _users_all.get(_vid, ()):
                if not isinstance(_u, SSAOperation) or _u.output_value is None:
                    continue
                if _u.opcode == "COPY":
                    _new_eq.add(_u.output_value)
                    _new_eq.update(_slice_children.get(_u.output_value, ()))
                elif _u.opcode == "INT_ZEXT" and _zext_from_load(_u):
                    _new_eq.add(_u.output_value)
                    _new_eq.update(_slice_children.get(_u.output_value, ()))
        if _new_eq <= _eq_ids:
            break
        _eq_ids |= _new_eq
    # Igualdad contra un valor derivado de INT_ZEXT: la union de
    # varnodes propaga el signo del otro operando al parametro
    # (`cmp w1,w8` tras `ldrb`+zext -> `uint param_2` en strchr2).
    # Un SEXT en la cadena del otro operando conserva el signo.
    def _producer_is_zext(vid: int, seen: frozenset) -> bool:
        if vid in seen:
            return False
        seen = seen | {vid}
        val = ssa.value(vid)
        if val is not None and getattr(val, "source", None) is not None:
            return _producer_is_zext(val.source, seen)
        if val is not None and getattr(val, "kind", None) == "phi":
            for phi in getattr(ssa, "phis", ()) or ():
                if phi.output_value == vid:
                    return any(
                        _producer_is_zext(inc, seen)
                        for _blk, inc in phi.incoming
                    )
            return False
        node = defs_by_output.get(vid)
        if node is None:
            return False
        if node.opcode == "INT_ZEXT":
            # Solo el ensanchado semantico de carga estrecha (ldrb/
            # ldrh: entrada < 32 bits) propaga signo; el ZEXT de
            # recarga de 4 bytes de -O0 es el widening w->x del
            # registro (clampi: el otro operando es otro parametro
            # recargado y su ZEXT no tipa uint).
            _in_bits = (
                node.inputs[0].size_bits
                if node.inputs and node.inputs[0].size_bits
                else 0
            )
            return _in_bits < 32
        if node.opcode == "INT_SEXT":
            return False
        if node.opcode in {"COPY", "SUBPIECE"}:
            return any(
                _producer_is_zext(inp_id, seen)
                for inp in (node.inputs or ())
                for inp_id in inp.values
            )
        return False

    for operation in ssa.operations:
        if operation.opcode not in {"INT_EQUAL", "INT_NOTEQUAL"}:
            continue
        if excluded_ops and operation.index in excluded_ops:
            continue
        if not operation.inputs:
            continue
        if not any(_eq_ids.intersection(inp.values) for inp in operation.inputs):
            continue
        for inp in operation.inputs:
            if _eq_ids.intersection(inp.values):
                continue
            if any(_producer_is_zext(v, frozenset()) for v in inp.values):
                return True
    # Compare por resta (`cmp w1,w8` de pypcode = SUB + flags): si el
    # SUB resta el valor contra un derivado de ZEXT y su resultado se
    # compara contra cero, es el mismo compare de igualdad.
    _users_map = _value_users(ssa)
    for operation in ssa.operations:
        if operation.opcode != "INT_SUB" or not operation.inputs:
            continue
        if excluded_ops and operation.index in excluded_ops:
            continue
        if not any(_eq_ids.intersection(inp.values) for inp in operation.inputs):
            continue
        if operation.output_value is None:
            continue
        compared_to_zero = False
        _compare_ops = {
            "INT_EQUAL", "INT_NOTEQUAL", "INT_SLESS", "INT_LESS",
            "INT_SLESSEQUAL", "INT_LESSEQUAL", "INT_SGREATER",
            "INT_GREATER", "INT_SGREATEREQUAL", "INT_GREATEREQUAL",
        }
        _consumers = list(_users_map.get(operation.output_value, ()))
        _expanded = []
        for _c in _consumers:
            _expanded.append(_c)
            if hasattr(_c, "source") and hasattr(_c, "identifier"):
                _expanded.extend(_users_map.get(_c.identifier, ()))
        for consumer in _expanded:
            if isinstance(consumer, int) or hasattr(consumer, "source"):
                continue
            if getattr(consumer, "opcode", None) in _compare_ops:
                compared_to_zero = True
                break
        if not compared_to_zero:
            continue
        for inp in operation.inputs:
            if _eq_ids.intersection(inp.values):
                continue
            if any(_producer_is_zext(v, frozenset()) for v in inp.values):
                return True
    # Productor mas cercano hacia atras por slices y phis, atravesando
    # ops transparentes (COPY/ZEXT/SEXT/SUBPIECE conservan el tipo): el
    # snapshot de retorno de udivf son slices de un phi cuyo entrante
    # produce INT_UDIV (metatypeOut uint) -> `uint`; en popcnt el
    # productor cercano es un INT_ADD con signo -> `int` (un AND mas
    # lejos en la cadena no debe imponer unsigned).
    phi_incoming: dict[int, list[int]] = {}
    for phi in getattr(ssa, "phis", ()) or ():
        for _blk, inc in phi.incoming:
            phi_incoming.setdefault(phi.output_value, []).append(inc)
    producers = []
    seen_ids: set[int] = set()
    frontier = list(value_ids)

    def _value_is_constant(vid: int, seen: frozenset) -> bool:
        if vid in seen:
            return False
        seen = seen | {vid}
        val = ssa.value(vid)
        if val is not None and val.source is not None:
            return _value_is_constant(val.source, seen)
        node = defs_by_output.get(vid)
        if node is None or node.opcode != "COPY":
            return False
        operands = list(node.inputs or ())
        return bool(operands) and all(
            _operand_is_constant(op) for op in operands
        )

    def _operand_is_constant(operand) -> bool:
        if getattr(operand, "constant", None) is not None:
            return True
        values = getattr(operand, "values", ()) or ()
        return bool(values) and all(
            _value_is_constant(v, frozenset()) for v in values
        )

    def _input_from_bool(node) -> bool:
        # INT_ZEXT de un valor bool (cset/csel): el metaout uint del ZEXT
        # tipa ulong/uint en Ghidra (signum); atravesarlo hasta el
        # BOOL_AND perderia esa evidencia. Solo actua para entradas bool;
        # un ZEXT de >=2 bytes (artefacto w->x de pypcode) sigue siendo
        # transparente y deja ver al ADD con signo (switchv).
        stack = [
            v
            for inp in (node.inputs or ())
            for v in (getattr(inp, "values", ()) or ())
        ]
        seen_bool: set[int] = set()
        while stack:
            vid = stack.pop()
            if vid in seen_bool:
                continue
            seen_bool.add(vid)
            val = ssa.value(vid)
            if val is not None and val.source is not None:
                stack.append(val.source)
                continue
            stack.extend(phi_incoming.get(vid, ()))
            defn = defs_by_output.get(vid)
            if defn is None:
                continue
            if defn.opcode in _BOOL_OUTPUT_OPCODES:
                return True
            if defn.opcode in {"COPY", "INT_ZEXT", "SUBPIECE"}:
                for inp in defn.inputs or ():
                    stack.extend(getattr(inp, "values", ()) or ())
        return False

    while frontier:
        vid = frontier.pop()
        if vid in seen_ids:
            continue
        seen_ids.add(vid)
        val = ssa.value(vid)
        if val is not None and val.source is not None:
            frontier.append(val.source)
        frontier.extend(phi_incoming.get(vid, ()))
        node = defs_by_output.get(vid)
        if node is None:
            continue
        if node.opcode in {"COPY", "INT_ZEXT", "INT_SEXT", "SUBPIECE"}:
            if node.opcode == "INT_ZEXT" and _input_from_bool(node):
                producers.append(node)
                continue
            for inp in node.inputs or ():
                frontier.extend(inp.values)
            continue
        if node.opcode == "INT_NEGATE" and all(
            _operand_is_constant(inp) for inp in (node.inputs or ())
        ):
            # ~constante: Ghidra pliega el INT_NEGATE a una constante de
            # tipo undefinedN (getLocalType via el consumidor) que no
            # impone unsigned; el signo lo decide la otra rama del phi
            # (switchv: el ADD -> int). Sin esta excepcion el NEGATE era
            # la unica evidencia uint de signum... y tambien la falsa
            # de switchv; alli la cubre el ZEXT de bool de arriba.
            continue
        producers.append(node)
    for node in producers:
        if node.opcode not in _UINT_OUTPUT_OPCODES | {"INT_ZEXT"}:
            continue
        if node.output_value is not None and excluded_ops and (
            node.output_value in excluded_ops
        ):
            continue
        if node.output_value is None or _output_has_semantic_use(
            node.output_value,
            _value_users(ssa),
            _return_value_ids(ssa),
            ssa,
        ):
            return True
    return False


_SSA_ROOT_OPCODES = {
    "STORE",
    "CALL",
    "CALLIND",
    "CALLOTHER",
    "RETURN",
    "CBRANCH",
    "BRANCH",
    "BRANCHIND",
}


def _value_has_real_definition(ssa: SSAFunction, value_id: int, users) -> bool:
    """Espejo de ``_is_real_definition`` de ``_infer_return_type``: un slice
    cuyo terminal es un input solo es definicion real si algun op (que no
    sea el RETURN) consume el input o sus slices."""
    value = ssa.value(value_id)
    if value is None or value.kind == "input":
        return False
    if value.kind != "slice":
        return True
    terminal = value
    hops = 0
    while (
        terminal.kind == "slice"
        and terminal.source is not None
        and hops < 16
    ):
        nxt = ssa.value(terminal.source)
        if nxt is None:
            break
        terminal = nxt
        hops += 1
    if terminal.kind != "input":
        return True
    seen: set[int] = set()
    frontier = [terminal.identifier]
    while frontier:
        cur = frontier.pop()
        if cur in seen:
            continue
        seen.add(cur)
        for user in users.get(cur, ()):
            if isinstance(user, SSAOperation):
                if user.opcode != "RETURN":
                    return True
            elif isinstance(user, SSAValue) and user.identifier not in seen:
                frontier.append(user.identifier)
    return False


def _live_read_value_ids(
    ssa: SSAFunction, convention, int_arg_offsets: set[int] | None = None
) -> set[int]:
    """Valores SSA leidos por ops vivas.

    Puerto de la cascada ``ActionDeadCode`` -> ``ActionActiveParam`` /
    ``ActionUnjustifiedParams`` de coreaction.cc/fspec.cc: el dead-code
    marking raiz en los ops con efectos (stores, calls, branches, return)
    y en los valores del registro de retorno primario con definicion real
    (``ActionOutputPrototype`` solo justifica la salida primaria;
    ``mkpair``: el ADD a x1 muere -- x1 no es salida AAPCS64 --, el x0 del
    retorno es passthrough de input, y el parametro x0 se cae de la firma:
    ``void mkpair(void)``).  Solo los inputs de registro leidos por ops
    supervivientes justifican parametros.
    """
    users = _value_users(ssa)
    live: set[int] = set()

    def add_operand_values(operation, target: set[int]) -> None:
        for operand in operation.inputs:
            target.update(operand.values)
        for _name, values in operation.call_argument_values:
            target.update(values)
        if operation.memory_write_address is not None:
            target.update(operation.memory_write_address.values)
        if operation.memory_write_value is not None:
            target.update(operation.memory_write_value.values)
        target.update(operation.memory_inputs)

    def is_root(operation) -> bool:
        return (
            operation.opcode in _SSA_ROOT_OPCODES
            or operation.memory_write_address is not None
            or bool(operation.call_argument_values)
            or (
                operation.output_value is None
                and operation.opcode != "IMARK"
            )
        )

    for operation in ssa.operations:
        if is_root(operation):
            add_operand_values(operation, live)

    primary_families: set[str] = set()
    integer_returns = getattr(convention, "integer_return_registers", ()) or ()
    if integer_returns:
        primary_families.add(_family_of(integer_returns[0]))
        # AAPCS32: r0:r1 es la pareja natural de 64 bits (como en
        # _infer_return_type); en AAPCS64 x1 NO justifica salida.
        if integer_returns[0].startswith("r") and len(integer_returns) > 1:
            primary_families.add(_family_of(integer_returns[1]))
    floating_returns = getattr(convention, "floating_return_registers", ()) or ()
    if floating_returns:
        primary_families.add(_family_of(floating_returns[0]))

    for site in ssa.return_sites:
        for family, operand in site.register_values:
            if family not in primary_families:
                continue
            for value_id in operand.values:
                if _value_has_real_definition(ssa, value_id, users):
                    live.add(value_id)

    # Slices de cada valor salida (los ops consumen slices, no el
    # output_value entero: un phi de direccion de bucle solo aparece
    # vivo via sus slices, y su entrante inicial es el parametro).
    _slice_children: dict[int, list[int]] = {}
    for _v in ssa.values:
        if _v.kind == "slice" and _v.source is not None:
            _slice_children.setdefault(_v.source, []).append(_v.identifier)

    changed = True
    while changed:
        changed = False
        for operation in ssa.operations:
            if (
                operation.output_value in live
                or operation.memory_output in live
                or any(part in live for part in operation.output_parts)
                or any(value in live for value in operation.call_effect_values)
            ):
                before = len(live)
                add_operand_values(operation, live)
                if len(live) != before:
                    changed = True
        for phi in ssa.phis:
            if phi.output_value in live or any(
                _sid in live for _sid in _slice_children.get(phi.output_value, ())
            ):
                for _block, incoming_id in phi.incoming:
                    if incoming_id not in live:
                        live.add(incoming_id)
                        changed = True
        for value_id in list(live):
            value = ssa.value(value_id)
            if value is None or value.source is None or value.source in live:
                continue
            source = ssa.value(value.source)
            # No propagar al input entero: un slice vivo de q0/d0 no prueba
            # una lectura del banco vectorial completo (los ops NEON leen
            # slices de lanes; el input entero solo cuenta si un op lo lee
            # directamente, como en el conteo original de read_ids).
            if source is not None and source.kind == "input":
                continue
            live.add(value.source)
            changed = True

    # Proyeccion final: solo los operandos directos de ops vivas cuentan
    # como lecturas.  Los incoming de phi se propagaron para alcanzar a
    # los productores, pero un input que solo entra por el borde de un
    # phi (p. ej. el q0 de entrada bajo el acumulador NEON de `arrsum`,
    # cuyo cero real produce un `eor` interno) no es una lectura de un
    # parametro en el modelo de Ghidra (su MULTIEQUAL recibe el cero).
    result: set[int] = set()
    for operation in ssa.operations:
        if (
            is_root(operation)
            or operation.output_value in live
            or operation.memory_output in live
            or any(part in live for part in operation.output_parts)
            or any(value in live for value in operation.call_effect_values)
        ):
            add_operand_values(operation, result)
    if int_arg_offsets:
        # Un input de registro entero que solo entra por la arista de
        # un phi vivo SI es parametro cuando el phi sobrevive: en
        # `subhs r3,r0,r1; cmphs r3` el r3 de entrada fluye por el phi
        # de la escritura predicada y Ghidra lo declara (memcpy_fwd:
        # `uint param_4`).  El banco vectorial queda fuera (el q0 de
        # arrsum bajo el acumulador NEON no es parametro entero).
        for phi in ssa.phis:
            if phi.output_value in live or any(
                _sid in live for _sid in _slice_children.get(phi.output_value, ())
            ):
                for _block, incoming_id in phi.incoming:
                    _iv = ssa.value(incoming_id)
                    if (
                        _iv is not None
                        and _iv.kind == "input"
                        and _iv.storage is not None
                        and _iv.storage.space == "register"
                        and _iv.storage.offset in int_arg_offsets
                    ):
                        result.add(incoming_id)
    return result


def _return_value_ids(ssa: SSAFunction) -> set[int]:
    # Cacheado en el SSA (nadie muta el conjunto devuelto).
    cache = _infer_cache(ssa)
    ids = cache.get("return_ids")
    if ids is None:
        ids = set()
        for site in ssa.return_sites:
            for _family, operand in site.register_values:
                ids.update(operand.values)
        cache["return_ids"] = ids
    return ids


def _passthrough_to_return(ssa: SSAFunction, start_ids: set[int]) -> bool:
    """True si algun id de entrada alcanza un RETURN atravesando solo
    COPY/SUBPIECE, slices y aristas de phi (passthrough sin
    aritmetica: el slot es el mismo varnode que el valor devuelto)."""
    targets = _return_value_ids(ssa)
    if not targets:
        return False
    users = _value_users(ssa)
    phi_forward: dict[int, list[int]] = {}
    for phi in getattr(ssa, "phis", ()) or ():
        for _blk, inc in phi.incoming or ():
            incs = inc if isinstance(inc, (list, tuple)) else (inc,)
            for iv in incs:
                phi_forward.setdefault(iv, []).append(phi.output_value)
    seen = set(start_ids)
    stack = list(start_ids)
    while stack:
        cur = stack.pop()
        if cur in targets:
            return True
        for nxt in phi_forward.get(cur, ()):
            if nxt not in seen:
                seen.add(nxt)
                stack.append(nxt)
        for user in users.get(cur, ()):
            if isinstance(user, SSAOperation):
                if user.opcode not in {"COPY", "SUBPIECE"}:
                    continue
                nxts: list[int] = []
                if user.output_value is not None:
                    nxts.append(user.output_value)
                nxts.extend(user.output_parts or ())
            elif hasattr(user, "identifier"):
                nxts = [user.identifier]
            else:
                continue
            for nxt in nxts:
                if nxt not in seen:
                    seen.add(nxt)
                    stack.append(nxt)
    return False


def _infer_return_type(
    ssa: SSAFunction, convention, registers=None, parameter_types=None
) -> tuple[str, float, set[str]]:
    evidence: set[str] = set()
    family_defined: dict[str, list[bool]] = {}
    family_widths: dict[str, int] = {}
    constant_fillers = set()
    defs_by_output: dict[int, object] = {}
    for operation in ssa.operations:
        outputs = list(operation.output_parts or ())
        if operation.output_value is not None:
            outputs.append(operation.output_value)
            defs_by_output[operation.output_value] = operation
        for part in outputs:
            if part is None:
                continue
            defs_by_output.setdefault(part, operation)
            if (
                operation.opcode == "COPY"
                and operation.inputs
                and operation.inputs[0].kind == "constant"
            ):
                constant_fillers.add(part)

    def zext_filler_slice(value_id: int) -> bool:
        # Slices beyond the semantic width of their source are the
        # zero/sign fill of the widened register, not part of the value.
        # The width is the input width of the defining INT_ZEXT/INT_SEXT,
        # following COPY chains (a widened register write can surface as
        # COPY-of-zext slices).
        value = ssa.value(value_id)
        source = value.source
        if source is None or value.offset_bits is None:
            return False
        if source in constant_fillers:
            return True
        width = 0
        seen: set[int] = set()
        node = defs_by_output.get(source)
        while node is not None and source not in seen:
            seen.add(source)
            if node.inputs and node.opcode in ("INT_ZEXT", "INT_SEXT", "COPY"):
                width = max(width, node.inputs[0].size_bits or 0)
            if (
                node.opcode != "COPY"
                or not node.inputs
                or not node.inputs[0].values
            ):
                break
            source = node.inputs[0].values[0]
            node = defs_by_output.get(source)
        return width > 0 and value.offset_bits >= width

    def _is_filler_byte(value_id: int, seen: set[int] | None = None) -> bool:
        # Byte sin ancho semantico: filler directo (constante o slice
        # mas alla del ancho ensanchado) o phi cuyos entrantes lo son
        # todos (p. ej. los bytes altos de v0 tras un fcsel: phi de
        # slices de COPY #0 en ambas ramas).
        if seen is None:
            seen = set()
        if value_id in seen:
            return False
        seen.add(value_id)
        value = ssa.value(value_id)
        if value is None:
            return False
        if value.kind == "phi":
            incomings = [
                incoming_id
                for _block, incoming_id in value.incoming
                if incoming_id is not None
            ]
            return bool(incomings) and all(
                _is_filler_byte(incoming_id, seen) for incoming_id in incomings
            )
        return value_id in constant_fillers or zext_filler_slice(value_id)

    _snapshot_users = _value_users(ssa)

    def _is_real_definition(value_id: int) -> bool:
        # Un slice del snapshot cuyo terminal es un input solo es una
        # definicion real si algun op (que no sea el RETURN) consume el
        # input o sus slices: en `glob_inc` x0 nunca se escribe ni se
        # lee y el snapshot es el input intacto -> retorno void, no
        # `int` fantasma.  En un passthrough (`mov x0,x0; ret`) el COPY
        # si consume el input y el retorno sigue tipado.
        value = ssa.value(value_id)
        if value is None or value.kind == "input":
            return False
        if value.kind != "slice":
            return True
        terminal = value
        hops = 0
        while (
            terminal.kind == "slice"
            and terminal.source is not None
            and hops < 16
        ):
            nxt = ssa.value(terminal.source)
            if nxt is None:
                break
            terminal = nxt
            hops += 1
        if terminal.kind != "input":
            return True
        seen_u: set[int] = set()
        frontier_u = [terminal.identifier]
        while frontier_u:
            cur = frontier_u.pop()
            if cur in seen_u:
                continue
            seen_u.add(cur)
            for user in _snapshot_users.get(cur, ()):
                if isinstance(user, SSAOperation):
                    if user.opcode != "RETURN":
                        return True
                elif isinstance(user, SSAValue) and user.identifier not in seen_u:
                    frontier_u.append(user.identifier)
        return False

    for site in ssa.return_sites:
        for family, operand in site.register_values:
            defined = [
                value_id
                for value_id in operand.values
                if _is_real_definition(value_id)
            ]
            family_defined.setdefault(family, []).append(bool(defined))
            # AArch64 scalar SIMD ops zero-extend the untouched lanes with
            # constant COPYs; the semantic width is the non-filler part.
            informative = [
                value_id
                for value_id in defined
                if value_id not in constant_fillers
                and not zext_filler_slice(value_id)
                and not _is_filler_byte(value_id)
            ]
            family_widths[family] = max(
                family_widths.get(family, 0),
                len(informative),
            )

    def state_of(family: str) -> str:
        states = family_defined.get(family, [])
        if not states or not any(states):
            return "none"
        if all(states):
            return "all"
        return "some"

    if not ssa.return_sites:
        evidence.add("no-return-site-observed")
        return "void", 0.5, evidence

    def boolean_return() -> bool:
        # Ghidra's DataTypeAnalysis: una salida producida por un op con
        # booloutput (comparaciones, ops de flag, BOOL_*) propaga TYPE_BOOL
        # al registro de retorno, asi que la firma imprime `bool` (verdad
        # Ghidra 12.2: `bool negcmp(int param_1) { return param_1 + -10 <
        # 0; }`, `bool flag_lt(...) { return param_1 < param_2; }`).
        bool_opcodes = {
            "INT_LESS", "INT_LESSEQUAL", "INT_SLESS", "INT_SLESSEQUAL",
            "INT_EQUAL", "INT_NOTEQUAL",
            "INT_CARRY", "INT_SCARRY", "INT_SBORROW",
            "BOOL_AND", "BOOL_OR", "BOOL_XOR", "BOOL_NEGATE",
        }
        for site in ssa.return_sites:
            for _family, operand in site.register_values:
                for value_id in operand.values:
                    if ssa.value(value_id).kind == "input":
                        continue
                    node = defs_by_output.get(value_id)
                    seen: set[int] = set()
                    while node is not None and value_id not in seen:
                        seen.add(value_id)
                        if node.opcode in bool_opcodes:
                            return True
                        if (
                            node.opcode not in {"INT_ZEXT", "INT_SEXT", "COPY"}
                            or not node.inputs
                            or not node.inputs[0].values
                        ):
                            break
                        value_id = node.inputs[0].values[0]
                        node = defs_by_output.get(value_id)
        return False

    primary = convention.integer_return_registers[0]
    integer_state = state_of(_family_of(primary))
    # Retorno float con entero parcial (`fsum` ARM32: s0 producido en
    # todos los sitios, r0 solo reescrito por el vldmia de incremento
    # en el bucle): si el primario float esta definido en todos los
    # sitios y el entero no, manda el float (Ghidra tipa la salida
    # desde el varnode de s0). Si el float no supera su produccion
    # FP real, el bloque float cae al void final.
    _float_state = "none"
    if convention.floating_return_registers:
        _float_state = state_of(_family_of(convention.floating_return_registers[0]))
    _prefer_float = _float_state == "all" and integer_state != "all"
    if integer_state != "none" and not _prefer_float:
        confidence = 0.7 if integer_state == "all" else 0.55
        evidence.add(f"return-register-defined:{primary}")
        if integer_state != "all":
            evidence.add("return-value-not-defined-at-all-sites")
            _fam_defined = family_defined.get(_family_of(primary), [])
            _first_defined = []
            if len(_fam_defined) == len(ssa.return_sites):
                # "Primer" RETURN = el de menor direccion (el temprano
                # `bxlt` de memcpy_fwd es el bloque de entrada aunque el
                # builder liste antes las salidas del bucle).
                _first_idx = min(
                    range(len(ssa.return_sites)),
                    key=lambda _i: ssa.return_sites[_i].instruction_address or 0,
                )
                _first_defined = [_fam_defined[_first_idx]]
            if _first_defined and not _first_defined[0]:
                # ActionOutputPrototype (coreaction.cc): la salida se
                # vacia si el primer RETURN no lleva varnode de salida
                # definido (memcpy_fwd/memset_fwd ARM32: el `bxlt lr`
                # temprano devuelve el puntero de entrada intacto y
                # Ghidra declara `void` pese a los incrementos del bucle).
                evidence.add("return-value-undefined-at-first-site")
                return "void", confidence, evidence
        if len(convention.integer_return_registers) > 1:
            secondary = convention.integer_return_registers[1]
            if state_of(_family_of(secondary)) != "none":
                # Un par ancho exige que AMBOS registros esten definidos
                # en todos los sitios: en ARM32, r1/r0 llegan a los
                # RETURN como slices de snapshot (copia de prologo o
                # de instancia de entrada via stacks) definidos en
                # cualquier sitio, y eso no prueba un retorno de 64 bits
                # (fib/bitmask/loadfields del corpus ARM32: Ghidra
                # imprime `int`, nunca `uint64_t` sin evidencia de par).
                # El cspec ARM solo declara r0 como salida (maxsize 4):
                # un par r0:r1 de 64 bits solo es real si AMBOS lados
                # estan definidos en todos los sitios con ancho
                # informativo completo de registro (4B cada uno medido
                # sobre un primario de 8B no aplica en 32 bits; en
                # AArch64 el par x0:x1 si es el retorno ancho estandar).
                # Sin esa evidencia conjunta, Ghidra imprime el retorno
                # escalar de r0 (fib/bitmask/loadfields: `int`). No se
                # devuelve aqui: el flujo sigue a los casos especiales
                # (bool, puntero, solo-almacenado, phi-const) que
                # tambien aplican en ARM32 (glob_inc: `void`).
                if not primary.startswith("r"):
                    # Par ancho real (struct devuelta en x0:x1):
                    # ambos registros definidos en TODOS los sitios
                    # con valores reales (raiz no call_return/input;
                    # la x1 tras un CALL es basura call_return del
                    # snapshot y no cuenta: call_ext/call_fp).  En
                    # mkpair -O0 ambas mitades son recargas de slots
                    # adyacentes del struct local y Ghidra tipa la
                    # salida compuesta `undefined1 [16]`.
                    def _root_opcode(_vid):
                        # Opcode del valor raiz tras los slices del
                        # snapshot (None si la raiz no es operacion).
                        _v = ssa.value(_vid)
                        _seen_r = set()
                        while (
                            _v is not None
                            and _v.source is not None
                            and _v.identifier not in _seen_r
                        ):
                            _seen_r.add(_v.identifier)
                            _v = ssa.value(_v.source)
                        if _v is None or _v.kind != "operation":
                            return None
                        _node_r = defs_by_output.get(_v.identifier)
                        return _node_r.opcode if _node_r is not None else None

                    _sec_family = _family_of(secondary)
                    _prim_family = _family_of(primary)
                    _pair_real = state_of(_sec_family) == "all" and bool(
                        ssa.return_sites
                    )
                    if _pair_real:
                        # Solo el patron struct-en-slots recargada en
                        # ambos registros (mkpair -O0: dos `ldr` de
                        # slots adyacentes): un contador phi en x0 con
                        # el parametro x1 todavia vivo en el snapshot
                        # NO es un par (fixture de bucle: devuelve int).
                        for _site in ssa.return_sites:
                            _vals = {}
                            for _fam, _opnd in _site.register_values:
                                _vals.setdefault(_fam, []).extend(_opnd.values)
                            _sec_vals = _vals.get(_sec_family, [])
                            _prim_vals = _vals.get(_prim_family, [])
                            if (
                                not _sec_vals
                                or not _prim_vals
                                or not any(
                                    _root_opcode(_vid) == "LOAD"
                                    for _vid in _sec_vals
                                )
                                or not any(
                                    _root_opcode(_vid) == "LOAD"
                                    for _vid in _prim_vals
                                )
                            ):
                                _pair_real = False
                                break
                    if _pair_real:
                        _total = family_widths.get(
                            _family_of(primary), 0
                        ) + family_widths.get(_sec_family, 0)
                        if _total > family_widths.get(_family_of(primary), 0):
                            evidence.add(
                                f"second-return-register-defined:{secondary}"
                            )
                            evidence.add("return-value-wide-pair")
                            return f"undefined1 [{_total}]", confidence, evidence
                    evidence.add(f"second-return-register-defined:{secondary}")
                    confidence = min(confidence, 0.5)
                    evidence.add("wide-return-approximated")
        if boolean_return():
            evidence.add("return-value-boolean")
            return "bool", confidence, evidence
        # Ghidra's DataTypeAnalysis: el tipo del valor devuelto sale del
        # metatypeOut del op que lo produce y de los metatypeIn de los ops
        # que lo consumen (typeop.cc).  Un valor devuelto definido solo por
        # la mitad w de x0 es de 4 bytes (verdad Ghidra 12.2 sobre 25
        # fixtures: `int negadd_w(int param_1)`, `long negadd_l(long)`,
        # `uint t_andw(uint,uint)`, `ulong negand(ulong)`, `int a64_loop`).
        returned_ids: set[int] = set()
        for site in ssa.return_sites:
            for _family, operand in site.register_values:
                for value_id in operand.values:
                    if ssa.value(value_id).kind != "input":
                        returned_ids.add(value_id)
        # Retorno que es solo la salida de una llamada autorrecursiva
        # (`__aeabi_ldivmod` se llama a si mismo): Ghidra no puede
        # tipar la salida del CALL antes de fijar el prototipo y
        # declara `void` pese al par r0:r1 de la llamada.
        if returned_ids and all(
            (ssa.value(_vid) is not None and ssa.value(_vid).kind == "call_return")
            for _vid in returned_ids
        ):
            _call_ops = [
                _op
                for _op in ssa.operations
                if _op.opcode in {"CALL", "CALLIND", "CALLOTHER"}
            ]
            if (
                len(_call_ops) == 1
                and _call_ops[0].opcode == "CALL"
                and _call_ops[0].inputs
                and _call_ops[0].inputs[0].kind == "address"
                and _call_ops[0].inputs[0].address == ssa.address
            ):
                evidence.add("return-value-self-recursive-call")
                return "void", confidence, evidence
            # Salida pelada de una llamada sin consumidor (`tail_wrap`
            # -O0: `bl ext_fn; ldp; ret`): el snapshot de x0/x1 es la
            # salida del CALL intacta y ningun op la consume antes del
            # RETURN.  Ghidra la descarta (`void tail_wrap { ext_fn(p);
            # return; }`), igual que el caso autorrecursivo de arriba;
            # con consumidor (call_ext: `+1`) el tipado sigue el flujo
            # normal.  Los thunks `b callee` de -O2 no llegan aqui (sin
            # CALL ni sitios de retorno propios).
            if _call_ops and not any(
                _u is not None
                for _vid in returned_ids
                for _u in _snapshot_users.get(_vid, ())
                if not (isinstance(_u, SSAOperation) and _u.opcode == "RETURN")
            ):
                evidence.add("return-value-bare-call")
                return "void", confidence, evidence
        # Retorno puntero: si todo valor devuelto deriva (COPY/phi/
        # slices/aritmetica con constante) de un unico parametro
        # puntero, o es constante cero, el retorno es ese puntero
        # (`byte *` en strchr2: el puntero del bucle o NULL).
        if parameter_types and returned_ids and registers is not None:

            _phi_by_output_po: dict[int, object] = {}
            for _phi_po in getattr(ssa, "phis", ()) or ():
                _phi_by_output_po.setdefault(_phi_po.output_value, _phi_po)
            _store_key_by_id_po: dict[int, object] = {}
            _stores_by_slot_po: dict[int, list] = {}
            _load_key_by_id_po: dict[int, object] = {}
            _po_memos: dict[int, tuple[set, dict]] = {}
            _po_taint_gen = [0]

            def _stores_for_slot_po(sp_span, key0):
                hit = _stores_by_slot_po.get(key0)
                if hit is not None:
                    return hit
                result_po = []
                for _op_po in ssa.operations:
                    if _op_po.opcode != "STORE" or _op_po.memory_write_value is None:
                        continue
                    _oid_po = id(_op_po)
                    if _oid_po in _store_key_by_id_po:
                        _skey_po = _store_key_by_id_po[_oid_po]
                    else:
                        _skey_po = _slot_store_key(
                            ssa, _op_po, defs_by_output, sp_span
                        )
                        _store_key_by_id_po[_oid_po] = _skey_po
                    if (_skey_po or (None, None))[0] == key0:
                        result_po.append(_op_po)
                _stores_by_slot_po[key0] = result_po
                return result_po

            def _pointer_origin(value_id, slot_ids, seen):
                # Memo por (slot_ids, valor): el resultado con `seen`
                # es coinductivo (un revisitado en ciclo vale True);
                # solo se cachean resultados SIN taint (ningun
                #shortcut de ciclo en su subarbol), que son puros.
                # Las llamadas internas del cuerpo pasan por aqui.
                _memo_entry = _po_memos.get(id(slot_ids))
                if _memo_entry is None:
                    _memo_entry = (slot_ids, {})
                    _po_memos[id(slot_ids)] = _memo_entry
                _memo = _memo_entry[1]
                if value_id in _memo:
                    return _memo[value_id]
                if value_id in seen:
                    _po_taint_gen[0] += 1
                    return True
                _gen_before = _po_taint_gen[0]
                _result = _pointer_origin_body(
                    value_id, slot_ids, seen | {value_id}
                )
                if _po_taint_gen[0] == _gen_before:
                    _memo[value_id] = _result
                return _result

            def _pointer_origin_body(value_id, slot_ids, seen):
                if value_id in slot_ids:
                    return True
                value = ssa.value(value_id)
                if value is not None and value.source is not None:
                    return _pointer_origin(value.source, slot_ids, seen)
                if value is not None and getattr(value, "kind", None) == "phi":
                    _phi_hit_po = _phi_by_output_po.get(value_id)
                    if _phi_hit_po is not None:
                        return all(
                            _pointer_origin(inc, slot_ids, seen)
                            for _blk, inc in _phi_hit_po.incoming
                        )
                    return False
                node = defs_by_output.get(value_id)
                if node is None:
                    return False
                if node.opcode == "COPY":
                    if node.inputs and node.inputs[0].kind == "constant":
                        return node.inputs[0].constant == 0
                    return any(
                        _pointer_origin(iv, slot_ids, seen)
                        for inp in (node.inputs or ())
                        for iv in inp.values
                    )
                if node.opcode in {"INT_ADD", "INT_SUB"}:
                    # Aritmetica de puntero: basta UN operando origen
                    # (el otro es constante o junk de snapshot del
                    # builder: slices de sp en los ADD de -O0, que no
                    # deben vetoar el incremento `p+1` de strchr2).
                    return any(
                        _pointer_origin(iv, slot_ids, seen)
                        for inp in (node.inputs or ())
                        if inp.kind != "constant"
                        for iv in inp.values
                    )
                if node.opcode == "LOAD":
                    # -O0: el puntero devuelto se recarga de su slot
                    # tras el bucle (`ldr x0,[sp,#-16]; ret` en
                    # strchr2): se siguen los stores al mismo slot
                    # (el de entrada trae el input; los del cuerpo,
                    # el phi con incrementos).
                    _sp_span = registers.get("sp") if registers else None
                    if _sp_span is None:
                        return False
                    _nid_po = id(node)
                    if _nid_po in _load_key_by_id_po:
                        _key = _load_key_by_id_po[_nid_po]
                    else:
                        _key = _slot_load_key(ssa, node, defs_by_output, _sp_span)
                        _load_key_by_id_po[_nid_po] = _key
                    if _key is None:
                        return False
                    _slot_stores = _stores_for_slot_po(_sp_span, _key[0])
                    # Como en un phi: TODOS los stores al slot deben
                    # ser origen puntero (early_ret: un store trae el
                    # valor desreferenciado -> no es retorno puntero).
                    return bool(_slot_stores) and all(
                        any(
                            _pointer_origin(_sv, slot_ids, seen)
                            for _sv in _op.memory_write_value.values
                        )
                        for _op in _slot_stores
                    )
                return False

            for register_name, type_name in parameter_types.items():
                slot_span = registers.get(register_name)
                if slot_span is None:
                    continue
                slot_ids = {
                    value.identifier
                    for value in ssa.values
                    if value.kind == "input"
                    and value.storage is not None
                    and value.storage.space == "register"
                    and slot_span.offset
                    <= value.storage.offset
                    < slot_span.offset + slot_span.size
                }
                if slot_ids and all(
                    _pointer_origin(vid, slot_ids, frozenset())
                    for vid in returned_ids
                ):
                    evidence.add("return-pointer-parameter")
                    return type_name, confidence, evidence
        # Valor devuelto que solo se uso para almacenar: el registro de
        # retorno fue reutilizado como temporal del store y el snapshot de
        # retorno no es un valor devuelto real (`glob_inc`: el ADD va al
        # STORE de la global y a x0; Ghidra declara `void`).  Acotado a los
        # ids del snapshot consumidos por un STORE y por ningun otro op.
        _stored_value_ids = {
            stored_id
            for operation in ssa.operations
            if operation.opcode == "STORE" and operation.memory_write_value is not None
            for stored_id in operation.memory_write_value.values
        }
        _stored_return_ids = returned_ids & _stored_value_ids
        if _stored_return_ids and all(
            _user_opcodes(ssa, {_stored_id}, _snapshot_users, _return_value_ids(ssa))
            <= {"STORE"}
            for _stored_id in _stored_return_ids
        ):
            evidence.add("return-value-only-stored")
            return "void", confidence, evidence
        # ActionOutputPrototype (coreaction.cc:5123): la salida se vacia
        # si el primer RETURN no lleva varnode de salida.  En el modelo
        # del mini eso es un retorno cuyo valor es un phi de bucle cuyas
        # unicas hojas son constantes (copias w de flags temporales
        # subidas con ZEXT, sin ninguna hoja producida por un op:
        # atomic_cas devuelve `phi(zext(1), zext(0), <ciclo>)` y Ghidra
        # declara `void`).  Una constante directa sin phi
        # (`mov x0,#1; ret` -> `undefined8`) o cualquier hoja de op
        # (LOAD, aritmetica, llamada, input) tipa el retorno.
        _leaves: set[str] = set()
        _leaf_ids: set[int] = set()
        _const_vals: set[int] = set()
        _saw_phi = False
        _phi_cycle = False
        # Discriminador ARM32 vs Thumb/LE en atomic_cas: en ARM32 una
        # COPY de valor completo (el `mov r0,r4` final sobre los phis
        # por byte) se interpone entre el phi de constantes y las
        # slices del RETURN; en Thumb/LE las slices del RETURN cuelgan
        # del phi directamente.  Ghidra declara `int` en el primer
        # caso (el varnode de salida queda definido por la COPY) y
        # `void` en el segundo.
        _copy_above_phi = False
        _leaf_stack = list(returned_ids)
        _leaf_seen: set[int] = set()
        while _leaf_stack:
            _vid = _leaf_stack.pop()
            if _vid in _leaf_seen:
                _phi_cycle = True
                continue
            _leaf_seen.add(_vid)
            _leaf_ids.add(_vid)
            _value = ssa.value(_vid)
            if _value is None:
                _leaves.add("none")
                continue
            if _value.kind == "input":
                _leaves.add("input")
                continue
            if _value.kind == "phi":
                _saw_phi = True
                for _blk, _inc in (_value.incoming or ()):
                    if isinstance(_inc, (list, tuple)):
                        _leaf_stack.extend(_inc)
                    else:
                        _leaf_stack.append(_inc)
                continue
            if _value.kind == "slice" and _value.source is not None:
                _leaf_stack.append(_value.source)
                continue
            _node = defs_by_output.get(_vid)
            if (
                _node is not None
                and _node.opcode == "COPY"
                and _node.inputs
                and _node.inputs[0].kind == "constant"
            ):
                _leaves.add("const")
                _const_vals.add(_node.inputs[0].constant)
                continue
            if (
                _node is not None
                and _node.opcode in ("COPY", "INT_ZEXT", "INT_SEXT")
                and _node.inputs
            ):
                if _node.opcode == "COPY" and not _copy_above_phi:
                    for _inp in _node.inputs:
                        for _iv in _inp.values or ():
                            _ival = ssa.value(_iv)
                            if _ival is not None and (
                                _ival.kind == "phi"
                                or (
                                    _ival.kind == "slice"
                                    and _ival.source is not None
                                    and (ssa.value(_ival.source) is not None and ssa.value(_ival.source).kind == "phi")
                                )
                            ):
                                _copy_above_phi = True
                for _inp in _node.inputs:
                    _leaf_stack.extend(_inp.values or ())
                continue
            _leaves.add(_node.opcode if _node is not None else _value.kind)
        if _leaves == {"const"} and _saw_phi and _const_vals == {0, 1}:
            # Phi de constantes {0,1} en el bloque del RETURN y sin
            # otro consumidor: el varnode de salida es el bool de un
            # compare (`__aeabi_fcmpgt`: `bool (float,float)`).  Con
            # consumidor intermedio (atomic_cas: el compare del
            # estado) o phi en otro bloque, Ghidra no lo tipa bool.
            _site_block_of: dict[int, int] = {}
            for _site in ssa.return_sites:
                for _fam, _operand in _site.register_values:
                    if _fam == _family_of(primary):
                        for _vid in _operand.values:
                            _site_block_of[_vid] = _site.block_id
            _users_bool = _value_users(ssa)
            _bool_case = bool(_site_block_of)
            for _vid in returned_ids:
                _root = _vid
                _root_val = ssa.value(_root)
                _guard = 0
                while (
                    _root_val is not None
                    and _root_val.kind == "slice"
                    and _root_val.source is not None
                    and _guard < 8
                ):
                    _root = _root_val.source
                    _root_val = ssa.value(_root)
                    _guard += 1
                if _root_val is None or _root_val.kind != "phi":
                    _bool_case = False
                    break
                if _root_val.block_id != _site_block_of.get(_vid):
                    _bool_case = False
                    break
                # Entrantes directos COPY-const (sin phi aninado ni
                # ZEXT: el phi externo de atomic_cas LE tiene un
                # entrante phi y Ghidra declara void, no bool).
                for _blk_inc, _inc_id in (_root_val.incoming or ()):
                    _inc_val = ssa.value(_inc_id)
                    _inc_src = (
                        _inc_val.source
                        if _inc_val is not None and _inc_val.kind == "slice"
                        else _inc_id
                    )
                    _inc_node = defs_by_output.get(_inc_src)
                    if not (
                        _inc_node is not None
                        and _inc_node.opcode == "COPY"
                        and _inc_node.inputs
                        and _inc_node.inputs[0].kind == "constant"
                    ):
                        _bool_case = False
                        break
                if not _bool_case:
                    break
                for _u in _users_bool.get(_root, ()):
                    if isinstance(_u, SSAOperation) and _u.opcode != "RETURN":
                        _bool_case = False
                        break
                if not _bool_case:
                    break
            if _bool_case:
                evidence.add("return-value-bool-phi-const")
                return "bool", confidence, evidence
        if (
            _leaves == {"const"}
            and _saw_phi
            and _phi_cycle
            and not _copy_above_phi
        ):
            evidence.add("return-value-loop-phi-const")
            return "void", confidence, evidence
        # El ensanchado del registro de retorno (INT_ZEXT/INT_SEXT hacia x0)
        # es un artefacto del modelado del IR, no semantica: Ghidra devuelve
        # el valor semantico directamente (`int negadd_w(int param_1) {
        # return param_1 + -1; }`, p-code `COPY [unique] -> w0; RETURN`).
        # Se salta el ensanchado y el tipo sale del valor semantico.
        semantic_ids: set[int] = set()
        widening_ops: set[int] = set()
        widening_input_ids: set[int] = set()
        sext_widths: set[int] = set()
        for value_id in returned_ids:
            current = value_id
            seen: set[int] = set()
            while current not in seen:
                seen.add(current)
                node = defs_by_output.get(current)
                if node is not None and node.opcode == "INT_SEXT":
                    # Un INT_SEXT en la cadena de retorno NO es artefacto de
                    # ensanchado de registro: produce el valor firmado que
                    # Ghidra devuelve tal cual (`ldrsb x0,[x0]; ret` ->
                    # `long fn(char *param_1) { return (long)*param_1; }`;
                    # `sxth w0,w0; ret` -> `int fn(short param_1)`;
                    # `sxtb x0,w0; ret` -> `long fn(char param_1)`).
                    out_value = (
                        ssa.value(node.output_value)
                        if node.output_value is not None
                        else ssa.value(current)
                    )
                    if out_value is not None and out_value.size_bits:
                        sext_widths.add(out_value.size_bits // 8)
                    break
                if (
                    node is not None
                    and node.opcode in {"INT_ZEXT", "COPY"}
                    and node.inputs
                    and node.inputs[0].values
                ):
                    if node.output_value is not None:
                        widening_ops.add(node.output_value)
                    # Los inputs de la cadena de ensanchado son los valores
                    # semánticos intermedios: sus usos reales (p.ej. el
                    # INT_LESSEQUAL unsigned de un `b.hi`) tipan el valor
                    # devuelto (verdad Ghidra 12.2: `uint a64_compare_hi(int
                    # param_1)` -- el retorno es uint porque el valor
                    # intermedio del ensanchado se compara sin signo).
                    for inp in node.inputs:
                        for iv in inp.values:
                            widening_input_ids.add(iv)
                    current = node.inputs[0].values[0]
                    continue
                value = ssa.value(current)
                if value is not None and value.source is not None:
                    widening_input_ids.add(value.source)
                    current = value.source
                    continue
                break
            semantic_ids.add(current)
        # Un valor devuelto sin op que lo tipe -- constante pura o input
        # devuelto tal cual -- es undefinedN en Ghidra, igual que un slot
        # nunca leido (verdad Ghidra 12.2: `undefined8 tb_mov(void) {
        # return 1; }`, `undefined8 tb_copy(undefined8 param_1) { return
        # param_1; }`).
        typed = False
        load_only = False
        for value_id in semantic_ids:
            node = defs_by_output.get(value_id)
            value = ssa.value(value_id)
            if node is not None and node.opcode not in {"COPY"}:
                if node.opcode == "LOAD":
                    # Un valor devuelto que viene solo de un LOAD sin tipo
                    # conocido es undefinedN en Ghidra, con el ancho
                    # semantico del propio LOAD (verdad Ghidra 12.2:
                    # `undefined4 a64_deref_chain(long param_1) { return
                    # *(undefined4 *)(*(long *)(param_1 + 8) + 0x10); }` --
                    # el retorno es undefined4, no int).
                    load_only = True
                    continue
                typed = True
                break
            if value is not None and value.kind == "phi":
                # Un valor devuelto por un phi esta tipado por sus
                # entradas (verdad Ghidra 12.2: `int tb_loop(undefined8
                # param_1,int param_2)`), pero solo si alguna produce
                # con un op tipado: un phi de constante-y-LOAD pelados
                # es `undefined8` (early_ret: `if (!a) return 0; return
                # *p;` declara `undefined8`, no `long`).
                phi_typed = False
                inc_stack = [inc for _blk, inc in value.incoming]
                inc_seen: set[int] = set()
                while inc_stack and not phi_typed:
                    inc = inc_stack.pop()
                    if inc in inc_seen:
                        continue
                    inc_seen.add(inc)
                    inc_value = ssa.value(inc)
                    if inc_value is None:
                        continue
                    if inc_value.kind == "phi":
                        phi_typed = True
                        break
                    if inc_value.source is not None:
                        inc_stack.append(inc_value.source)
                        continue
                    inc_node = defs_by_output.get(inc)
                    if inc_node is None:
                        continue
                    if inc_node.opcode == "COPY":
                        if inc_node.inputs:
                            inc_stack.extend(inc_node.inputs[0].values)
                        continue
                    if inc_node.opcode != "LOAD":
                        phi_typed = True
                if not phi_typed and _leaves == {"const"} and _copy_above_phi:
                    # Phi de constantes con COPY de reconstruccion sobre
                    # el (atomic_cas ARM32): el varnode de salida queda
                    # tipado por la COPY -> int por el flujo normal.
                    phi_typed = True
                if phi_typed:
                    typed = True
                    break
                continue
            if _user_opcodes(
                ssa, {value_id}, _value_users(ssa), _return_value_ids(ssa)
            ):
                typed = True
                break
        if sext_widths:
            # Retorno producido por un sext: tipo firmado del ancho de
            # salida del sext (verdad Ghidra 12.2 en el comentario del
            # paseo semantico).
            evidence.add("return-value-sext")
            return _signed_type_name(max(sext_widths), True, convention), confidence, evidence
        if not typed and not load_only:
            evidence.add("return-value-untyped")
            return f"undefined{8 if primary.startswith('x') else 4}", confidence, evidence
        _ret_prec = _sign_compare_precedence(convention)
        _ret_ids = semantic_ids | widening_input_ids
        if _ret_prec and len(_ret_ids) > 1:
            # A 32 bits los ids de retorno mezclan sitios distintos
            # (popcnt: el valor x>>1 del retorno temprano `return 0`
            # contamina con su evidencia uint AND/RIGHT el contador
            # devuelto al salir del bucle; Ghidra declara `int`).
            # Se tipa por grupo-riz (source del slice o el propio id)
            # y el retorno es unsigned solo si todos los grupos lo son.
            def _root_of(_vid):
                _v = ssa.value(_vid)
                return _v.source if (_v is not None and _v.source is not None) else _vid

            _groups: dict[int, set[int]] = {}
            for _vid in _ret_ids:
                _groups.setdefault(_root_of(_vid), set()).add(_vid)
            unsigned = all(
                _value_is_unsigned(
                    ssa,
                    _grp,
                    defs_by_output,
                    excluded_ops=widening_ops,
                    compare_precedence=_ret_prec,
                    sp_span=registers.get("sp") if registers else None,
                )
                for _grp in _groups.values()
            )
        else:
            unsigned = _value_is_unsigned(
                ssa,
                _ret_ids,
                defs_by_output,
                excluded_ops=widening_ops,
                compare_precedence=_ret_prec,
                sp_span=registers.get("sp") if registers else None,
            )
        width = family_widths.get(_family_of(primary), 0)
        if width <= 0:
            width = 8 if primary.startswith("x") else 4
        elif width <= 1:
            width = 1
        elif width == 2:
            width = 2
        elif width <= 4:
            width = 4
        else:
            width = 8
        if not unsigned and width >= 2:
            # Ensanchado por zext de una carga en el camino del retorno
            # (`ldr w0,[x1]` en early_ret PE): el varnode fusionado
            # param/return hereda la evidencia unsigned del zext
            # (`ulonglong`), aunque la otra pata del phi sea el input
            # pelado.  Solo caminos COPY/phi/slices/zext hasta el LOAD.
            _frontier = list(_ret_ids)
            _seen_zext = set(_frontier)
            while _frontier and not unsigned:
                _vid = _frontier.pop()
                _val = ssa.value(_vid)
                if (
                    _val is not None
                    and _val.kind == "slice"
                    and _val.source is not None
                ):
                    if _val.source not in _seen_zext:
                        _seen_zext.add(_val.source)
                        _frontier.append(_val.source)
                    continue
                if _val is not None and _val.kind == "phi":
                    for _blk, _inc in getattr(_val, "incoming", ()) or ():
                        _incs3 = _inc if isinstance(_inc, (list, tuple)) else (_inc,)
                        for _iv in _incs3:
                            if _iv is not None and _iv not in _seen_zext:
                                _seen_zext.add(_iv)
                                _frontier.append(_iv)
                    continue
                _node = defs_by_output.get(_vid)
                if _node is None:
                    continue
                if _node.opcode == "COPY":
                    for _inp in _node.inputs or ():
                        for _iv in _inp.values or ():
                            if _iv not in _seen_zext:
                                _seen_zext.add(_iv)
                                _frontier.append(_iv)
                    continue
                if _node.opcode == "INT_ZEXT" and _node.output_value is not None:
                    _ov = ssa.value(_node.output_value)
                    if _ov is not None and (_ov.size_bits or 0) == width * 8:
                        _stk = [
                            _iv
                            for _inp in (_node.inputs or ())
                            for _iv in (_inp.values or ())
                        ]
                        _seen_ld: set[int] = set()
                        while _stk and not unsigned:
                            _cv = _stk.pop()
                            if _cv in _seen_ld:
                                continue
                            _seen_ld.add(_cv)
                            _cn = defs_by_output.get(_cv)
                            if _cn is None:
                                continue
                            if _cn.opcode == "LOAD":
                                unsigned = True
                                break
                            if _cn.opcode in {"COPY", "SUBPIECE"}:
                                for _inp in _cn.inputs or ():
                                    _stk.extend(_inp.values or ())
        if load_only and not typed:
            # Ghidra: un retorno de LOAD sin tipo conocido es undefinedN con
            # el ancho semantico del LOAD, no el int/long por defecto. Si
            # otro valor del retorno si esta tipado (p.ej. un ADD de dos
            # cargas cuyo destino temporal x1 tambien aparece en el
            # snapshot del return), manda el tipado (verdad Ghidra 12.2:
            # `long fn(void) { return unaff_x30 + unaff_x19; }`).
            evidence.add("return-value-untyped-load")
            # Carga de slot plegada desde un store mas estrecho: el valor
            # devuelto es el del store (`str w0,[sp,#8]; ldr x0,[sp,#8];
            # ret` -> `undefined4 fn(undefined4 param_1)`, verdad
            # Ghidra 12.2).
            def _stored_is_computed(_vid, _seen, _via_widening=False):
                if _vid in _seen:
                    return False
                _seen.add(_vid)
                _val = ssa.value(_vid)
                if _val is not None and _val.source is not None:
                    return _stored_is_computed(_val.source, _seen, _via_widening)
                if _val is not None and _val.kind == "phi":
                    return any(
                        _stored_is_computed(_inc, _seen, True)
                        for _blk, _inc in (_val.incoming or ())
                        if _inc is not None
                    )
                if _val is not None and _val.kind == "input":
                    # Origen en un parametro de entrada: computado solo
                    # si el camino ya paso un ensanchado/seleccion
                    # (clampi -O0: el resultado es un parametro
                    # recargado y re-ensanchado -> `int`); la identidad
                    # pelada por slot (`str x0; ldr w0; ret`) sigue
                    # `undefined4` (verdad Ghidra 12.2).
                    return _via_widening
                _nd = defs_by_output.get(_vid)
                if _nd is None:
                    return False
                if _nd.opcode in {"COPY", "SUBPIECE", "INT_ZEXT", "INT_SEXT"}:
                    _next_via = _via_widening or _nd.opcode in {
                        "INT_ZEXT",
                        "INT_SEXT",
                    }
                    return any(
                        _stored_is_computed(_iv, _seen, _next_via)
                        for _inp in (_nd.inputs or ())
                        for _iv in (_inp.values or ())
                    )
                if _nd.opcode == "LOAD":
                    # Transitivo por slots de pila: el valor puede
                    # venir de otro slot (`str result,[sp,#-32];
                    # ldr x0,[sp,#-32]; str x0,[sp,#-16]; ldr x0,
                    # [sp,#-16]` en fib -O0): se sigue cualquier STORE
                    # computado al mismo slot (el _seen de valores
                    # corta los ciclos slot->slot).
                    _sp = registers.get("sp") if registers else None
                    if _sp is None:
                        return False
                    _key = _slot_load_key(ssa, _nd, defs_by_output, _sp)
                    if _key is None:
                        # Carga de puntero (no slot): tipada si el
                        # valor cargado llega (tambien a traves de
                        # stores/recargas de slots emisores) a
                        # consumidores semanticos reales (el elemento
                        # de arrmax: LOAD -> store slot resultado ->
                        # recarga -> SLESS del maximo -> `long`); si
                        # solo fluye a RETURN/store (early_ret LE:
                        # `return *p`) queda el undefinedN.
                        if _nd.output_value is None:
                            return False
                        _users_map2 = _value_users(ssa)
                        _closure = {_nd.output_value} | set(
                            _nd.output_parts or ()
                        )
                        for _round2 in range(3):
                            _new_ids2: set[int] = set()
                            for _vid2 in list(_closure):
                                for _u2 in _users_map2.get(_vid2, ()):
                                    if hasattr(_u2, "source") and hasattr(
                                        _u2, "identifier"
                                    ):
                                        _new_ids2.add(_u2.identifier)
                                        continue
                                    _opc2 = getattr(_u2, "opcode", None)
                                    if _opc2 in {
                                        "COPY",
                                        "SUBPIECE",
                                        "INT_ZEXT",
                                        "INT_SEXT",
                                        "MULTIEQUAL",
                                    } and _u2.output_value is not None:
                                        _new_ids2.add(_u2.output_value)
                                    elif (
                                        _opc2 == "STORE"
                                        and _u2.memory_write_value is not None
                                        and (
                                            set(
                                                _u2.memory_write_value.values
                                            )
                                            & _closure
                                        )
                                    ):
                                        _sk2 = _slot_store_key(
                                            ssa, _u2, defs_by_output, _sp
                                        )
                                        if _sk2 is not None:
                                            for _ld2 in ssa.operations:
                                                if _ld2.opcode != "LOAD":
                                                    continue
                                                _lk2 = _slot_load_key(
                                                    ssa,
                                                    _ld2,
                                                    defs_by_output,
                                                    _sp,
                                                )
                                                if (
                                                    _lk2 is not None
                                                    and _lk2[0] == _sk2[0]
                                                    and _ld2.output_value
                                                    is not None
                                                ):
                                                    _new_ids2.add(
                                                        _ld2.output_value
                                                    )
                                                    _new_ids2.update(
                                                        _ld2.output_parts
                                                        or ()
                                                    )
                            if _new_ids2 <= _closure:
                                break
                            _closure |= _new_ids2
                        _outs = _user_opcodes(
                            ssa,
                            _closure,
                            _users_map2,
                            _return_value_ids(ssa),
                        )
                        return bool(
                            _outs
                            - {
                                "STORE",
                                "RETURN",
                                "COPY",
                                "SUBPIECE",
                                "MULTIEQUAL",
                                "INT_ZEXT",
                                "INT_SEXT",
                            }
                        )
                    for _op in ssa.operations:
                        if (
                            _op.opcode != "STORE"
                            or _op.memory_write_value is None
                        ):
                            continue
                        _sk = _slot_store_key(
                            ssa, _op, defs_by_output, _sp
                        )
                        if _sk is None or _sk[0] != _key[0]:
                            continue
                        if any(
                            _stored_is_computed(_sv, _seen, _via_widening)
                            for _sv in _op.memory_write_value.values
                        ):
                            return True
                    return False
                return True

            _stored_computed = False
            if registers is not None and registers.get("sp") is not None:
                sp_span = registers["sp"]
                for value_id in semantic_ids:
                    node = defs_by_output.get(value_id)
                    if node is None or node.opcode != "LOAD":
                        continue
                    store = _reaching_store_ssa(
                        ssa, defs_by_output, sp_span, node
                    )
                    if store is None:
                        continue
                    store_width = (store.memory_write_bits or 0) // 8
                    load_width = 0
                    if node.output_value is not None:
                        load_width = (
                            ssa.value(node.output_value).size_bits or 0
                        ) // 8
                    if 0 < store_width < load_width:
                        evidence.add("return-value-stored-load")
                        return f"undefined{store_width}", confidence, evidence
                    # -O0: el valor devuelto se calculo, se almaceno en
                    # un slot de pila y se recargo para el RETURN
                    # (`add ...; str x0,[sp,#8]; ldr x0,[sp,#8]`): si el
                    # store alcanzable lleva un valor computado, el
                    # retorno se tipa como ese valor en el flujo normal
                    # (`long` en fib/absdiff/arrsum -O0, como en -O2,
                    # via memoria SSA de Ghidra).  Sin store computado
                    # (early_ret LE: carga del parametro puntero) queda
                    # el undefinedN de abajo.
                    if store.memory_write_value is not None and any(
                        _stored_is_computed(_sv, set())
                        for _sv in store.memory_write_value.values
                    ):
                        _stored_computed = True
                        break
            if (
                not _stored_computed
                and registers is not None
                and registers.get("sp") is not None
            ):
                # -O0 con bucles: el store alcanzable en orden plano no
                # existe (el backward-walk de _reaching_store_ssa se
                # corta en el salto del bucle), pero el slot de pila del
                # LOAD de retorno solo lo escribe el cuerpo: cualquier
                # STORE al mismo slot sp+off con valor computado tipa
                # el retorno (fib -O0: el resultado se almacena en el
                # bucle y se recarga tras salir; Ghidra lo tipa `long`
                # via su memoria SSA con phis).  Sin store computado al
                # slot (early_ret LE: la carga es del parametro
                # puntero, sin slot) queda el undefinedN de abajo.
                _sp_span = registers["sp"]
                for value_id in semantic_ids:
                    _node = defs_by_output.get(value_id)
                    if _node is None or _node.opcode != "LOAD":
                        continue
                    _key = _slot_load_key(
                        ssa, _node, defs_by_output, _sp_span
                    )
                    if _key is None:
                        continue
                    _off = _key[0]
                    for _op in ssa.operations:
                        if (
                            _op.opcode != "STORE"
                            or _op.memory_write_value is None
                        ):
                            continue
                        _skey = _slot_store_key(
                            ssa, _op, defs_by_output, _sp_span
                        )
                        if _skey is None or _skey[0] != _off:
                            continue
                        if any(
                            _stored_is_computed(_sv, set())
                            for _sv in _op.memory_write_value.values
                        ):
                            _stored_computed = True
                            break
                    if _stored_computed:
                        break
            if not _stored_computed:
                if width in (1, 2, 4):
                    return f"undefined{width}", confidence, evidence
                return f"undefined{8 if primary.startswith('x') else 4}", confidence, evidence
            evidence.add("return-value-stored-computed")
        # El ancho semantico del valor devuelto manda sobre el del registro.
        # Para un phi de bucle, el ancho sale de sus valores incoming (verdad
        # Ghidra 12.2: `int tb_loop(undefined8 param_1,int param_2)`).
        def _semantic_width_bytes(value_id: int, seen: set[int]) -> int:
            if value_id in seen:
                return 0
            seen.add(value_id)
            node = defs_by_output.get(value_id)
            value = ssa.value(value_id)
            if node is not None:
                if value is not None and value.size_bits:
                    return max(1, value.size_bits // 8)
                return 0
            if value is not None and value.kind == "phi":
                widths: list[int] = []
                for _block, incoming_id in value.incoming:
                    if incoming_id is not None:
                        widths.append(_semantic_width_bytes(incoming_id, seen))
                return max(widths) if widths else 0
            return 0

        for value_id in semantic_ids:
            value = ssa.value(value_id)
            if value is not None and value.kind == "phi":
                continue  # el ancho del phi lo decide el conteo non_filler
            semantic_width = _semantic_width_bytes(value_id, set())
            if 0 < semantic_width < width:
                width = semantic_width
        # Un valor devuelto por phis de bucle: el ancho excluye los bytes de
        # relleno del ensanchado w0->x0 (mismo concepto que
        # zext_filler_slice; verdad Ghidra 12.2: `int tb_loop(undefined8
        # param_1,int param_2)`).
        if any(
            ssa.value(value_id) is not None and ssa.value(value_id).kind == "phi"
            for value_id in semantic_ids
        ):
            non_filler = 0
            for site in ssa.return_sites:
                for family, operand in site.register_values:
                    if family != _family_of(primary):
                        continue
                    for value_id in operand.values:
                        if not _is_filler_byte(value_id):
                            non_filler += 1
            if 0 < non_filler < width:
                width = non_filler
        if unsigned:
            evidence.add("return-value-unsigned-usage")
        _signed_ev = False
        if (
            _ret_prec
            and not unsigned
            and _leaves
            and _leaves <= {"const", "LOAD", "input"}
        ):
            # Evidencia firmada sobre el retorno o sobre las hojas del
            # phi (clampi: los compares van sobre los parametros
            # entrantes, dos niveles mas abajo: SUB -> SLESS vivo).
            # Los SLESS muertos del paquete de flags no cuentan
            # (early_ret compara contra 0 con EQUAL).
            _users_map_p3 = _value_users(ssa)
            _rids_p3 = _return_value_ids(ssa)
            _reached_p3 = set(_ret_ids) | set(_leaf_ids)
            _frontier_p3 = list(_reached_p3)
            for _depth_p3 in range(3):
                _nxt_p3: list[int] = []
                for _vid_p3 in _frontier_p3:
                    for _u_p3 in _users_map_p3.get(_vid_p3, ()):
                        if isinstance(_u_p3, SSAOperation):
                            if _u_p3.opcode in {
                                "INT_SLESS",
                                "INT_SLESSEQUAL",
                                "INT_SRIGHT",
                                "INT_SDIV",
                                "INT_SREM",
                                "INT_SEXT",
                            } and _u_p3.output_value is not None and _output_has_semantic_use(
                                _u_p3.output_value, _users_map_p3, _rids_p3, ssa
                            ):
                                _signed_ev = True
                            if (
                                _u_p3.opcode
                                in {"COPY", "INT_ADD", "INT_SUB", "INT_NEGATE"}
                                and _u_p3.output_value is not None
                                and _u_p3.output_value not in _reached_p3
                            ):
                                _reached_p3.add(_u_p3.output_value)
                                _nxt_p3.append(_u_p3.output_value)
                        elif hasattr(_u_p3, "identifier"):
                            if _u_p3.identifier not in _reached_p3:
                                _reached_p3.add(_u_p3.identifier)
                                _nxt_p3.append(_u_p3.identifier)
                _frontier_p3 = _nxt_p3
                if not _frontier_p3 or _signed_ev:
                    break
        if (
            _ret_prec
            and not unsigned
            and _leaves
            and _leaves <= {"const", "LOAD", "input"}
            and not _signed_ev
            and not _copy_above_phi
        ):
            # Phi de constantes y LOADs pelados sin evidencia firmada:
            # Ghidra deja el `undefined4` del cspec (early_ret ARM32:
            # `undefined4 early_ret(int,undefined4 *)`); con evidencia
            # firmada (arrmax: SLESS sobre el phi) o con hojas de
            # aritmetica (fib/popcnt: ADD) el retorno es `int`.
            evidence.add("return-value-const-load-phi")
            return f"undefined{width}", confidence, evidence
        # Retorno ensamblado por piezas (`(a<<32)|b`): Ghidra lo
        # simplifica a CONCAT44/CONCAT22 y tipa `undefinedN` (mkpair
        # PE: `return CONCAT44(param_1 + 1,param_1)` -> `undefined8`).
        # Sin pieza sub-ancho visitada no hay ensamblado: el OR de
        # piezas a ancho completo con evidencia uint (bitmask -O0:
        # AND/OR sobre recargas) tipa por el flujo normal.
        # el mini ve la cadena INT_OR/INT_LEFT/INT_ZEXT/COPY a ancho
        # completo sin aritmetica a ese ancho.
        if width >= 2 and semantic_ids and not any(
            ssa.value(_vid) is not None and ssa.value(_vid).kind == "phi"
            for _vid in semantic_ids
        ):
            _comp_ops: set[str] = set()
            _comp_ok = True
            _piece_boundary = False
            _frontier = list(semantic_ids)
            _seen_comp: set[int] = set()
            while _frontier and _comp_ok:
                _vid = _frontier.pop()
                if _vid in _seen_comp:
                    continue
                _seen_comp.add(_vid)
                _node = defs_by_output.get(_vid)
                if _node is None or _node.output_value is None:
                    continue
                _out_val = ssa.value(_node.output_value)
                if _out_val is None or (_out_val.size_bits or 0) != width * 8:
                    # Pieza sub-ancho visitada (el ADD de 4B bajo el
                    # CONCAT de 8B en mkpair PE): hay frontera de
                    # ensamblado real.  Los ensanchados w->x mas
                    # anchos que el retorno (bitmask: ZEXT de 8B con
                    # retorno de 4B) no cuentan.
                    if (
                        _out_val is not None
                        and 0 < (_out_val.size_bits or 0) < width * 8
                    ):
                        _piece_boundary = True
                    continue
                if _node.opcode not in {"COPY", "INT_ZEXT", "INT_LEFT", "INT_OR"}:
                    _comp_ok = False
                    break
                _comp_ops.add(_node.opcode)
                for _inp in _node.inputs or ():
                    _frontier.extend(_inp.values)
            if _comp_ok and "INT_OR" in _comp_ops and _piece_boundary:
                evidence.add("return-value-piece-assembly")
                return f"undefined{width}", confidence, evidence
        if not any(
            ssa.value(_vid) is not None and ssa.value(_vid).kind == "phi"
            for _vid in semantic_ids
        ):
            # AND con constante 1 en la raiz del retorno: el valor es
            # 0/1 y Ghidra lo tipa `bool` (atomic_cas -O0: recarga del
            # byte de exito `and #1` antes del RETURN).
            for _vid in semantic_ids:
                _and_node = defs_by_output.get(_vid)
                if (
                    _and_node is not None
                    and _and_node.opcode == "INT_AND"
                    and any(
                        _inp.kind == "constant" and _inp.constant == 1
                        for _inp in (_and_node.inputs or ())
                    )
                ):
                    evidence.add("return-value-and-one-bool")
                    return "bool", confidence, evidence
        return _signed_type_name(width, not unsigned, convention), confidence, evidence

    if convention.floating_return_registers:
        primary = convention.floating_return_registers[0]
        family = _family_of(primary)
        vector_state = state_of(family)
        if vector_state != "none":
            # Un retorno float exige produccion FP real del valor
            # devuelto (ops FLOAT_* alcanzables desde el snapshot):
            # los temporales vectoriales de un bucle de copia
            # (`memcpy_fwd`: loads NEON a q0 con phi) estan definidos
            # en el snapshot pero la funcion devuelve void en Ghidra.
            fp_widths: set[int] = set()
            seeds: set[int] = set()
            for site in ssa.return_sites:
                for fam, operand in site.register_values:
                    if fam == family:
                        seeds.update(operand.values)
            # Un snapshot `phi` de inputs FP (p. ej. el resultado de
            # un `fcmin`/`fmax` selectivo en fsel, alcanzado via
            # slices) tambien es produccion float: al seguir los
            # entrantes de un phi, un input dentro del span del
            # registro primario devuelto cuenta con el ancho del span.
            primary_span = (registers or {}).get(primary)
            # Spans de todos los registros vectoriales: el phi de un
            # `fcsel` mezcla inputs de s1/s2, no solo del primario.
            vec_spans = [
                (span.offset, span.offset + span.size)
                for reg_name, span in (registers or {}).items()
                if _family_of(reg_name).startswith("arm_vec")
            ]
            def _is_vec_input(value) -> bool:
                return bool(
                    value is not None
                    and value.kind == "input"
                    and value.storage is not None
                    and value.storage.space == "register"
                    and any(
                        lo <= value.storage.offset < hi for lo, hi in vec_spans
                    )
                )

            def _terminal_input(vid: int):
                # Resuelve slices y COPYs de un solo paso hasta el
                # valor terminal (para clasificar entrantes de phi).
                term = ssa.value(vid)
                hops = 0
                while term is not None and hops < 8:
                    if term.kind == "slice" and term.source is not None:
                        term = ssa.value(term.source)
                    elif term.kind == "operation":
                        node_t = defs_by_output.get(term.identifier)
                        if (
                            node_t is not None
                            and node_t.opcode == "COPY"
                            and node_t.inputs
                            and len(node_t.inputs[0].values) == 1
                        ):
                            term = ssa.value(node_t.inputs[0].values[0])
                        else:
                            break
                    else:
                        break
                    hops += 1
                return term

            default_width = (
                primary_span.size if primary_span is not None else 4
            )
            seen_fp: set[int] = set()
            stack_fp = list(seeds)
            _fp_reaching = None
            _ops_by_index = {op.index: op for op in ssa.operations}
            visited_phis: set[int] = set()
            direct_fp_input = False
            while stack_fp:
                vid = stack_fp.pop()
                if vid in seen_fp:
                    continue
                seen_fp.add(vid)
                value = ssa.value(vid)
                if value is None:
                    continue
                if value.kind == "input":
                    if _is_vec_input(value):
                        direct_fp_input = True
                    continue
                if value.kind == "phi":
                    # No se atraviesan phis en la clausura directa:
                    # un phi de bucle de copia trae el input de
                    # entrada como entrante y no es produccion float.
                    # Se evaluan aparte (todos los entrantes inputs).
                    visited_phis.add(vid)
                    continue
                if value.source is not None:
                    stack_fp.append(value.source)
                    continue
                node = defs_by_output.get(vid)
                if node is None:
                    continue
                if node.opcode.startswith("FLOAT_"):
                    if node.output_value is not None:
                        out_v = ssa.value(node.output_value)
                        if out_v is not None and out_v.size_bits:
                            fp_widths.add(out_v.size_bits // 8)
                    continue
                if node.opcode in {"COPY", "INT_ZEXT", "INT_SEXT"} and (
                    node.inputs
                ):
                    for inp in node.inputs:
                        stack_fp.extend(inp.values)
                    continue
                if node.opcode == "LOAD":
                    # A -O0 el acumulador float vive en un slot de
                    # pila: el snapshot de s0 es la recarga
                    # (`ldr s0,[sp,#-20]` en fsum) y el FLOAT_ADD
                    # solo es alcanzable cruzando al store del slot
                    # (store->recarga por reaching-defs CFG).  Los
                    # stores candidatos son los que alcanzan esta
                    # recarga (inicial 0.0f y `str s0` del bucle).
                    if _fp_reaching is None:
                        _fp_reaching = _slot_reaching_stores(
                            ssa, defs_by_output, (registers or {}).get("sp")
                        )
                    for _sidx in _fp_reaching.get(node.index, ()): 
                        _sop = _ops_by_index.get(_sidx)
                        if _sop is not None and _sop.memory_write_value is not None:
                            stack_fp.extend(_sop.memory_write_value.values)
            fp_evidence = direct_fp_input
            _float_compare_ops = {
                "FLOAT_LESS", "FLOAT_LESSEQUAL", "FLOAT_GREATER",
                "FLOAT_GREATEREQUAL", "FLOAT_EQUAL", "FLOAT_NOTEQUAL",
                "FLOAT_NAN",
            }

            def _chain_float_width(vid: int) -> int | None:
                # Ancho (bytes) del primer FLOAT aritmetico de la cadena
                # slice/COPY/ZEXT/SEXT (None si no hay): en fsum el
                # snapshot de retorno son phis de bucle y el ancho escalar
                # sale de los FLOAT_ADD de 32 bits de sus entrantes, no
                # del span de familia (que daria `double`).
                term = ssa.value(vid)
                hops = 0
                while term is not None and hops < 12:
                    if term.kind == "slice" and term.source is not None:
                        term = ssa.value(term.source)
                    elif term.kind == "operation":
                        node_t = defs_by_output.get(term.identifier)
                        if node_t is None:
                            break
                        if node_t.opcode.startswith("FLOAT_"):
                            if node_t.opcode in _float_compare_ops:
                                return None
                            if node_t.output_value is not None:
                                out_v = ssa.value(node_t.output_value)
                                if out_v is not None and out_v.size_bits:
                                    return out_v.size_bits // 8
                            return 4
                        if (
                            node_t.opcode in {"COPY", "INT_ZEXT", "INT_SEXT"}
                            and node_t.inputs
                            and len(node_t.inputs[0].values) == 1
                        ):
                            term = ssa.value(node_t.inputs[0].values[0])
                        else:
                            break
                    else:
                        break
                    hops += 1
                return None

            def _chain_has_float(vid: int) -> bool:
                term = ssa.value(vid)
                hops = 0
                while term is not None and hops < 12:
                    if term.kind == "slice" and term.source is not None:
                        term = ssa.value(term.source)
                    elif term.kind == "operation":
                        node_t = defs_by_output.get(term.identifier)
                        if node_t is None:
                            break
                        if node_t.opcode.startswith("FLOAT_"):
                            return True
                        if (
                            node_t.opcode in {"COPY", "INT_ZEXT", "INT_SEXT"}
                            and node_t.inputs
                            and len(node_t.inputs[0].values) == 1
                        ):
                            term = ssa.value(node_t.inputs[0].values[0])
                        else:
                            break
                    else:
                        break
                    hops += 1
                return False

            chain_fp_widths: set[int] = set()
            for pvid in visited_phis:
                pvalue = ssa.value(pvid)
                if pvalue is None or not pvalue.incoming:
                    continue
                for _blk, inc in pvalue.incoming:
                    _cw = _chain_float_width(inc)
                    if _cw:
                        chain_fp_widths.add(_cw)
                if all(
                    _is_vec_input(_terminal_input(inc))
                    for _blk, inc in pvalue.incoming
                ) or any(
                    _chain_has_float(inc) for _blk, inc in pvalue.incoming
                ):
                    fp_evidence = True
            if fp_widths or fp_evidence:
                evidence.add(f"return-register-defined:{primary}")
                if vector_state != "all":
                    evidence.add("return-value-not-defined-at-all-sites")
                confidence = 0.6 if vector_state == "all" else 0.5
                evidence.add("return-value-float-produced")
                # Ancho escalar: el menor ancho FLOAT_* producido en
                # la cadena (una op vectorial de 16 bytes en fsum no
                # convierte el retorno en double); sin ops, el ancho
                # de familia escrito.
                if fp_widths:
                    width = min(fp_widths)
                elif chain_fp_widths:
                    width = min(chain_fp_widths)
                else:
                    # Sin op FLOAT productora, el ancho es el del
                    # registro primario (s0: 4): el ancho de familia
                    # cuenta slices hermanas del snapshot (s1 en fsel
                    # ARM32, consumida por el vcmp pero no devuelta).
                    width = default_width
                if width <= 4:
                    if _sign_compare_precedence(convention):
                        # Cadena de retorno solo FLOAT_INT2FLOAT: en
                        # Ghidra ARM es CALLOTHER (VectorSignedToFloat)
                        # con salida `undefined4` (i2f); no `float`.
                        _chain_ops: set[str] = set()
                        _stack_b = list(seeds)
                        _seen_b: set[int] = set()
                        while _stack_b and len(_seen_b) < 400:
                            _vid_b = _stack_b.pop()
                            if _vid_b in _seen_b:
                                continue
                            _seen_b.add(_vid_b)
                            _val_b = ssa.value(_vid_b)
                            if _val_b is None or _val_b.kind == "input":
                                continue
                            if _val_b.source is not None:
                                _stack_b.append(_val_b.source)
                                continue
                            _node_b = defs_by_output.get(_vid_b)
                            if _node_b is None:
                                continue
                            if _node_b.opcode.startswith("FLOAT_"):
                                _chain_ops.add(_node_b.opcode)
                                continue
                            if _node_b.opcode in {
                                "COPY",
                                "INT_ZEXT",
                                "INT_SEXT",
                                "INT_AND",
                                "INT_OR",
                                "INT_XOR",
                            }:
                                for _inp_b in (_node_b.inputs or ()):
                                    _stack_b.extend(_inp_b.values or ())
                        if _chain_ops == {"FLOAT_INT2FLOAT"}:
                            evidence.add("return-value-int2float-userop")
                            return "undefined4", confidence, evidence
                    return "float", confidence, evidence
                if _sign_compare_precedence(convention):
                    # 32 bits: la produccion FP es solo ancha (d-reg);
                    # el varnode del RETURN es la pieza de 4B
                    # (`undefined4 __aeabi_dadd`: SUB84 del FLOAT_ADD).
                    evidence.add("return-value-float-wide-piece")
                    return "undefined4", confidence, evidence
                return "double", confidence, evidence

    evidence.add("no-return-register-write-observed")
    return "void", 0.55, evidence


def _family_of(register: str) -> str:
    """Approximate the SSA register-family label for an ABI return register."""
    name = register.lower()
    if name.startswith(("s", "d", "q", "v")) and name[1:].isdigit():
        index = int(name[1:])
        if name.startswith("s"):
            index //= 4
        elif name.startswith("d"):
            index //= 2
        return f"arm_vec{index}"
    return name
