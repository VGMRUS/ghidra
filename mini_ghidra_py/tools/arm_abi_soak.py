"""Seeded randomized AAPCS layout stress test for ARM32 and AArch64.

Run as a bounded check, for example:
    python tools/arm_abi_soak.py --duration-seconds 3600

It exercises the public resolver without loading binaries and checks that
independent parameters never claim overlapping registers or stack bytes.
"""

from __future__ import annotations

import argparse
import random
import time
from dataclasses import dataclass
from datetime import datetime, timezone

from minighidra.abi import CallingConvention
from minighidra.arm_abi import ArmPrototypeResolver, arm_calling_convention
from minighidra.model import FunctionParameter, FunctionSignature
from minighidra.typesys import StorageLocation, TypeDatabase


@dataclass(slots=True)
class Profile:
    architecture: str
    bits: int
    floating_abi: str | None
    types: TypeDatabase
    resolver: ArmPrototypeResolver
    convention: CallingConvention
    choices: tuple[str, ...]


def _profiles() -> tuple[Profile, ...]:
    profiles = []
    for architecture, floating_abi in (
        ("arm", "hard"),
        ("arm", "soft"),
        ("arm_be", "hard"),
        ("aarch64", None),
        ("aarch64_be", None),
    ):
        bits = 64 if architecture.startswith("aarch64") else 32
        database = TypeDatabase(bits, "RAW", architecture=architecture)
        database.structure("Pair8", [("a", "uint32_t"), ("b", "uint32_t")])
        database.structure("Pair16", [("a", "uint64_t"), ("b", "uint64_t")])
        database.structure(
            "Large24",
            [("a", "uint64_t"), ("b", "uint64_t"), ("c", "uint64_t")],
        )
        database.structure("FloatPair", [("a", "float"), ("b", "float")])
        database.structure("DoubleQuad", [(f"d{i}", "double") for i in range(4)])
        float_array = database.array("float", 3)
        database.structure("FloatArray", [("values", float_array)])
        inner_float_pair = database.structure(
            "InnerFloatPair", [("a", "float"), ("b", "float")]
        )
        database.structure(
            "NestedFloatPair", [("head", "float"), ("tail", inner_float_pair)]
        )
        if bits == 64:
            database.structure("VectorPair", [("a", "__m128"), ("b", "__m128")])
        convention = arm_calling_convention(
            bits, architecture, floating_abi=floating_abi
        )
        resolver = ArmPrototypeResolver(
            database, bits, architecture, big_endian=architecture.endswith("_be")
        )
        choices = [
            "void",
            "uint8_t",
            "uint16_t",
            "uint32_t",
            "uint64_t",
            "float",
            "double",
            "Pair8",
            "Pair16",
            "Large24",
            "FloatPair",
            "DoubleQuad",
            "FloatArray",
            "NestedFloatPair",
        ]
        if bits == 64:
            choices.extend(("__int128", "VectorPair"))
        profiles.append(
            Profile(
                architecture,
                bits,
                floating_abi,
                database,
                resolver,
                convention,
                tuple(choices),
            )
        )
    return tuple(profiles)


def _register_units(location: StorageLocation) -> set[tuple[str, str]]:
    register = location.register
    if register is None:
        return set()
    lowered = register.lower()
    if lowered.startswith("d") and lowered[1:].isdigit():
        index = int(lowered[1:]) * 2
        return {("vfp", str(index)), ("vfp", str(index + 1))}
    if lowered.startswith("s") and lowered[1:].isdigit():
        return {("vfp", lowered[1:])}
    if lowered.startswith("v") and lowered[1:].isdigit():
        return {("simd", lowered[1:])}
    if lowered.startswith(("r", "x")) and lowered[1:].isdigit():
        return {(lowered[0], lowered[1:])}
    return {(lowered, "")}


def _check_layout(profile: Profile, signature: FunctionSignature) -> None:
    layout = profile.resolver.resolve(signature, profile.convention).signature
    occupied: set[tuple[str, str]] = set()
    if layout.hidden_return_location is not None:
        occupied.update(_register_units(layout.hidden_return_location))
    stack_ranges: list[tuple[int, int, str]] = []
    for parameter in layout.parameters:
        if not parameter.locations:
            raise AssertionError(f"parameter without storage: {parameter.name}")
        for location in parameter.locations:
            if location.size <= 0:
                raise AssertionError(f"empty storage for {parameter.name}: {location}")
            if location.kind == "stack":
                if location.stack_offset is None or location.stack_offset < 0:
                    raise AssertionError(f"invalid stack offset: {location}")
                stack_ranges.append(
                    (
                        location.stack_offset,
                        location.stack_offset + location.size,
                        parameter.name,
                    )
                )
                continue
            units = _register_units(location)
            overlap = occupied & units
            if overlap:
                raise AssertionError(
                    f"register overlap {overlap}: {profile.architecture}/"
                    f"{profile.floating_abi} {signature}"
                )
            occupied.update(units)
    stack_ranges.sort()
    for previous, current in zip(stack_ranges, stack_ranges[1:]):
        if previous[1] > current[0]:
            raise AssertionError(
                f"stack overlap {previous} / {current}: {profile.architecture}/"
                f"{profile.floating_abi} {signature}"
            )


def run(duration_seconds: float, seed: int, delay_seconds: float) -> None:
    if duration_seconds <= 0 or delay_seconds < 0:
        raise ValueError("duration must be positive and delay nonnegative")
    rng = random.Random(seed)
    profiles = _profiles()
    deadline = time.monotonic() + duration_seconds
    iterations = 0
    print(
        f"[{datetime.now(timezone.utc).isoformat()}] starting seeded AAPCS soak "
        f"duration={duration_seconds}s seed={seed}",
        flush=True,
    )
    while time.monotonic() < deadline:
        profile = rng.choice(profiles)
        count = rng.randint(0, 20)
        parameters = tuple(
            FunctionParameter(f"arg{index}", rng.choice(profile.choices[1:]))
            for index in range(count)
        )
        return_type = rng.choice(profile.choices)
        signature = FunctionSignature(return_type, parameters, "inferred")
        _check_layout(profile, signature)
        iterations += 1
        if iterations % 10_000 == 0:
            elapsed = duration_seconds - max(0.0, deadline - time.monotonic())
            print(
                f"[{datetime.now(timezone.utc).isoformat()}] "
                f"{iterations} layouts checked in {elapsed:.1f}s",
                flush=True,
            )
        if delay_seconds:
            time.sleep(delay_seconds)
    print(
        f"[{datetime.now(timezone.utc).isoformat()}] complete: "
        f"{iterations} layouts checked",
        flush=True,
    )


def _parse_int(value: str) -> int:
    return int(value, 0)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--duration-seconds", type=float, default=3600)
    parser.add_argument("--seed", type=_parse_int, default=0xA4A64)
    parser.add_argument("--delay-seconds", type=float, default=0.002)
    args = parser.parse_args()
    run(args.duration_seconds, args.seed, args.delay_seconds)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
