# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is licensed under the MIT license found in the
# LICENSE file in the root directory of this source tree.

"""Recompute defensive ambient-authority summaries from recorded inputs."""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from .inventory import (
    canonical_path,
    digest,
    Entry,
    IntegrityError,
    open_root,
    read_json,
    read_member,
    Snapshot,
    stage,
)


GUARD: str = "tools/run_recorded.py"
Status = Literal["PASS", "FAIL", "BLOCKED"]


@dataclass(frozen=True)
class Producer:
    path: str
    arguments: tuple[str, ...]


@dataclass(frozen=True)
class Answer:
    output: str
    comparand: str
    sha256: str


@dataclass(frozen=True)
class Step:
    name: str
    profiles: tuple[str, ...]
    producers: tuple[Producer, ...]
    recorded: tuple[str, ...]
    resources: tuple[tuple[str, str], ...]
    answers: tuple[Answer, ...]
    claims: int
    withheld: str | None


def objects(value: object) -> list[object]:
    if not isinstance(value, list):
        raise IntegrityError("expected a list")
    return value


def labels(value: object) -> tuple[str, ...]:
    return tuple(canonical_path(x) for x in objects(value))


def object_with(value: object, keys: set[str]) -> dict[str, object]:
    if not isinstance(value, dict) or value.keys() != keys:
        raise IntegrityError("invalid plan object")
    return value


def parse_producer(value: object) -> Producer:
    row = object_with(value, {"path", "args"})
    return Producer(canonical_path(row["path"]), labels(row["args"]))


def parse_answer(value: object) -> Answer:
    row = object_with(value, {"output", "comparand", "sha256"})
    pin = row["sha256"]
    if (
        not isinstance(pin, str)
        or len(pin) != 64
        or any(c not in "0123456789abcdef" for c in pin)
    ):
        raise IntegrityError("invalid registered comparand hash")
    return Answer(canonical_path(row["output"]), canonical_path(row["comparand"]), pin)


def parse_resources(value: object) -> tuple[tuple[str, str], ...]:
    resources = []
    for item in objects(value):
        row = object_with(item, {"source", "scratch"})
        resources.append(
            (canonical_path(row["source"]), canonical_path(row["scratch"]))
        )
    return tuple(resources)


def load_steps(source: Snapshot) -> dict[str, Step]:
    steps = {}
    for item in objects(read_json(source.entries["REPLAY.json"].data)):
        row = object_with(
            item,
            {
                "name",
                "profiles",
                "producers",
                "recorded",
                "resources",
                "answers",
                "claims",
                "withheld",
            },
        )
        name = canonical_path(row["name"])
        profiles = labels(row["profiles"])
        producers = tuple(parse_producer(p) for p in objects(row["producers"]))
        answers = tuple(parse_answer(p) for p in objects(row["answers"]))
        resources = parse_resources(row["resources"])
        records = labels(row["recorded"])
        claims, withheld = row["claims"], row["withheld"]
        if (
            type(claims) is not int
            or claims < 0
            or (withheld is not None and not isinstance(withheld, str))
        ):
            raise IntegrityError("invalid coverage or withholding reason")
        if name in steps or not profiles or set(profiles) - {"smoke", "full", "tests"}:
            raise IntegrityError("invalid step identity or profiles")
        if withheld is None and (not producers or not answers):
            raise IntegrityError("empty producer or comparison registration")
        if withheld is not None and (
            producers or answers or records or resources or claims
        ):
            raise IntegrityError("withheld step must have no executable configuration")
        steps[name] = Step(
            name, profiles, producers, records, resources, answers, claims, withheld
        )
    if not steps:
        raise IntegrityError("no registered steps")
    return steps


def collect(
    step: Step, source: Snapshot, records: dict[str, Entry]
) -> dict[str, Entry]:
    selected = {name: records[name] for name in step.recorded}
    if len(selected) != len(step.recorded):
        raise IntegrityError("duplicate recorded member")
    fixed = read_json(source.entries["FIXED_RECORDS.json"].data)
    if not isinstance(fixed, dict):
        raise IntegrityError("invalid recorded schema registry")
    for name, wanted in fixed.items():
        if name in selected and digest(selected[name].data) != wanted:
            raise IntegrityError("recorded schema differs from the source-bound pin")
    for name, relative in (
        *step.resources,
        *((p.path, p.path) for p in step.producers),
        (GUARD, GUARD),
    ):
        if relative in selected:
            raise IntegrityError("duplicate producer or overlapping staged path")
        selected[relative] = source.entries[name]
    forbidden = {path for a in step.answers for path in (a.output, a.comparand)}
    if any(
        name == x or name.startswith(x + "/") or x.startswith(name + "/")
        for name in selected
        for x in forbidden
    ):
        raise IntegrityError("producer inputs overlap answers or outputs")
    return selected


def fresh_file(path: Path, size: int) -> bytes:
    fd = open_root(path.parent)
    try:
        return read_member(fd, path.name, size, 0o644)
    finally:
        os.close(fd)


def produce(step: Step, selected: dict[str, Entry]) -> dict[str, bytes]:
    with tempfile.TemporaryDirectory(prefix="ambient-authority-replay-") as name:
        root = Path(name)
        for path, entry in selected.items():
            stage(root, path, entry)
        for check in step.answers:
            (root / check.output).parent.mkdir(parents=True, exist_ok=True)
        env = {
            "PATH": os.defpath,
            "LANG": "C.UTF-8",
            "TZ": "UTC",
            "AMBIENT_AUTHORITY_ROOT": str(root),
        }
        for producer in step.producers:
            result = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-B",
                    str(root / GUARD),
                    str(root / producer.path),
                    *producer.arguments,
                ],
                cwd=root,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=30,
                umask=0o022,
                check=False,
            )
            if result.returncode:
                raise IntegrityError(f"producer failed with exit {result.returncode}")
        outputs = {
            a.output: fresh_file(root / a.output, 8 * 1024 * 1024) for a in step.answers
        }
        for path, entry in selected.items():
            fd = open_root((root / path).parent)
            try:
                after = read_member(fd, (root / path).name, len(entry.data), entry.mode)
            finally:
                os.close(fd)
            if after != entry.data:
                raise IntegrityError("producer changed its staged inputs")
    return outputs


def run_step(
    step: Step, source: Snapshot, inputs: Snapshot | None
) -> tuple[Status, str]:
    if step.withheld is not None:
        return "BLOCKED", step.withheld
    records = {} if inputs is None else inputs.entries
    if records.keys() & source.entries.keys():
        return "FAIL", "recorded input overlaps reader source"
    if any(name not in records for name in step.recorded):
        return "BLOCKED", "required recorded input is absent"
    if any(
        a.comparand not in records and a.comparand not in source.entries
        for a in step.answers
    ):
        return "BLOCKED", "required frozen comparand is absent"
    try:
        results = produce(step, collect(step, source, records))
        for check in step.answers:
            expected = (
                source.entries.get(check.comparand) or records[check.comparand]
            ).data
            if digest(expected) != check.sha256:
                return "FAIL", "frozen comparand differs from the source-bound pin"
            if not results[check.output] or results[check.output] != expected:
                return "FAIL", "recorded output differs from the frozen comparand"
    except subprocess.TimeoutExpired:
        return "FAIL", "producer timed out"
    except (IntegrityError, OSError, KeyError) as exc:
        return "FAIL", (
            str(exc)
            if isinstance(exc, IntegrityError)
            else "invalid or missing producer files"
        )
    return "PASS", f"{len(step.answers)} byte-identical output(s)"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-sha256", required=True)
    parser.add_argument("--inputs", type=Path)
    parser.add_argument("--inputs-sha256")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--verify", action="store_true")
    mode.add_argument("--list", action="store_true")
    mode.add_argument("--profile", choices=("smoke", "full", "tests"))
    args = parser.parse_args()
    try:
        if bool(args.inputs) != bool(args.inputs_sha256):
            raise IntegrityError(
                "supply both the recorded input tree and its companion pin"
            )
        source = Snapshot.load(Path(__file__).absolute().parents[1], args.source_sha256)
        steps = load_steps(source)
        inputs = Snapshot.load(args.inputs, args.inputs_sha256) if args.inputs else None
        if args.verify:
            print("Verified complete reader and supplied input inventories")
            return 0
        if args.list:
            for step in steps.values():
                print(f"{step.name}: {', '.join(step.profiles)}")
            return 0
        hits = []
        count = 0
        for step in steps.values():
            if args.profile in step.profiles:
                status, message = run_step(step, source, inputs)
                print(f"{status}: {step.name} — {message}")
                hits.append(status)
                if status == "PASS":
                    count += step.claims
        if not hits:
            raise IntegrityError("profile has no steps")
        print(f"Qualified claim scope: {count}/177 (recorded analysis only)")
        return int(any(s != "PASS" for s in hits))
    except FileNotFoundError:
        print("BLOCKED: a pinned source or input tree is missing", file=sys.stderr)
        return 1
    except (ValueError, OSError, KeyError) as exc:
        reason = (
            str(exc) if isinstance(exc, IntegrityError) else "invalid plan or inventory"
        )
        print(f"FAIL: {reason}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
