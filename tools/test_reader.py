# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is licensed under the MIT license found in the
# LICENSE file in the root directory of this source tree.

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from typing import ClassVar

from .inventory import digest, Entry, IntegrityError, read_json, Snapshot
from .replay import collect, load_steps, run_step


class RecordedReaderTest(unittest.TestCase):
    reader_root: ClassVar[Path | None] = None

    def setUp(self) -> None:
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.tree = self.work / "tree"
        self.tree.mkdir(mode=0o755)
        self.record = self.tree / "record.json"
        self.record.write_bytes(b'{"test":1}\n')
        self.record.chmod(0o644)
        self.row = self.member("record.json", self.record.read_bytes())
        self.pin = self.write_manifest(self.tree, [self.row], [])
        root = self.reader_root or Path(__file__).absolute().parents[1]
        self.source = Snapshot.load(root, digest((root / "TREE.json").read_bytes()))
        self.steps = load_steps(self.source)
        self.fixture = self.steps["reference-host-fixture"]

    @staticmethod
    def member(path: str, value: bytes, mode: int = 0o644) -> dict[str, str | int]:
        return {
            "path": path,
            "type": "file",
            "mode": f"{mode:04o}",
            "size": len(value),
            "sha256": digest(value),
        }

    @staticmethod
    def write_manifest(
        root: Path, rows: list[dict[str, str | int]], dirs: list[str]
    ) -> str:
        raw = json.dumps({"version": 1, "files": rows, "directories": dirs}).encode()
        path = root / "TREE.json"
        path.write_bytes(raw)
        path.chmod(0o644)
        return digest(raw)

    def repin(self, modifications: dict[str, Entry]) -> Snapshot:
        root = self.work / "repin"
        root.mkdir(mode=0o755)
        dirs = set()
        rows = []
        for name, entry in sorted((self.source.entries | modifications).items()):
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            dirs.update(
                str(p.relative_to(root)) for p in path.parents if root in p.parents
            )
            path.write_bytes(entry.data)
            path.chmod(entry.mode)
            rows.append(self.member(name, entry.data, entry.mode))
        return Snapshot.load(root, self.write_manifest(root, rows, sorted(dirs)))

    def test_actual_fixture_produces_both_outputs(self) -> None:
        self.assertEqual(
            run_step(self.fixture, self.source, None),
            ("PASS", "2 byte-identical output(s)"),
        )

    def test_coherently_repinned_input_fails_science_check(self) -> None:
        name = "fixture/rep1.json"
        row = json.loads(self.source.entries[name].data)
        item = row["probes"][0]["canary"]["PLAIN_NONSECRET"]
        item["match"] = not item["match"]
        replacement = self.repin({name: Entry(0o644, json.dumps(row).encode())})
        self.assertEqual(
            run_step(self.fixture, replacement, None),
            ("FAIL", "recorded output differs from the frozen comparand"),
        )

    def test_repinned_comparand_cannot_change_source_bound_hash(self) -> None:
        name = self.fixture.answers[0].comparand
        replacement = self.repin({name: Entry(0o644, b"{}")})
        self.assertEqual(
            run_step(self.fixture, replacement, None),
            ("FAIL", "frozen comparand differs from the source-bound pin"),
        )

    def test_missing_input_blocks(self) -> None:
        self.assertEqual(
            run_step(self.steps["recorded-host-summary"], self.source, None),
            ("BLOCKED", "required recorded input is absent"),
        )

    def test_withheld_has_no_producer(self) -> None:
        for name in ("corpus-census", "additional-security-analyses"):
            self.assertEqual(self.steps[name].producers, ())
            self.assertEqual(
                run_step(self.steps[name], self.source, None)[0], "BLOCKED"
            )

    def test_output_and_comparand_not_staged(self) -> None:
        for value in (
            self.fixture.answers[0].output,
            self.fixture.answers[0].comparand,
        ):
            modified = replace(
                self.fixture,
                resources=self.fixture.resources + (("fixture/rep1.json", value),),
            )
            with self.assertRaisesRegex(IntegrityError, "overlap answers or outputs"):
                collect(modified, self.source, {})

    def test_manifest_does_not_reopen_mutable_input(self) -> None:
        verified = Snapshot.load(self.tree, self.pin)
        self.record.write_bytes(b'{"test":2}\n')
        self.assertEqual(verified.entries["record.json"].data, b'{"test":1}\n')
        with self.assertRaisesRegex(IntegrityError, "size or hash mismatch"):
            Snapshot.load(self.tree, self.pin)

    def test_wrong_manifest_pin_rejected(self) -> None:
        with self.assertRaisesRegex(IntegrityError, "expected pin"):
            Snapshot.load(self.tree, "a" * 64)

    def test_duplicate_or_empty_members_rejected(self) -> None:
        with self.assertRaisesRegex(IntegrityError, "empty or oversized"):
            Snapshot.load(self.tree, self.write_manifest(self.tree, [], []))
        with self.assertRaisesRegex(IntegrityError, "duplicate or self-referencing"):
            Snapshot.load(
                self.tree, self.write_manifest(self.tree, [self.row, self.row], [])
            )

    def test_duplicate_json_keys_rejected(self) -> None:
        with self.assertRaisesRegex(IntegrityError, "duplicate JSON key"):
            read_json(b'{"id":"first","id":"last"}')

    def test_git_and_cache_and_traversal_declarations_rejected(self) -> None:
        for name in (
            ".git/config",
            "nested/.git/x",
            "__pycache__/x",
            "file.pyc",
            "../x",
            "./x",
            "/root",
        ):
            with self.subTest(path=name):
                pin = self.write_manifest(self.tree, [self.row | {"path": name}], [])
                with self.assertRaisesRegex(IntegrityError, "noncanonical or reserved"):
                    Snapshot.load(self.tree, pin)

    def test_undeclared_git_directory_and_missing_file_rejected(self) -> None:
        metadata = self.tree / ".git"
        metadata.mkdir()
        (metadata / "dangling").symlink_to(self.work / "absent")
        with self.assertRaisesRegex(IntegrityError, "missing or undeclared"):
            Snapshot.load(self.tree, self.pin)
        (metadata / "dangling").unlink()
        metadata.rmdir()
        self.record.unlink()
        with self.assertRaisesRegex(IntegrityError, "missing or undeclared"):
            Snapshot.load(self.tree, self.pin)

    def test_file_modes_and_links_rejected(self) -> None:
        self.record.chmod(0o600)
        with self.assertRaisesRegex(IntegrityError, "wrong file type"):
            Snapshot.load(self.tree, self.pin)
        self.record.chmod(0o644)
        extra = self.work / "linked"
        os.link(self.record, extra)
        with self.assertRaisesRegex(IntegrityError, "wrong file type"):
            Snapshot.load(self.tree, self.pin)
        self.record.unlink()
        self.record.symlink_to(extra)
        with self.assertRaises(OSError):
            Snapshot.load(self.tree, self.pin)

    def test_network_and_process_guard(self) -> None:
        guard = self.work / "run_recorded.py"
        guard.write_bytes(self.source.entries["tools/run_recorded.py"].data)
        script = self.work / "check.py"
        script.write_text(
            """
import os
import socket
import subprocess

for operation in (
    lambda: socket.socket(socket.AF_INET),
    lambda: socket.socket(socket.AF_INET6),
    lambda: socket.getaddrinfo('localhost', 0),
    lambda: subprocess.run(['/bin/false']),
):
    try:
        operation()
    except PermissionError:
        continue
    raise AssertionError('outside operation allowed')
with socket.socket(socket.AF_UNIX):
    pass
"""
        )
        proc = subprocess.run(
            [sys.executable, "-I", "-B", str(guard), str(script)],
            capture_output=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr.decode())
