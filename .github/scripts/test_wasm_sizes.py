"""The wasm32 slices' size record (#96): the slice table read, a module measured, a record written."""

import gzip
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
import unittest.mock
from contextlib import redirect_stderr, redirect_stdout

sys.path.insert(0, os.path.dirname(__file__))

import wasm_sizes  # noqa: E402

# A planted module of known length: the wasm header (magic and version 1) and 4,088 bytes of
# a repeating pattern, 4,096 bytes in all.
HEADER = b"\0asm\x01\x00\x00\x00"
BODY = bytes(range(256)) * 15 + bytes(range(248))
PLANTED = HEADER + BODY

TABLE = {
    "schema": 1,
    "slices": [
        {"name": "combined", "features": "auth,wallet,transaction,overlay,socketio,wasm"},
        {"name": "chaintracks", "features": "block"},
    ],
}


def table_file(directory: str, data) -> Path:
    path = Path(directory) / "wasm-budgets.json"
    path.write_text(json.dumps(data) if not isinstance(data, str) else data, encoding="utf-8")
    return path


class Sizes(unittest.TestCase):
    def test_a_planted_module_of_known_length_is_measured_raw_and_gzip_9(self):
        self.assertEqual(len(PLANTED), 4096)
        raw, packed = wasm_sizes.sizes(PLANTED)
        self.assertEqual(raw, 4096)
        self.assertEqual(packed, len(gzip.compress(PLANTED, compresslevel=9, mtime=0)))
        self.assertLess(packed, raw)
        # the same module gives the same count: no time and no name in the gzip header
        self.assertEqual(wasm_sizes.sizes(PLANTED), (raw, packed))

    def test_bytes_that_are_no_wasm_module_are_refused(self):
        for bad in (b"", HEADER[:7], b"\x7fELF" + BODY, b"PK\x03\x04" + BODY):
            with self.subTest(bad=bad[:8]):
                with self.assertRaises(wasm_sizes.SizeError):
                    wasm_sizes.sizes(bad)

    def test_the_record_carries_the_slice_the_sizes_the_commit_and_the_compiler(self):
        rec = wasm_sizes.record(TABLE["slices"][1], PLANTED, "a" * 40, "rustc 1.100.1 (x 2026-11-01)")
        self.assertEqual(rec["schema"], 1)
        self.assertEqual(rec["commit"], "a" * 40)
        self.assertEqual(rec["rustc"], "rustc 1.100.1 (x 2026-11-01)")
        self.assertEqual(rec["target"], "wasm32-unknown-unknown")
        [entry] = rec["slices"]
        self.assertEqual(entry["name"], "chaintracks")
        self.assertEqual(entry["features"], "block")
        self.assertEqual(entry["raw_bytes"], 4096)
        self.assertEqual(entry["gzip_bytes"], wasm_sizes.sizes(PLANTED)[1])

    def test_the_record_door_writes_wasm_sizes_json_and_prints_one_line(self):
        with tempfile.TemporaryDirectory() as d:
            budgets = table_file(d, TABLE)
            module = Path(d) / "bsv_rs.wasm"
            module.write_bytes(PLANTED)
            out = Path(d) / "out" / "wasm-sizes.json"
            printed = io.StringIO()
            with unittest.mock.patch.object(wasm_sizes, "commit_of", return_value="b" * 40), \
                    unittest.mock.patch.object(wasm_sizes, "rustc_version", return_value="rustc 9"), \
                    redirect_stdout(printed):
                code = wasm_sizes.main(
                    ["--budgets", str(budgets), "record", "chaintracks", str(module), "--out", str(out)]
                )
            self.assertEqual(code, 0)
            rec = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(rec["slices"][0]["raw_bytes"], 4096)
            self.assertEqual(rec["commit"], "b" * 40)
            gz = wasm_sizes.sizes(PLANTED)[1]
            self.assertEqual(
                printed.getvalue(),
                f"chaintracks: 4096 bytes, {gz} bytes gzip -9 (release cdylib, dead code retained)\n",
            )


class Table(unittest.TestCase):
    def test_the_repository_table_reads(self):
        names = [s["name"] for s in wasm_sizes.load_slices()]
        self.assertEqual(names[0], "combined")
        self.assertEqual(len(names), len(set(names)))

    def test_names_and_features_are_read_from_the_file(self):
        with tempfile.TemporaryDirectory() as d:
            budgets = table_file(d, TABLE)
            printed = io.StringIO()
            with redirect_stdout(printed):
                self.assertEqual(wasm_sizes.main(["--budgets", str(budgets), "names"]), 0)
                self.assertEqual(wasm_sizes.main(["--budgets", str(budgets), "features", "chaintracks"]), 0)
            self.assertEqual(printed.getvalue(), "combined\nchaintracks\nblock\n")

    def test_an_unknown_slice_fails_with_one_line(self):
        with tempfile.TemporaryDirectory() as d:
            budgets = table_file(d, TABLE)
            err = io.StringIO()
            with redirect_stderr(err), redirect_stdout(io.StringIO()):
                self.assertEqual(wasm_sizes.main(["--budgets", str(budgets), "features", "monitor"]), 1)
            self.assertIn("no slice named `monitor`", err.getvalue())

    def test_a_malformed_table_is_refused(self):
        bad = {
            "no schema": {"slices": TABLE["slices"]},
            "a second schema": {"schema": 2, "slices": TABLE["slices"]},
            "no slices": {"schema": 1, "slices": []},
            "a name twice": {"schema": 1, "slices": [TABLE["slices"][1], TABLE["slices"][1]]},
            "an empty feature": {"schema": 1, "slices": [{"name": "a", "features": "block,"}]},
            "a feature with a space": {"schema": 1, "slices": [{"name": "a", "features": "block, wasm"}]},
            "a key beside the two": {
                "schema": 1,
                "slices": [{"name": "a", "features": "block", "ceiling": 1}],
            },
            "not json": "{",
        }
        for label, data in bad.items():
            with self.subTest(label):
                with tempfile.TemporaryDirectory() as d:
                    with self.assertRaises(wasm_sizes.SizeError):
                        wasm_sizes.load_slices(table_file(d, data))


class Build(unittest.TestCase):
    def test_the_build_command_is_the_release_cdylib_with_dead_code_kept(self):
        cmd = wasm_sizes.build_command("block")
        self.assertEqual(cmd[:2], ["cargo", "rustc"])
        for flag in ("--release", "--lib", "--no-default-features"):
            self.assertIn(flag, cmd)
        self.assertEqual(cmd[cmd.index("--crate-type") + 1], "cdylib")
        self.assertEqual(cmd[cmd.index("--target") + 1], "wasm32-unknown-unknown")
        self.assertEqual(cmd[cmd.index("--features") + 1], "block")
        self.assertEqual(cmd[cmd.index("--") :], ["--", "-C", "link-dead-code=yes", "-C", "opt-level=s"])

    def test_the_artifact_is_the_one_wasm_cargo_reports_for_this_crate(self):
        mine = {
            "reason": "compiler-artifact",
            "target": {"name": "bsv_rs", "kind": ["cdylib"]},
            "filenames": ["/t/wasm32-unknown-unknown/release/bsv_rs.wasm"],
        }
        dep = {
            "reason": "compiler-artifact",
            "target": {"name": "k256", "kind": ["lib"]},
            "filenames": ["/t/release/deps/libk256.rlib"],
        }
        messages = "\n".join([json.dumps(dep), "not json", json.dumps(mine), json.dumps({"reason": "build-finished"})])
        self.assertEqual(
            wasm_sizes.artifact_of(messages), Path("/t/wasm32-unknown-unknown/release/bsv_rs.wasm")
        )
        with self.assertRaises(wasm_sizes.SizeError):
            wasm_sizes.artifact_of(json.dumps(dep))


if __name__ == "__main__":
    unittest.main()
