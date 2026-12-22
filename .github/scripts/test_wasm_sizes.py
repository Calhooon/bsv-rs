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


def leb(value: int) -> bytes:
    return wasm_sizes.leb_bytes(value)


def section(sid: int, payload: bytes) -> bytes:
    return bytes([sid]) + leb(len(payload)) + payload


def text(value: str) -> bytes:
    raw = value.encode()
    return leb(len(raw)) + raw


# Three defined functions after one imported one (indexes 1, 2 and 3), their bodies 5, 4 and
# 6 bytes with their size prefixes; function 2 is a wasm-bindgen description.
BODIES = [b"\x04\x00\x01\x01\x0b", b"\x03\x00\x01\x0b", b"\x05\x00\x01\x01\x01\x0b"]
NAMES = {
    1: "_RNvNtCs1a2b_6bsv_rs3key4sign",
    2: "__wbindgen_describe_probe",
    3: "_ZN4core3fmt5write17h0123456789abcdefE",
}
DATA = b"\x01\x00\x41\x00\x0b\x03abc"


def planted_probe(exports=("probe_key_sign",)) -> bytes:
    names = leb(len(NAMES)) + b"".join(leb(i) + text(n) for i, n in NAMES.items())
    name_section = text("name") + b"\x01" + leb(len(names)) + names
    # beside the functions, a memory exported under a `probe_` name: no function, so never a door
    export_section = (
        leb(len(exports) + 1)
        + b"".join(text(e) + b"\x00" + leb(1) for e in exports)
        + text("probe_memory")
        + b"\x02"
        + leb(0)
    )
    return HEADER + b"".join(
        [
            section(1, b"\x01\x60\x00\x00"),
            section(2, b"\x01" + text("m") + text("f") + b"\x00\x00"),
            section(3, b"\x03\x00\x00\x00"),
            section(5, b"\x01\x00\x01"),
            section(7, export_section),
            section(10, leb(3) + b"".join(BODIES)),
            section(11, DATA),
            section(0, name_section),
            section(0, text("producers") + b"\x00"),
        ]
    )


class Reach(unittest.TestCase):
    def test_numbers_read_back_as_written(self):
        for value in (0, 1, 127, 128, 300, 2**32 - 1, 2**63):
            self.assertEqual(wasm_sizes.leb128(leb(value) + b"\xff", 0), (value, len(leb(value))))
        with self.assertRaises(wasm_sizes.SizeError):
            wasm_sizes.leb128(b"\x80\x80", 0)

    def test_the_deployed_module_drops_custom_sections_and_empties_descriptions(self):
        module = planted_probe()
        shipped, bodies, names, removed = wasm_sizes.deployed(module)
        self.assertEqual(names, NAMES)
        self.assertEqual(bodies, {1: 5, 2: 3, 3: 6})
        self.assertEqual(removed, 4 - 3)
        kept = [sid for sid, _n, _p in wasm_sizes.sections(shipped)]
        self.assertEqual(kept, [1, 2, 3, 5, 7, 10, 11])
        code = [p for sid, _n, p in wasm_sizes.sections(shipped) if sid == 10][0]
        self.assertEqual(code, leb(3) + BODIES[0] + wasm_sizes.EMPTY_BODY + BODIES[2])

    def test_every_byte_of_the_deployed_module_is_on_one_line(self):
        shipped, lines, _removed = wasm_sizes.attribution(planted_probe())
        self.assertEqual(sum(e["bytes"] for e in lines), len(shipped))
        by = {e["crate"]: e for e in lines}
        self.assertEqual(by["bsv_rs"]["bytes"], 5)
        self.assertEqual(by["[wasm-bindgen]"]["bytes"], 3)
        self.assertEqual(by["core"]["bytes"], 6)
        self.assertEqual(by["[data segments]"]["bytes"], len(DATA))
        self.assertEqual([e["bytes"] for e in lines], sorted((e["bytes"] for e in lines), reverse=True))

    def test_a_function_is_counted_for_the_crate_of_its_path(self):
        cases = {
            "_RNvNtCs1a2b_6bsv_rs3key4sign": "bsv_rs",
            "_RINvNtCs9_4core3ptr9drop_glueNtCs1_6bsv_rs3KeyE": "core",
            "_RNvXs_NtCsx_4k25611arithmeticNtB4_6ScalarNtNtCsy_4core3ops3Add3add": "k256",
            "_RNvMNtCsa_5alloc3vecINtB2_3VecpE4push": "alloc",
            "_RNvYNtCs1_6bsv_rs3KeyNtNtCs2_4core3fmt5Debug3fmt": "bsv_rs",
            "_ZN4core3fmt5write17h0123456789abcdefE": "core",
            "_ZN104_$LT$bsv_rs..Key$u20$as$u20$core..fmt..Debug$GT$3fmt17h0123456789abcdefE": "bsv_rs",
            "__wbindgen_malloc": "[wasm-bindgen]",
            "probe_key_sign": "[probe]",
            "memcpy": "[unmangled]",
            "": "[unnamed]",
            "_RZZ": "[unparsed]",
            # a trait method on a basic type (`a`, i8): the trait's crate
            "_RNvYaNtNtNtCs3FMGdE7JSIb_12wasm_bindgen7convert6traits11FromWasmAbi12try_from_abiCs3jcSoUVg3Qr_6js_sys": "wasm_bindgen",
            # a trait method on a reference: to a path, the type's crate; to a basic type, the trait's
            "_RNvYRNtCs1_6bsv_rs3KeyNtNtCs2_4core3fmt7Display3fmt": "bsv_rs",
            "_RNvYReNtNtCs2_4core3fmt7Display3fmt": "core",
            "_ZN98_$LT$$RF$mut$u20$serde_json..de..Deserializer$LT$R$GT$$u20$as$u20$serde_core..de..Deserializer$GT$15deserialize_str17h3e5bd02c7972b8d5E": "serde_json",
            "_ZN44_$LT$$RF$T$u20$as$u20$core..fmt..Display$GT$3fmt17h4f3e6bafdb5651c5E": "core",
            "_ZN45_$LT$u8$u20$as$u20$core..fmt..Display$GT$3fmt17h4f3e6bafdb5651c5E": "core",
            # a punycode identifier (`u`): its encoded text
            "_RNvCs1_u4_abcd3foo": "abcd",
            # the probe's own functions, v0 and legacy, are the `[probe]` line
            "_RNvNtCs1_17bsv_rs_wasm_probe4door8key_sign": "[probe]",
            "_ZN17bsv_rs_wasm_probe4door8key_sign17h0123456789abcdefE": "[probe]",
        }
        for name, crate in cases.items():
            with self.subTest(name=name):
                self.assertEqual(wasm_sizes.crate_of(name), crate)

    def test_the_doors_a_slice_exports_follow_the_probes_features(self):
        combined = wasm_sizes.expected_exports("auth,wallet,transaction,overlay,socketio,wasm")
        chaintracks = wasm_sizes.expected_exports("block")
        self.assertEqual(
            chaintracks, {"probe_key_sign", "probe_block_header", *wasm_sizes.PROBE_BUFFER}
        )
        self.assertLess(chaintracks, combined)
        self.assertIn("probe_socketio_decode", combined)
        self.assertNotIn("probe_socketio_decode", wasm_sizes.expected_exports("auth,wasm"))
        self.assertIn("probe_transaction_parse", wasm_sizes.expected_exports("overlay"))
        # the reader of a BEEF reaches no door that verifies, and every slice above it still does
        self.assertEqual(
            wasm_sizes.expected_exports("wallet"),
            {"probe_key_sign", "probe_beef_read", *wasm_sizes.PROBE_BUFFER},
        )
        for features in ("overlay", "auth,socketio,wasm", "wallet,auth,transaction,wasm"):
            self.assertLessEqual(
                {"probe_transaction_verify", "probe_wallet_wire", "probe_wallet_signature"},
                wasm_sizes.expected_exports(features),
            )
        with self.assertRaises(wasm_sizes.SizeError):
            wasm_sizes.expected_exports("storage")

    def test_the_probe_forwards_every_feature_a_slice_names(self):
        forwarded = set(wasm_sizes.probe_implications())
        # `signer` is the probe's own group of doors, no feature of the library
        self.assertEqual(forwarded, {*wasm_sizes.PROBE_FEATURES, "signer"})
        for s in wasm_sizes.load_slices():
            self.assertLessEqual(set(s["features"].split(",")), forwarded, s["name"])

    def test_a_module_that_exports_other_doors_is_refused(self):
        slice_ = {"name": "chaintracks", "features": "block"}
        right = ("probe_key_sign", "probe_block_header", *wasm_sizes.PROBE_BUFFER)
        wasm_sizes.check_exports(slice_, planted_probe(right))
        for exports in (right[1:], right + ("probe_wallet_wire",)):
            with self.subTest(exports=exports):
                with self.assertRaises(wasm_sizes.SizeError):
                    wasm_sizes.check_exports(slice_, planted_probe(exports))

    def test_a_memory_export_is_no_door(self):
        right = ("probe_key_sign", "probe_block_header", *wasm_sizes.PROBE_BUFFER)
        module = planted_probe(right)
        self.assertEqual(wasm_sizes.exported_functions(module), set(right))
        wasm_sizes.check_exports({"name": "chaintracks", "features": "block"}, module)

    def test_the_reach_door_refuses_a_module_that_exports_other_doors(self):
        with tempfile.TemporaryDirectory() as d:
            budgets = table_file(d, TABLE)
            wasm = Path(d) / "probe.wasm"
            wasm.write_bytes(planted_probe(("probe_key_sign", *wasm_sizes.PROBE_BUFFER)))
            out = Path(d) / "wasm-sizes.json"
            err = io.StringIO()
            with unittest.mock.patch.object(wasm_sizes, "commit_of", return_value="e" * 40), \
                    unittest.mock.patch.object(wasm_sizes, "rustc_version", return_value="rustc 9"), \
                    redirect_stdout(io.StringIO()), redirect_stderr(err):
                code = wasm_sizes.main(["--budgets", str(budgets), "reach", "chaintracks", str(wasm), "--out", str(out)])
            self.assertNotEqual(code, 0)
            self.assertFalse(out.exists())
            self.assertIn("missing probe_block_header", err.getvalue())

    def test_the_probe_artifact_is_the_probe_crates_one_wasm(self):
        def message(name, files):
            return json.dumps(
                {"reason": "compiler-artifact", "target": {"name": name, "kind": ["cdylib"]}, "filenames": files}
            )

        probe = message(wasm_sizes.PROBE_CRATE, ["/t/release/bsv_rs_wasm_probe.wasm"])
        library = message("bsv_rs", ["/t/release/bsv_rs.wasm"])
        self.assertEqual(
            wasm_sizes.probe_artifact_of("\n".join([library, "not json", probe])),
            Path("/t/release/bsv_rs_wasm_probe.wasm"),
        )
        for messages in (
            library,
            message(wasm_sizes.PROBE_CRATE, ["/t/a/bsv_rs_wasm_probe.wasm", "/t/b/bsv_rs_wasm_probe.wasm"]),
        ):
            with self.subTest(messages=messages[:60]):
                with self.assertRaises(wasm_sizes.SizeError):
                    wasm_sizes.probe_artifact_of(messages)

    def test_a_truncated_module_is_refused(self):
        module = planted_probe()
        for cut in (len(module) - 1, 12):
            with self.subTest(cut=cut):
                with self.assertRaises(wasm_sizes.SizeError):
                    wasm_sizes.sections(module[:cut])
        code = leb(2) + BODIES[0] + BODIES[1][:-1]
        with self.assertRaises(wasm_sizes.SizeError):
            wasm_sizes.code_bodies(code)

    def test_the_record_given_is_refused_unless_it_is_one_slice_of_this_schema(self):
        slice_ = TABLE["slices"][1]
        entry, _attr = wasm_sizes.reach(slice_, planted_probe(), "c" * 40, "rustc 9")
        measured = wasm_sizes.record(slice_, PLANTED, "c" * 40, "rustc 9")
        other_schema = {**measured, "schema": 2}
        two = {**measured, "slices": measured["slices"] * 2}
        for bad in (other_schema, two):
            with self.subTest(bad=bad["schema"]):
                with self.assertRaises(wasm_sizes.SizeError):
                    wasm_sizes.merge_reach(slice_, entry, bad, "c" * 40, "rustc 9")

    def test_the_printed_lines_are_the_size_and_the_leading_crates(self):
        slice_ = TABLE["slices"][1]
        entry, attr = wasm_sizes.reach(slice_, planted_probe(), "c" * 40, "rustc 9")
        rec = wasm_sizes.merge_reach(slice_, entry, None, "c" * 40, "rustc 9")
        lines = wasm_sizes.reach_lines(rec, attr, top=2)
        self.assertEqual(len(lines), 3)
        self.assertTrue(lines[0].startswith(f"chaintracks: {entry['probe_raw_bytes']} bytes"))
        for printed, e in zip(lines[1:], attr["crates"][:2]):
            self.assertTrue(printed.endswith(e["crate"]), printed)
            self.assertIn(str(e["bytes"]), printed)

    def test_the_probes_size_goes_beside_the_records_of_the_same_slice_and_commit(self):
        slice_ = TABLE["slices"][1]
        entry, attr = wasm_sizes.reach(slice_, planted_probe(), "c" * 40, "rustc 9")
        shipped, _lines, _removed = wasm_sizes.attribution(planted_probe())
        self.assertEqual(entry, {"probe_raw_bytes": len(shipped), "probe_gzip_bytes": wasm_sizes.sizes(shipped)[1]})
        self.assertEqual(attr["raw_bytes"], len(shipped))
        measured = wasm_sizes.record(slice_, PLANTED, "c" * 40, "rustc 9")
        merged = wasm_sizes.merge_reach(slice_, entry, measured, "c" * 40, "rustc 9")
        self.assertEqual(merged["slices"][0]["raw_bytes"], 4096)
        self.assertEqual(merged["slices"][0]["probe_raw_bytes"], len(shipped))
        self.assertEqual(merged["probe_artifact"], wasm_sizes.PROBE_ARTIFACT)
        alone = wasm_sizes.merge_reach(slice_, entry, None, "c" * 40, "rustc 9")
        self.assertNotIn("raw_bytes", alone["slices"][0])
        for other in (wasm_sizes.record(TABLE["slices"][0], PLANTED, "c" * 40, "x"),
                      wasm_sizes.record(slice_, PLANTED, "d" * 40, "x")):
            with self.assertRaises(wasm_sizes.SizeError):
                wasm_sizes.merge_reach(slice_, entry, other, "c" * 40, "rustc 9")

    def test_the_reach_door_writes_both_files_and_prints_the_leading_lines(self):
        with tempfile.TemporaryDirectory() as d:
            budgets = table_file(d, TABLE)
            wasm = Path(d) / "probe.wasm"
            wasm.write_bytes(planted_probe(("probe_key_sign", "probe_block_header", *wasm_sizes.PROBE_BUFFER)))
            out = Path(d) / "out" / "wasm-sizes.json"
            attr = Path(d) / "out" / "wasm-attribution.json"
            printed = io.StringIO()
            with unittest.mock.patch.object(wasm_sizes, "commit_of", return_value="e" * 40), \
                    unittest.mock.patch.object(wasm_sizes, "rustc_version", return_value="rustc 9"), \
                    redirect_stdout(printed):
                code = wasm_sizes.main(
                    ["--budgets", str(budgets), "reach", "chaintracks", str(wasm),
                     "--out", str(out), "--attribution", str(attr)]
                )
            self.assertEqual(code, 0)
            rec = json.loads(out.read_text(encoding="utf-8"))
            lines = json.loads(attr.read_text(encoding="utf-8"))
            self.assertEqual(rec["slices"][0]["probe_raw_bytes"], lines["raw_bytes"])
            self.assertEqual(sum(e["bytes"] for e in lines["crates"]), lines["raw_bytes"])
            self.assertTrue(printed.getvalue().startswith("chaintracks: "))

    def test_the_probe_is_built_for_wasm32_with_the_slices_features(self):
        cmd = wasm_sizes.probe_command("overlay,wasm")
        self.assertEqual(cmd[:2], ["cargo", "build"])
        self.assertIn("--release", cmd)
        self.assertEqual(cmd[cmd.index("--target") + 1], "wasm32-unknown-unknown")
        self.assertEqual(cmd[cmd.index("--features") + 1], "overlay,wasm")
        self.assertTrue(cmd[cmd.index("--manifest-path") + 1].endswith("tools/wasm-probe/Cargo.toml"))


TABLE_FEATURES = {"combined": "auth,wallet,transaction,overlay,socketio,wasm", "chaintracks": "block"}
RUSTC = "rustc 1.100.1 (20ddd0171 2026-11-25)"
RECORDED = {"probe_raw_bytes": 200000, "probe_gzip_bytes": 60000}


def run_folder(directory: str, name: str, raw: int, packed: int, crates: dict, rustc: str = RUSTC,
               commit: str = "c" * 40) -> None:
    """A slice's size artifacts as `gh run download` writes them, under `directory`."""
    base = Path(directory) / f"wasm-sizes-{name}"
    base.mkdir(parents=True, exist_ok=True)
    features = {"combined": TABLE_FEATURES["combined"], "chaintracks": TABLE_FEATURES["chaintracks"]}[name]
    sizes = {
        "schema": 1, "commit": commit, "rustc": rustc, "target": "wasm32-unknown-unknown",
        "slices": [{"name": name, "features": features, "raw_bytes": 1, "gzip_bytes": 1,
                    "probe_raw_bytes": raw, "probe_gzip_bytes": packed}],
    }
    attr = {
        "schema": 1, "commit": commit, "rustc": rustc, "slice": name, "features": features,
        "raw_bytes": raw,
        "crates": [{"crate": c, "bytes": b, "functions": 1} for c, b in crates.items()],
    }
    (base / "wasm-sizes.json").write_text(json.dumps(sizes), encoding="utf-8")
    (base / "wasm-attribution.json").write_text(json.dumps(attr), encoding="utf-8")


def recorded_table(directory: str) -> Path:
    """A slice table whose ceilings `ceilings` wrote from a planted run of both slices."""
    run = Path(directory) / "run"
    run_folder(str(run), "combined", RECORDED["probe_raw_bytes"], RECORDED["probe_gzip_bytes"],
               {"bsv_rs": 150000, "core": 50000})
    run_folder(str(run), "chaintracks", 1000, 500, {"bsv_rs": 1000})
    budgets = table_file(directory, TABLE)
    with redirect_stdout(io.StringIO()):
        code = wasm_sizes.main(["--budgets", str(budgets), "ceilings", str(run), "--run", "7"])
    assert code == 0
    return budgets


def check(budgets: Path, sizes_dir: str, name: str = "combined") -> tuple[int, str, str]:
    base = Path(sizes_dir) / f"wasm-sizes-{name}"
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = wasm_sizes.main(["--budgets", str(budgets), "check", name,
                                "--sizes", str(base / "wasm-sizes.json"),
                                "--attribution", str(base / "wasm-attribution.json")])
    return code, out.getvalue(), err.getvalue()


def set_ceiling(budgets: Path, name: str, key: str, value: int) -> None:
    data = json.loads(budgets.read_text(encoding="utf-8"))
    for c in data["ceilings"]:
        if c["name"] == name:
            c["ceiling"][key] = value
    budgets.write_text(json.dumps(data), encoding="utf-8")


class Ceilings(unittest.TestCase):
    def test_a_ceiling_is_the_record_times_1_05_rounded_down(self):
        self.assertEqual(wasm_sizes.ceiling_of(200000), 210000)
        self.assertEqual(wasm_sizes.ceiling_of(19), 19)  # 19.95
        self.assertEqual(wasm_sizes.ceiling_of(2308513), 2423938)  # 2,423,938.65

    def test_the_ceilings_door_writes_each_slice_beside_its_record(self):
        with tempfile.TemporaryDirectory() as d:
            budgets = recorded_table(d)
            got = wasm_sizes.load_ceilings(budgets)["combined"]
            self.assertEqual(got["ceiling"], {"probe_raw_bytes": 210000, "probe_gzip_bytes": 63000})
            rec = got["record"]
            self.assertEqual((rec["commit"], rec["run"], rec["rustc"]), ("c" * 40, "7", RUSTC))
            self.assertEqual(rec["crates"], {"bsv_rs": 150000, "core": 50000})
            # the slices stay one a line, as the file is read by the arch tests
            self.assertIn('    { "name": "chaintracks", "features": "block" }\n', budgets.read_text())

    def test_a_ceiling_one_byte_under_its_record_is_red(self):
        for key, label in wasm_sizes.METRICS:
            with self.subTest(key), tempfile.TemporaryDirectory() as d:
                budgets = recorded_table(d)
                set_ceiling(budgets, "combined", key, RECORDED[key] - 1)
                code, out, _err = check(budgets, str(Path(d) / "run"))
                self.assertEqual(code, 1)
                self.assertIn(f"OVER: slice `combined`, the probe (what a Worker reaches), {label}: "
                              f"{RECORDED[key]} bytes, 1 over its ceiling of {RECORDED[key] - 1}", out)
                self.assertIn(f"the record {RECORDED[key]} bytes at cccccccccccc, run 7, {RUSTC}", out)
                self.assertIn(f"measured at cccccccccccc under {RUSTC}", out)
                self.assertIn("wasm_sizes.py ceilings wasm-sizes-run --run", out)

    def test_a_ceiling_at_its_record_is_green(self):
        with tempfile.TemporaryDirectory() as d:
            budgets = recorded_table(d)
            for key, _label in wasm_sizes.METRICS:
                set_ceiling(budgets, "combined", key, RECORDED[key])
            code, out, err = check(budgets, str(Path(d) / "run"))
            self.assertEqual((code, err), (0, ""))
            self.assertIn("combined: the probe, raw: 200000 bytes, ceiling 200000, room 0 bytes", out)
            self.assertNotIn("OVER", out)

    def test_the_red_check_names_the_crates_that_grew_and_a_compiler_that_differs(self):
        with tempfile.TemporaryDirectory() as d:
            budgets = recorded_table(d)
            now = Path(d) / "now"
            run_folder(str(now), "combined", 220000, 62000,
                       {"bsv_rs": 160000, "core": 50000, "regex_syntax": 11000},
                       rustc="rustc 1.101.0 (x 2027-01-08)")
            code, out, _err = check(budgets, str(now))
            self.assertEqual(code, 1)
            self.assertIn("raw: 220000 bytes, 10000 over its ceiling of 210000", out)
            self.assertIn("gzip -9: 62000 bytes, ceiling 63000, room 1000 bytes", out)
            self.assertIn(f"recorded under {RUSTC}, measured under rustc 1.101.0 (x 2027-01-08)", out)
            grew = [line.split() for line in out.splitlines() if line.startswith("    ")]
            self.assertEqual(grew, [["11000", "+11000", "regex_syntax", "(entered)"],
                                    ["160000", "+10000", "bsv_rs"]])

    def test_a_slice_with_no_ceiling_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            budgets = recorded_table(d)
            data = json.loads(budgets.read_text(encoding="utf-8"))
            data["ceilings"] = [c for c in data["ceilings"] if c["name"] != "combined"]
            budgets.write_text(json.dumps(data), encoding="utf-8")
            code, out, err = check(budgets, str(Path(d) / "run"))
            self.assertEqual((code, out), (1, ""))
            self.assertIn("the slice `combined` has no ceiling", err)

    def test_a_record_without_its_compiler_is_refused(self):
        for rustc in (None, "", "1.100.1"):
            with self.subTest(rustc=rustc), tempfile.TemporaryDirectory() as d:
                budgets = recorded_table(d)
                data = json.loads(budgets.read_text(encoding="utf-8"))
                rec = data["ceilings"][0]["record"]
                if rustc is None:
                    del rec["rustc"]
                else:
                    rec["rustc"] = rustc
                budgets.write_text(json.dumps(data), encoding="utf-8")
                code, out, err = check(budgets, str(Path(d) / "run"))
                self.assertEqual((code, out), (1, ""))
                self.assertIn("the record of `combined`'s ceiling", err)

    def test_a_run_measured_at_two_commits_or_two_compilers_or_without_a_slice_is_not_recorded(self):
        with tempfile.TemporaryDirectory() as d:
            run = Path(d) / "run"
            run_folder(str(run), "combined", 100, 50, {"bsv_rs": 100})
            budgets = table_file(d, TABLE)
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(wasm_sizes.main(["--budgets", str(budgets), "ceilings", str(run), "--run", "7"]), 1)
            run_folder(str(run), "chaintracks", 100, 50, {"bsv_rs": 100}, commit="d" * 40)
            err = io.StringIO()
            with redirect_stdout(io.StringIO()), redirect_stderr(err):
                self.assertEqual(wasm_sizes.main(["--budgets", str(budgets), "ceilings", str(run), "--run", "7"]), 1)
            self.assertIn("another slice at", err.getvalue())
            self.assertNotIn("ceilings", json.loads(budgets.read_text(encoding="utf-8")))
            # one commit, two compilers
            run_folder(str(run), "chaintracks", 100, 50, {"bsv_rs": 100}, rustc="rustc 1.101.0 (x 2027-01-08)")
            err2 = io.StringIO()
            with redirect_stdout(io.StringIO()), redirect_stderr(err2):
                self.assertEqual(wasm_sizes.main(["--budgets", str(budgets), "ceilings", str(run), "--run", "7"]), 1)
            self.assertIn("another slice at", err2.getvalue())
            self.assertIn("under rustc 1.101.0 (x 2027-01-08)", err2.getvalue())
            self.assertNotIn("ceilings", json.loads(budgets.read_text(encoding="utf-8")))

    def test_an_attribution_of_another_commit_is_not_recorded(self):
        with tempfile.TemporaryDirectory() as d:
            run = Path(d) / "run"
            run_folder(str(run), "combined", 100, 50, {"bsv_rs": 100})
            run_folder(str(run), "chaintracks", 100, 50, {"bsv_rs": 100})
            attr_path = run / "wasm-sizes-chaintracks" / "wasm-attribution.json"
            attr = json.loads(attr_path.read_text(encoding="utf-8"))
            attr["commit"] = "d" * 40
            attr_path.write_text(json.dumps(attr), encoding="utf-8")
            budgets = table_file(d, TABLE)
            err = io.StringIO()
            with redirect_stdout(io.StringIO()), redirect_stderr(err):
                self.assertEqual(wasm_sizes.main(["--budgets", str(budgets), "ceilings", str(run), "--run", "7"]), 1)
            self.assertIn("the attribution of `chaintracks` is not its size record's", err.getvalue())
            self.assertNotIn("ceilings", json.loads(budgets.read_text(encoding="utf-8")))

    def test_check_all_reads_a_runs_folder(self):
        with tempfile.TemporaryDirectory() as d:
            budgets = recorded_table(d)
            out = io.StringIO()
            with redirect_stdout(out):
                code = wasm_sizes.main(["--budgets", str(budgets), "check", "--all", "--dir", str(Path(d) / "run")])
            self.assertEqual(code, 0)
            self.assertEqual(len(out.getvalue().splitlines()), 4)

    def test_check_all_is_red_when_an_earlier_slice_is_over_and_a_later_one_is_not(self):
        with tempfile.TemporaryDirectory() as d:
            budgets = recorded_table(d)
            # `combined` is read before `chaintracks`, which stays within its ceiling
            set_ceiling(budgets, "combined", "probe_raw_bytes", RECORDED["probe_raw_bytes"] - 1)
            out = io.StringIO()
            with redirect_stdout(out):
                code = wasm_sizes.main(["--budgets", str(budgets), "check", "--all", "--dir", str(Path(d) / "run")])
            self.assertEqual(code, 1)
            self.assertIn("OVER: slice `combined`", out.getvalue())
            self.assertIn("chaintracks: the probe, raw: 1000 bytes", out.getvalue())
            self.assertNotIn("OVER: slice `chaintracks`", out.getvalue())

    def test_a_size_record_of_another_slice_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            budgets = recorded_table(d)
            other = Path(d) / "run" / "wasm-sizes-combined" / "wasm-sizes.json"
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                code = wasm_sizes.main(["--budgets", str(budgets), "check", "chaintracks", "--sizes", str(other)])
            self.assertEqual((code, out.getvalue()), (1, ""))
            self.assertIn("the size record given is not `chaintracks`'s", err.getvalue())

    def test_the_repository_ceilings_are_the_scripts_own_from_their_records(self):
        ceilings = wasm_sizes.load_ceilings()
        self.assertEqual(sorted(ceilings), sorted(s["name"] for s in wasm_sizes.load_slices()))
        # `beef-reader`, added after that run, holds its own record until a raise records every slice again
        runs = {(c["record"]["commit"], c["record"]["run"], c["record"]["rustc"])
                for name, c in ceilings.items() if name != "beef-reader"}
        self.assertEqual(len(runs), 1, "every slice is recorded from one run")
        for name, c in ceilings.items():
            for key, _label in wasm_sizes.METRICS:
                with self.subTest(name=name, key=key):
                    self.assertEqual(c["ceiling"][key], wasm_sizes.ceiling_of(c["record"][key]))
        text = wasm_sizes.BUDGETS.read_text(encoding="utf-8")
        data = json.loads(text)
        self.assertEqual(text, wasm_sizes.budgets_text(data["slices"], data["ceilings"]))


if __name__ == "__main__":
    unittest.main()
