"""The Test Suite's plan on fixture trees and diffs (#667): each rule reaches what it names."""

import argparse
import contextlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from unittest import mock

import affected_tests as affected
import nightly_mutants as nightly
import rows_from_sources as rows

ROWS = """# tests

## Files

| File | Tests | Feature Gate | Modules | Description |
|------|------:|-------------|---------|-------------|
| `script_a.rs` | 1 | none | `script` | the interpreter, `src/script/spend.rs` |
| `wallet_c.rs` | 1 | `wallet` | `wallet` | `wallet::` calls |
| `rowonly_g.rs` | 1 | none | `wallet` | pins `src/wallet/` through a fixture only |
| `vec_e.rs` | 1 | none | none | the vectors; its unit witnesses are `src/script/spend_tests.rs` |
"""

FILES = {
    "Cargo.toml": "[package]\nname = \"bsv-rs\"\n",
    "src/lib.rs": "pub mod script;\npub mod transaction;\npub mod wallet;\npub use script::{Script, ScriptChunk};\n",
    "src/script/mod.rs": "pub mod spend;\npub struct Script;\npub struct ScriptChunk;\n#[cfg(test)]\nmod spend_tests;\n",
    "src/script/spend.rs": "pub fn run() {}\n",
    "src/script/spend_tests.rs": "#![cfg(test)]\nfn t() {}\n",
    "src/script/CLAUDE.md": "notes\n",
    "src/transaction/mod.rs": "use crate::script::Script;\npub fn tx(_: Script) {}\n",
    "src/wallet/mod.rs": "pub fn w() {}\n",
    "src/wallet/vectors.rs": "const V: &str = include_str!(\"../../tests/vectors/unit.json\");\n",
    "tests/CLAUDE.md": "# tests\n\n## Files\n\nEach binary's row is `tests/rows/<stem>.md`.\n",
    "tests/script_a.rs": "use bsv_rs::script::spend::run;\n#[test]\nfn a() { run() }\n",
    "tests/tx_b.rs": "use bsv_rs::transaction::tx;\n#[test]\nfn b() {}\n",
    "tests/wallet_c.rs": "use bsv_rs::wallet::w;\n#[test]\nfn c() { w() }\n",
    "tests/root_d.rs": "use bsv_rs::{Script};\n#[test]\nfn d() { let _ = Script; }\n",
    "tests/vec_e.rs": ("mod support;\n// prose: CHANGELOG.md and docs/notes.md are not read here\n"
                       "const E: &str = include_str!(\"vectors/e.json\");\n"
                       "fn path(n: &str) -> String { format!(\"/tests/data/{n}.bin\") }\n"),
    "tests/arch_f.rs": ("use std::fs;\nfn walk() { let c = '\"'; fs::read_dir(\"src\").unwrap(); "
                        "let _ = fs::read_to_string(\"CHANGELOG.md\"); }\n"),
    "tests/rowonly_g.rs": "#[test]\nfn g() {}\n",
    "tests/memory_profiling.rs": "use bsv_rs::script::Script;\n",
    "tests/wire_error_frames.rs": "use bsv_rs::wallet::w;\n",
    "tests/support/mod.rs": "pub mod helper;\n",
    "tests/support/helper.rs": "pub fn h() {}\n",
    "tests/vectors/e.json": "{}\n",
    "tests/vectors/unit.json": "{}\n",
    "tests/data/x.bin": "",
    "docs/notes.md": "words\n",
    "CHANGELOG.md": "# changes\n",
}


def put_rows(root, table):
    """A fixture's rows, given as the table they were, written one a file (`tests/rows/`)."""
    folder = root / "tests" / "rows"
    shutil.rmtree(folder, ignore_errors=True)
    folder.mkdir(parents=True)
    for _, line, _ in nightly.table_rows(table):
        (folder / f"{rows.row_name(line)}.md").write_text(line + "\n")


def wrote(root):
    """What the writer would leave, as one table's text, and its counts; nothing written."""
    moved, counts = rows.write(root)
    lines = [moved.get(root / where) or (root / where).read_text()
             for where, _, _ in nightly.folder_rows(root)]
    return "## Files\n\n" + rows.HEADER + "".join(lines), counts


class ReachTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        for path, text in FILES.items():
            (self.root / path).parent.mkdir(parents=True, exist_ok=True)
            (self.root / path).write_text(text)
        put_rows(self.root, ROWS)

    def plan(self, changed, base_rows=ROWS):
        return affected.finish(affected.reach(changed, self.root, base_rows), changed)

    def test_a_docs_only_change_reaches_nothing(self):
        plan = self.plan(["docs/notes.md", "src/script/CLAUDE.md"])
        self.assertFalse(plan["everything"])
        self.assertFalse(plan["lib"] or plan["doc"] or plan["memory"] or plan["tracing"])
        # src/script/CLAUDE.md lies under `src`, which arch_f walks for Rust sources (#689)
        self.assertEqual(plan["integration"], [])
        self.assertFalse(plan["build"])

    def test_a_module_claude_md_reaches_no_walker_of_src_689(self):
        # #689: the walkers of src/ read its `.rs` files; a module's Markdown is documentation
        # there, while a Rust source beside it, or Markdown under a walked tests/ tree, is reached
        for path in ("src/script/CLAUDE.md", "src/wallet/notes.md"):
            with self.subTest(path=path):
                plan = self.plan([path])
                self.assertEqual(plan["integration"], [])
                self.assertEqual(plan["reasons"][path]["why"], "documentation no test reads")
        self.assertIn("arch_f", self.plan(["src/script/spend.rs"])["integration"])
        (self.root / "tests/walk_i.rs").write_text(
            'fn w() { std::fs::read_dir("tests/data").unwrap(); }\n')
        (self.root / "tests/data/notes.md").write_text("x\n")
        # vec_e by its `format!` template under tests/data, walk_i by its walk
        self.assertEqual(self.plan(["tests/data/notes.md"])["integration"], ["vec_e", "walk_i"])

    def test_a_path_only_in_an_assertions_literal_is_not_read_689(self):
        # #689: arch_ci_lines holds `Cargo.toml | CHANGELOG.md)` as a needle of ci.yml's text;
        # a literal holding whitespace is a sentence, a message or a command, never a path read
        (self.root / "tests/needle_h.rs").write_text(
            'fn n(ci: &str) {\n    assert!(ci.contains("case \\"$file\\" in Cargo.toml | CHANGELOG.md) ;;"),\n'
            '        "a release commit touches Cargo.toml and CHANGELOG.md alone");\n'
            '    let _ = format!("{} names CHANGELOG.md", ci);\n}\n')
        plan = self.plan(["CHANGELOG.md"])
        # arch_f reads the file (`fs::read_to_string("CHANGELOG.md")`): still reached
        self.assertEqual(plan["integration"], ["arch_f"])
        (self.root / "tests/reader_j.rs").write_text(
            'const C: &str = include_str!("../CHANGELOG.md");\n'
            'fn r() { let _ = std::path::Path::new("CHANGELOG.md"); }\n')
        self.assertEqual(self.plan(["CHANGELOG.md"])["integration"], ["arch_f", "reader_j"])

    def test_a_docs_only_change_builds_nothing_and_exits(self):
        # #668: docs/ alone reaches nothing, so the Test Suite builds nothing
        plan = self.plan(["docs/notes.md"])
        self.assertFalse(plan["build"])
        self.assertTrue(affected.docs_only(plan))
        # CHANGELOG.md is named by arch_f: the Test Suite builds it, and a job running
        # arch_f by name is no docs-only job
        plan = self.plan(["CHANGELOG.md", "docs/notes.md"])
        self.assertTrue(plan["build"])
        self.assertTrue(affected.docs_only(plan, ["vec_e"]))
        self.assertFalse(affected.docs_only(plan, ["vec_e", "arch_f"]))

    def test_a_changelog_fragment_reaches_nothing_and_is_docs_only_where_the_file_was_not(self):
        # an entry is a file of its own under changelog.d/ (changelog_fragments.py): no test
        # reads the folder, so a change that adds one builds nothing and is docs only for
        # every job, where the same entry written into CHANGELOG.md reached the file's readers
        fragment = "changelog.d/20261205T001500Z-a-change.md"
        plan = self.plan([fragment, "docs/notes.md"])
        self.assertEqual(plan["integration"], [])
        self.assertEqual(plan["reasons"][fragment]["why"], "documentation no test reads")
        self.assertFalse(plan["build"])
        self.assertTrue(affected.docs_only(plan, ["vec_e", "arch_f"]))
        self.assertEqual(self.plan(["CHANGELOG.md"])["integration"], ["arch_f"])
        # beside code it changes nothing of what the code reaches
        self.assertEqual(self.plan([fragment, "tests/tx_b.rs"])["integration"],
                         self.plan(["tests/tx_b.rs"])["integration"])

    def test_code_the_measured_readme_or_nothing_is_no_docs_only_change(self):
        for changed in (["src/script/spend.rs"], ["docs/notes.md", "tests/tx_b.rs"],
                        ["Cargo.toml"], ["README.md"], ["docs/notes.md", ".github/x.yml"], []):
            with self.subTest(changed=changed):
                self.assertFalse(affected.docs_only(self.plan(changed)))
        self.assertTrue(self.plan(["src/script/spend.rs"])["build"])
        self.assertTrue(self.plan(["Cargo.toml"])["build"])

    def test_a_data_file_under_docs_or_the_ratchet_code_is_no_docs_only_change(self):
        # #688 fold: a file under docs/ that is not Markdown is data a tool reads
        # (docs/ratchets/tree.json the mutation floors, which `lint` checks), and the ratchet's
        # own tree is its code, Markdown included: neither is ever docs only
        for changed in (["docs/ratchets/tree.json"], ["docs/notes.md", "docs/ratchets/tree.json"],
                        ["docs/dependents.lock"], ["docs/census/legs-2026-11-01.json"],
                        ["tools/ratchet/README.md"], ["tools/ratchet/run"],
                        ["tools/ratchet/src/main.rs"], ["tools/ratchet/library.Cargo.lock"]):
            with self.subTest(changed=changed):
                self.assertFalse(affected.docs_only(self.plan(changed)))
                self.assertEqual(affected.outputs(self.plan(changed))["docs_only"], "false")
        self.assertTrue(affected.docs_only(self.plan(["docs/notes.md", "docs/lanes/x.md"])))

    def test_a_file_named_only_in_prose_is_not_read(self):
        self.assertEqual(self.plan(["docs/notes.md"])["integration"], [])
        self.assertEqual(self.plan(["CHANGELOG.md"])["integration"], ["arch_f"])

    def test_a_script_change_reaches_its_users_and_one_level_of_callers(self):
        plan = self.plan(["src/script/spend.rs"])
        self.assertTrue(plan["lib"] and plan["doc"])
        # script_a by its path and row, root_d by the root re-export, tx_b through
        # transaction's crate::script call, arch_f walking src/; the wallet's tests are not reached
        self.assertEqual(plan["integration"], ["arch_f", "root_d", "script_a", "tx_b"])
        self.assertTrue(plan["memory"])
        self.assertFalse(plan["tracing"])

    def test_a_callee_two_levels_down_is_not_followed(self):
        plan = self.plan(["src/transaction/mod.rs"])
        self.assertEqual(plan["integration"], ["arch_f", "tx_b"])

    def test_a_row_naming_a_module_reaches_its_binary(self):
        plan = self.plan(["src/wallet/mod.rs"])
        self.assertEqual(plan["integration"], ["arch_f", "rowonly_g", "wallet_c", "wire_error_frames"])
        self.assertTrue(plan["tracing"])

    def test_a_test_only_module_runs_the_unit_tests_alone(self):
        plan = self.plan(["src/script/spend_tests.rs"])
        self.assertTrue(plan["lib"])
        self.assertEqual(plan["integration"], ["arch_f"])

    def test_a_support_change_reaches_its_declarers(self):
        self.assertEqual(self.plan(["tests/support/helper.rs"])["integration"], ["vec_e"])
        self.assertEqual(self.plan(["tests/vectors/e.json"])["integration"], ["vec_e"])
        # a format! template's directory: read through a built path
        self.assertEqual(self.plan(["tests/data/x.bin"])["integration"], ["vec_e"])

    def test_a_vector_a_library_source_includes_runs_the_unit_tests(self):
        plan = self.plan(["tests/vectors/unit.json"])
        self.assertTrue(plan["lib"])
        self.assertEqual(plan["integration"], [])

    def test_a_test_file_change_reaches_itself(self):
        plan = self.plan(["tests/tx_b.rs"])
        self.assertEqual(plan["integration"], ["tx_b"])
        self.assertFalse(plan["lib"])
        self.assertEqual(self.plan(["tests/gone.rs"])["integration"], [])

    def test_a_changed_row_reaches_its_binary_alone(self):
        base = ROWS.replace("pins `src/wallet/` through a fixture only", "older words")
        plan = self.plan(["tests/rows/rowonly_g.md"], base_rows=base)
        self.assertFalse(plan["everything"])
        self.assertEqual(plan["integration"], ["rowonly_g"])
        # another binary's row file, unchanged, reaches nothing; the guide, which held the
        # rows until they moved to the folder, reaches every binary whose row changed
        self.assertEqual(self.plan(["tests/rows/script_a.md"], base_rows=base)["integration"], [])
        self.assertEqual(self.plan(["tests/CLAUDE.md"], base_rows=base)["integration"], ["rowonly_g"])

    def test_a_row_is_read_from_its_file_and_a_row_file_is_documentation(self):
        """One row a file: the head's rows are the folder's (a row line in the guide is none),
        a rows-only change is docs-only unless a job runs a binary it reaches by name."""
        (self.root / "tests" / "CLAUDE.md").write_text(
            "## Files\n\n| `tx_b.rs` | 1 | none | `wallet` | a row written into the guide |\n")
        self.assertNotIn("tx_b", affected.Tree(self.root).rows)
        self.assertEqual(sorted(affected.Tree(self.root).rows),
                         ["rowonly_g", "script_a", "vec_e", "wallet_c"])
        base = ROWS.replace("pins `src/wallet/` through a fixture only", "older words")
        plan = self.plan(["tests/rows/rowonly_g.md"], base_rows=base)
        self.assertTrue(affected.docs_only(plan))
        self.assertFalse(affected.docs_only(plan, runs=["rowonly_g"]))
        # a shared row's file reaches each file the row names, at the base or at the head
        shared = "| `script_a.rs`, `wallet_c.rs` | 1 each | none | none | the two |\n"
        (self.root / "tests" / "rows" / "wallet_c.md").unlink()
        (self.root / "tests" / "rows" / "script_a.md").write_text(shared)
        self.assertEqual(self.plan(["tests/rows/script_a.md", "tests/rows/wallet_c.md"])["integration"],
                         ["script_a", "wallet_c"])
        # the shared row's own file alone reaches every file it names (`row_stems`)
        self.assertEqual(self.plan(["tests/rows/script_a.md"])["integration"],
                         ["script_a", "wallet_c"])

    def test_the_plan_reads_a_base_s_rows_from_the_folder_it_held(self):
        """The plan's command over a range whose base holds the rows one a file: the base's
        rows are the folder's (`nightly.base_rows_text`), so a change of the guide's prose
        beside one rewritten row reaches that row's binary alone. Read from the guide alone,
        the base would hold no row and every row would read as new."""
        def git(*args):
            subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                            "-c", "commit.gpgsign=false", *args], cwd=self.root, check=True,
                           capture_output=True)
        (self.root / affected.RECORD).write_text(affected.record_text([], []))
        git("init", "-q")
        git("add", "-A")
        git("commit", "-q", "-m", "the rows, one a file")
        guide = self.root / "tests" / "CLAUDE.md"
        guide.write_text(guide.read_text() + "\nMore prose.\n")
        row = self.root / "tests" / "rows" / "rowonly_g.md"
        row.write_text(row.read_text().replace("through a fixture only", "in other words"))
        git("add", "-A")
        git("commit", "-q", "-m", "prose and one row")
        output = self.root / "plan.json"
        args = argparse.Namespace(repo=self.root, git=None, whole=None, range="HEAD^..HEAD",
                                  output=output, runs=None)
        with mock.patch.dict(os.environ, {"GITHUB_OUTPUT": ""}), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(affected.plan_command(args), 0)
        plan = json.loads(output.read_text())
        self.assertEqual(sorted(plan["changed"]), ["tests/CLAUDE.md", "tests/rows/rowonly_g.md"])
        self.assertEqual(plan["integration"], ["rowonly_g"])

    def test_the_crate_root_and_the_manifest_reach_everything(self):
        for path in ("src/lib.rs", "Cargo.toml", "src/error.rs", ".github/workflows/ci.yml",
                     ".github/scripts/affected_tests.py", ".cargo/config.toml"):
            plan = self.plan([path, "docs/notes.md"])
            self.assertTrue(plan["everything"], path)
            self.assertEqual(plan["why_everything"], path)
            self.assertEqual(len(plan["integration"]), plan["total"] - 1)  # memory_profiling apart
            self.assertTrue(plan["lib"] and plan["doc"] and plan["memory"] and plan["tracing"])

    def test_a_walked_literal_longer_than_a_file_name_is_no_directory(self):
        # a test that walks a tree and holds a long hex literal (the base tree's BEEF vectors):
        # `Path.is_dir` on it raised ENAMETOOLONG on Python 3.11 to 3.13, the runner's 3.12
        (self.root / "tests/walk_h.rs").write_text(
            "fn w() { std::fs::read_dir(\"src\").unwrap(); let _ = \"" + "ab" * 150 + "\"; }\n")
        self.assertIn("walk_h", self.plan(["src/script/spend.rs"])["integration"])

    def test_a_readme_change_reaches_the_binary_that_reads_it(self):
        # one literal per line in the joined text: `$` matched before the newline after
        # "examples" and read README.md as the tail of a longer path
        (self.root / "README.md").write_text("# readme\n")
        (self.root / "tests/readme_h.rs").write_text(
            "fn r(root: &Path) { let _ = root.join(\"examples\"); let _ = root.join(\"README.md\"); }\n")
        (self.root / "tests/readme_i.rs").write_text(
            "const R: &str = include_str!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/README.md\"));\n")
        self.assertEqual(self.plan(["README.md"])["integration"], ["readme_h", "readme_i"])

    def test_the_run_apart_binaries_never_join_the_integration_list(self):
        plan = self.plan(["src/lib.rs"])
        self.assertNotIn("memory_profiling", plan["integration"])
        self.assertTrue(plan["memory"])


class CheckTests(unittest.TestCase):
    def metadata(self, names):
        targets = [{"name": n, "kind": ["test"]} for n in names] + [{"name": "bsv_rs", "kind": ["lib"]}]
        return {"packages": [{"targets": targets}]}

    def test_the_reached_set_must_lie_within_the_whole(self):
        plan = {"integration": ["a", "gone"], "src_changed": False, "everything": False}
        errors, whole = affected.check(plan, self.metadata(["a", "b"]))
        self.assertEqual(errors, ["gone: reached, but no integration target of that name"])
        self.assertEqual(whole, {"a", "b"})

    def test_a_library_change_must_reach_some_binary(self):
        plan = {"integration": [], "src_changed": True, "everything": False}
        errors, _ = affected.check(plan, self.metadata(["a"]))
        self.assertEqual(len(errors), 1)
        plan = {"integration": [], "src_changed": False, "everything": False}
        self.assertEqual(affected.check(plan, self.metadata(["a"]))[0], [])

    def test_everything_must_list_the_whole(self):
        plan = {"integration": ["a"], "src_changed": True, "everything": True}
        self.assertEqual(len(affected.check(plan, self.metadata(["a", "b"]))[0]), 1)
        plan["integration"] = ["a", "b"]
        self.assertEqual(affected.check(plan, self.metadata(["a", "b", "memory_profiling"]))[0], [])


class ModuleReadingTests(unittest.TestCase):
    """#706: the readings a row's Modules cell is held to, each tightened where it over-matched."""

    MODULES = {"auth", "script", "transaction", "wallet"}
    EXPORTED = {"Address": "script", "Script": "script", "Transaction": "transaction",
                "Transport": "auth", "Certificate": "auth", "Protocol": "wallet",
                "WalletFaultFamily": "wallet"}

    def used(self, text):
        return affected.used_modules(text, self.MODULES, self.EXPORTED)

    def test_a_re_export_met_outside_the_crate_path_is_no_use_706(self):
        # the word reading took each for a use: wallet_fault_439's variant, integration_tests'
        # comment, overlay_admin_token_envelope_544's overlay `Protocol`, a doc comment's word
        self.assertEqual(self.used("use bsv_rs::WalletFaultFamily;\nWalletFaultFamily::Transport"),
                         {"wallet"})
        self.assertEqual(self.used("use bsv_rs::{Transaction};\n// WIF and Address Roundtrip"),
                         {"transaction"})
        self.assertEqual(self.used("use bsv_rs::script::{Protocol};"), {"script"})
        self.assertEqual(self.used("//! the Certificate's signature\nuse bsv_rs::wallet::x;"),
                         {"wallet"})

    def test_a_re_export_named_through_the_crate_is_a_use(self):
        self.assertEqual(self.used("let t = bsv_rs::Transaction::new();"), {"transaction"})
        self.assertEqual(self.used("use bsv_rs::{\n    // Certificate\n    Script,\n    auth::{x, y},\n};"),
                         {"auth", "script"})
        self.assertEqual(self.used("use bsv_rs as sdk;\nsdk::Certificate::default();"), {"auth"})
        self.assertEqual(self.used("use bsv_rs::*;\nlet t: Transaction;"), {"transaction"})

    def test_a_lowercase_root_re_export_is_a_use_708(self):
        # the fourteen lowercase names of src/lib.rs (`sha256`, `sign`, `get_url_for_file`,
        # `run_dispatch`, ...) went uncounted: `reexports` kept uppercase names alone
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "src").mkdir()
            (root / "src" / "lib.rs").write_text(
                "pub use script::{sha256, Script};\npub use wallet::sign;\n")
            exported = affected.reexports(root)
        self.assertEqual(exported, {"sha256": "script", "Script": "script", "sign": "wallet"})
        used = lambda text: affected.used_modules(text, self.MODULES, exported)  # noqa: E731
        self.assertEqual(used("let h = bsv_rs::sha256(b\"x\");"), {"script"})
        self.assertEqual(used("use bsv_rs::{sign, Script};"), {"script", "wallet"})
        # a glob reads a function only as a bare call, never a word, a method or a definition
        self.assertEqual(used("use bsv_rs::*;\n// sign here\nx.sign();\nfn sign() {}"), set())
        self.assertEqual(used("use bsv_rs::*;\nlet s = sign(&k);"), {"wallet"})

    def test_a_shared_row_names_each_file_apart_708(self):
        # the #537 and #544 rows' union put all twelve binaries in modules their sources
        # never name: a shared row's part is its file's, the union no file's
        row = ("| `a_537.rs`, `b_537.rs` | 2 each | `auth` | `a_537.rs`: `auth`, `script`; "
               "`b_537.rs`: `wallet` | d |")
        self.assertEqual(affected.row_modules(row, self.MODULES, "a_537"), {"auth", "script"})
        self.assertEqual(affected.row_modules(row, self.MODULES, "b_537"), {"wallet"})
        self.assertEqual(affected.row_modules(row, self.MODULES, "c_537"), set())

    def test_a_description_path_names_no_module_706(self):
        # auth_certificate_field_value_261's row points at the identity unit tests; the
        # description reading put the auth binary in identity's set
        row = "| `a.rs` | 8 | `auth` | `auth`, `wallet` | witnesses in `src/script/x_tests.rs`, `transaction::Beef` |"
        self.assertEqual(affected.row_modules(row, self.MODULES), {"auth", "wallet"})
        # a row of the table before #706 (four cells, an older commit's) keeps its old reading
        self.assertEqual(affected.row_modules("| `a.rs` | 8 | `auth` | `src/script/x.rs` |",
                                              self.MODULES), {"script"})

    def test_a_row_pointing_at_another_file_does_not_pull_its_binary_in(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for path, text in FILES.items():
                (root / path).parent.mkdir(parents=True, exist_ok=True)
                (root / path).write_text(text)
            put_rows(root, ROWS)
            tree = affected.Tree(root)
            self.assertEqual(tree.uses["vec_e"], set())
            self.assertEqual(tree.uses["rowonly_g"], {"wallet"})


class RowsFromSourcesTests(unittest.TestCase):
    """#706: `rows_from_sources.py` writes each row's Modules cell and `--check` refuses fewer."""

    OLD_ROWS = """# tests

## Files

| File | Tests | Feature Gate | Description |
|------|------:|-------------|-------------|
| `script_a.rs` | 1 | none | the interpreter |
| `tx_b.rs` | 1 | none | a transaction's scripts executed through `Transaction::verify` |
| `wallet_c.rs` | 1 | `wallet` | `wallet::` calls |
| `root_d.rs` | 1 | none | the root re-export |
| `rowonly_g.rs` | 1 | none | pins `src/wallet/` through a fixture only |
"""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        for path, text in FILES.items():
            (self.root / path).parent.mkdir(parents=True, exist_ok=True)
            (self.root / path).write_text(text)
        put_rows(self.root, self.OLD_ROWS)

    def test_check_refuses_a_missing_row_and_a_row_naming_fewer(self):
        refusals = rows.check(self.root)
        self.assertIn(f"tests/script_a.rs: its row does not name script; {rows.SENTENCE}", refusals)
        self.assertIn(f"tests/vec_e.rs: no row in tests/rows/ (its row is the one line of "
                      f"tests/rows/vec_e.md); {rows.SENTENCE}",
                      refusals)
        self.assertNotIn("rowonly_g", "\n".join(refusals))

    def test_a_file_named_in_two_rows_is_refused_with_both_files_712(self):
        (self.root / "tests" / "rows" / "again.md").write_text(
            "| `script_a.rs` | 1 | none | the interpreter again |\n")
        refusals = rows.check(self.root)
        self.assertIn("tests/script_a.rs: 2 rows of the stem `script_a` in tests/rows/, in "
                      "again.md and script_a.md; one row per stem (the readers key "
                      "the rows by the stem and keep the last)", refusals)
        self.assertIn("tests/rows/again.md: its row's File cell opens with `script_a`; a row "
                      "file is named by its row's stem (tests/rows/script_a.md)", refusals)
        # a description naming the file, a shared row's own repeat and another section are no row
        self.assertEqual(rows.doubled_rows(nightly.table_rows(
            "| `a.rs` | 1 |\n## Files\n| `a.rs`, `a.rs` | 1 | names `b.rs` |\n| `b.rs` | 1 |\n"
            "## Next\n| `b.rs` | 1 |\n")), [])

    def test_a_support_file_beside_a_top_level_file_of_its_stem_is_two_rows_712(self):
        text = ("## Files\n| `a.rs` | 1 | none | d |\n| `b.rs` | 1 | none | d |\n"
                "| `support/a.rs` | 1 | none | d |\n")
        # the readers hold one row for the stem, the later one
        self.assertEqual(sorted(nightly.test_rows(text=text)), ["a", "b"])
        self.assertEqual(rows.doubled_rows(nightly.table_rows(text)), [
            "tests/a.rs and tests/support/a.rs: 2 rows of the stem `a` in tests/rows/, in 2 and 4; "
            "one row per stem (the readers key the rows by the stem and keep the last)"])

    def test_the_writer_adds_the_column_from_the_sources_and_keeps_the_descriptions(self):
        text, counts = wrote(self.root)
        table = [line for line in text.splitlines() if line.startswith("|")]
        self.assertEqual(table[0], "| File | Tests | Feature Gate | Modules | Description |")
        self.assertIn("| `script_a.rs` | 1 | none | `script` | the interpreter |", table)
        self.assertIn("| `root_d.rs` | 1 | none | `script` | the root re-export |", table)
        # tx_b names transaction, which calls crate::script, and its row says scripts executed
        self.assertIn("| `tx_b.rs` | 1 | none | `script`, `transaction` | a transaction's scripts "
                      "executed through `Transaction::verify` |", table)
        # a row's description path names nothing: the writer leaves it to its source
        self.assertIn("| `rowonly_g.rs` | 1 | none | none | pins `src/wallet/` through a fixture only |",
                      table)
        self.assertEqual(counts["through callers"]["script"], 1)

    def test_a_shared_row_is_written_file_by_file_and_its_union_not_kept_708(self):
        put_rows(self.root, self.OLD_ROWS.replace(
            "| `script_a.rs` | 1 | none | the interpreter |\n",
            "").replace("| `wallet_c.rs` | 1 | `wallet` | `wallet::` calls |",
                        "| `script_a.rs`, `wallet_c.rs` | 1 each | none | the wallet's scripts |"))
        text = wrote(self.root)[0]
        self.assertIn("| `script_a.rs`, `wallet_c.rs` | 1 each | none | `script_a.rs`: `script`; "
                      "`wallet_c.rs`: `wallet` | the wallet's scripts |", text)
        put_rows(self.root, text)
        self.assertNotIn("script_a", "\n".join(rows.check(self.root)))
        # a union cell over the shared row (the table before the fold) is refused, and the
        # writer does not keep it
        union = text.replace("`script_a.rs`: `script`; `wallet_c.rs`: `wallet`", "`script`, `wallet`")
        put_rows(self.root, union)
        self.assertIn("tests/wallet_c.rs: its row is shared and its Modules cell has no part for it",
                      "\n".join(rows.check(self.root)))
        self.assertEqual(wrote(self.root)[0], text)

    def test_a_row_dropping_a_frozen_caller_module_is_refused_and_rewritten_708(self):
        text = wrote(self.root)[0]
        put_rows(self.root, text)
        (self.root / rows.FROZEN).write_text("# judged\ntx_b script  # scripts executed\n")
        self.assertNotIn("tx_b", "\n".join(rows.check(self.root)))
        dropped = text.replace("| `script`, `transaction` | a transaction's", "| `transaction` | "
                               "a transaction's").replace("scripts executed", "verified")
        put_rows(self.root, dropped)
        self.assertIn("tests/tx_b.rs: its row drops script, frozen in tests/caller_modules_706.txt "
                      "(the caller clause's judgment)", rows.check(self.root))
        # the writer re-adds the frozen module though the description no longer says so
        self.assertIn("| `tx_b.rs` | 1 | none | `script`, `transaction` | a transaction's",
                      wrote(self.root)[0])
        (self.root / rows.FROZEN).write_text("gone_z script\n")
        self.assertIn("tests/caller_modules_706.txt: gone_z names no integration binary",
                      rows.check(self.root))

    def test_a_written_cell_is_kept_and_the_writer_is_idempotent(self):
        put_rows(self.root, wrote(self.root)[0].replace(
            "| none | pins", "| `wallet` | pins"))
        once = wrote(self.root)[0]
        self.assertIn("| `rowonly_g.rs` | 1 | none | `wallet` | pins", once)
        put_rows(self.root, once)
        self.assertEqual(wrote(self.root)[0], once)
        # the binaries the fixture's table has no row for, and no other
        self.assertEqual({r.split(":")[0] for r in rows.check(self.root)},
                         {f"tests/{b}.rs" for b in ("arch_f", "memory_profiling", "vec_e",
                                                    "wire_error_frames")})


class LexerTests(unittest.TestCase):
    def test_strings_skip_comments_and_char_literals_and_read_raw_strings(self):
        source = ("let x = '\"'; // \"no\"\nlet y = \"a\\\"b\"; let z = r#\"q\"x\"#;\n"
                  "fn f<'a>(s: &'a str) {} /* \"c\" */ \"end\"")
        self.assertEqual(affected.strings(source), ['a\\"b', 'q"x', "end"])


class PlanOutputTests(unittest.TestCase):
    def test_the_whole_reason_writes_every_flag(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "tests").mkdir()
            for name in ("a", "memory_profiling"):
                (root / "tests" / f"{name}.rs").write_text("")
            result = affected.finish({"everything": None, "lib": True, "doc": True, "binaries": {},
                                      "reasons": {}, "all_binaries": affected.binaries(root)},
                                     [], "the full-suite label")
            self.assertTrue(result["everything"])
            self.assertEqual(result["integration"], ["a"])
            self.assertTrue(result["memory"])
            json.dumps(result)


class PlanRepository(unittest.TestCase):
    """A git repository the test builds, and the plan command run in it by either door."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        for path, text in FILES.items():
            (self.root / path).parent.mkdir(parents=True, exist_ok=True)
            (self.root / path).write_text(text)
        put_rows(self.root, ROWS)
        (self.root / affected.RECORD).write_text(affected.record_text([], []))
        self.git("init", "-q")
        self.base = self.commit("the line's tip")

    def git(self, *args):
        return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                               "-c", "commit.gpgsign=false", *args], cwd=self.root, check=True,
                              capture_output=True, text=True).stdout.strip()

    def commit(self, message, *changes):
        for path, text in changes:
            (self.root / path).write_text(text)
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", message)
        return self.git("rev-parse", "HEAD")

    def run_plan(self, runs, group=None, revisions="HEAD^1..HEAD"):
        output = self.root.parent / f"{self.root.name}-plan.json"
        self.addCleanup(lambda: output.unlink(missing_ok=True))
        written = self.root.parent / f"{self.root.name}-output"
        self.addCleanup(lambda: written.unlink(missing_ok=True))
        written.write_text("")
        args = argparse.Namespace(repo=self.root, git=None, whole=None, range=revisions,
                                  group=group, output=output, runs=runs)
        with mock.patch.dict(os.environ, {"GITHUB_OUTPUT": str(written)}), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(affected.plan_command(args), 0)
        keys = dict(line.split("=", 1) for line in written.read_text().splitlines())
        return json.loads(output.read_text()), keys

    def assert_whole(self, plan, keys, why):
        self.assertTrue(plan["everything"])
        self.assertEqual(plan["why_everything"], why)
        self.assertEqual(keys["docs_only"], "false")
        for key in ("whole", "build", "lib", "doc", "memory", "tracing"):
            self.assertEqual(keys[key], "true", key)

    def not_documents(self, plan, keys, changed):
        """What a door gives a change whose paths, `changed`, are not all documents."""
        raise NotImplementedError

    def link(self, path, target):
        (self.root / path).parent.mkdir(parents=True, exist_ok=True)
        (self.root / path).unlink(missing_ok=True)
        os.symlink(target, self.root / path)

    def mode_of(self, path, revision="HEAD"):
        return self.git("ls-tree", revision, "--", path).split(" ")[0]

    def build(self, *names, stem="bsv_rs-0f0f", builds=affected.SUITE_BUILDS, script=None):
        """A target folder holding one dep-info file in rustc's form, naming the crate root
        and `names` as a build of this tree would (each form below is one cargo wrote), a
        unit's fingerprint for each of `builds` (cargo's folder of a unit, the form 1.100.1
        writes) and, when `script` is given, the build script's saved output holding it."""
        target = Path(tempfile.mkdtemp(dir=self.root.parent))
        self.addCleanup(shutil.rmtree, target, True)
        named = ["src/lib.rs", *names]
        (target / f"{stem}.d").write_text(
            f"{target}/{stem}.rmeta: {' '.join(n.replace(' ', chr(92) + ' ') for n in named)}\n\n"
            + "".join(f"{n.replace(' ', chr(92) + ' ')}:\n" for n in named)
            + "\n# env-dep:CARGO_MANIFEST_DIR=/a/checkout\n")
        for number, (_, triple, arguments, kind) in enumerate(builds):
            units = target / (triple or "") / "debug" / "build" / affected.PACKAGE
            fingerprint = units / f"{number:016x}" / "fingerprint"
            fingerprint.mkdir(parents=True)
            features = sorted(affected.feature_set(self.root, arguments))
            (fingerprint / f"{kind}{'bsv_rs' if kind == 'lib-' else 'a'}.json").write_text(
                json.dumps({"rustc": 1, "features": json.dumps(features), "compile_kind": 0}))
        if script is not None:
            output = target / "debug" / "build" / affected.PACKAGE / "00000000000000ff" / "run"
            output.mkdir(parents=True)
            (output / "stdout").write_text(script)
        return target

    def documents(self, target, write=False):
        """The `documents` operation over `target`: its exit status, what it printed and the
        record's lines after it."""
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed):
            status = affected.documents_command(
                argparse.Namespace(repo=self.root, dep_info=target, write=write))
        record = self.root / affected.RECORD
        lines = affected.record_lines(record.read_text()) if record.is_file() else None
        return status, printed.getvalue(), lines


class NarrowedReadCases:
    """What a change may be beside a document's words, each case read by both doors (the
    classes below): the diff is the same form at a pull request's door and a group's, so a way
    to narrow one is a way to narrow the other."""

    def test_a_name_that_ends_in_whitespace_after_md_is_no_document(self):
        for end in (" ", "\t", "\n"):
            with self.subTest(end=end):
                name = f"docs/notes.md{end}"
                head = self.commit("a file whose name is not a document's", (name, "fn f() {}\n"))
                plan, keys = self.read(self.git("rev-parse", "HEAD^"), head)
                self.not_documents(plan, keys, [name])

    def test_a_document_whose_name_holds_whitespace_is_one_path_and_docs_only(self):
        head = self.commit("a document", ("docs/two words.md", "words\n"),
                           ("docs/caf\u00e9.md", "words\n"))
        plan, keys = self.read(self.base, head)
        self.assertEqual(plan["changed"], ["docs/caf\u00e9.md", "docs/two words.md"])
        self.assertEqual(keys["docs_only"], "true")
        self.assertEqual(keys["build"], "false")

    def test_a_symbolic_link_named_as_a_document_runs_the_whole_suite(self):
        # a link is no document's words whatever its name: added, turned from a file, turned
        # back into one (the link on the old side) and deleted
        self.link("docs/alias.md", "../src/wallet/mod.rs")
        added = self.commit("a link is added under a document's name")
        self.link("docs/notes.md", "../src/script/spend.rs")
        turned = self.commit("a document is made a link")
        (self.root / "docs/notes.md").unlink()
        back = self.commit("the link is made a document again", ("docs/notes.md", "words\n"))
        (self.root / "docs/alias.md").unlink()
        gone = self.commit("the link is deleted")
        self.assertEqual(self.mode_of("docs/alias.md", added), "120000")
        for base, head in ((self.base, added), (added, turned), (turned, back), (back, gone)):
            with self.subTest(head=self.git("log", "-1", "--format=%s", head)):
                self.git("checkout", "-q", head)
                plan, keys = self.read(base, head)
                self.assert_whole(plan, keys, affected.DIFF_LINK)

    def test_a_document_a_tracked_link_points_at_runs_the_whole_suite(self):
        # the diff of each case is `docs/notes.md` alone, a document; the base's tree holds the
        # link through which a source would take that document in
        outside = affected.DIFF_LINK_UNFOLLOWED
        for links, why in (
                ({"src/wallet/notes.txt": "../../docs/notes.md"}, affected.DIFF_LINKED),
                ({"src/wallet/pages": "../../docs"}, affected.DIFF_LINKED),
                ({"src/wallet/all": "../.."}, affected.DIFF_LINKED),
                ({"docs/alias.md": "notes.md", "tests/data/n.txt": "../../docs/alias.md"},
                 affected.DIFF_LINKED),
                ({"tests/data/pages": "../../docs/", "docs/sub.md": "sub"}, affected.DIFF_LINKED),
                # a link under a document's own name is followed as any other: a source that
                # takes the link in reads the document it points at
                ({"docs/alias.md": "notes.md"}, affected.DIFF_LINKED),
                ({"docs/pages.md": "."}, affected.DIFF_LINKED),
                ({"docs/away.md": "/etc/hosts"}, outside),
                ({"tests/data/away": "/etc/hosts"}, outside),
                ({"tests/data/up": "../../../elsewhere/docs/notes.md"}, outside),
                ({"tests/data/round": "around", "tests/data/around": "round"}, outside)):
            with self.subTest(links=links):
                for path, target in links.items():
                    self.link(path, target)
                base = self.commit("a tree that holds the links")
                head = self.commit("the document", ("docs/notes.md", f"words of {base}\n"))
                self.assertEqual(self.git("diff", "--name-only", base, head), "docs/notes.md")
                plan, keys = self.read(base, head)
                self.assert_whole(plan, keys, why)
                for path in links:
                    (self.root / path).unlink()
                self.commit("the links removed")

    def test_a_link_that_does_not_point_at_the_changed_document_leaves_it_docs_only(self):
        # every link of the tree points at another document than the one that changes
        (self.root / "docs/other.md").write_text("other words\n")
        self.link("docs/alias.md", "other.md")
        self.link("src/wallet/other.txt", "../../docs/other.md")
        self.link("src/wallet/notes.md.txt", "../../docs/notes.md.txt")
        base = self.commit("a tree that holds the links")
        head = self.commit("the document", ("docs/notes.md", "other words\n"))
        plan, keys = self.read(base, head)
        self.assertEqual(plan["changed"], ["docs/notes.md"])
        self.assertEqual(keys["docs_only"], "true")

    # What cargo's dep-info names a document by, one form for each way a compilation takes it
    # in (each read off a build: `cargo clippy --all-targets --all-features` of a crate that
    # holds the include). The plan reads no source for any of them: the record does.
    COMPILED_IN = (
        ("a literal `include_str!` in the library", "src/../docs/notes.md"),
        ("a path built by `concat!` on the manifest's folder", "{root}/docs/notes.md"),
        ("an include in `build.rs`", "docs/notes.md"),
        ("an include in an example", "examples/../docs/notes.md"),
        ("an include in a bench", "benches/../docs/notes.md"),
        ("an include in a test binary", "tests/../docs/notes.md"),
    )

    def test_a_document_a_compilation_reads_runs_the_whole_suite(self):
        for source in ("build.rs", "examples/show.rs", "benches/speed.rs"):
            (self.root / source).parent.mkdir(exist_ok=True)
            (self.root / source).write_text("fn main() {}\n")
        self.commit("the targets beside the library and the tests")
        for way, name in self.COMPILED_IN:
            with self.subTest(way=way):
                target = self.build(name.format(root=self.root),
                                    script="cargo:rerun-if-changed=build.rs\n")
                status, _, lines = self.documents(target, write=True)
                self.assertEqual((status, lines), (0, ["docs/notes.md"]))
                base = self.commit("the record holds the document")
                head = self.commit("the document", ("docs/notes.md", f"words of {base}\n"))
                self.assertEqual(self.git("diff", "--name-only", base, head), "docs/notes.md")
                plan, keys = self.read(base, head)
                self.assert_whole(plan, keys, affected.DIFF_COMPILED)
                self.commit("the record emptied", (affected.RECORD, affected.record_text([], [])))

    def test_a_document_compiled_in_through_a_link_is_recorded_under_both_names(self):
        # the compiler names the link; the record holds the link and the file it comes to
        (self.root / "docs/real").mkdir()
        (self.root / "docs/real/inner.md").write_text("words\n")
        self.link("docs/alias.md", "notes.md")
        self.link("docs/pages", "real")
        self.commit("a tree that holds the links")
        target = self.build("src/../docs/alias.md", "src/../docs/pages/inner.md")
        status, _, lines = self.documents(target, write=True)
        self.assertEqual((status, lines),
                         (0, ["docs/alias.md", "docs/notes.md", "docs/real/inner.md"]))
        base = self.commit("the record holds them")
        for path in ("docs/notes.md", "docs/real/inner.md"):
            with self.subTest(path=path):
                head = self.commit("the document", (path, f"words of {path}, again\n"))
                plan, keys = self.read(self.git("rev-parse", "HEAD^"), head)
                self.assert_whole(plan, keys, affected.DIFF_LINKED)
        # the record alone decides it where no link of the tree stands any more
        for path in ("docs/alias.md", "docs/pages"):
            (self.root / path).unlink()
        base = self.commit("the links removed")
        head = self.commit("the document", ("docs/real/inner.md", "words, a third time\n"))
        plan, keys = self.read(base, head)
        self.assert_whole(plan, keys, affected.DIFF_COMPILED)

    def test_a_document_no_compilation_reads_is_docs_only_beside_a_record_that_holds_another(self):
        (self.root / "docs/other.md").write_text("other words\n")
        self.commit("two documents")
        self.assertEqual(self.documents(self.build("src/../docs/notes.md"), write=True)[2],
                         ["docs/notes.md"])
        base = self.commit("the record holds one of them")
        head = self.commit("the other", ("docs/other.md", "other words, again\n"),
                           ("src/script/CLAUDE.md", "more notes\n"))
        plan, keys = self.read(base, head)
        self.assertEqual(plan["changed"], ["docs/other.md", "src/script/CLAUDE.md"])
        self.assertEqual((keys["docs_only"], keys["build"]), ("true", "false"))

    def test_a_record_that_cannot_be_read_runs_the_whole_suite(self):
        for how in ("absent", "not text"):
            with self.subTest(how=how):
                (self.root / affected.RECORD).unlink()
                if how == "not text":
                    (self.root / affected.RECORD).write_bytes(b"docs/\xff.md\n")
                base = self.commit(f"the record {how}")
                head = self.commit("the document", ("docs/notes.md", f"words, {how}\n"))
                plan, keys = self.read(base, head)
                self.assert_whole(plan, keys, affected.DIFF_RECORD_UNREAD)
                self.commit("the record back", (affected.RECORD, affected.record_text([], [])))

    def test_a_change_of_the_record_beside_a_document_is_not_docs_only(self):
        self.assertFalse(affected.is_documentation(affected.RECORD))
        head = self.commit("a line taken out of the record beside a document's words",
                           (affected.RECORD, affected.record_text(["docs/other.md"], [])),
                           ("docs/notes.md", "other words\n"))
        plan, keys = self.read(self.base, head)
        self.not_documents(plan, keys, [affected.RECORD, "docs/notes.md"])

    def test_a_recorded_document_beside_a_source_is_planned_by_what_the_change_reaches(self):
        self.assertEqual(self.documents(self.build("src/../docs/notes.md"), write=True)[2],
                         ["docs/notes.md"])
        base = self.commit("the record holds the document")
        head = self.commit("a source and the document", ("docs/notes.md", "other words\n"),
                           ("src/wallet/mod.rs", "pub fn w() { }\n"))
        plan, keys = self.read(base, head)
        self.assertNotEqual(plan["why_everything"], affected.DIFF_COMPILED)
        self.not_documents(plan, keys, ["docs/notes.md", "src/wallet/mod.rs"])

    def test_a_submodule_named_as_a_document_runs_the_whole_suite(self):
        # an entry of mode 160000 is another repository's commit, whatever its name
        self.git("update-index", "--add", "--cacheinfo", f"160000,{self.base},vendored.md")
        self.git("commit", "-q", "-m", "a submodule under a document's name")
        added = self.git("rev-parse", "HEAD")
        self.assertEqual(self.mode_of("vendored.md"), "160000")
        self.assertEqual(self.git("diff", "--name-only", self.base, added), "vendored.md")
        plan, keys = self.read(self.base, added)
        self.assert_whole(plan, keys, affected.DIFF_SUBMODULE)
        self.git("rm", "-q", "--cached", "vendored.md")
        gone = self.commit("the submodule made a document", ("vendored.md", "words\n"))
        self.assertEqual(self.mode_of("vendored.md"), "100644")
        plan, keys = self.read(added, gone)
        self.assert_whole(plan, keys, affected.DIFF_SUBMODULE)


class PullRequestReadTests(NarrowedReadCases, PlanRepository):
    """The pull request's door (`plan --range`)."""

    def read(self, base, head):
        self.assertEqual(self.git("rev-parse", "HEAD"), head)
        return self.run_plan("script_a", revisions=f"{base}..{head}")

    def not_documents(self, plan, keys, changed):
        self.assertEqual(plan["changed"], changed)
        self.assertEqual(keys["docs_only"], "false")

    def test_a_range_is_read_to_its_head(self):
        self.link("src/wallet/notes.txt", "../../docs/notes.md")
        self.commit("a tree that holds the link")
        self.commit("the document", ("docs/notes.md", "other words\n"))
        for revisions in ("HEAD^1..HEAD", "HEAD^1...HEAD", "HEAD^1.."):
            with self.subTest(revisions=revisions):
                plan, keys = self.run_plan("script_a", revisions=revisions)
                self.assert_whole(plan, keys, affected.DIFF_LINKED)
        # one revision is the working tree's change against it, its links the index's: the
        # link of the commit before is gone from the head, and one staged since stands
        (self.root / "src/wallet/notes.txt").unlink()
        self.commit("the link removed")
        (self.root / "docs/notes.md").write_text("words not committed\n")
        plan, keys = self.run_plan("script_a", revisions="HEAD")
        self.assertEqual((plan["changed"], keys["docs_only"]), (["docs/notes.md"], "true"))
        self.link("tests/data/pages", "../../docs")
        self.git("add", "tests/data/pages")
        self.git("commit", "-q", "-m", "a link to the documents' folder")
        plan, keys = self.run_plan("script_a", revisions="HEAD")
        self.assert_whole(plan, keys, affected.DIFF_LINKED)

    def test_a_diff_git_cannot_give_fails_the_step(self):
        with self.assertRaises(subprocess.CalledProcessError):
            self.run_plan("script_a", revisions="HEAD^1..no-such-revision")


class GroupPlanTests(NarrowedReadCases, PlanRepository):
    """A group of the merge queue (`plan --group BASE HEAD`) read by the rule a pull request is
    read by, over the group's own diff: a docs-only group gets the docs-only plan, any other
    group the whole suite, and a read that fails never narrows the run."""

    def plan(self, base, head, runs="script_a"):
        return self.run_plan(runs, group=[base, head])

    def read(self, base, head):
        return self.plan(base, head)

    def not_documents(self, plan, keys, changed):
        self.assert_whole(plan, keys, affected.GROUP_WHOLE)

    def test_a_raw_diff_in_no_form_git_writes_runs_the_whole_suite(self):
        head = self.commit("a document", ("docs/notes.md", "other words\n"))
        real = subprocess.check_output
        for answer in (b"docs/notes.md\0", b":100644 100644 a b M\0docs/notes.md",
                       b":100644 100644 a b\0docs/notes.md\0", b":100644 100644 a b M\0\0",
                       b"::100644 100644 100644 a b c MM\0docs/notes.md\0"):
            def check_output(command, *args, answer=answer, **kwargs):
                return answer if command[:2] == ["git", "diff"] else real(command, *args, **kwargs)
            with self.subTest(answer=answer), \
                    mock.patch.object(affected.subprocess, "check_output", check_output):
                plan, keys = self.plan(self.base, head)
                self.assert_whole(plan, keys, affected.GROUP_UNREAD)

    def test_a_tree_git_cannot_list_runs_the_whole_suite(self):
        head = self.commit("a document", ("docs/notes.md", "other words\n"))
        real = subprocess.check_output

        def check_output(command, *args, **kwargs):
            if command[:2] == ["git", "ls-tree"]:
                raise subprocess.CalledProcessError(128, command)
            return real(command, *args, **kwargs)
        with mock.patch.object(affected.subprocess, "check_output", check_output):
            plan, keys = self.plan(self.base, head)
        self.assert_whole(plan, keys, affected.GROUP_UNREAD)

    def test_a_group_of_documents_alone_takes_the_docs_only_path(self):
        self.commit("one pull request", ("docs/notes.md", "other words\n"))
        head = self.commit("a second pull request queued behind it",
                           ("src/script/CLAUDE.md", "more notes\n"))
        plan, keys = self.plan(self.base, head)
        self.assertEqual(plan["changed"], ["docs/notes.md", "src/script/CLAUDE.md"])
        self.assertEqual(keys["docs_only"], "true")
        self.assertEqual(keys["whole"], "false")
        self.assertEqual(keys["build"], "false")

    def test_a_group_of_a_document_and_a_source_runs_the_whole_suite(self):
        # the pull request queued ahead changes a document, the one behind it a source: the
        # group's diff is both, though the head's own commit is a document alone
        self.commit("a source", ("src/wallet/mod.rs", "pub fn w() { }\n"))
        head = self.commit("a document", ("docs/notes.md", "other words\n"))
        plan, keys = self.plan(self.base, head)
        self.assert_whole(plan, keys, affected.GROUP_WHOLE)

    def test_a_group_whose_base_or_head_is_missing_or_unreadable_runs_the_whole_suite(self):
        head = self.commit("a document", ("docs/notes.md", "other words\n"))
        absent = "0123456789abcdef0123456789abcdef01234567"
        for base_, head_ in (("", head), (self.base, ""), (None, head), ("HEAD^", head),
                             (absent, head), (self.base, absent), (self.base, self.base)):
            with self.subTest(base=base_, head=head_):
                plan, keys = self.plan(base_, head_)
                self.assert_whole(plan, keys, affected.GROUP_UNREAD)

    def test_a_group_read_where_git_cannot_answer_runs_the_whole_suite(self):
        head = self.commit("a document", ("docs/notes.md", "other words\n"))
        failing = subprocess.CalledProcessError(128, ["git", "diff"])
        real = subprocess.check_output

        def check_output(command, *args, **kwargs):
            if command[:2] == ["git", "diff"]:
                raise failing
            return real(command, *args, **kwargs)
        with mock.patch.object(affected.subprocess, "check_output", check_output):
            plan, keys = self.plan(self.base, head)
        self.assert_whole(plan, keys, affected.GROUP_UNREAD)

    # Each case below pairs a source's change with a new document, so a diff that dropped the
    # source's entry would read the document alone and narrow the run to the docs-only path.

    def test_a_group_that_moves_a_source_into_a_document_runs_the_whole_suite(self):
        # a rename read as one path would hide the source the group removes (`--no-renames`)
        text = (self.root / "src/wallet/mod.rs").read_text()
        (self.root / "src/wallet/mod.rs").unlink()
        (self.root / "docs").mkdir(exist_ok=True)
        head = self.commit("a source moved", ("docs/moved.md", text))
        self.assertEqual(self.git("diff", "--name-status", "-M", self.base, head),
                         "R100\tsrc/wallet/mod.rs\tdocs/moved.md")
        plan, keys = self.plan(self.base, head)
        self.assert_whole(plan, keys, affected.GROUP_WHOLE)

    def test_a_group_that_deletes_a_source_beside_a_document_runs_the_whole_suite(self):
        (self.root / "src/wallet/mod.rs").unlink()
        (self.root / "docs").mkdir(exist_ok=True)
        head = self.commit("a source deleted", ("docs/added.md", "new words\n"))
        self.assertEqual(self.git("diff", "--name-status", "--no-renames", self.base, head),
                         "A\tdocs/added.md\nD\tsrc/wallet/mod.rs")
        plan, keys = self.plan(self.base, head)
        self.assert_whole(plan, keys, affected.GROUP_WHOLE)

    def test_a_group_that_changes_a_sources_mode_beside_a_document_runs_the_whole_suite(self):
        (self.root / "src/wallet/mod.rs").chmod(0o755)
        (self.root / "docs").mkdir(exist_ok=True)
        head = self.commit("a source's mode", ("docs/added.md", "new words\n"))
        self.assertEqual(self.git("diff", "--name-status", "--no-renames", self.base, head),
                         "A\tdocs/added.md\nM\tsrc/wallet/mod.rs")
        plan, keys = self.plan(self.base, head)
        self.assert_whole(plan, keys, affected.GROUP_WHOLE)

    def test_a_group_that_turns_a_source_into_a_link_beside_a_document_runs_the_whole_suite(self):
        (self.root / "src/wallet/mod.rs").unlink()
        os.symlink("../script/spend.rs", self.root / "src/wallet/mod.rs")
        (self.root / "docs").mkdir(exist_ok=True)
        head = self.commit("a source made a link", ("docs/added.md", "new words\n"))
        self.assertEqual(self.git("diff", "--name-status", "--no-renames", self.base, head),
                         "A\tdocs/added.md\nT\tsrc/wallet/mod.rs")
        plan, keys = self.plan(self.base, head)
        self.assert_whole(plan, keys, affected.DIFF_LINK)

    def test_a_group_with_an_empty_diff_runs_the_whole_suite(self):
        head = self.commit("no change")
        plan, keys = self.plan(self.base, head)
        self.assertEqual(self.git("diff", "--name-only", self.base, head), "")
        self.assert_whole(plan, keys, affected.GROUP_WHOLE)

    def test_a_group_of_documents_that_reach_a_binary_a_job_runs_is_not_docs_only(self):
        # the rule's last clause, as on a pull request: a document a binary of `runs` reads
        (self.root / "README.md").write_text("# readme\n")
        (self.root / "tests/readme_h.rs").write_text("fn r() { let _ = \"README.md\"; }\n")
        put_rows(self.root, ROWS)
        base = self.commit("a binary that reads a document")
        head = self.commit("the document", ("README.md", "# readme, again\n"))
        plan, keys = self.plan(base, head, runs="readme_h")
        self.assert_whole(plan, keys, affected.GROUP_WHOLE)


class DocumentsTests(PlanRepository):
    """The record against a build (`documents`): equal to what the dep-info names, a document
    read with no line and a line nothing reads each a failure, and the doc tests, which no
    dep-info covers on a stable toolchain, read by a closed rule over `src/`."""

    def source(self, text, path="src/wallet/mod.rs"):
        (self.root / path).write_text(text)
        self.commit(f"{path} as the case has it")

    def test_the_record_equals_what_the_build_names(self):
        target = self.build("src/../docs/notes.md", "src/script/CLAUDE.md.txt", "/dev/null",
                            "src/../CHANGELOG.md")
        (self.root / "src/script/CLAUDE.md.txt").write_text("no document\n")
        self.commit("the files the build names")
        status, printed, lines = self.documents(target)
        self.assertEqual((status, lines), (1, []))
        for path in ("CHANGELOG.md", "docs/notes.md"):
            self.assertIn(f"::error::{path}: a compilation reads it and {affected.RECORD} has "
                          "no line for it", printed)
        status, printed, lines = self.documents(target, write=True)
        self.assertEqual((status, lines), (0, ["CHANGELOG.md", "docs/notes.md"]))
        self.assertEqual(self.documents(target)[0], 0)
        self.assertEqual((self.root / affected.RECORD).read_text(),
                         affected.record_text(["CHANGELOG.md", "docs/notes.md"], []))

    def test_a_line_no_compilation_reads_fails(self):
        (self.root / affected.RECORD).write_text(affected.record_text(["docs/notes.md"], []))
        status, printed, _ = self.documents(self.build())
        self.assertEqual(status, 1)
        self.assertIn(f"::error::docs/notes.md: a line of {affected.RECORD} that no "
                      "compilation reads", printed)

    def test_a_record_not_as_the_tool_writes_it_fails(self):
        target = self.build("docs/notes.md", "src/../CHANGELOG.md")
        for text in (affected.RECORD_HEADER + "docs/notes.md\nCHANGELOG.md\n",
                     "CHANGELOG.md\ndocs/notes.md\n",
                     affected.RECORD_HEADER + "CHANGELOG.md\n\ndocs/notes.md\n"):
            with self.subTest(text=text):
                (self.root / affected.RECORD).write_text(text)
                status, printed, _ = self.documents(target)
                self.assertEqual(status, 1)
                self.assertIn("is not as `documents --write` writes it", printed)
        (self.root / affected.RECORD).unlink()
        status, printed, _ = self.documents(target)
        self.assertEqual(status, 1)
        self.assertIn(f"::error::{affected.RECORD} could not be read", printed)

    def test_an_untracked_document_and_a_file_outside_the_tree_are_no_lines(self):
        (self.root / "docs/scratch.md").write_text("not tracked\n")
        outside = self.root.parent / f"{self.root.name}-outside.md"
        outside.write_text("words\n")
        self.addCleanup(outside.unlink)
        target = self.build("docs/scratch.md", str(outside), "../" + outside.name)
        self.assertEqual(self.documents(target), (0, "", []))

    def test_a_dep_info_file_naming_a_file_that_is_gone_is_another_trees(self):
        # a build of a state of the tree that is gone, or of a crate built in its own folder
        target = self.build("src/../docs/notes.md", "src/removed.rs", stem="bsv_rs-0a0a")
        self.assertEqual(self.documents(target)[0], 0)
        (target / "dep-0b0b.d").write_text("out: src/lib.rs\n\nsrc/lib.rs:\n")
        self.assertEqual(self.documents(target)[0], 0)

    def test_a_target_folder_that_holds_no_build_of_the_crate_fails(self):
        empty = Path(tempfile.mkdtemp(dir=self.root.parent))
        self.addCleanup(shutil.rmtree, empty, True)
        (empty / "other-0c0c.d").write_text("out: /elsewhere/src/lib.rs\n\n/elsewhere/src/lib.rs:\n")
        for target in (empty, empty / "absent"):
            status, printed, _ = self.documents(target, write=True)
            self.assertEqual(status, 1)
            self.assertIn("names src/lib.rs: no build to read", printed)
        self.assertEqual((self.root / affected.RECORD).read_text(), affected.record_text([], []))

    def test_a_folder_under_the_target_named_as_a_build_file_is_no_file_of_a_build(self):
        target = self.build("src/../docs/notes.md", script="cargo:rerun-if-changed=build.rs\n")
        for folder in ("checkouts/crate/changelog.d", "debug/build/bsv-rs/0e0e/run/stdout",
                       "debug/build/bsv-rs/0e0e/fingerprint/lib-bsv_rs.json"):
            (target / folder).mkdir(parents=True)
        status, printed, lines = self.documents(target, write=True)
        self.assertEqual((status, lines), (0, ["docs/notes.md"]), printed)

    def test_a_name_with_a_space_is_read_whole(self):
        (self.root / "docs/two words.md").write_text("words\n")
        self.commit("a document whose name holds a space")
        status, _, lines = self.documents(self.build("src/../docs/two words.md"), write=True)
        self.assertEqual((status, lines), (0, ["docs/two words.md"]))

    def test_a_document_a_doc_test_takes_in_is_a_line_though_no_dep_info_names_it(self):
        manifest = 'concat!(env!("CARGO_MANIFEST_DIR"), "/docs/notes.md")'
        for way, text in (
                ("a doc test's own include", f"/// ```\n/// let _ = include_str!({manifest});\n"
                                             "/// ```\npub fn w() {}\n"),
                ("an item of `cfg(doctest)`", "#[cfg(doctest)]\n"
                                              '#[doc = include_str!("../../docs/notes.md")]\n'
                                              "pub struct Guide;\npub fn w() {}\n"),
                ("a form written over lines", "pub const N: &[u8] = include_bytes!(\n    concat!(\n"
                                              '        env!("CARGO_MANIFEST_DIR"),\n'
                                              '        "/docs/notes.md",\n    ),\n);\n')):
            with self.subTest(way=way):
                self.source(text)
                status, printed, lines = self.documents(self.build(), write=True)
                self.assertEqual((status, lines), (0, ["docs/notes.md"]), printed)
                self.assertIn("docs/notes.md: read by src/wallet/mod.rs:", printed)

    def test_an_include_under_src_that_names_no_document_is_no_line(self):
        self.source('include!("../../tests/support/helper.rs");\n'
                    'include!(concat!(env!("OUT_DIR"), "/made.md"));\n'
                    "/// `include!` it whole; an `include_str!` of each file\npub fn w() {}\n")
        self.assertEqual(self.documents(self.build()), (0, "", []))

    def test_an_include_under_src_whose_file_is_not_one_literal_is_refused(self):
        for text in ('const N: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/", '
                     '"notes.md"));\n',
                     "macro_rules! take { ($p:expr) => { include_str!($p) }; }\n",
                     '/// ```\n/// let _ = include_str!(r"../../docs/notes.md");\n/// ```\n',
                     'const N: &str = include_str!(concat!("../../docs/", "notes.md"));\n'):
            with self.subTest(text=text):
                self.source(text)
                status, printed, lines = self.documents(self.build(), write=True)
                self.assertEqual(status, 1)
                self.assertIn("::error::src/wallet/mod.rs:", printed)
                self.assertIn("an `include` form whose file is not one literal", printed)

    def test_a_document_named_under_src_that_is_not_tracked_is_refused(self):
        self.source('#[cfg(doctest)]\n#[doc = include_str!("../../docs/absent.md")]\nstruct G;\n')
        status, printed, _ = self.documents(self.build())
        self.assertEqual(status, 1)
        self.assertIn("::error::src/wallet/mod.rs:2: names docs/absent.md, a document that is "
                      "not tracked", printed)

    def test_a_markdown_file_compiled_in_is_read_for_its_doc_tests(self):
        joined = 'include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/CHANGELOG.md"))'
        (self.root / "docs/notes.md").write_text(f"```\nlet _ = {joined};\n```\n")
        self.commit("a document whose code block is a doc test")
        target = self.build("src/../docs/notes.md")
        status, printed, lines = self.documents(target, write=True)
        self.assertEqual((status, lines), (0, ["CHANGELOG.md", "docs/notes.md"]), printed)
        # from a Markdown file the plain form's folder is not the file's own: refused
        (self.root / "docs/notes.md").write_text('```\nlet _ = include_str!("../CHANGELOG.md");\n```\n')
        self.commit("the plain form")
        status, printed, _ = self.documents(target)
        self.assertEqual(status, 1)
        self.assertIn("::error::docs/notes.md:2: an `include` form", printed)


class CompilesTests(PlanRepository):
    """`compiles`, the plan's answer to whether a change can move a build of the package, which
    the job `tests-feature-sets` builds by: a change of a file no compilation reads plans no
    build, and every other change plans one. Each case is a pull request's diff, read by the
    door the job's plan step reads it by (`--range`)."""

    def case(self, *changes):
        for path, _ in changes:
            (self.root / path).parent.mkdir(parents=True, exist_ok=True)
        self.commit("the case", *changes)
        plan, _ = self.run_plan("")
        return plan["compiles"]

    def test_a_change_no_compilation_reads_plans_no_build(self):
        for what, changes in (
                ("a document", [("docs/notes.md", "other words\n")]),
                ("a script", [(".github/scripts/public_text.py", "print()\n")]),
                ("a script and a document", [(".github/scripts/a.py", "\n"),
                                             ("CHANGELOG.md", "# more\n")]),
                ("a tool's own tree", [("tools/ratchet/src/main.rs", "fn main() {}\n")]),
                ("a test's document no build reads", [("tests/CLAUDE.md", "# more\n")])):
            with self.subTest(case=what):
                self.assertFalse(self.case(*changes), what)

    def test_a_change_a_compilation_reads_plans_a_build(self):
        (self.root / affected.RECORD).write_text(affected.record_text(["docs/notes.md"], []))
        self.commit("a record that holds a document")
        for what, changes in (
                ("a source", [("src/script/spend.rs", "pub fn run() { }\n")]),
                ("a test binary", [("tests/tx_b.rs", "#[test]\nfn b() { }\n")]),
                ("a test's support file", [("tests/support/helper.rs", "pub fn h() { }\n")]),
                ("a vector a test takes in", [("tests/vectors/e.json", "[]\n")]),
                ("a bench", [("benches/b.rs", "fn main() {}\n")]),
                ("an example", [("examples/e.rs", "fn main() {}\n")]),
                ("a fuzz seed a unit test takes in", [("fuzz/corpus/t/seed", "x")]),
                ("the manifest", [("Cargo.toml", "[package]\nname = \"bsv-rs\"\n\n")]),
                ("the workflow, which holds the slices", [(".github/workflows/ci.yml", "on: push\n")]),
                ("a recorded document beside a script", [("docs/notes.md", "more\n"),
                                                         (".github/scripts/a.py", "\n\n")]),
                ("the job's own script", [(".github/scripts/feature_sets.py", "\n")]),
                ("a module of this plan", [(".github/scripts/nightly_mutants.py", "\n")]),
                ("the record, a line taken out of it", [(affected.RECORD,
                                                         affected.record_text([], []))])):
            with self.subTest(case=what):
                self.assertTrue(self.case(*changes), what)

    def test_a_whole_plan_plans_a_build(self):
        self.assertTrue(affected.whole_plan(self.root, "a push to main")["compiles"])
        self.link("docs/link.md", "notes.md")
        self.commit("a link named as a document")
        plan, _ = self.run_plan("")
        self.assertEqual((plan["why_everything"], plan["compiles"]), (affected.DIFF_LINK, True))

    def test_a_record_that_cannot_be_read_plans_a_build(self):
        (self.root / affected.RECORD).unlink()
        self.assertTrue(self.case((".github/scripts/a.py", "\n")))

    def test_the_job_scripts_are_the_modules_its_scripts_import(self):
        folder = Path(affected.__file__).resolve().parent
        todo, seen = ["feature_sets", "affected_tests"], set()
        while todo:
            name = todo.pop()
            if name in seen or not (folder / f"{name}.py").is_file():
                continue
            seen.add(name)
            text = (folder / f"{name}.py").read_text()
            todo += re.findall(r"^\s*import ([a-z_]+)", text, re.MULTILINE)
            todo += re.findall(r"^\s*from ([a-z_]+) import", text, re.MULTILINE)
        self.assertEqual(set(affected.BUILD_JOB_SCRIPTS),
                         {f".github/scripts/{n}.py" for n in seen - {"affected_tests"}})

    def test_a_build_that_reads_a_file_compiles_cannot_see_is_refused(self):
        (self.root / "docs/data.txt").write_text("read by a build\n")
        (self.root / "README.md").write_text("# the measured page, no document\n")
        (self.root / "build.rs").write_text("fn main() {}\n")
        self.commit("a file outside the compiled trees")
        rule = "a change of it alone would plan no build (`compiles`)"
        status, printed, _ = self.documents(self.build(
            "src/../README.md", script="cargo:rerun-if-changed=build.rs\n"))
        self.assertEqual(status, 1)
        self.assertIn("reads README.md, outside", printed)
        self.assertNotIn("README.md: a compilation reads it and", printed)
        for what, target in (
                ("a dep-info name", self.build("src/../docs/data.txt",
                                               script="cargo:rerun-if-changed=build.rs\n")),
                ("a build script's name", self.build(script="cargo:rerun-if-changed=docs/data.txt\n"))):
            with self.subTest(way=what):
                status, printed, _ = self.documents(target)
                self.assertEqual(status, 1, what)
                self.assertIn(f"reads docs/data.txt, outside {', '.join(affected.COMPILED_TREES)}",
                              printed)
                self.assertIn(rule, printed)
        self.commit("an include of it", ("src/wallet/mod.rs",
                                         'pub const D: &str = include_str!("../../docs/data.txt");\n'))
        status, printed, _ = self.documents(self.build(script="cargo:rerun-if-changed=build.rs\n"))
        self.assertEqual(status, 1)
        self.assertIn("src/wallet/mod.rs:1: reads docs/data.txt", printed)
        (self.root / "fuzz/corpus/t").mkdir(parents=True)
        self.commit("the include gone, a seed beside", ("src/wallet/mod.rs", "pub fn w() {}\n"),
                    ("fuzz/corpus/t/seed", "x"))
        (self.root / "clippy.toml").write_text("msrv = \"1.88\"\n")
        self.commit("Clippy's configuration")
        status, printed, _ = self.documents(self.build(
            "tests/vectors/e.json", "src/../fuzz/corpus/t/seed", "Cargo.toml", "clippy.toml",
            script="cargo:rerun-if-changed=build.rs\n"))
        self.assertNotIn(rule, printed)
        self.assertEqual(printed.count("reads docs/data.txt"), 0)
        self.assertEqual(self.documents(self.build("docs/data.txt", stem="a-1"))[1].count(
            "reads docs/data.txt"), 1)


class SliceReadsTests(PlanRepository):
    """`slice-reads`, the last step of `tests-feature-sets`: what each slice's build read, by
    the dep-info cargo keeps in each unit's folder, against what the plan counts as compiled
    (`counted`). The forms a source reads a file by are the compiler's to resolve, so each case
    is a dep-info naming the file, as a build of any form would."""

    MANIFEST = FILES["Cargo.toml"] + '[features]\na = []\nb = ["a"]\n'
    WORKFLOW = ("jobs:\n  lint:\n    steps:\n      - name: Clippy\n        run: |\n"
                "          for slice in a b; do\n            cargo clippy\n          done\n")

    def setUp(self):
        super().setUp()
        (self.root / ".github/workflows").mkdir(parents=True)
        (self.root / "docs").mkdir(exist_ok=True)
        self.commit("a manifest and slices", ("Cargo.toml", self.MANIFEST),
                    (".github/workflows/ci.yml", self.WORKFLOW),
                    ("docs/plant.md", "// a note\n"))

    def slice_build(self, *units):
        """A target folder holding one unit of the package for each (slice, names): its
        fingerprint with the slice's features and its dep-info naming `names`, in the folder
        and the form cargo 1.100.1 writes (`debug/build/<package>/<unit>/{fingerprint,out}`)."""
        target = Path(tempfile.mkdtemp(dir=self.root.parent))
        self.addCleanup(shutil.rmtree, target, True)
        for number, (name, names) in enumerate(units):
            unit = target / "debug" / "build" / affected.PACKAGE / f"{number:016x}"
            (unit / "fingerprint").mkdir(parents=True)
            (unit / "out").mkdir()
            features = sorted(affected.feature_set(
                self.root, ("--no-default-features", "--features", name)))
            (unit / "fingerprint" / "test-integration-test-t.json").write_text(
                json.dumps({"rustc": 1, "features": json.dumps(features)}))
            (unit / "out" / f"t-{number:016x}.d").write_text(
                f"{unit}/out/t.rmeta: {' '.join(names)}\n\n" + "".join(f"{n}:\n" for n in names))
        return target

    def reads(self, *units):
        """The refusals of `slice-reads` over a build of `units`, the slices both built."""
        units = units or (("a", ["tests/tx_b.rs"]),)
        built = {name for name, _ in units}
        units += tuple((n, ["tests/tx_b.rs"]) for n in ("a", "b") if n not in built)
        return affected.slice_reads(self.root, self.slice_build(*units), self.WORKFLOW)[0]

    def test_a_clean_build_passes(self):
        named = ["src/lib.rs", "tests/tx_b.rs", "tests/vectors/e.json", "Cargo.toml",
                 ".github/workflows/ci.yml"]
        target = self.slice_build(("a", named), ("b", ["tests/tx_b.rs"]))
        self.assertEqual(affected.slice_reads(self.root, target, self.WORKFLOW), ([], 5))

    def test_a_document_a_slice_reads_with_no_line_is_refused_by_its_name_and_slice(self):
        refusals = self.reads(("b", ["tests/tx_b.rs", "tests/../docs/plant.md"]))
        self.assertEqual(len(refusals), 1, refusals)
        self.assertTrue(refusals[0].startswith(
            "docs/plant.md: read by the build of the slice `b` ("), refusals)
        self.assertIn(f"and {affected.RECORD} has no line for it", refusals[0])
        for first, last in ((["docs/plant.md"], []), ([], ["docs/plant.md"])):
            with self.subTest(first=first, last=last):
                (self.root / affected.RECORD).write_text(affected.record_text(first, last))
                self.assertEqual(self.reads(("b", ["tests/tx_b.rs", "docs/plant.md"])), [])

    def test_a_file_outside_the_counted_paths_is_refused_whatever_it_is(self):
        (self.root / "tools").mkdir()
        self.commit("a tool's source", ("tools/x.rs", "pub fn x() {}\n"))
        refusals = self.reads(("a", ["tests/../tools/x.rs"]))
        self.assertEqual(len(refusals), 1, refusals)
        self.assertIn("tools/x.rs: read by the build of the slice `a`", refusals[0])
        self.assertIn("outside src/, tests/", refusals[0])

    def test_a_slice_with_no_build_and_an_empty_folder_are_refused(self):
        target = self.slice_build(("a", ["tests/tx_b.rs"]))
        refusals = affected.slice_reads(self.root, target, self.WORKFLOW)[0]
        self.assertEqual(refusals, [f"no build of the slice `b` under {target}: what it reads "
                                    "is unseen"])
        empty = Path(tempfile.mkdtemp(dir=self.root.parent))
        self.addCleanup(shutil.rmtree, empty, True)
        self.assertEqual(len(affected.slice_reads(self.root, empty, self.WORKFLOW)[0]), 2)
        self.assertEqual(affected.slice_reads(self.root, target, "jobs:\n")[0],
                         ["the Clippy step names no slice: no build to read"])

    def test_a_line_of_the_last_part_no_slice_reads_is_refused(self):
        (self.root / affected.RECORD).write_text(affected.record_text([], ["docs/plant.md"]))
        self.assertEqual(self.reads(), [f"docs/plant.md: a line of the last part of "
                                        f"{affected.RECORD} that no slice's build reads"])

    def test_a_dep_info_file_of_another_tree_and_a_unit_of_no_slice_are_not_read(self):
        self.assertEqual(self.reads(("a", ["src/gone.rs", "docs/plant.md"]),
                                    ("", ["docs/plant.md"])), [])

    def test_documents_keeps_the_last_part_and_judges_the_first(self):
        (self.root / affected.RECORD).write_text(affected.record_text([], ["docs/plant.md"]))
        self.commit("a slice's line")
        target = self.build()
        self.assertEqual(self.documents(target)[0], 0)
        self.assertEqual(self.documents(target, write=True)[:3:2], (0, ["docs/plant.md"]))
        self.assertEqual((self.root / affected.RECORD).read_text(),
                         affected.record_text([], ["docs/plant.md"]))

    def test_the_argument_every_file_a_read_comes_through_plans_the_build(self):
        # a document comes to be read by a build only through a change of a file a build
        # reads: each such file is counted, and its change alone plans the build of every slice
        for path in ("src/script/spend.rs", "src/lib.rs", "tests/tx_b.rs", "tests/support/mod.rs",
                     "benches/b.rs", "examples/e.rs", "fuzz/fuzz_targets/f.rs", "Cargo.toml",
                     "Cargo.lock", "build.rs", ".cargo/config.toml", "rust-toolchain.toml",
                     ".github/workflows/ci.yml", affected.RECORD):
            with self.subTest(path=path):
                self.assertTrue(affected.counted(self.root, path), path)
                self.assertEqual(self.reads(("a", [path])) if (self.root / path).exists()
                                 else [], [])
        # and a listed document's change alone plans it, by the plan's own door
        (self.root / affected.RECORD).write_text(affected.record_text([], ["docs/plant.md"]))
        self.commit("its line")
        self.commit("its words", ("docs/plant.md", "// more\n"))
        self.assertTrue(self.run_plan("")[0]["compiles"])
        self.assertFalse(affected.counted(self.root, "docs/notes.md"))

    def test_the_command_reads_the_tree_s_workflow_and_fails_on_a_refusal(self):
        target = self.slice_build(("a", ["tests/tx_b.rs", "docs/plant.md"]),
                                  ("b", ["tests/tx_b.rs"]))
        for listed, want in (([], 1), (["docs/plant.md"], 0)):
            (self.root / affected.RECORD).write_text(affected.record_text([], listed))
            printed = io.StringIO()
            with contextlib.redirect_stdout(printed):
                status = affected.slice_reads_command(
                    argparse.Namespace(repo=self.root, dep_info=target))
            self.assertEqual(status, want, printed.getvalue())
            self.assertEqual(printed.getvalue().count("::error::docs/plant.md: read by"), want)


class BuildsTests(PlanRepository):
    """What no dep-info names: the build script's inputs, which are what it tells cargo, and
    the builds the record is the union of, each of which must be found."""

    FEATURES = ('[features]\ndefault = ["primitives"]\nprimitives = []\nauth = ["dep:tokio"]\n'
                'wallet = []\ntransaction = []\noverlay = []\nsocketio = ["auth"]\n'
                'wasm = ["getrandom/wasm_js"]\nfull = ["auth", "wallet", "transaction", '
                '"overlay", "socketio"]\nhttp = []\nwebsocket = ["auth"]\ntracing = []\n')

    def test_a_document_the_build_script_names_is_a_line(self):
        (self.root / "build.rs").write_text("fn main() {}\n")
        (self.root / "docs/gen.md").write_text("read by the build script\n")
        self.commit("a build script that reads a document")
        for script, lines in (("cargo:rerun-if-changed=build.rs\ncargo:rerun-if-changed=docs/gen.md\n",
                               ["docs/gen.md"]),
                              ("cargo::rerun-if-changed=docs\ncargo:rustc-cfg=made\n",
                               ["docs/gen.md", "docs/notes.md"]),
                              ("cargo:rerun-if-changed=build.rs\n", [])):
            with self.subTest(script=script):
                status, printed, written = self.documents(self.build(script=script), write=True)
                self.assertEqual((status, written), (0, lines), printed)
        (self.root / affected.RECORD).write_text(affected.record_text([], []))
        status, printed, _ = self.documents(self.build(
            script="cargo:rerun-if-changed=docs/gen.md\n"))
        self.assertEqual(status, 1)
        self.assertIn(f"::error::docs/gen.md: a compilation reads it and {affected.RECORD} has "
                      "no line for it", printed)

    def test_a_build_script_that_names_no_file_it_reads_is_refused(self):
        (self.root / "build.rs").write_text("fn main() {}\n")
        self.commit("a build script")
        for script in ("", "cargo:rustc-cfg=made\ncargo:rerun-if-env-changed=HOME\n"):
            with self.subTest(script=script):
                status, printed, _ = self.documents(self.build(script=script))
                self.assertEqual(status, 1)
                self.assertIn("the build script names no file it reads", printed)
        status, printed, _ = self.documents(self.build())
        self.assertEqual(status, 1)
        self.assertIn("::error::no saved output of the build script under", printed)

    def test_each_build_of_the_suite_not_found_fails_by_name(self):
        self.commit("a manifest with features", ("Cargo.toml", FILES["Cargo.toml"] + self.FEATURES))
        self.assertEqual(self.documents(self.build())[0], 0)
        for number, (command, triple, arguments, _) in enumerate(affected.SUITE_BUILDS):
            with self.subTest(command=command):
                others = affected.SUITE_BUILDS[:number] + affected.SUITE_BUILDS[number + 1:]
                status, printed, _ = self.documents(self.build(builds=others))
                self.assertEqual(status, 1)
                self.assertEqual(printed.count("::error::no build under"), 1, printed)
                self.assertIn(f"of `{command}`: the documents it compiles are unseen", printed)
        # a build under another feature set is not the one asked for
        tracing = [(c, t, ("--features", "full,http,websocket,tracing")
                    if a == ("--features", "full,http,websocket") else a, k)
                   for c, t, a, k in affected.SUITE_BUILDS]
        status, printed, _ = self.documents(self.build(builds=tracing))
        self.assertEqual(status, 1)
        self.assertIn('`cargo clippy --all-targets --features "full,http,websocket"', printed)

    def test_the_feature_set_of_a_build_is_cargos(self):
        self.commit("a manifest with features", ("Cargo.toml", FILES["Cargo.toml"] + self.FEATURES))
        self.assertEqual(affected.feature_set(self.root, ("--no-default-features", "--features",
                                                          "auth,wallet,transaction,overlay,"
                                                          "socketio,wasm")),
                         {"auth", "wallet", "transaction", "overlay", "socketio", "wasm"})
        self.assertEqual(affected.feature_set(self.root, ("--features", "full,http,websocket")),
                         {"default", "primitives", "full", "auth", "wallet", "transaction",
                          "overlay", "socketio", "http", "websocket"})
        self.assertEqual(len(affected.feature_set(self.root, ("--all-features",))), 12)


class RecordOfThisTreeTests(unittest.TestCase):
    """The record of this repository, as far as it is read without a build (the build's half
    is `lint`'s Clippy step, which ends with the `documents` operation)."""

    ROOT = Path(__file__).resolve().parents[2]

    def test_the_builds_the_record_covers_are_the_test_suites(self):
        test = jobs(CI_YML.read_text())["test"]
        suite = set(re.findall(r'cargo nextest run (?:--lib |)--features "([^"]+)"', test))
        self.assertEqual(suite, {"full,http,websocket"})
        self.assertIn("cargo nextest run --lib --all-features", test)
        hosts = {a[-1] for _, t, a, _ in affected.SUITE_BUILDS if t is None}
        self.assertEqual(hosts, {"--all-features"} | suite)
        slice_features = re.search(r'^ *SLICE_FEATURES: "?([^"\s]+)"?$', CI_YML.read_text(),
                                   re.MULTILINE).group(1)
        wasm = {a[-1] for _, t, a, _ in affected.SUITE_BUILDS if t}
        self.assertEqual(wasm, {slice_features, "full,wasm"})
        self.assertIn('--no-default-features --features "full,wasm"', jobs(CI_YML.read_text())["checks"])

    def test_the_record_is_in_the_tools_form_and_every_line_a_tracked_document(self):
        text = (self.ROOT / affected.RECORD).read_text()
        lines = affected.record_lines(text)
        self.assertEqual(text, affected.record_text(*affected.record_parts(text)))
        tracked = subprocess.check_output(["git", "ls-files", "-z", "--", *lines],
                                          cwd=self.ROOT).decode().split("\0")
        for path in lines:
            self.assertTrue(affected.is_documentation(path), path)
            self.assertIn(path, tracked)
            self.assertFalse((self.ROOT / path).is_symlink(), path)

    def test_lints_clippy_step_ends_by_holding_the_record_to_its_own_build(self):
        clippy = [step for step in re.split(r"^      - ", jobs(CI_YML.read_text())["lint"],
                                            flags=re.MULTILINE) if "        id: clippy\n" in step]
        self.assertEqual(len(clippy), 1)
        commands = [line.strip().removeprefix("sets ")
                    for line in clippy[0].split("        run: |\n", 1)[1].splitlines()
                    if line.strip() and not line.strip().startswith("#")]
        for command, _, _, _ in affected.SUITE_BUILDS:
            self.assertIn(command, commands)
        # the record's check is the last command, before the verdict over every command (#1183)
        self.assertEqual(commands[-2:], [
            "python3 -B .github/scripts/affected_tests.py documents "
            '--dep-info "${CARGO_TARGET_DIR:-target}"',
            'python3 -B .github/scripts/feature_sets.py verdict --record "$record"'])
        self.assertIn("steps.ready.outcome == 'success'", clippy[0])


CI_YML = Path(__file__).resolve().parents[1] / "workflows" / "ci.yml"


def jobs(text):
    """ci.yml's jobs, each name to its text (a two-space `<name>:` line under `jobs:`)."""
    body = text.split("\njobs:\n", 1)[1]
    found = {}
    for match in re.finditer(r"^  ([A-Za-z0-9_-]+):\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)", body,
                             re.MULTILINE | re.DOTALL):
        found[match.group(1)] = match.group(2)
    return found


def plan_step(job):
    """The text of a job's step that carries `id: plan`, or None."""
    for step in re.split(r"^      - ", job, flags=re.MULTILINE)[1:]:
        if re.search(r"^        id: plan$", step, re.MULTILINE):
            return step
    return None


PUSH_PATH = re.compile(r'^ *if \[ "\$EVENT" != pull_request \]'
                       r'(?: && \[ "\$EVENT" != merge_group \])?; then\n(.*?)^ *fi\n',
                       re.MULTILINE | re.DOTALL)


def shell_keys(text):
    """The `<key>=` names a shell text writes to $GITHUB_OUTPUT."""
    return {key for line in text.splitlines() if "$GITHUB_OUTPUT" in line
            for key in re.findall(r"(?<![\w$-])([a-z_]+)=", line)}


def reads(job):
    return set(re.findall(r"steps\.plan\.outputs\.([A-Za-z0-9_]+)", job))


class ThirtyTwoBitStepKeyTests(unittest.TestCase):
    """Each shard of `tests (32-bit, affected)` reads the plan's JSON in a step of its own (`id: reach`): every
    `steps.reach.outputs.<key>` the job reads is a key that step prints into $GITHUB_OUTPUT, and
    the plan it runs writes no step output of its own there (its keys are the Test Suite's)."""

    def test_every_key_the_32_bit_job_reads_is_one_its_step_writes(self):
        job = jobs(CI_YML.read_text())["tests-32-bit-shards"]
        step = next(s for s in re.split(r"^      - ", job, flags=re.MULTILINE)[1:]
                    if re.search(r"^        id: reach$", s, re.MULTILINE))
        written = set(re.findall(r'print\(f?"([a-z_]+)=', step))
        read = set(re.findall(r"steps\.reach\.outputs\.([A-Za-z0-9_]+)", job))
        self.assertTrue(read)
        self.assertLessEqual(read, written)
        for line in step.splitlines():
            if "affected_tests.py plan" in line:
                self.assertIn("GITHUB_OUTPUT=''", line)


class WorkflowKeyTests(unittest.TestCase):
    """Every `steps.plan.outputs.<key>` a job of ci.yml reads is a key its plan step writes
    (#688 fold): on a pull request the script's `outputs` and the step's own writes after the
    push branch; on a push the push branch's writes. A key renamed on one side alone is read
    as empty: `build` empty skips every build step, so a code change would build nothing and
    the Test Suite report green."""

    def planned_jobs(self):
        found = {}
        for name, job in jobs(CI_YML.read_text()).items():
            step = plan_step(job)
            if step is not None and "affected_tests.py plan" in step and reads(job):
                push = PUSH_PATH.search(step)
                self.assertIsNotNone(push, f"{name}: a plan step without its push branch")
                found[name] = (job, push.group(1), PUSH_PATH.sub("", step, count=1))
        # the Test Suite's two parts each run the plan step
        self.assertEqual(sorted(found), ["checks", "lint", "semver", "test", "test-integration"])
        return found

    def test_the_suites_two_parts_run_one_plan_step(self):
        found = jobs(CI_YML.read_text())
        self.assertEqual(plan_step(found["test"]), plan_step(found["test-integration"]))

    def test_every_plan_key_a_pull_request_reads_is_one_the_plan_writes(self):
        result = affected.finish({"everything": None, "lib": True, "doc": True, "binaries": {},
                                  "reasons": {}, "all_binaries": []}, [], "a reason")
        script = set(affected.outputs(result))
        for name, (job, _, pull_request) in self.planned_jobs().items():
            with self.subTest(job=name):
                self.assertEqual(reads(job) - script - shell_keys(pull_request), set())

    def test_every_plan_key_a_push_reads_is_one_the_push_branch_writes(self):
        # `reached`, `tests` and `file` are read on a pull request's subset alone: a push
        # writes `whole=true`, and every step reading them carries `whole != 'true'` or the
        # pull_request event
        for name, (job, push, _) in self.planned_jobs().items():
            with self.subTest(job=name):
                self.assertEqual(reads(job) - {"reached", "tests", "file"} - shell_keys(push),
                                 set())


STUB_PYTHON = """#!/bin/sh
printf '%s\\n' "python3 $*" >> "$STUB_LOG"
if [ "$1" = -m ] && [ "$2" = venv ]; then
  mkdir -p "$3/bin"
  for tool in python typos taplo; do
    printf '#!/bin/sh\\nexit 0\\n' > "$3/bin/$tool"
    chmod +x "$3/bin/$tool"
  done
fi
exit 0
"""


class FeatureSetsStepTests(PlanRepository):
    """The plan step of `tests-feature-sets` itself, its shell taken from ci.yml and run for a
    pull request with the real planner in a repository the test builds: `run=false` for a
    change no compilation reads, `run=true` for one a compilation reads, and the build steps
    taken on that output alone."""

    STEP_ID = "        id: reach\n"

    def step_output(self, text, *changes):
        step = next(s for s in re.split(r"^      - ", jobs(text)["tests-feature-sets"],
                                        flags=re.MULTILINE) if self.STEP_ID in s)
        scripts = self.root / ".github" / "scripts"
        if not scripts.is_dir():
            shutil.copytree(CI_YML.parents[1] / "scripts", scripts,
                            ignore=shutil.ignore_patterns("__pycache__", "test_*"))
            self.commit("the planner")
        for path, _ in changes:
            (self.root / path).parent.mkdir(parents=True, exist_ok=True)
        self.commit("the case", *changes)
        output = self.root.parent / f"{self.root.name}-step-output"
        self.addCleanup(lambda: output.unlink(missing_ok=True))
        output.write_text("")
        env = {"PATH": os.environ["PATH"], "EVENT": "pull_request", "GITHUB_OUTPUT": str(output),
               "RUNNER_TEMP": str(self.root.parent), "GROUP_BASE": "", "GROUP_HEAD": ""}
        done = subprocess.run(["bash", "-c", textwrap.dedent(step.split("        run: |\n", 1)[1])],
                              cwd=self.root, env=env, capture_output=True, text=True, check=False)
        self.assertEqual(done.returncode, 0, done.stderr)
        return output.read_text()

    def refusals(self, text):
        """What the job gets wrong in the workflow's `text`: a case it builds that no compilation
        reads, a case a compilation reads that it skips, a build step not taken on the output."""
        errors = []
        for case, want in (([("docs/notes.md", "other words\n")], "false"),
                           ([(".github/scripts/public_text.py", "print()\n")], "false"),
                           ([("tests/tx_b.rs", "#[test]\nfn b() { }\n")], "true"),
                           ([("src/script/spend.rs", "pub fn run() { }\n")], "true"),
                           ([("Cargo.toml", "[package]\nname = \"bsv-rs\"\n\n")], "true")):
            got = self.step_output(text, *case)
            if got != f"run={want}\n":
                errors.append(f"{case[0][0]}: the step wrote {got!r}, not run={want}")
        job = jobs(text)["tests-feature-sets"]
        build = next((s for s in re.split(r"^      - ", job, flags=re.MULTILINE)
                      if s.startswith("name: Build every test, bench and example")), "")
        if "        if: steps.reach.outputs.run == 'true'\n" not in build:
            errors.append("the build step is not taken on the plan's output")
        return errors

    def test_the_step_builds_what_a_compilation_reads_and_nothing_else(self):
        text = CI_YML.read_text()
        self.assertEqual(self.refusals(text), [])
        for what, before, after in (
                ("a gate that never skips", "plan['compiles']", "plan['build']"),
                ("a gate that never skips, by its word", "if plan['compiles'] else 'false'",
                 "if True else 'false'"),
                ("a gate that always skips", "if plan['compiles'] else 'false'",
                 "if False else 'false'"),
                ("the build untied from the gate",
                 "      - name: Build every test, bench and example under each Clippy slice\n"
                 "        if: steps.reach.outputs.run == 'true'\n",
                 "      - name: Build every test, bench and example under each Clippy slice\n"
                 "        if: always()\n")):
            with self.subTest(plant=what):
                self.assertEqual(text.count(before), 1, what)
                self.assertNotEqual(self.refusals(text.replace(before, after)), [], what)


class PlanStepRoutingTests(unittest.TestCase):
    """Each plan step's own shell, run for a group of the merge queue and for a push with the
    tools it calls stubbed (`python3`, `gh`, a `git fetch` that fails, every other git command
    the real one): a group reaches the plan's group door with the event's base and head and
    writes no whole run of its own; a push writes the whole run and plans nothing."""

    def run_step(self, name, event, text=None, python=STUB_PYTHON):
        step = plan_step(jobs(text or CI_YML.read_text())[name])
        # bash older than 4 (macOS's) has no `mapfile`; the step's TOML list is a stub's input
        prelude = 'command -v mapfile > /dev/null || mapfile() { eval "$2=(Cargo.toml)"; }\n'
        script = prelude + textwrap.dedent(step.split("        run: |\n", 1)[1])
        temp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, temp)
        stubs = temp / "stubs"
        stubs.mkdir()
        real_git = shutil.which("git")
        for tool, text in (("python3", python), ("gh", "#!/bin/sh\nexit 0\n"),
                           ("git", f'#!/bin/sh\n[ "$1" = fetch ] && exit 1\nexec "{real_git}" "$@"\n')):
            (stubs / tool).write_text(text)
            (stubs / tool).chmod(0o755)
        output, log = temp / "output", temp / "log"
        output.write_text("")
        log.write_text("")
        env = {"PATH": f"{stubs}:{os.environ['PATH']}", "EVENT": event, "STUB_LOG": str(log),
               "GITHUB_OUTPUT": str(output), "RUNNER_TEMP": str(temp),
               "GROUP_BASE": "a" * 40 if event == "merge_group" else "",
               "GROUP_HEAD": "b" * 40 if event == "merge_group" else "",
               "PR": "", "REPOSITORY": "o/r", "GH_TOKEN": ""}
        done = subprocess.run(["bash", "-c", script], cwd=CI_YML.parents[2], env=env,
                              capture_output=True, text=True, check=False)
        self.assertEqual(done.returncode, 0, done.stderr)
        return output.read_text(), log.read_text()

    def test_a_group_reaches_the_group_door_and_writes_no_whole_run_of_its_own(self):
        door = f"affected_tests.py plan --group {'a' * 40} {'b' * 40} --runs "
        for name in ("test", "test-integration", "lint", "checks", "semver"):
            with self.subTest(job=name):
                output, log = self.run_step(name, "merge_group")
                self.assertIn(door, log)
                self.assertNotIn("--range", log)
                self.assertNotIn("docs_only=false", output)
                self.assertNotIn("whole=true", output)

    def test_a_push_writes_the_whole_run_and_plans_nothing(self):
        for name in ("test", "test-integration", "lint", "checks", "semver"):
            with self.subTest(job=name):
                output, log = self.run_step(name, "push")
                self.assertNotIn("affected_tests.py plan", log)
                self.assertIn("whole=true" if name in ("test", "test-integration")
                              else "docs_only=false", output)

    def group_refusals(self, text):
        """Why a group of the merge queue would not run every integration test, read from the
        workflow's `text` link by link: the part `test-integration` runs on every event, its
        plan step run for a group (the real plan, its own tests and `gh` stubbed, the base not
        fetched: the whole suite unless the plan narrows it) writes the flag the integration
        step's condition reads as `true`, that step runs every binary and lets no failure
        through, and the verdict needs the part and fails on any result of it but `success`.
        A group whose diff reads as docs only is the plan's own rule (`GroupPlanTests`)."""
        errors = []
        part = jobs(text).get("test-integration")
        if part is None:
            return ["no part `test-integration`"]
        if re.search(r"^    (if|needs|continue-on-error):", part, re.MULTILINE):
            errors.append("the part runs under a condition, a need or continue-on-error")
        forward = (f'#!/bin/sh\nprintf \'%s\\n\' "python3 $*" >> "$STUB_LOG"\n'
                   f'[ "$2" = -m ] && [ "$3" = unittest ] && exit 0\nexec "{sys.executable}" "$@"\n')
        output, _ = self.run_step("test-integration", "merge_group", text, forward)
        written = dict(line.split("=", 1) for line in output.splitlines() if "=" in line)
        step = next((s for s in re.split(r"^      - ", part, flags=re.MULTILINE)
                     if s.startswith("name: Run every integration test\n")), None)
        if step is None:
            return errors + ["no step `Run every integration test` in the part"]
        condition = re.search(r"^        if: steps\.plan\.outputs\.([a-z_]+) == 'true'$", step,
                              re.MULTILINE)
        if condition is None or written.get(condition.group(1)) != "true":
            errors.append(f"a group's plan writes {written} and the step is not taken on it")
        if "continue-on-error" in step or "|| true" in step:
            errors.append("the integration step lets a failure through")
        if ("        run: cargo nextest run --features \"full,http,websocket\" --test '*' "
                "--no-fail-fast --cargo-verbose\n") not in step:
            errors.append("the integration step does not run every binary")
        verdict = jobs(text).get("test-verdict", "")
        if ("    needs: [test, test-integration]\n" not in verdict
                or "INTEGRATION: ${{ needs.test-integration.result }}\n" not in verdict
                or '[ "$INTEGRATION" != success ]' not in verdict):
            errors.append("the verdict does not fail on the part's result")
        return errors

    def test_a_group_of_the_merge_queue_runs_every_integration_test(self):
        text = CI_YML.read_text()
        self.assertEqual(self.group_refusals(text), [])
        part = jobs(text)["test-integration"]
        branch = '          if [ "$EVENT" = merge_group ]; then\n'
        door = '--runs "$runs" --output "$plan"\n'
        whole = "        run: cargo nextest run --features \"full,http,websocket\" --test '*' "
        for what, job_id, before, after in (
                ("an exit 0 on the group's branch", "test-integration", branch,
                 branch + "            exit 0\n"),
                ("the group's plan overwritten", "test-integration", door,
                 door + '            echo whole=false >> "$GITHUB_OUTPUT"\n'),
                ("the step taken on another flag", "test-integration",
                 "        if: steps.plan.outputs.whole == 'true'\n        run: cargo nextest run",
                 "        if: steps.plan.outputs.docs_only == 'true'\n        run: cargo nextest run"),
                ("the step running the reached set", "test-integration", whole,
                 "        run: cargo nextest run --features \"full,http,websocket\" --test x "),
                ("a failure let through", "test-integration", "--test '*' --no-fail-fast --cargo-verbose\n",
                 "--test '*' --no-fail-fast --cargo-verbose || true\n"),
                ("the part kept off a group", "test-integration", "    runs-on: ${{ matrix.os }}\n",
                 "    runs-on: ${{ matrix.os }}\n    if: github.event_name != 'merge_group'\n"),
                ("a verdict that needs one part alone", "test-verdict",
                 "    needs: [test, test-integration]\n", "    needs: [test]\n")):
            with self.subTest(plant=what):
                job = jobs(text)[job_id]
                self.assertEqual(job.count(before), 1, what)
                planted = text.replace(job, job.replace(before, after, 1), 1)
                self.assertNotEqual(self.group_refusals(planted), [], what)
        self.assertIn(branch, part)


if __name__ == "__main__":
    unittest.main()
