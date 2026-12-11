"""The indexing allowances check (#1335): the sites a forced Clippy run names and a run at
`warn` does not, the sites under an allowance of `clippy::indexing_slicing`, against the
entries of `tests/indexing_allowed/`.

The faults are planted on a small tree of the test's own and runs written as
`cargo clippy --message-format=json` writes one: a site with no entry (in a file that
carries the denial and in one that carries none of its own), a count that differs, an index
chained on an allowed one, an index in a macro's body expanded again, beside an expansion
that nothing lowers and through a second macro, a site only one feature set compiles, an
allowance only one feature set turns on, a stale entry, an entry with no reason, one written
twice, one in another module's list, a source that names `clippy` as a `cfg` does, a run cut
short or failed, a forced run that names no site, a pair of runs that are not of one tree,
a list line that is no entry and a source that is no text. The honest tree passes, the
writer's lists pass the check, and the library's own sources name `clippy` in no `cfg`.
Cargo is never run."""

import contextlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))

import indexing_allowed as allowed  # noqa: E402

LINT = allowed.LINT
ARTIFACT = json.dumps({"reason": "compiler-artifact", "target": {"name": "bsv_rs", "kind": ["lib"]}})
FINISHED = json.dumps({"reason": "build-finished", "success": True})

READER = f"""//! A reader.
{allowed.ATTRIBUTE}

#[allow(
    clippy::indexing_slicing,
    reason = "an index below the length asserted above"
)]
fn lead(bytes: &[u8]) -> u8 {{
    assert!(!bytes.is_empty());
    bytes[0]
}}

impl Table {{
    #[cfg_attr(not(test), expect(clippy::indexing_slicing, reason = "a byte below 256"))]
    pub(crate) const fn at(&self, byte: u8) -> u8 {{
        static ROW: [u8; 256] = [0; 256];
        ROW[byte as usize] + self.rows[byte as usize]
    }}
}}

#[allow(clippy::indexing_slicing)]
const HEAD: [u8; 2] = [
    ROW[0],
    ROW[1],
];

macro_rules! head_of {{
    ($bytes:expr) => {{
        $bytes[0]
    }};
}}
"""
OTHER = "//! No denial here.\nfn open(bytes: &[u8]) -> u8 {\n    bytes[0]\n}\n"
ENTRIES = (
    "# a comment\n"
    "src/wallet/reader.rs | lead | 1 | an index below the length asserted above\n"
    "src/wallet/reader.rs | at | 2 | a byte below 256\n"
    "src/wallet/reader.rs | HEAD | 2 | read in a const: out of range is a compile error\n"
)


def message(path, line, column=5, code=LINT, target="bsv_rs", kind="lib", primary=True, end=None,
            calls=()):
    """One line of `cargo clippy --message-format=json`: a diagnostic at one span, `calls` the
    file and line of each macro call the span was expanded through, outward."""
    expansion = None
    for call, at in reversed(calls):
        expansion = {"span": {"file_name": call, "line_start": at, "column_start": 5,
                              "line_end": at, "column_end": 20, "is_primary": False,
                              "expansion": expansion},
                     "macro_decl_name": "head_of!", "def_site_span": None}
    return json.dumps(
        {
            "reason": "compiler-message",
            "target": {"name": target, "kind": [kind]},
            "message": {
                "code": {"code": code},
                "level": "warning",
                "message": "indexing may panic",
                "spans": [
                    {"file_name": path, "line_start": line, "column_start": column, "line_end": line,
                     "column_end": end or column + 4, "is_primary": primary, "expansion": expansion}
                ],
            },
        }
    )


OPEN = message("src/script/other.rs", 3)  # a site no attribute lowers: both runs name it
RUN = [  # the forced run
    ARTIFACT,
    message("src/wallet/reader.rs", 10),
    message("src/wallet/reader.rs", 10),  # the same site twice: one site
    message("src/wallet/reader.rs", 17, 9),
    message("src/wallet/reader.rs", 17, 30),
    message("src/wallet/reader.rs", 23),
    message("src/wallet/reader.rs", 24),
    OPEN,
    message("src/wallet/reader.rs", 9, code="clippy::panic"),  # another lint
    message("src/wallet/reader.rs", 9, target="reader", kind="test"),  # another target
    message("/cargo/registry/dep/src/lib.rs", 1, target="dep"),  # a dependency's
    FINISHED,
]
WARNED = [ARTIFACT, OPEN, FINISHED]  # the run at warn


class Tree:
    """A small tree of the test's own: two sources, the lists given, and a run."""

    def __init__(self, entries=ENTRIES, run=RUN, lists=None, warned=WARNED, more=()):
        self.folder = tempfile.TemporaryDirectory()
        self.root = Path(self.folder.name)
        for path, text in (("src/wallet/reader.rs", READER), ("src/script/other.rs", OTHER)):
            (self.root / path).parent.mkdir(parents=True, exist_ok=True)
            (self.root / path).write_text(text, encoding="utf-8")
        for name, text in (lists if lists is not None else {"wallet": entries}).items():
            (self.root / allowed.LISTS).mkdir(parents=True, exist_ok=True)
            (self.root / allowed.LISTS / f"{name}.txt").write_text(text, encoding="utf-8")
        self.run = self.root / "run.json"
        self.run.write_text("\n".join(run) + "\n", encoding="utf-8")
        self.warned = self.root / "warned.json"
        self.warned.write_text("\n".join(warned) + "\n", encoding="utf-8")
        self.pairs = ["--run", str(self.run), str(self.warned)]
        for number, (forced, other) in enumerate(more):  # the runs of another feature set
            for name, lines in ((f"run{number}.json", forced), (f"warned{number}.json", other)):
                (self.root / name).write_text("\n".join(lines) + "\n", encoding="utf-8")
            self.pairs += ["--run", str(self.root / f"run{number}.json"),
                           str(self.root / f"warned{number}.json")]

    def main(self, mode="--check"):
        """`main` on the tree: its exit and its output."""
        with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(out):
            code = allowed.main([mode, *self.pairs], self.root)
        return code, out.getvalue()

    def list(self, name="wallet"):
        return (self.root / allowed.LISTS / f"{name}.txt").read_text(encoding="utf-8")

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.folder.cleanup()


class TheCheck(unittest.TestCase):
    def refused(self, tree, *lines):
        code, out = tree.main()
        self.assertEqual(code, 1, out)
        for line in lines:
            self.assertIn(line, out)
        self.assertIn("FAIL", out)
        return out

    def test_the_honest_tree_passes(self):
        with Tree() as tree:
            code, out = tree.main()
        self.assertEqual(code, 0, out)
        self.assertEqual(out, "indexing allowed: 5 site(s) in 3 item(s) under an allowance, "
                              "3 entries: PASS\n")

    def test_a_site_with_no_entry_is_refused(self):
        entries = ENTRIES.replace("src/wallet/reader.rs | lead | 1 | an index below the length asserted above\n", "")
        with Tree(entries) as tree:
            out = self.refused(tree, "src/wallet/reader.rs, lead: 1 site(s) index or slice under "
                                     "an allowance of clippy::indexing_slicing and no entry of "
                                     "tests/indexing_allowed/wallet.txt names them")
        self.assertEqual(out.count("REFUSED"), 1)

    def test_a_site_added_to_an_item_that_has_an_entry_is_refused(self):
        with Tree(run=RUN[:-1] + [message("src/wallet/reader.rs", 9), FINISHED]) as tree:
            out = self.refused(tree, "src/wallet/reader.rs, lead: the entry counts 1 site(s), "
                                     "the run finds 2")
        self.assertEqual(out.count("REFUSED"), 1)

    def test_an_allowance_in_a_file_that_carries_no_denial_of_its_own_is_refused(self):
        # `other.rs` carries no attribute: it takes the denial from its parent module, or
        # spells it another way. The forced run names its site and the run at warn does not.
        with Tree(warned=[ARTIFACT, FINISHED]) as tree:
            out = self.refused(tree, "src/script/other.rs, open: 1 site(s) index or slice under "
                                     "an allowance of clippy::indexing_slicing and no entry of "
                                     "tests/indexing_allowed/script.txt names them")
        self.assertEqual(out.count("REFUSED"), 1)

    def test_an_index_chained_on_an_allowed_one_is_a_site_of_its_own(self):
        # `bytes[0]` grown to `bytes[0][1]`: two diagnostics of one start and two ends
        chained = message("src/wallet/reader.rs", 10, end=16)
        with Tree(run=RUN[:-1] + [chained, FINISHED]) as tree:
            out = self.refused(tree, "src/wallet/reader.rs, lead: the entry counts 1 site(s), "
                                     "the run finds 2")
        self.assertEqual(out.count("REFUSED"), 1)

    def test_an_index_in_the_body_of_a_macro_is_a_site_for_each_expansion(self):
        # `$bytes[0]` in the body of `head_of!`: every expansion reports the body's one span
        # and names its own call in `expansion`
        entry = "src/wallet/reader.rs | head_of! | 2 | each call passes a slice it has measured\n"
        here = message("src/wallet/reader.rs", 29, 9, calls=[("src/wallet/reader.rs", 41)])
        again = message("src/wallet/reader.rs", 29, 9, calls=[("src/wallet/reader.rs", 48)])
        third = message("src/wallet/reader.rs", 29, 9, calls=[("src/script/other.rs", 48)])
        with Tree(ENTRIES + entry, run=RUN[:-1] + [here, again, here, FINISHED]) as tree:
            self.assertEqual(tree.main(), (0, "indexing allowed: 7 site(s) in 4 item(s) under an "
                                              "allowance, 4 entries: PASS\n"))
        with Tree(ENTRIES + entry, run=RUN[:-1] + [here, again, third, FINISHED]) as tree:
            out = self.refused(tree, "tests/indexing_allowed/wallet.txt: src/wallet/reader.rs, "
                                     "head_of!: the entry counts 2 site(s), the run finds 3")
        self.assertEqual(out.count("REFUSED"), 1)

    def test_an_expansion_that_nothing_lowers_does_not_hide_one_under_an_allowance(self):
        # the run at warn names the body's span too, by the call that nothing lowers
        here = message("src/wallet/reader.rs", 29, 9, calls=[("src/wallet/reader.rs", 41)])
        open_one = message("src/wallet/reader.rs", 29, 9, calls=[("src/script/other.rs", 3)])
        runs = {"run": RUN[:-1] + [here, open_one, FINISHED],
                "warned": WARNED[:-1] + [open_one, FINISHED]}
        with Tree(**runs) as tree:
            out = self.refused(tree, "src/wallet/reader.rs, head_of!: 1 site(s) index or slice "
                                     "under an allowance of clippy::indexing_slicing and no entry "
                                     "of tests/indexing_allowed/wallet.txt names them")
        self.assertEqual(out.count("REFUSED"), 1)
        entry = "src/wallet/reader.rs | head_of! | 1 | the call passes a slice it has measured\n"
        with Tree(ENTRIES + entry, **runs) as tree:
            self.assertEqual(tree.main()[0], 0)

    def test_an_expansion_through_a_second_macro_is_told_by_the_outer_call(self):
        # the body's span and the inner call are one; the calls of the macro around it differ
        inner = ("src/wallet/reader.rs", 35)
        one = message("src/wallet/reader.rs", 29, 9, calls=[inner, ("src/wallet/reader.rs", 41)])
        two = message("src/wallet/reader.rs", 29, 9, calls=[inner, ("src/wallet/reader.rs", 48)])
        with Tree(run=RUN[:-1] + [one, two, FINISHED]) as tree:
            self.refused(tree, "src/wallet/reader.rs, head_of!: 2 site(s) index or slice under")

    def test_a_cfg_that_names_clippy_is_refused_by_a_search_of_the_text(self):
        # code under `cfg(not(clippy))` is in every build and in no Clippy run, so no run names
        # an index there: the runs are the honest tree's, and the search of the text refuses
        for text, line in (
            ("#[cfg(not(clippy))]\nfn unseen(bytes: &[u8]) -> u8 {\n    bytes[0]\n}\n", 1),
            ('//! A file.\n\n#[cfg_attr(clippy, path = "linted.rs")]\nmod built;\n', 3),
            ("fn open() {\n    #[cfg(any(test, clippy))]\n    let _ = 0;\n}\n", 2),
            ("#[cfg(all(\n    not(\n        clippy\n    ),\n    unix,\n))]\nfn unseen() {}\n", 3),
            ("fn open() -> bool {\n    cfg!(clippy)\n}\n", 2),
            ("cfg_select! {\n    clippy => {}\n    _ => {}\n}\n", 2),
        ):
            with Tree() as tree:
                (tree.root / "src/wallet/hidden.rs").write_text(text, encoding="utf-8")
                out = self.refused(tree, f"src/wallet/hidden.rs:{line}: names `clippy` as a `cfg` does")
            self.assertEqual(out.count("REFUSED"), 1, text)

    def test_the_path_of_a_lint_and_the_word_in_prose_are_no_cfg_and_only_the_library_is_searched(self):
        plain = ("//! Held by `clippy.toml` and the Clippy step: `ci.yml`'s clippy on each slice.\n"
                 "#![cfg_attr(not(test), deny(clippy::indexing_slicing))]\n"
                 "#[allow(clippy::indexing_slicing, clippy::panic)]\n"
                 "#[expect(\n    clippy::unwrap_used\n)]\n"
                 '#[clippy::msrv = "1.88"]\nfn open() {}\n')
        hidden = "#[cfg(not(clippy))]\nfn unseen() {}\n"
        with Tree() as tree:
            (tree.root / "src/wallet/plain.rs").write_text(plain, encoding="utf-8")
            (tree.root / "src/wallet/CLAUDE.md").write_text(hidden, encoding="utf-8")
            (tree.root / "tests").mkdir(exist_ok=True)
            (tree.root / "tests/outside.rs").write_text(hidden, encoding="utf-8")
            self.assertEqual(tree.main()[0], 0)
            self.assertEqual(allowed.clippy_cfgs(tree.root), [])

    def test_a_site_only_another_feature_set_compiles_is_counted_and_a_shared_one_once(self):
        only = message("src/wallet/reader.rs", 9)  # under `cfg(not(feature = ..))`
        with Tree(more=[(RUN[:-1] + [only, FINISHED], WARNED)]) as tree:
            out = self.refused(tree, "src/wallet/reader.rs, lead: the entry counts 1 site(s), "
                                     "the run finds 2")
        self.assertEqual(out.count("REFUSED"), 1)
        with Tree(run=RUN[:-1] + [only, FINISHED], more=[(RUN, WARNED)]) as tree:
            self.refused(tree, "src/wallet/reader.rs, lead: the entry counts 1 site(s), "
                               "the run finds 2")
        with Tree(more=[(RUN, WARNED)]) as tree:
            self.assertEqual(tree.main()[0], 0)

    def test_an_allowance_only_one_feature_set_turns_on_is_counted(self):
        # `#[cfg_attr(feature = "..", allow(..))]`: one set's run at warn names the site, the
        # other's does not; it is under an allowance in a build, so it is counted
        site = message("src/wallet/reader.rs", 9)
        forced = RUN[:-1] + [site, FINISHED]
        lowered, open_there = WARNED, WARNED[:-1] + [site, FINISHED]
        for more, warned in (([(forced, open_there)], lowered), ([(forced, lowered)], open_there)):
            with Tree(run=forced, warned=warned, more=more) as tree:
                out = self.refused(tree, "src/wallet/reader.rs, lead: the entry counts 1 "
                                         "site(s), the run finds 2")
            self.assertEqual(out.count("REFUSED"), 1)
        with Tree(run=forced, warned=open_there, more=[(forced, open_there)]) as tree:
            self.assertEqual(tree.main()[0], 0)  # lowered in neither: no allowance

    def test_an_entry_whose_site_is_gone_is_refused(self):
        with Tree(ENTRIES + "src/wallet/reader.rs | gone | 1 | a reason\n") as tree:
            out = self.refused(tree, "tests/indexing_allowed/wallet.txt: src/wallet/reader.rs, "
                                     "gone: a stale entry, no site stands there")
        self.assertEqual(out.count("REFUSED"), 1)

    def test_an_entry_for_a_site_that_no_allowance_lowers_is_refused(self):
        lists = {"wallet": ENTRIES, "script": "src/script/other.rs | open | 1 | a reason\n"}
        with Tree(lists=lists) as tree:
            self.refused(tree, "src/script/other.rs, open: a stale entry, no site stands there")

    def test_an_entry_with_no_reason_is_refused(self):
        with Tree(ENTRIES.replace(" | a byte below 256", " |")) as tree:
            out = self.refused(tree, "tests/indexing_allowed/wallet.txt:3: src/wallet/reader.rs, "
                                     "at: an entry with no reason")
        self.assertEqual(out.count("REFUSED"), 1)

    def test_an_entry_written_twice_is_refused(self):
        with Tree(ENTRIES + "src/wallet/reader.rs | at | 2 | a byte below 256\n") as tree:
            self.refused(tree, "tests/indexing_allowed/wallet.txt:5: src/wallet/reader.rs, at: "
                               "an entry written twice")

    def test_an_entry_in_the_list_of_another_module_is_refused(self):
        with Tree(lists={"script": ENTRIES}) as tree:
            out = self.refused(tree, "tests/indexing_allowed/script.txt:2: src/wallet/reader.rs, "
                                     "lead: belongs in tests/indexing_allowed/wallet.txt")
        self.assertEqual(out.count("REFUSED"), 3)

    def test_no_list_at_all_refuses_every_site(self):
        with Tree(lists={}) as tree:
            out = self.refused(tree)
        self.assertEqual(out.count("no entry of tests/indexing_allowed/wallet.txt"), 3)


class WhatCannotBeRead(unittest.TestCase):
    def unread(self, tree, text):
        code, out = tree.main()
        self.assertEqual(code, 2, out)
        self.assertIn(text, out)

    def test_a_run_cut_short_is_no_pass(self):
        with Tree(lists={}, run=RUN[:-1]) as tree:
            self.unread(tree, "run.json: the run did not check the library to its end")
        with Tree(warned=WARNED[:-1]) as tree:
            self.unread(tree, "warned.json: the run did not check the library to its end")

    def test_a_forced_run_that_names_no_site_is_no_pass(self):
        # the lint was not forced (a toolchain that renamed it, a wrapper that dropped the
        # flag): with no entry standing such a run would read as a tree with no allowance
        with Tree(lists={}, run=[ARTIFACT, FINISHED], warned=[ARTIFACT, FINISHED]) as tree:
            self.unread(tree, "run.json: the run names no site of clippy::indexing_slicing: "
                              "it was not forced")

    def test_a_pair_of_runs_that_are_not_of_one_tree_is_no_pass(self):
        with Tree(warned=[ARTIFACT, OPEN, message("src/script/other.rs", 9), FINISHED]) as tree:
            self.unread(tree, "warned.json: names a site that")

    def test_a_run_that_failed_is_no_pass(self):
        failed = json.dumps({"reason": "build-finished", "success": False})
        with Tree(lists={}, run=[ARTIFACT, failed]) as tree:
            self.unread(tree, "the run did not check the library to its end")

    def test_a_run_of_another_target_is_no_pass(self):
        other = json.dumps({"reason": "compiler-artifact", "target": {"name": "serde", "kind": ["lib"]}})
        with Tree(lists={}, run=[other, FINISHED]) as tree:
            self.unread(tree, "the run did not check the library to its end")

    def test_a_line_that_is_no_message_is_refused(self):
        with Tree(run=[ARTIFACT, "warning: not JSON", FINISHED]) as tree:
            self.unread(tree, "run.json:2: not a JSON message")

    def test_a_diagnostic_with_no_primary_span_is_refused(self):
        with Tree(run=[ARTIFACT, message("src/wallet/reader.rs", 10, primary=False), FINISHED]) as tree:
            self.unread(tree, "run.json:2: a clippy::indexing_slicing diagnostic with no primary span")

    def test_a_list_line_that_is_no_entry_is_refused(self):
        for line in ("src/wallet/reader.rs | lead | one | a reason\n",
                     "src/wallet/reader.rs | lead | 1\n",
                     " | lead | 1 | a reason\n"):
            with Tree(ENTRIES + line) as tree:
                self.unread(tree, "tests/indexing_allowed/wallet.txt:5: not `file | item | sites | reason`")

    def test_a_source_that_is_no_text_is_no_pass(self):
        with Tree() as tree:
            (tree.root / "src/wallet/bytes.rs").write_bytes(b"\xff\xfe")
            self.unread(tree, "cannot read")

    def test_a_cargo_that_fails_or_is_missing_is_refused(self):
        done = mock.Mock(returncode=101, stdout="", stderr="error: could not compile `bsv-rs`\n")
        with Tree() as tree:
            with mock.patch.object(allowed.subprocess, "run", return_value=done) as run:
                with self.assertRaisesRegex(allowed.Unreadable, "exited 101:\nerror: could not compile"):
                    allowed.run_clippy(tree.root, ["cargo", "clippy"])
            self.assertEqual(run.call_args.args[0], ["cargo", "clippy"])
            with mock.patch.object(allowed.subprocess, "run", side_effect=FileNotFoundError("cargo")):
                with self.assertRaisesRegex(allowed.Unreadable, "cannot run cargo clippy"):
                    allowed.run_clippy(tree.root, ["cargo", "clippy"])
            # through the command: the second run failing is no pass, whatever the run before it gave
            good = mock.Mock(returncode=0, stdout="\n".join(RUN) + "\n", stderr="")
            with mock.patch.object(allowed.subprocess, "run", side_effect=[good, done]):
                with contextlib.redirect_stderr(io.StringIO()) as err:
                    self.assertEqual(allowed.main(["--check"], tree.root), 2)
            self.assertIn("exited 101", err.getvalue())


class TheRun(unittest.TestCase):
    def test_the_library_is_run_forced_and_at_warn_under_each_feature_set(self):
        every = ["cargo", "clippy", "--lib", "--all-features", "--message-format=json", "--",
                 "--cap-lints", "warn"]
        full = ["cargo", "clippy", "--lib", "--no-default-features", "--features", "full",
                "--message-format=json", "--", "--cap-lints", "warn"]
        forced, warned = ["--force-warn", "clippy::indexing_slicing"], ["-W", "clippy::indexing_slicing"]
        outputs = [mock.Mock(returncode=0, stdout="\n".join(lines) + "\n", stderr="")
                   for lines in (RUN, WARNED, RUN, WARNED)]
        with Tree() as tree:
            with mock.patch.object(allowed.subprocess, "run", side_effect=outputs) as run:
                with contextlib.redirect_stdout(io.StringIO()) as out:
                    self.assertEqual(allowed.main(["--check"], tree.root), 0, out.getvalue())
        self.assertEqual([call.args[0] for call in run.call_args_list],
                         [every + forced, every + warned, full + forced, full + warned])

    def test_a_site_is_read_once_and_only_in_the_library(self):
        with Tree() as tree:
            forced = tree.run.read_text(encoding="utf-8").splitlines()
            sites = sorted(allowed.reported(forced, "run").values())
            under = allowed.allowed_sites([(forced, "run", WARNED, "warned")])
        self.assertEqual(sites, [("src/script/other.rs", 3), ("src/wallet/reader.rs", 10),
                                 ("src/wallet/reader.rs", 17), ("src/wallet/reader.rs", 17),
                                 ("src/wallet/reader.rs", 23), ("src/wallet/reader.rs", 24)])
        self.assertEqual(under, sites[1:])


class TheItemAndTheReason(unittest.TestCase):
    LINES = READER.splitlines()

    def test_the_item_is_the_nearest_fn_const_static_or_macro_indented_less(self):
        for line, item in ((10, "lead"), (17, "at"), (16, "ROW"), (23, "HEAD"), (22, "HEAD"),
                           (15, "at"), (8, "lead"), (2, "(file)"), (99, "(file)")):
            self.assertEqual(allowed.item_of(self.LINES, line), item, line)
        # a site in a macro's body is named by the macro, never by the item above it
        for line in (27, 28, 29):
            self.assertEqual(allowed.item_of(self.LINES, line), "head_of!", line)
        self.assertEqual(allowed.item_of(["pub(super) async unsafe fn one(a: &[u8]) -> u8 { a[0] }"], 1), "one")
        self.assertEqual(allowed.item_of(["static mut CELL: u8 = ROW[0];"], 1), "CELL")

    def test_the_reason_is_the_nearest_allowance_of_the_lint_above_the_site(self):
        self.assertEqual(allowed.reason_at(self.LINES, 10), "an index below the length asserted above")
        self.assertEqual(allowed.reason_at(self.LINES, 17), "a byte below 256")
        self.assertEqual(allowed.reason_at(self.LINES, 23), "")
        self.assertEqual(allowed.reason_at(OTHER.splitlines(), 3), "")
        beside = ["#[allow(clippy::indexing_slicing)]",
                  "#[allow(clippy::cast_possible_truncation, reason = \"another lint's\")]",
                  "fn low(bytes: &[u8]) -> u8 {", "    bytes[0]", "}"]
        self.assertEqual(allowed.reason_at(beside, 4), "")
        # a line past the file's end (a run older than the file) is read to the end, no further
        self.assertEqual(allowed.reason_at(beside, 99), "")
        self.assertEqual(allowed.reason_at(self.LINES[:8], 99), "an index below the length asserted above")

    def test_a_file_under_src_itself_is_listed_under_root(self):
        self.assertEqual(allowed.module_of("src/wallet/substrates/a.rs"), "wallet")
        self.assertEqual(allowed.module_of("src/error.rs"), "root")


class TheWriter(unittest.TestCase):
    def test_the_lists_it_writes_carry_the_reasons_of_the_sources_and_one_is_left_to_a_person(self):
        with Tree(lists={}) as tree:
            code, out = tree.main("--write")
            self.assertEqual((code, out), (0, "indexing allowed: wrote tests/indexing_allowed/wallet.txt\n"))
            entries = [line for line in tree.list().splitlines() if not line.startswith("#")]
            self.assertEqual(entries, [
                "src/wallet/reader.rs | HEAD | 2 |",
                "src/wallet/reader.rs | at | 2 | a byte below 256",
                "src/wallet/reader.rs | lead | 1 | an index below the length asserted above",
            ])
            code, out = tree.main()
            self.assertEqual(code, 1, out)
            self.assertIn("src/wallet/reader.rs, HEAD: an entry with no reason", out)
            self.assertEqual(out.count("REFUSED"), 1)

    def test_a_reason_a_person_wrote_is_kept_and_a_stale_entry_is_dropped(self):
        with Tree(ENTRIES + "src/wallet/reader.rs | gone | 1 | a reason\n") as tree:
            self.assertEqual(tree.main("--write")[0], 0)
            self.assertIn("src/wallet/reader.rs | HEAD | 2 | read in a const: out of range is a "
                          "compile error\n", tree.list())
            self.assertNotIn("gone", tree.list())
            self.assertEqual(tree.main()[0], 0)

    def test_a_module_whose_last_site_is_gone_keeps_an_empty_list(self):
        with Tree(lists={"wallet": ENTRIES, "script": "src/script/other.rs | open | 1 | a reason\n"}) as tree:
            self.assertEqual(tree.main("--write")[0], 0)
            self.assertEqual([line for line in tree.list("script").splitlines() if not line.startswith("#")], [])
            self.assertEqual(tree.main()[0], 0)


class TheTree(unittest.TestCase):
    """The lists as they stand, read without a run: what the run adds is the Clippy step's."""

    def test_every_entry_names_a_file_of_the_tree_and_gives_a_reason(self):
        entries, refusals = allowed.read_lists(allowed.ROOT)
        self.assertEqual(refusals, [])
        for path, item in entries:
            self.assertTrue((allowed.ROOT / path).is_file(), f"{path}, {item}")

    def test_no_source_of_the_library_names_clippy_as_a_cfg_does(self):
        # code such a `cfg` keeps from a Clippy run is built and never linted: neither the
        # denial nor the check's runs see an index there
        self.assertEqual(allowed.clippy_cfgs(allowed.ROOT), [])


if __name__ == "__main__":
    unittest.main()
