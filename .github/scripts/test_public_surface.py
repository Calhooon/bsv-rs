#!/usr/bin/env python3
"""The public surface snapshot follows the sources (#843): `public_surface.py`'s tests.

Each case writes a small crate under a temporary directory and reads its surface; the last
class reads this tree: the checked-in snapshot is the sources', and the writer run on a copy
of the tree changes no byte.
"""

import contextlib
import io
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import public_surface  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]


class Crate:
    """A crate of the given files under a temporary directory."""

    def __init__(self, files):
        self.dir = tempfile.TemporaryDirectory()
        self.root = Path(self.dir.name)
        for name, text in files.items():
            path = self.root / "src" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        (self.root / "docs").mkdir()

    def lines(self):
        return public_surface.surface(self.root)

    def items(self):
        return sorted(line.split("\t")[3] for line in self.lines())

    def close(self):
        self.dir.cleanup()


def items(text, **more):
    crate = Crate({"lib.rs": text, **more})
    try:
        return crate.items()
    finally:
        crate.close()


def lines(text, **more):
    crate = Crate({"lib.rs": text, **more})
    try:
        return crate.lines()
    finally:
        crate.close()


class ARetypeMovesALine(unittest.TestCase):
    """What the semver tool has no lint for: each moves the snapshot."""

    BASE = "pub struct Door { pub width: u32 }\nimpl Door { pub fn open(&self, by: u32) -> u32 { by } }\n"

    def moved(self, changed):
        before, after = lines(self.BASE), lines(changed)
        self.assertNotEqual(before, after)
        return sorted(set(before) ^ set(after))

    def test_a_retyped_parameter_moves_its_line(self):
        moved = self.moved(self.BASE.replace("by: u32", "by: u64"))
        self.assertEqual(
            [line.split("\t")[3] for line in moved],
            ["pub fn open(&self, by: u32) -> u32", "pub fn open(&self, by: u64) -> u32"],
        )

    def test_a_retyped_return_moves_its_line(self):
        moved = self.moved(self.BASE.replace("-> u32 { by }", "-> u64 { by.into() }"))
        self.assertEqual(len(moved), 2)

    def test_a_retyped_field_moves_its_line(self):
        moved = self.moved(self.BASE.replace("pub width: u32", "pub width: u64"))
        self.assertEqual(
            [line.split("\t")[1:] for line in moved],
            [["struct Door", "", "pub width: u32"], ["struct Door", "", "pub width: u64"]],
        )

    def test_a_receiver_changed_moves_its_line(self):
        self.moved(self.BASE.replace("&self, by", "&mut self, by"))

    def test_an_attribute_a_caller_observes_moves_its_line(self):
        self.moved(self.BASE.replace("pub struct Door", "#[non_exhaustive]\npub struct Door"))
        self.moved(self.BASE.replace("pub fn open", '#[cfg(feature = "http")]\n    pub fn open'))
        self.moved(self.BASE.replace("pub fn open", '#[deprecated(note = "use close")]\n    pub fn open'))

    def test_a_variant_a_trait_item_and_an_associated_type_move_their_lines(self):
        base = (
            "pub enum Kind { A, B(u8) }\n"
            "pub trait Reads { type Out; fn read(&self, n: u8) -> Self::Out; }\n"
            "pub struct S;\n"
            "impl Reads for S { type Out = u8; fn read(&self, n: u8) -> u8 { n } }\n"
        )
        for old, new in (("B(u8)", "B(u16)"), ("n: u8) -> Self::Out", "n: u16) -> Self::Out"),
                         ("type Out = u8", "type Out = u16"), ("A, B", "A, C, B")):
            self.assertNotEqual(lines(base), lines(base.replace(old, new)), old)

    def test_a_constants_type_moves_its_line_and_its_value_does_not(self):
        base = "pub const LIMIT: u32 = 5;\npub static NAME: &str = \"a\";\n"
        self.assertEqual(lines(base), lines(base.replace("= 5", "= 6").replace('"a"', '"b = c"')))
        self.assertNotEqual(lines(base), lines(base.replace("LIMIT: u32", "LIMIT: u64")))


class WhatMovesNothing(unittest.TestCase):
    BASE = (
        "/// A door.\npub struct Door { pub width: u32, depth: u32 }\n"
        "impl Door {\n    /// Opens.\n    pub fn open(&self, by: u32, from: Option<&str>) -> u32 { by }\n"
        "    fn private(&self) {}\n    pub(crate) fn inner(&self) {}\n}\n"
    )

    def same(self, changed):
        self.assertEqual(lines(self.BASE), lines(changed))

    def test_a_body_a_comment_and_a_private_item_move_nothing(self):
        self.same(self.BASE.replace("{ by }", "{ by + 1 /* } */ }"))
        self.same(self.BASE.replace("/// Opens.", "/// Opens { the door: `fn x(`.\n    // pub fn ghost()"))
        self.same(self.BASE.replace("fn private(&self) {}", "fn private(&self, n: u8) {}"))
        self.same(self.BASE.replace("pub(crate) fn inner(&self)", "pub(crate) fn inner(&self, n: u8)"))
        self.same(self.BASE.replace("depth: u32", "depth: u64"))

    def test_a_signature_rustfmt_wraps_is_the_line_it_was(self):
        wrapped = self.BASE.replace(
            "pub fn open(&self, by: u32, from: Option<&str>) -> u32 {",
            "pub fn open(\n        &self,\n        by: u32,\n        from: Option<&str>,\n    ) -> u32 {",
        )
        self.same(wrapped)

    def test_an_item_moved_inside_its_file_moves_nothing(self):
        first, second = self.BASE.split("impl Door", 1)
        self.same("impl Door" + second + first)

    def test_a_test_module_is_not_read(self):
        self.same(self.BASE + "#[cfg(test)]\nmod tests { pub fn helper(x: u8) {} }\n")
        with_file = lines(self.BASE + "#[cfg(test)]\nmod door_tests;\n", **{"door_tests.rs": "pub fn helper() {}\n"})
        self.assertEqual(lines(self.BASE), with_file)
        inner = lines(self.BASE + "mod inner_tests;\n", **{"inner_tests.rs": "#![cfg(test)]\npub fn helper() {}\n"})
        self.assertEqual(lines(self.BASE), inner)


class TheReading(unittest.TestCase):
    def test_literals_and_lifetimes_do_not_open_or_close_a_group(self):
        text = (
            "pub fn first<'a>(s: &'a str) -> &'a str { let c = '{'; let t = \"}} fn pub {\"; "
            "let r = r#\"pub fn ghost() { \"#; let b = b'\\''; s }\n"
            "pub fn second() {}\n"
        )
        self.assertEqual(items(text), ["pub fn first<'a>(s: &'a str) -> &'a str", "pub fn second()"])

    def test_a_cfg_keeps_its_text_and_a_container_its_cfg(self):
        text = (
            '#[cfg(feature = "http")]\nimpl Door {\n    #[cfg(target_arch = "wasm32")]\n    pub fn web(&self) {}\n}\n'
            "pub struct Door;\n"
        )
        line = [entry for entry in lines(text) if entry.endswith("pub fn web(&self)")][0].split("\t")
        self.assertEqual(line[1], '#[cfg(feature = "http")] :: impl Door')
        self.assertEqual(line[2], '#[cfg(target_arch = "wasm32")]')

    def test_an_item_inside_a_macro_invocation_is_read(self):
        text = "pinned! {\n    path = a::Kind;\n    #[derive(Debug)]\n    pub enum Kind { One, Two { n: u8 } }\n}\n"
        self.assertEqual(items(text), ["One", "Two { n: u8 }", "pub enum Kind"])

    def test_a_module_tree_is_walked_and_a_path_followed(self):
        found = lines(
            "pub mod a;\nmod b;\n#[path = \"odd/place.rs\"]\nmod c;\n",
            **{
                "a/mod.rs": "pub mod deep;\npub fn a() {}\n",
                "a/deep.rs": "pub fn deep() {}\n",
                "b.rs": "pub fn b() {}\n",
                "odd/place.rs": "pub fn c() {}\n",
                "orphan.rs": "pub fn never_declared() {}\n",
            },
        )
        self.assertEqual(
            sorted((line.split("\t")[0], line.split("\t")[3]) for line in found),
            [("a/deep.rs", "pub fn deep()"), ("a/mod.rs", "pub fn a()"), ("a/mod.rs", "pub mod deep"),
             ("b.rs", "pub fn b()"), ("lib.rs", "pub mod a"), ("odd/place.rs", "pub fn c()")],
        )

    def test_a_module_that_names_no_file_is_refused(self):
        with self.assertRaises(public_surface.SurfaceError):
            lines("mod missing;\n")

    def test_a_trait_implementation_is_a_line_and_its_methods_are_not(self):
        text = "pub struct S;\nimpl<'a> From<&'a str> for S { fn from(s: &'a str) -> Self { S } }\nimpl S { pub fn new() -> Self { S } }\n"
        self.assertEqual(items(text), ["impl<'a> From<&'a str> for S", "pub fn new() -> Self", "pub struct S"])

    def test_an_exported_macro_and_a_re_export_are_lines(self):
        text = "#[macro_export]\nmacro_rules! door { () => { pub fn inside() {} }; }\nmacro_rules! private { () => {}; }\npub use a::{B, C};\nuse d::E;\n"
        self.assertEqual(
            items(text),
            ["macro_rules! door { () => { pub fn inside() {} }; }", "macro_rules! private { () => {}; }", "pub use a::{B, C}"],
        )

    def test_a_field_retyped_inside_a_private_macro_moves_its_line(self):
        def text(ty):
            return (
                "macro_rules! args { ($name:ident) => { pub struct $name { pub reason: " + ty + " } }; }\n"
                "args!(Alpha);\n"
            )
        before = items(text("Option<String>"))
        after = items(text("Option<u32>"))
        self.assertNotEqual(before, after)
        self.assertEqual([i for i in before if "reason" in i], ["macro_rules! args { ($name:ident) => { pub struct $name { pub reason: Option<String> } }; }"])


class TheCheck(unittest.TestCase):
    def setUp(self):
        self.crate = Crate({"lib.rs": "pub fn open(by: u32) -> u32 { by }\n"})
        self.addCleanup(self.crate.close)

    def run_main(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = public_surface.main(["--root", str(self.crate.root), *argv])
        return code, out.getvalue(), err.getvalue()

    def test_a_missing_snapshot_is_refused_and_the_writer_makes_it(self):
        code, _, err = self.run_main("--check")
        self.assertEqual(code, 1)
        self.assertIn(public_surface.REGENERATE, err)
        self.assertEqual(self.run_main()[0], 0)
        self.assertEqual(self.run_main("--check")[0], 0)

    def test_a_retype_without_the_snapshot_is_refused_naming_the_line_and_the_command(self):
        self.run_main()
        (self.crate.root / "src/lib.rs").write_text("pub fn open(by: u64) -> u32 { by as u32 }\n", encoding="utf-8")
        code, _, err = self.run_main("--check")
        self.assertEqual(code, 1)
        self.assertIn("-lib.rs |  |  | pub fn open(by: u32) -> u32", err)
        self.assertIn("+lib.rs |  |  | pub fn open(by: u64) -> u32", err)
        self.assertIn("run `python3 -B .github/scripts/public_surface.py` and commit docs/public-surface.txt", err)
        # the snapshot moved in the same change: green
        self.run_main()
        self.assertEqual(self.run_main("--check")[0], 0)

    def test_a_snapshot_edited_by_hand_is_refused(self):
        self.run_main()
        path = self.crate.root / public_surface.SNAPSHOT
        path.write_text(path.read_text(encoding="utf-8") + "lib.rs\t\t\tpub fn ghost()\n", encoding="utf-8")
        self.assertEqual(self.run_main("--check")[0], 1)

    def test_a_source_the_script_cannot_read_is_an_error_of_its_own(self):
        (self.crate.root / "src/lib.rs").write_text("pub fn open(by: u32 {\n", encoding="utf-8")
        code, _, err = self.run_main("--check")
        self.assertEqual(code, 2)
        self.assertIn("never closes", err)


class TheBudget(unittest.TestCase):
    """The budget's fragments (#1187): the writer's note and the release's fold."""

    GUIDE = ("# The budget\n\n## Folded\n\n### Before the fragments\n\n"
             "PUBLIC_ITEMS_BASE before the fragments: `2`.\n\nThe budget was set.\n")

    def setUp(self):
        self.crate = Crate({"lib.rs": "pub fn open() {}\npub fn close() {}\npub fn shut() {}\n"})
        self.addCleanup(self.crate.close)
        self.root = self.crate.root
        (self.root / "tests").mkdir()
        self.guard = self.root / public_surface.BUDGET
        self.guard.write_text("//! the guard\n/// at the fold\nconst PUBLIC_ITEMS_BASE: usize = 2;\nconst NEXT: u8 = 1;\n",
                              encoding="utf-8")
        self.folder = self.root / public_surface.FRAGMENTS
        self.folder.mkdir()
        (self.folder / "README.md").write_text(self.GUIDE, encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()):
            public_surface.main(["--root", str(self.root)])

    def fragment(self, name, text):
        (self.folder / name).write_text(text, encoding="utf-8")

    def run_main(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = public_surface.main(["--root", str(self.root), *argv])
        return code, out.getvalue(), err.getvalue()

    def test_the_writer_names_the_fragment_by_the_count_left_over_the_budget(self):
        code, out, _ = self.run_main()
        self.assertEqual(code, 0)
        self.assertIn("holds 3 item lines and the budget is 2", out)
        self.assertIn("docs/public-surface.d/", out)
        self.assertIn("`+1 <what it adds or removes>`", out)
        # a second run names the same count: it reads the budget, not the run's own diff
        self.assertIn("`+1 <what it adds or removes>`", self.run_main()[1])
        self.fragment("20261217T171500Z-shut.txt", "+1 shut\n")
        self.assertNotIn("budget", self.run_main()[1])
        self.fragment("20261217T171600Z-more.txt", "+2 shut and its twin\n")
        self.assertIn("`-2 <what it adds or removes>`", self.run_main()[1])

    def test_the_fold_moves_the_sum_into_the_base_and_the_lines_into_the_guide(self):
        self.fragment("20261217T171500Z-shut.txt", "+2 shut and close\n")
        self.fragment("20261217T171600Z-drop.txt", "-1 a private Drop\n")
        code, out, _ = self.run_main("fold", "0.9.4")
        self.assertEqual(code, 0, out)
        self.assertIn("PUBLIC_ITEMS_BASE: 2 -> 3", out)
        self.assertEqual(
            self.guard.read_text(encoding="utf-8"),
            "//! the guard\n/// at the fold\nconst PUBLIC_ITEMS_BASE: usize = 3;\nconst NEXT: u8 = 1;\n")
        self.assertEqual(
            (self.folder / "README.md").read_text(encoding="utf-8"),
            self.GUIDE + "\n### 0.9.4\n\n- `+2` shut and close\n- `-1` a private Drop\n")
        self.assertEqual(sorted(p.name for p in self.folder.iterdir()), ["README.md"])
        # nothing left: the next fold changes nothing, and the writer names no fragment
        before = self.guard.read_bytes()
        self.assertIn("nothing folded", self.run_main("fold", "0.9.5")[1])
        self.assertEqual(self.guard.read_bytes(), before)
        self.assertNotIn("budget", self.run_main()[1])

    def test_check_refuses_the_folder_without_its_readme(self):
        self.fragment("20261217T171500Z-shut.txt", "+1 shut\n")
        self.assertEqual(self.run_main("--check")[0], 0)
        (self.folder / "README.md").unlink()
        code, _, err = self.run_main("--check")
        self.assertEqual(code, 1)
        self.assertIn("README.md is missing", err)

    def test_check_refuses_a_base_no_fold_wrote(self):
        self.fragment("20261217T171500Z-shut.txt", "+1 shut\n")
        text = self.guard.read_text(encoding="utf-8")
        # the base raised by hand, nothing else changed
        self.guard.write_text(text.replace("= 2;", "= 3;"), encoding="utf-8")
        code, _, err = self.run_main("--check")
        self.assertEqual(code, 1)
        self.assertIn("sum to 2: the fold alone moves it", err)
        # the guide's lines out of form
        self.guard.write_text(text, encoding="utf-8")
        guide = self.folder / "README.md"
        guide.write_text(self.GUIDE + "\n### 0.9.4\n\n- `2` shut\n", encoding="utf-8")
        self.assertIn("is no folded line", self.run_main("--check")[2])
        guide.write_text(self.GUIDE.replace("PUBLIC_ITEMS_BASE before", "Before"), encoding="utf-8")
        self.assertIn("records no", self.run_main("--check")[2])
        # the honest fold: the base and the guide move together, and the check passes
        guide.write_text(self.GUIDE, encoding="utf-8")
        self.assertEqual(self.run_main("fold", "0.9.4")[0], 0)
        self.assertIn("const PUBLIC_ITEMS_BASE: usize = 3;", self.guard.read_text(encoding="utf-8"))
        self.assertEqual(self.run_main("--check"), (0, "", ""))

    def test_the_fold_refuses_a_tree_the_guard_refuses(self):
        guide = (self.folder / "README.md").read_bytes()
        cases = [
            ("20261217T171500Z-shut.txt", "+2 shut\n", "the budget is 4"),
            ("20261217T171500Z-shut.txt", "+1 shut\n+1 open\n", "is no fragment"),
            ("20261217T171500Z-shut.txt", "1 shut\n", "is no fragment"),
            ("20261217T171500Z-shut.txt", "+0 shut\n", "is no fragment"),
            ("20261217T171500Z-shut.md", "+1 shut\n", "is no fragment"),
            ("shut.txt", "+1 shut\n", "is no fragment"),
        ]
        for name, text, why in cases:
            with self.subTest(name=name, text=text):
                self.fragment(name, text)
                code, _, err = self.run_main("fold", "0.9.4")
                self.assertEqual(code, 2)
                self.assertIn(why, err)
                self.assertIn("PUBLIC_ITEMS_BASE: usize = 2;", self.guard.read_text(encoding="utf-8"))
                self.assertEqual((self.folder / "README.md").read_bytes(), guide)
                (self.folder / name).unlink()
        self.fragment("20261217T171500Z-shut.txt", "+1 shut\n")
        self.assertEqual(self.run_main("fold", "0.9")[0], 2)
        self.assertEqual(self.run_main("fold", "0.9.4")[0], 0)
        self.fragment("20261218T171500Z-again.txt", "+1 again\n")
        (self.root / "src/lib.rs").write_text("pub fn open() {}\npub fn close() {}\npub fn shut() {}\npub fn again() {}\n",
                                              encoding="utf-8")
        self.run_main()
        code, _, err = self.run_main("fold", "0.9.4")
        self.assertEqual(code, 2)
        self.assertIn("already holds `### 0.9.4`", err)
        self.guard.write_text("const PUBLIC_ITEMS_BASE: usize = 3;\nconst PUBLIC_ITEMS_BASE: usize = 3;\n", encoding="utf-8")
        code, _, err = self.run_main("fold", "0.9.5")
        self.assertEqual(code, 2)
        self.assertIn("2 times", err)


class OnTheTree(unittest.TestCase):
    def test_the_budget_is_read_from_the_guard_and_the_tree_is_at_it(self):
        base, _ = public_surface.base_of(ROOT)
        self.assertGreater(base, 0)
        items = public_surface.item_count((ROOT / public_surface.SNAPSHOT).read_text(encoding="utf-8"))
        self.assertEqual(public_surface.budget(ROOT), items)
        guide = (ROOT / public_surface.FRAGMENTS / public_surface.FRAGMENTS_GUIDE).read_text(encoding="utf-8")
        self.assertIn(public_surface.FOLDED, guide.split("\n"))


    def test_the_checked_in_snapshot_is_the_sources_surface(self):
        problems = public_surface.check(ROOT)
        self.assertEqual(problems, [], "\n".join(problems))

    def test_the_writer_is_the_identity_on_a_copy_of_the_tree(self):
        with tempfile.TemporaryDirectory() as scratch:
            copy = Path(scratch)
            shutil.copytree(ROOT / "src", copy / "src")
            (copy / "docs").mkdir()
            shutil.copy(ROOT / public_surface.SNAPSHOT, copy / public_surface.SNAPSHOT)
            before = (copy / public_surface.SNAPSHOT).read_bytes()
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(public_surface.main(["--root", str(copy)]), 0)
            self.assertEqual((copy / public_surface.SNAPSHOT).read_bytes(), before)

    def test_the_snapshot_holds_every_pub_fn_line_of_the_sources(self):
        # an independent count: the lines of the walked files that open a `pub fn`, against the
        # snapshot's function lines, file by file
        import collections
        import re

        held = collections.Counter()
        for line in public_surface.surface(ROOT):
            name, _, _, item = line.split("\t")
            if re.match(r"pub (?:(?:async|const|unsafe|extern) )*fn ", item):
                held[name] += 1
        self.assertGreater(sum(held.values()), 1500)
        for name, count in held.items():
            text = (ROOT / "src" / name).read_text(encoding="utf-8")
            written = len(re.findall(r"(?m)^\s*pub (?:(?:async|const|unsafe) )*fn ", text))
            self.assertEqual(written, count, name)


if __name__ == "__main__":
    unittest.main()
