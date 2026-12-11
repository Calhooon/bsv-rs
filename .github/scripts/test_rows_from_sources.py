"""`rows_from_sources.py` writes back the rows it read (2026-11-12).

A run of the writer without `--check` saw two rows of `tests/CLAUDE.md`
rewritten: `shamir_backup_854.rs`'s `||` inside backticks and `front_page.rs`'s `|` inside
backticks were read as cell boundaries (`affected_tests.row_cells`, a split on every
unescaped `|`) and written back as `` ` |  | ` `` and `` ` | ` ``. The invariant is the
class: on a tree `--check` passes, the writer is the identity, byte for byte. Held here by
three machines: the reader's cases, a property over 2,000 generated rows of the characters
the writer and the reader could treat apart (a pipe in a code span of any run length, an
escaped pipe, a backslash, edge white space, a newline entity, non-ASCII text), and the
writer run on a copy of the tree with an empty diff required.
"""

from pathlib import Path
import random
import shutil
import subprocess
import sys
import tempfile
import unittest

import affected_tests as affected
import nightly_mutants as nightly
import rows_from_sources as rows

REPO = Path(__file__).resolve().parents[2]
SCRIPT = Path(__file__).resolve().parent / "rows_from_sources.py"

# Text outside a code span: no backtick, no pipe, no backslash (those come as tokens).
PLAIN = list("abcXYZ019_-.,;:()[]{}*#&<>/=+ ") + ["é", "ß", "中", "😀", "&#10;", "<br>", "&#124;"]
# Text inside a code span: a pipe, a backslash and backtick runs are all text there.
CODE = PLAIN + ["|", "||", "\\", "\\|", "\\\\"]


def code_span(rng):
    """A code span of a run of 1 to 3 backticks, holding no run of its own length and no
    backtick at either end (a backtick there would join the delimiter's run)."""
    n = rng.randint(1, 3)
    body = "".join(rng.choice(CODE) for _ in range(rng.randint(1, 6)))
    if rng.random() < 0.4:
        other = rng.choice([k for k in (1, 2, 3, 4) if k != n])
        cut = rng.randint(1, len(body))
        body = body[:cut] + "`" * other + "x" + body[cut:]
    return "`" * n + body + "`" * n


def generated_cell(rng):
    """One cell whose every `|` is in a code span or escaped, with no edge white space."""
    parts, last_code = [], False
    for _ in range(rng.randint(1, 6)):
        kind = rng.random()
        if kind < 0.35:
            if last_code:
                parts.append("x")  # two spans side by side would merge their runs
            parts.append(code_span(rng))
            last_code = True
            continue
        if kind < 0.55:
            parts.append("\\" + rng.choice("|\\`*_"))
        else:
            parts.append("".join(rng.choice(PLAIN) for _ in range(rng.randint(1, 5))))
        last_code = False
    cell = "".join(parts)
    if cell != cell.strip():
        cell = "x" + cell.strip() + "x"
    return cell


def generated_row(rng):
    return [generated_cell(rng) for _ in range(rng.randint(1, 6))]


class ReaderTests(unittest.TestCase):
    def test_a_pipe_inside_a_code_span_is_text(self):
        row = "| `a.rs` | 1 | none | `primitives` | the grammar's `||`; and ``x`|`y`` too |"
        self.assertEqual(affected.row_cells(row), [
            "`a.rs`", "1", "none", "`primitives`", "the grammar's `||`; and ``x`|`y`` too"])

    def test_an_escaped_pipe_is_text_and_an_escaped_backslash_is_not_an_escape(self):
        self.assertEqual(affected.row_cells("| a \\| b | c |"), ["a \\| b", "c"])
        self.assertEqual(affected.row_cells("| a\\\\| b |"), ["a\\\\", "b"])

    def test_an_unclosed_backtick_run_is_text(self):
        self.assertEqual(affected.row_cells("| a ` b | c |"), ["a ` b", "c"])
        self.assertEqual(affected.row_cells("| ``a` | b |"), ["``a`", "b"])

    def test_a_backslash_inside_a_code_span_escapes_nothing(self):
        self.assertEqual(affected.row_cells("| `a\\` | b |"), ["`a\\`", "b"])

    def test_the_nightly_reads_the_file_cell_by_the_same_splitter(self):
        text = "## Files\n\n| `a.rs`, `b.rs` | 1 | none | none | `x || y` |\n"
        [(_, _, files)] = list(nightly.table_rows(text))
        self.assertEqual(files, [("a.rs", "a"), ("b.rs", "b")])

    def test_the_two_rows_the_finder_saw_are_read_whole(self):
        for stem in ("shamir_backup_854", "front_page"):
            text = (REPO / "tests" / "rows" / f"{stem}.md").read_text(encoding="utf-8")
            [line] = text.splitlines()
            self.assertTrue(line.startswith(f"| `{stem}.rs` |"), stem)
            self.assertEqual(len(affected.row_cells(line)), 5, stem)


class RoundTripProperty(unittest.TestCase):
    """`read(write(row)) == row` and `write(read(text)) == text` on 2,000 generated rows."""

    COUNT = 2000

    def test_the_reader_and_the_writer_are_inverse_on_generated_rows(self):
        rng = random.Random(20261112)
        failures = []
        for index in range(self.COUNT):
            cells = generated_row(rng)
            text = rows.join_row(cells)
            if rows.read_row(text) != cells:
                failures.append(("read(write(row))", index, cells, rows.read_row(text)))
            if rows.join_row(rows.read_row(text)) != text:
                failures.append(("write(read(text))", index, text))
        self.assertEqual(failures[:5], [], f"{len(failures)} of {self.COUNT} rows differ")

    def test_a_cell_rewritten_keeps_every_other_byte_of_its_row(self):
        rng = random.Random(843)
        for _ in range(self.COUNT // 4):
            cells = generated_row(rng) + ["`m`"]
            spaced = "|" + "|".join(f"{' ' * rng.randint(0, 2)}{c}{' ' * rng.randint(1, 2)}"
                                     for c in cells) + "|\r"
            index = len(cells) - 1
            out = rows.with_cell(spaced, index, "`n`")
            expected = cells[:index] + ["`n`"]
            self.assertEqual(rows.read_row(out), expected)
            start, end = affected.cell_spans(spaced)[index]
            self.assertEqual(out[:start], spaced[:start])
            self.assertEqual(out[-(len(spaced) - end):], spaced[end:])


def tree_copy(target):
    """The parts of the tree the writer reads: the crate's sources and `tests/` save its
    vectors (no reading of a row looks into them)."""
    shutil.copy2(REPO / "Cargo.toml", target / "Cargo.toml")
    shutil.copytree(REPO / "src", target / "src")
    data = {"vectors", "sibling", "chain_vectors"}  # under `tests/` itself: no source of a binary
    shutil.copytree(REPO / "tests", target / "tests",
                    ignore=lambda folder, names: data & set(names) if Path(folder) == REPO / "tests" else ())
    # the script tests the script rows name (#1330), each at its path
    for name in rows.script_tests(REPO):
        (target / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(REPO / name, target / name)


class GeneratorIdentity(unittest.TestCase):
    """The writer run without `--check` changes no byte of a tree `--check` passes."""

    def run_writer(self, root, *extra):
        return subprocess.run([sys.executable, "-B", str(SCRIPT), "--root", str(root), *extra],
                              capture_output=True, text=True, check=False)

    @staticmethod
    def rows_of(root):
        return {p.name: p.read_bytes() for p in sorted((root / "tests" / "rows").iterdir())}

    def test_the_writer_is_the_identity_on_the_tree(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            tree_copy(root)
            before = self.rows_of(root)
            guide = (root / "tests" / "CLAUDE.md").read_bytes()
            self.assertGreater(len(before), 500)
            check = self.run_writer(root, "--check")
            self.assertEqual(check.returncode, 0, check.stdout + check.stderr)
            wrote = self.run_writer(root)
            self.assertEqual(wrote.returncode, 0, wrote.stdout + wrote.stderr)
            after = self.rows_of(root)
            self.assertEqual((root / "tests" / "CLAUDE.md").read_bytes(), guide)
            if after != before:
                moved = [name for name in sorted(set(before) | set(after))
                         if before.get(name) != after.get(name)]
                self.fail(f"the writer rewrote {len(moved)} row files of a tree --check passes "
                          f"({len(before)} -> {len(after)} files): {moved[:3]}")

    def test_the_writer_keeps_crlf_spacing_and_non_ascii_text(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            fixture_tree(root)
            a = "| `a.rs` |1| none |  `script`  | é `x || y` \\| ``a`|`b`` &#10; 😀 |\r\n"
            b = "| `b.rs` | 1 | none | none | needs `script` |\r\n"
            (root / "tests" / "rows" / "a.md").write_bytes(a.encode("utf-8"))
            (root / "tests" / "rows" / "b.md").write_bytes(b.encode("utf-8"))
            self.assertEqual(self.run_writer(root).returncode, 0)
            self.assertEqual((root / "tests" / "rows" / "a.md").read_bytes().decode("utf-8"), a)
            self.assertEqual((root / "tests" / "rows" / "b.md").read_bytes().decode("utf-8"),
                             b.replace("| none | needs", "| `script` | needs"))
            self.assertEqual(self.run_writer(root, "--check").returncode, 0)


def fixture_tree(root):
    """A crate of one module and two binaries of one test each, with no row yet."""
    (root / "src" / "script").mkdir(parents=True)
    (root / "Cargo.toml").write_text('[package]\nname = "bsv-rs"\n')
    (root / "src" / "lib.rs").write_text("pub mod script;\n")
    (root / "src" / "script" / "mod.rs").write_text("pub fn run() {}\n")
    (root / "tests" / "rows").mkdir(parents=True)
    (root / "tests" / "a.rs").write_text("use bsv_rs::script::run;\n#[test]\nfn a() { run() }\n")
    (root / "tests" / "b.rs").write_text("use bsv_rs::script::run;\n#[test]\nfn b() { run() }\n")
    (root / "tests" / "CLAUDE.md").write_text("# tests\n\n## Files\n\nThe rows: `tests/rows/`.\n")


def row(stem, tests="1", words="d"):
    return f"| `{stem}.rs` | {tests} | none | `script` | {words} |\n"


class OneRowAFile(unittest.TestCase):
    """One row a file: a binary's row is the one line of
    `tests/rows/<stem>.md`, and `--check` refuses a folder of another form."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        fixture_tree(self.root)
        self.rows = self.root / "tests" / "rows"
        (self.rows / "a.md").write_text(row("a"))
        (self.rows / "b.md").write_text(row("b"))

    def test_a_folder_of_one_row_a_binary_passes_and_prints_as_the_table(self):
        self.assertEqual(rows.check(self.root), [])
        self.assertEqual(rows.table(self.root), rows.HEADER + row("a") + row("b"))
        self.assertEqual(sorted(nightly.test_rows(self.root)), ["a", "b"])

    def test_a_binary_with_no_row_file_is_refused(self):
        (self.rows / "b.md").unlink()
        self.assertEqual(rows.check(self.root), [
            f"tests/b.rs: no row in tests/rows/ (its row is the one line of tests/rows/b.md); "
            f"{rows.SENTENCE}"])

    def test_a_row_file_with_no_binary_is_refused(self):
        (self.rows / "gone.md").write_text(row("gone"))
        self.assertEqual(rows.check(self.root), [
            "tests/rows/gone.md: its row names `gone.rs`, which is no file of the tree; a row "
            "file with no test binary is removed with it"])
        # a file a binary declares and a directory are files of the tree
        (self.root / "tests" / "support").mkdir()
        (self.root / "tests" / "support" / "gone.rs").write_text("pub fn h() {}\n")
        (self.root / "tests" / "data").mkdir()
        (self.rows / "gone.md").write_text("| `support/gone.rs` | 1 (in `a`) | none | none | d |\n")
        (self.rows / "data.md").write_text("| `data/` | none | none | none | d |\n")
        (self.rows / "run.md").write_text("| `src/script/run.rs` | 1 | none | none | d |\n")
        (self.root / "src" / "script" / "run.rs").write_text("fn t() {}\n")
        self.assertEqual(rows.check(self.root), [])

    def test_a_row_file_is_one_row_line_named_by_its_stem(self):
        form = ("a row file is one line, its binary's table row (`| `<stem>.rs` | ... |`), "
                "ending in a newline")
        missing = [f"tests/a.rs: no row in tests/rows/ (its row is the one line of "
                   f"tests/rows/a.md); {rows.SENTENCE}"]
        for text, unread in ((row("a") + row("a"), []), (row("a")[:-1], []), ("", missing),
                             ("the row of a\n", missing), (row("a") + "\n", []),
                             ("words that end as a row does |\n", missing),
                             (row("a")[:-3] + "\n", [f"tests/a.rs: its row does not name script; "
                                                     f"{rows.SENTENCE}"])):
            (self.rows / "a.md").write_text(text)
            self.assertEqual(rows.check(self.root), [f"tests/rows/a.md: {form}"] + unread, repr(text))
        # one line by every separator a reader splits at: a second row behind a bare carriage
        # return, a line or paragraph separator in a description (the readers' row ends there)
        for text in (row("a")[:-1] + "\r" + row("b"), row("a", words="d\u2028e"),
                     row("a", words="d\u2029e"), row("a", words="d\x0ce"), row("a")[:-1] + "\r\r\n"):
            (self.rows / "a.md").write_bytes(text.encode("utf-8"))
            self.assertEqual(rows.check(self.root)[0], f"tests/rows/a.md: {form}", repr(text))
        # a row ending in a carriage return and a newline is one line, kept as written
        (self.rows / "a.md").write_bytes((row("a")[:-1] + "\r\n").encode("utf-8"))
        self.assertEqual(rows.check(self.root), [])
        (self.rows / "a.md").write_text(row("a"))
        # a directory of a row file's name is no row file, and no reader opens it
        (self.rows / "dir.md").mkdir()
        self.assertEqual(rows.check(self.root), [
            "tests/rows/dir.md: not a row file; the folder holds `<stem>.md` files alone"])
        self.assertEqual(rows.table(self.root), rows.HEADER + row("a") + row("b"))
        self.assertEqual(rows.write(self.root)[0], {})
        (self.rows / "dir.md").rmdir()
        # a row is named by its File cell's opening name, its last component less `.rs` alone
        for cell, name in (("`a.rs`", "a"), ("`support/a.rs`, `b.rs`", "a"), ("`transaction/`", "transaction"),
                           ("`data/x.json`", "x.json"), ("none", None)):
            self.assertEqual(rows.row_name(f"| {cell} | 1 | none | none | d |"), name, cell)
        (self.rows / "notes.txt").write_text("x\n")
        (self.rows / "c.md").write_text(row("b"))
        (self.rows / "b.md").unlink()
        self.assertEqual(rows.check(self.root), [
            "tests/rows/c.md: its row's File cell opens with `b`; a row file is named by its "
            "row's stem (tests/rows/b.md)",
            "tests/rows/notes.txt: not a row file; the folder holds `<stem>.md` files alone"])

    def test_a_row_written_into_the_guide_is_refused(self):
        """What a rebase of a change older than the move would leave: a row line in the
        guide's `## Files` section, which no reader reads."""
        (self.root / "tests" / "CLAUDE.md").write_text(
            "# tests\n\n## Files\n\n" + row("b") + "\n## Test Vectors\n\n| `v.json` | d |\n")
        self.assertEqual(rows.check(self.root), [
            "tests/CLAUDE.md:5: a row in the guide's ## Files section; a binary's row is the one "
            "line of tests/rows/<stem>.md"])

    def test_the_writer_sets_the_count_of_tests_and_keeps_the_words_after_it(self):
        (self.root / "tests" / "a.rs").write_text(
            "use bsv_rs::script::run;\n#[test]\nfn a() { run() }\n#[tokio::test]\nasync fn b() {}\n"
            "#[tokio::test(flavor = \"current_thread\")]\nasync fn c() {}\n"
            "#[test]\n#[ignore = \"a recorder\"]\nfn record() {}\n"
            "// #[test] in a comment\nconst FIXTURE: &str = r#\"\n#[test]\nfn planted() {}\n\"#;\n")
        (self.rows / "a.md").write_text(row("a", "1 (+1 ignored recorder)"))
        self.assertEqual(rows.test_count(self.root, "a"), (3, 1))
        self.assertEqual(rows.check(self.root), [
            "tests/a.rs: its row's Tests cell reads `1 (+1 ignored recorder)` and its source holds "
            "3 tests that run; the writer sets the cell (python3 -B .github/scripts/rows_from_sources.py)"])
        moved, counts = rows.write(self.root)
        self.assertEqual({p.name: t for p, t in moved.items()},
                         {"a.md": row("a", "3 (+1 ignored recorder)")})
        self.assertEqual(counts["test counts read from the source"], 2)
        (self.rows / "a.md").write_text(moved[self.rows / "a.md"])
        self.assertEqual(rows.check(self.root), [])
        self.assertEqual(rows.write(self.root)[0], {})

    def test_a_count_the_source_does_not_say_is_the_author_s(self):
        (self.rows / "a.md").write_text(row("a", "40"))
        for source in ("macro_rules! case { ($n:ident) => { #[test]\nfn $n() {} }; }\ncase!(x);\n",
                       "include!(\"support/cases.rs\");\n#[test]\nfn a() {}\n",
                       "#[cfg(target_pointer_width = \"32\")]\n#[test]\nfn narrow() {}\n"):
            (self.root / "tests" / "a.rs").write_text("use bsv_rs::script::run;\n" + source)
            self.assertIsNone(rows.test_count(self.root, "a"), source)
            self.assertEqual(rows.check(self.root), [], source)
            self.assertEqual(rows.write(self.root)[0], {}, source)
        # a macro that emits no test hides nothing, and a module file the code declares counts
        (self.root / "tests" / "support").mkdir()
        (self.root / "tests" / "support" / "more.rs").write_text("#[test]\nfn more() {}\n")
        (self.root / "tests" / "a.rs").write_text(
            "use bsv_rs::script::run;\nmacro_rules! key { () => { 1 }; }\n"
            "#[path = \"support/more.rs\"]\nmod more;\nconst T: &str = \"mod b;\";\n"
            "#[test]\nfn a() { run() }\n")
        self.assertEqual(rows.test_count(self.root, "a"), (2, 0))
        # a cell that opens with no integer and a row of two files are left as written
        (self.rows / "a.md").write_text(row("a", "none"))
        self.assertEqual(rows.check(self.root), [])
        (self.rows / "b.md").unlink()
        (self.rows / "a.md").write_text(
            "| `a.rs`, `b.rs` | 9 each | none | `a.rs`: `script`; `b.rs`: `script` | d |\n")
        self.assertEqual(rows.check(self.root), [])


def script_row(path, words="the unit tests of a script"):
    return f"`{path}` holds no Rust binary: {words}.\n"


class ScriptRows(unittest.TestCase):
    """The tests that are no Rust binary (#1330): each script test's row is the one line of
    `tests/script_rows/<stem>.md`, and `--check` holds the script tests EQUAL to the files the
    rows name, and the guide naming none of them."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        fixture_tree(self.root)
        for stem in ("a", "b"):
            (self.root / "tests" / "rows" / f"{stem}.md").write_text(row(stem))
        self.scripts = self.root / ".github" / "scripts"
        self.scripts.mkdir(parents=True)
        (self.scripts / "test_one.py").write_text("import unittest\n")
        (self.scripts / "test_two.py").write_text("import unittest\n")
        self.rows = self.root / "tests" / "script_rows"
        self.rows.mkdir()
        (self.rows / "test_one.md").write_text(script_row(".github/scripts/test_one.py"))
        (self.rows / "test_two.md").write_text(script_row(".github/scripts/test_two.py"))

    def refusals(self):
        return rows.script_row_refusals(self.root)

    def test_one_row_a_script_test_passes(self):
        self.assertEqual(rows.check(self.root), [])
        self.assertEqual(rows.script_tests(self.root),
                         [".github/scripts/test_one.py", ".github/scripts/test_two.py"])

    def test_a_script_test_with_no_row_is_refused(self):
        (self.rows / "test_two.md").unlink()
        self.assertEqual(self.refusals(), [
            ".github/scripts/test_two.py: no row in tests/script_rows/ (its row is the one line of "
            "tests/script_rows/test_two.md, opening with `.github/scripts/test_two.py`), and no "
            "paragraph of tests/CLAUDE.md"])
        # in a subfolder, and in another tree of scripts, a test file is a test file
        (self.rows / "test_two.md").write_text(script_row(".github/scripts/test_two.py"))
        for path in ("tools/gates/test_gates.py", ".github/scripts/sub/test_deep.py"):
            (self.root / path).parent.mkdir(parents=True, exist_ok=True)
            (self.root / path).write_text("")
            self.assertEqual(len(self.refusals()), 1, path)
            self.assertTrue(self.refusals()[0].startswith(f"{path}: no row"), self.refusals())
            (self.rows / f"{Path(path).stem}.md").write_text(script_row(path))
            self.assertEqual(self.refusals(), [], path)

    def test_a_row_with_no_script_test_is_refused(self):
        (self.rows / "test_gone.md").write_text(script_row(".github/scripts/test_gone.py"))
        self.assertEqual(self.refusals(), [
            "tests/script_rows/test_gone.md: its row names `.github/scripts/test_gone.py`, which is "
            "no script test of the tree; a row with no test file is removed or renamed with it"])

    def test_a_renamed_script_test_is_refused_at_both_ends(self):
        (self.scripts / "test_two.py").rename(self.scripts / "test_three.py")
        self.assertEqual([r.split(":")[0] for r in self.refusals()],
                         ["tests/script_rows/test_two.md", ".github/scripts/test_three.py"])

    def test_two_script_tests_of_one_stem_are_refused(self):
        (self.root / "tools").mkdir()
        (self.root / "tools" / "test_one.py").write_text("")
        self.assertEqual(self.refusals()[0],
                         ".github/scripts/test_one.py and tools/test_one.py: two script tests of the "
                         "stem `test_one`; a row is found by its test's stem "
                         "(tests/script_rows/test_one.md): rename one")

    def test_a_row_of_several_tests_names_each_in_its_subject(self):
        (self.rows / "test_two.md").unlink()
        (self.rows / "test_one.md").write_text(
            "`.github/scripts/test_one.py` and `test_two.py` hold no Rust binary: "
            "the words name `test_gone.py` after the colon, which no check reads as the row's.\n")
        self.assertEqual(self.refusals(), [])
        self.assertEqual(rows.script_row_files(read := (self.rows / "test_one.md").read_text()),
                         [".github/scripts/test_one.py", ".github/scripts/test_two.py"], read)
        # a test named by two rows
        (self.rows / "test_two.md").write_text(script_row(".github/scripts/test_two.py"))
        self.assertEqual(self.refusals(), [
            ".github/scripts/test_two.py: named by 2 rows, tests/script_rows/test_one.md and "
            "tests/script_rows/test_two.md; one row a test file"])

    def test_a_row_file_is_one_line_opening_with_its_test_and_named_by_its_stem(self):
        form = ("tests/script_rows/test_one.md: a script test's row is one line, a paragraph opening "
                "with the test file's path (`.github/scripts/<stem>.py` ...), ending in a newline")
        no_row = (".github/scripts/test_one.py: no row in tests/script_rows/ (its row is the one line "
                  "of tests/script_rows/test_one.md, opening with `.github/scripts/test_one.py`), and "
                  "no paragraph of tests/CLAUDE.md")
        good = script_row(".github/scripts/test_one.py")
        for text in (good[:-1], good + good, "words about `.github/scripts/test_one.py`.\n",
                     "`.github/scripts/one.py` holds the tests.\n", good[:-1] + "\u2028more\n"):
            (self.rows / "test_one.md").write_text(text)
            self.assertEqual(self.refusals(), [form, no_row], repr(text))
        (self.rows / "test_one.md").unlink()
        (self.rows / "one.md").write_text(good)
        self.assertEqual(self.refusals(), [
            "tests/script_rows/one.md: its row opens with `.github/scripts/test_one.py`; a row file "
            "is named by its opening test's stem (tests/script_rows/test_one.md)"])
        (self.rows / "one.md").unlink()
        (self.rows / "test_one.md").write_text(good)
        (self.rows / "notes.txt").write_text("x\n")
        self.assertEqual(self.refusals(), [
            "tests/script_rows/notes.txt: not a row file; the folder holds `<stem>.md` files alone"])

    def test_a_script_test_named_in_the_guide_is_refused_in_any_spelling(self):
        guide = self.root / "tests" / "CLAUDE.md"
        base = guide.read_text()
        for paragraph in (script_row(".github/scripts/test_two.py"),
                          "The spelling check's tests are in test_two.py.\n",
                          "The unit tests of `two.py` (`test_two`) plant a fault.\n",
                          "Run `.github/scripts/test_two.py` beside the check.\n",
                          "The spelling check's tests, test_two, plant a word.\n",
                          "Its tests (.github/scripts/test_two) plant a word.\n"):
            guide.write_text(base + "\n" + paragraph)
            self.assertEqual(self.refusals(), [
                "tests/CLAUDE.md:7: names `test_two.py`, a script test; a script test's words are "
                "its row (tests/script_rows/<stem>.md), not a paragraph of the guide"], paragraph)
        # a glob of script tests and a test the tree does not hold yet are named all the same
        guide.write_text(base + "\nThe proofs' tests, `test_proof_*.py`, and `test_new.py`.\n")
        self.assertEqual([r.split(", a script")[0] for r in self.refusals()],
                         ["tests/CLAUDE.md:7: names `test_new.py`", "tests/CLAUDE.md:7: names `test_proof_*.py`"])
        # the one the guide names in passing, and its entry held to the guide
        (self.scripts / "test_rows_from_sources.py").write_text("")
        (self.rows / "test_rows_from_sources.md").write_text(
            script_row(".github/scripts/test_rows_from_sources.py"))
        guide.write_text(base)
        self.assertEqual(self.refusals(), [
            "rows_from_sources.py: NAMED_IN_GUIDE lists `test_rows_from_sources.py`, which "
            "tests/CLAUDE.md no longer names; remove the entry"])
        guide.write_text(base + "\nThe writer's tests (`.github/scripts/test_rows_from_sources.py`).\n")
        self.assertEqual(self.refusals(), [])

    def test_the_tree_holds_one_row_a_script_test(self):
        self.assertEqual(rows.script_row_refusals(REPO), [])
        named = {n for p in (REPO / rows.SCRIPT_ROWS).glob("*.md")
                 for n in rows.script_row_files(p.read_text(encoding="utf-8"))}
        self.assertEqual(named, set(rows.script_tests(REPO)))
        self.assertGreaterEqual(len(named), 30)


if __name__ == "__main__":
    unittest.main()
